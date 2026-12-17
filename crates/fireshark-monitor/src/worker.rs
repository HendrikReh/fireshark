use super::*;
use fireshark_dissectors::decode_frame_into;
use source::Counters;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::RecvTimeoutError;

pub(super) fn run(announced: &mut bool) -> Result<()> {
    let launch: Launch = serde_json::from_reader(std::io::stdin().lock().take(128 * 1024))?;
    launch.validate()?;
    let grant = launch.grant;
    let dir = &grant.directory;
    let lock = lease(dir, true)?;
    lock.try_lock()
        .map_err(|_| Error::Invalid("monitor directory is busy"))?;
    let mut flows = grant
        .flows
        .as_ref()
        .map(|p| flows::Flows::new(p, dir))
        .transpose()?;
    let id = format!("{}-{}", now_ms(), std::process::id());
    let mut packet_stats = packets::PacketStats::default();
    let recorder = grant
        .packets
        .as_ref()
        .map(|p| packets::Recorder::new(p, dir, &id, grant.snaplen, &mut packet_stats))
        .transpose()?;
    let mut feed = grant.open()?;
    let mut packets = recorder.map(|r| writer::Writer::spawn(r, packet_stats.clone()));
    let start = Instant::now();
    let baseline = usage::Usage::sample();
    let mut status = Status {
        id,
        pacing: None,
        packets: packets.as_ref().map(|_| packet_stats),
        state: "running".into(),
        live: feed.child.is_some(),
        started_ms: now_ms(),
        elapsed_ms: 0,
        usage: None,
        received: 0,
        processed: 0,
        captured_bytes: 0,
        wire_bytes: 0,
        truncated: 0,
        queue_loss: 0,
        decode_failures: 0,
        flows: flows.as_ref().map(|_| Default::default()),
        kernel: None,
        error: None,
    };
    write_json(dir, "status.json", &status)?;
    let ready: std::result::Result<&Status, String> = Ok(&status);
    writeln!(std::io::stdout(), "{}", serde_json::to_string(&ready)?)?;
    *announced = true;
    let mut child = feed.child.take();
    let counters = Arc::new(Counters::default());
    let cancel = Arc::new(AtomicBool::new(false));
    let (rate, idle) = match grant.source {
        Source::Replay {
            rate_mbps,
            idle_secs,
            ..
        } => (rate_mbps, idle_secs),
        Source::Live { .. } => (0, 0),
    };
    let paced = rate != 0;
    let (mut send, mut recv) = input::channel(grant.queue_capacity, paced);
    let task = std::thread::spawn({
        let counters = counters.clone();
        let recording = packets.is_some();
        let cancel = cancel.clone();
        let limit = if child.is_some() {
            None
        } else {
            grant.max_packets
        };
        move || -> Result<Option<ReplayTiming>> {
            // Opening the worker, publishing status and spawning this thread
            // are outside the replay timeline.
            let replay_start = Instant::now();
            let mut bits = 0_u128;
            let mut scheduled_ns = 0;
            let mut max_reader_lag = Duration::ZERO;
            let mut max_wake_lag = Duration::ZERO;
            let mut eof = false;
            let wait_until = |deadline: Instant| {
                while !cancel.load(Relaxed) {
                    let wait = deadline.saturating_duration_since(Instant::now());
                    if wait.is_zero() {
                        break;
                    }
                    std::thread::park_timeout(wait);
                }
            };
            while !cancel.load(Relaxed) {
                let Some(frame) = feed.source.next_record(&counters)? else {
                    eof = true;
                    break;
                };
                let deadline = if rate > 0 {
                    bits += frame.original_len() as u128 * 8;
                    // One absolute schedule avoids adding scheduler latency per frame.
                    let ns = (bits * 1000 / u128::from(rate)).min(86_400_000_000_000) as u64;
                    let due = replay_start + Duration::from_nanos(ns);
                    let mut sample = Instant::now();
                    if due.saturating_duration_since(sample) >= Duration::from_micros(50) {
                        if !send.flush() {
                            break;
                        }
                        wait_until(due);
                        sample = Instant::now();
                        max_wake_lag = max_wake_lag.max(sample.saturating_duration_since(due));
                    }
                    max_reader_lag = max_reader_lag.max(sample.saturating_duration_since(due));
                    if cancel.load(Relaxed) {
                        break;
                    }
                    scheduled_ns = ns;
                    Some(due)
                } else {
                    None
                };
                // Timestamp receipt before queueing. Decoding delays must not
                // shift the recording window or the interval selected by a pin.
                let received_ms = recording.then(now_ms);
                if !send.push(frame, received_ms, deadline, &counters)
                    || limit == Some(counters.received.load(Relaxed))
                {
                    break;
                }
                if !feed.delay.is_zero() {
                    std::thread::park_timeout(feed.delay);
                }
            }
            send.flush();
            let timing = paced.then(|| ReplayTiming {
                scheduled_ns,
                delivery_ns: replay_start.elapsed().as_nanos() as u64,
                recovered: send.recovered(),
                expired_on_arrival: send.expired(),
                max_reader_lag_ns: max_reader_lag.as_nanos() as u64,
                max_wake_lag_ns: max_wake_lag.as_nanos() as u64,
                ..Default::default()
            });
            if eof && idle > 0 {
                wait_until(Instant::now() + Duration::from_secs(idle.into()));
            }
            Ok(timing)
        }
    });
    let update = |s: &mut Status| {
        s.received = counters.received.load(Relaxed);
        s.queue_loss = counters.queue_loss.load(Relaxed);
        s.elapsed_ms = start.elapsed().as_millis() as u64;
        s.kernel = counters.kernel.lock().ok().and_then(|k| k.clone());
    };
    let mut stopping = false;
    let mut checkpoint = Instant::now();
    let mut error = None;
    let mut packet = fireshark_core::Packet::default();
    let mut max_checkpoint = Duration::ZERO;
    let mut checkpoint_drops = 0;
    let mut last_counts = (0, 0, None, None, None);
    loop {
        let next = recv.visit(|f, arrived| {
            status.processed += 1;
            status.captured_bytes += f.captured_len() as u64;
            status.wire_bytes += f.original_len() as u64;
            status.truncated += u64::from(f.captured_len() < f.original_len());
            match decode_frame_into(f, &mut packet) {
                Err(_) => status.decode_failures += 1,
                Ok(()) => {
                    if let (Some(store), Some(stats)) = (&mut flows, &mut status.flows)
                        && let Err(e) = store.observe(f, &packet, &status.id, stats)
                    {
                        error = Some(e);
                        flows = None;
                    }
                }
            }
            if let (Some(writer), Some(ts)) = (&mut packets, arrived)
                && let Err(e) = writer.push(f, ts)
            {
                error = Some(e);
            }
        });
        if matches!(next, Err(RecvTimeoutError::Disconnected)) {
            break;
        }
        if !stopping && (checkpoint.elapsed() >= Duration::from_millis(250) || error.is_some()) {
            checkpoint = Instant::now();
            let before = counters.queue_loss.load(Relaxed);
            if let (Some(store), Some(stats)) = (&mut flows, &mut status.flows)
                && let Err(e) = store.tick(now_ms(), stats)
            {
                error = Some(e);
                flows = None;
            }
            let stop = File::open(dir.join("stop.json"))
                .ok()
                .and_then(|v| serde_json::from_reader::<_, String>(v.take(256)).ok());
            update(&mut status);
            if let (Some(recorder), Some(stats)) = (&mut packets, &mut status.packets)
                && let Err(e) = recorder.tick(status.queue_loss, status.kernel.clone(), stats)
            {
                error = Some(e);
            }
            let counts = (
                status.received,
                status.processed,
                status.flows.as_ref().map(|s| (s.rows, s.expired_rows)),
                status
                    .packets
                    .as_ref()
                    .map(|s| (s.segments, s.expired_segments, s.storage_loss)),
                status
                    .kernel
                    .as_ref()
                    .map(|k| (k.received, k.dropped, k.interface_dropped)),
            );
            if counts != last_counts {
                if let Err(e) = write_json(dir, "status.json", &status) {
                    error = Some(e);
                }
                last_counts = counts;
            }
            if stop.as_ref() == Some(&status.id)
                || start.elapsed().as_secs() >= u64::from(grant.duration_secs)
                || now_ms().saturating_sub(status.started_ms)
                    >= 1000 * u64::from(grant.duration_secs)
                || error.is_some()
            {
                stopping = true;
                if let Some(c) = &mut child {
                    drop(c.stdin.take());
                } else {
                    cancel.store(true, Relaxed);
                    task.thread().unpark();
                }
            }
            if paced {
                max_checkpoint = max_checkpoint.max(checkpoint.elapsed());
                checkpoint_drops += counters.queue_loss.load(Relaxed) - before;
            }
        }
    }
    let finished = task
        .join()
        .map_err(|_| Error::Invalid("capture reader failed"))
        .and_then(|res| res);
    if let Some(mut c) = child {
        drop(c.stdin.take());
        if !c.wait()?.success() {
            error = Some(Error::Invalid("collector stopped unexpectedly"));
        }
    }
    match finished {
        Ok(timing) => status.pacing = timing,
        Err(e) => error = Some(e),
    }
    if let Some(timing) = &mut status.pacing {
        recv.report(timing);
        timing.max_checkpoint_ns = max_checkpoint.as_nanos() as u64;
        timing.checkpoint_drops = checkpoint_drops;
    }
    update(&mut status);
    if let (Some(store), Some(stats)) = (&mut flows, &mut status.flows)
        && let Err(e) = store.flush(now_ms(), stats)
    {
        error = Some(e);
    }
    if let Some(writer) = packets {
        match writer.finish(status.queue_loss, status.kernel.clone()) {
            Ok(stats) => status.packets = Some(stats),
            Err(e) => error = Some(e),
        }
    }
    if let Some(stats) = &mut status.packets {
        stats.storage_loss = status.processed.saturating_sub(stats.stored_frames);
    }
    status.elapsed_ms = start.elapsed().as_millis() as u64;
    status.usage = Some(usage::Usage::sample().since(&baseline));
    status.state = if error.is_some() { "failed" } else { "stopped" }.into();
    status.error = error.map(|e| e.to_string());
    write_json(dir, "status.json", &status)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fireshark_core::Packet;
    use fireshark_dissectors::decode_frame;

    #[test]
    fn decoder_reuse_preserves_dissection_and_clears_previous_results() {
        let mut packet = Packet::default();
        for name in [
            "cleartext-observations.pcap",
            "apple-history.pcapng",
            "mixed-interfaces.pcapng",
            "minimal.pcap",
        ] {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../fixtures/smoke")
                .join(name);
            for f in fireshark_file::CaptureReader::open(path).unwrap() {
                let f = f.unwrap();
                match decode_frame(&f) {
                    Ok(expected) => {
                        decode_frame_into(&f, &mut packet).unwrap();
                        assert_eq!(packet, expected);
                        let ptr = packet.layers().as_ptr();
                        decode_frame_into(&f, &mut packet).unwrap();
                        assert_eq!(packet.layers().as_ptr(), ptr);
                        assert_eq!(packet, expected);
                    }
                    Err(e) => {
                        assert_eq!(
                            decode_frame_into(&f, &mut packet).unwrap_err().to_string(),
                            e.to_string()
                        );
                        assert_eq!(packet, Packet::default());
                    }
                }
            }
        }
        let truncated = Frame::builder().data(vec![0; 3]).build().unwrap();
        assert!(decode_frame_into(&truncated, &mut packet).is_err());
        assert_eq!(packet, Packet::default());
    }
}
