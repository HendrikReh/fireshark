use super::*;
use fireshark_dissectors::decode_frame_into;
use source::Counters;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::RecvTimeoutError;

struct Decoder {
    flows: Option<flows::Flows>,
    status: Status,
    packet: fireshark_core::Packet,
    packets: Option<writer::Writer>,
    error: Option<Error>,
}

impl Decoder {
    fn group(&mut self, block: &[input::Sample]) {
        for (frame, ts) in block {
            self.process(frame, *ts);
        }
    }

    fn process(&mut self, f: &Frame, arrived: Option<u64>) {
        self.status.processed += 1;
        self.status.captured_bytes += f.captured_len() as u64;
        self.status.wire_bytes += f.original_len() as u64;
        self.status.truncated += u64::from(f.captured_len() < f.original_len());
        match decode_frame_into(f, &mut self.packet) {
            Err(_) => self.status.decode_failures += 1,
            Ok(()) => {
                if let (Some(store), Some(stats)) = (&mut self.flows, &mut self.status.flows)
                    && let Err(e) = store.observe(f, &self.packet, &self.status.id, stats)
                {
                    self.error = Some(e);
                    self.flows = None;
                }
            }
        }
        if let (Some(writer), Some(ts)) = (&mut self.packets, arrived)
            && let Err(e) = writer.push(f, ts)
        {
            self.error = Some(e);
        }
    }
}

// Only rate-paced files can lend the decoder to the reader. Direct sources
// keep exclusive access without locking on each frame.
enum Owner {
    Dedicated(Box<Decoder>),
    Shared(Arc<Mutex<Decoder>>),
}

impl Owner {
    fn new(state: Decoder, input: &mut input::Input, paced: bool) -> Self {
        if !paced {
            return Self::Dedicated(Box::new(state));
        }
        let recording = state.packets.is_some();
        let shared = Arc::new(Mutex::new(state));
        let handle = shared.clone();
        input.assist(
            recording,
            Box::new(move |block| {
                let Ok(mut decoder) = handle.try_lock() else {
                    return false;
                };
                if decoder.error.is_some()
                    || decoder
                        .flows
                        .as_ref()
                        .is_some_and(|flows| !flows.can_buffer(block))
                {
                    return false;
                }
                decoder.group(block);
                true
            }),
        );
        Self::Shared(shared)
    }

    fn finish(self) -> Result<Decoder> {
        match self {
            Self::Dedicated(state) => Ok(*state),
            Self::Shared(state) => Ok(Arc::into_inner(state)
                .ok_or(Error::Invalid("replay decoder still in use"))?
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner)),
        }
    }

    fn with<T>(&mut self, f: impl FnOnce(&mut Decoder) -> T) -> T {
        match self {
            Self::Dedicated(state) => f(state),
            // A reader panic is reported by join. Keep the state available
            // here so the worker can drain and publish its failure.
            Self::Shared(state) => f(&mut state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)),
        }
    }
}

// Divide the cumulative byte count only once, preserving fractional frame
// intervals. Even at 100,000 Mbit/s the 24-hour cap is reached before the
// scaled byte count can overflow u64.
fn wire_time_ns(bytes: u64, rate_mbps: u32) -> u64 {
    (bytes.saturating_mul(8_000) / u64::from(rate_mbps)).min(86_400_000_000_000)
}

/// How often the worker checks for a stop request and changed counters.
const CHECKPOINT: Duration = Duration::from_millis(250);
/// The most a running status may lag behind the counters, plus one checkpoint.
const MAX_STATUS_AGE: Duration = Duration::from_secs(5);

/// Decides when a running monitor replaces status.json. Every replacement
/// writes a disk block, so the interval grows with the running time: 1% of it,
/// from one checkpoint up to MAX_STATUS_AGE.
struct Publisher<T> {
    start: Instant,
    written: Instant,
    last: T,
}

impl<T: PartialEq> Publisher<T> {
    fn new(start: Instant, last: T) -> Self {
        Self {
            start,
            written: start,
            last,
        }
    }

    /// Pass the start of the checkpoint, not a later time, so that a slow
    /// checkpoint cannot make the next one look early. A change that is not
    /// due yet stays pending even if the counters then stand still.
    fn due(&mut self, counts: T, checkpoint: Instant) -> bool {
        let running = checkpoint.saturating_duration_since(self.start);
        let interval = (running / 100).clamp(CHECKPOINT, MAX_STATUS_AGE);
        let due =
            counts != self.last && checkpoint.saturating_duration_since(self.written) >= interval;
        if due {
            self.written = checkpoint;
            self.last = counts;
        }
        due
    }
}

pub(super) fn run(announced: &mut bool) -> Result<()> {
    let launch: Launch = serde_json::from_reader(std::io::stdin().lock().take(128 * 1024))?;
    launch.validate()?;
    let grant = launch.grant;
    let dir = &grant.directory;
    let lock = lease(dir, true)?;
    claim(&lock, Duration::from_millis(500))?;
    let (rate, idle) = match grant.source {
        Source::Replay {
            rate_mbps,
            idle_secs,
            ..
        } => (rate_mbps, idle_secs),
        Source::Live { .. } => (0, 0),
    };
    let paced = rate != 0;
    let lookup = match grant.source {
        Source::Replay { .. } if paced => flows::Lookup::Compact,
        Source::Replay { .. } if grant.packets.is_some() => flows::Lookup::ByBatch,
        _ => flows::Lookup::Full,
    };
    let flows = grant
        .flows
        .as_ref()
        .map(|p| flows::Flows::new(p, dir, lookup))
        .transpose()?;
    let id = format!("{}-{}", now_ms(), std::process::id());
    let mut packet_stats = packets::PacketStats::default();
    let recorder = grant
        .packets
        .as_ref()
        .map(|p| packets::Recorder::new(p, dir, &id, grant.snaplen, &mut packet_stats))
        .transpose()?;
    let mut feed = grant.open()?;
    let packets = recorder.map(|r| writer::Writer::spawn(r, packet_stats.clone()));
    let start = Instant::now();
    let expires = start + Duration::from_secs(grant.duration_secs.into());
    let baseline = usage::Usage::sample();
    let status = Status {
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
    let (mut send, mut recv) = input::channel(grant.queue_capacity, paced);
    if child.is_some() {
        send.wait_when_full();
    }
    let mut owner = Owner::new(
        Decoder {
            status,
            flows,
            packets,
            packet: Default::default(),
            error: None,
        },
        &mut send,
        paced,
    );
    let task = std::thread::spawn({
        let counters = counters.clone();
        let recording = grant.packets.is_some();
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
            let mut wire_bytes = 0_u64;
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
                #[cfg(feature = "replay-profile")]
                send.begin_read();
                let Some(frame) = feed.source.next_record(&counters)? else {
                    eof = true;
                    break;
                };
                let deadline = if rate > 0 {
                    wire_bytes = wire_bytes.saturating_add(frame.original_len() as u64);
                    // One absolute schedule avoids adding scheduler latency per frame.
                    let ns = wire_time_ns(wire_bytes, rate);
                    let due = replay_start + Duration::from_nanos(ns);
                    let mut sample = Instant::now();
                    if due.saturating_duration_since(sample) >= Duration::from_micros(50) {
                        if !send.flush() {
                            break;
                        }
                        wait_until(due.min(expires));
                        sample = Instant::now();
                        max_wake_lag = max_wake_lag.max(sample.saturating_duration_since(due));
                    }
                    max_reader_lag = max_reader_lag.max(sample.saturating_duration_since(due));
                    // A blocked checkpoint cannot extend the paced grant.
                    // Exclude the first frame at or beyond its deadline and
                    // drain only the earlier, already admitted group.
                    if sample >= expires || due >= expires || cancel.load(Relaxed) {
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
            let timing = paced.then(|| {
                let mut timing = ReplayTiming {
                    scheduled_ns,
                    delivery_ns: replay_start.elapsed().as_nanos() as u64,
                    recovered: send.recovered(),
                    expired_on_arrival: send.expired(),
                    max_reader_lag_ns: max_reader_lag.as_nanos() as u64,
                    max_wake_lag_ns: max_wake_lag.as_nanos() as u64,
                    ..Default::default()
                };
                send.report(&mut timing);
                timing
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
    #[cfg(feature = "replay-profile")]
    let mut checkpoints = profile::Stage::default();
    // Exclude the setup transactions from flow sync timing.
    #[cfg(feature = "replay-profile")]
    profile::CheckpointProfile::take();
    let mut max_checkpoint = Duration::ZERO;
    let mut checkpoint_drops = 0;
    let mut publisher = Publisher::new(start, (0, 0, None, None, None));
    let burst = !paced && child.is_none() && grant.packets.is_some();
    loop {
        let mut failed = false;
        let mut short = false;
        let next = recv.visit_group(|block| {
            short = burst
                && block
                    .first()
                    .is_some_and(|(f, _)| f.captured_len() <= writer::FULL_BATCH_PAYLOAD);
            failed = owner.with(|state| {
                state.group(block);
                state.error.is_some()
            });
        });
        if matches!(next, Err(RecvTimeoutError::Disconnected)) {
            break;
        }
        // Only drain ready short frames from a file burst. Accelerating
        // byte-limited batches here just moves losses to the writer.
        if short
            && !failed
            && let Owner::Dedicated(decoder) = &mut owner
            && checkpoint.elapsed() < CHECKPOINT
        {
            recv.drain_ready(|frame, ts| {
                decoder.process(frame, ts);
                failed = decoder.error.is_some();
                !failed && frame.captured_len() <= writer::FULL_BATCH_PAYLOAD
            });
        }
        if !stopping && (checkpoint.elapsed() >= CHECKPOINT || failed) {
            checkpoint = Instant::now();
            #[cfg(feature = "replay-profile")]
            let checkpoint_start = profile::Start::now();
            let before = counters.queue_loss.load(Relaxed);
            let stop = checkpoint_span!(
                stop_read,
                File::open(dir.join("stop.json"))
                    .ok()
                    .and_then(|v| serde_json::from_reader::<_, String>(v.take(256)).ok())
            );
            let expired = |status: &Status| {
                Instant::now() >= expires
                    || now_ms().saturating_sub(status.started_ms)
                        >= 1000 * u64::from(grant.duration_secs)
            };
            let pending = owner.with(|state| {
                checkpoint_span!(held, {
                    // Once a stop is known, leave pending rows to the final
                    // drain. Do not start a blocking periodic transaction.
                    stopping = stop.as_ref() == Some(&state.status.id)
                        || state.error.is_some()
                        || expired(&state.status);
                    if stopping {
                        None
                    } else {
                        state
                            .flows
                            .as_mut()
                            .and_then(|flows| flows.take_due(now_ms()))
                    }
                })
            });
            // The reader can keep decoding into the next interval. Only the
            // worker flushes, so the two intervals cannot commit out of order.
            let mut committed = flows::FlowStats::default();
            let flushed =
                pending.map(|batch| checkpoint_span!(flow_flush, batch.write(&mut committed)));
            let (snapshot, stop_now) = owner.with(|state| {
                checkpoint_span!(held, {
                    let Decoder {
                        flows,
                        packets,
                        status,
                        error,
                        ..
                    } = state;
                    if let Some(result) = flushed {
                        if let Some(stats) = &mut status.flows {
                            stats.rows += committed.rows;
                            stats.expired_rows += committed.expired_rows;
                        }
                        if let Err(e) = result {
                            *error = Some(e);
                            *flows = None;
                        }
                    }
                    update(status);
                    if !stopping
                        && let (Some(recorder), Some(stats)) =
                            (packets.as_mut(), &mut status.packets)
                        && let Err(e) = checkpoint_span!(
                            writer_tick,
                            recorder.tick(status.queue_loss, status.kernel.clone(), stats)
                        )
                    {
                        *error = Some(e);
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
                    let stop_now = stopping || error.is_some() || expired(status);
                    let publish = !stop_now && publisher.due(counts, checkpoint);
                    (publish.then(|| status.clone()), stop_now)
                })
            });
            // The worker is the sole publisher. Release the decoder before
            // creating or renaming files, and publish final status last.
            let mut failed = false;
            if let Some(snapshot) = snapshot
                && let Err(e) = checkpoint_span!(publish, write_json(dir, "status.json", &snapshot))
            {
                owner.with(|state| state.error = Some(e));
                failed = true;
            }
            if stop_now || failed {
                stopping = true;
                if let Some(c) = &mut child {
                    drop(c.stdin.take());
                } else {
                    cancel.store(true, Relaxed);
                    task.thread().unpark();
                }
            }
            if paced {
                #[cfg(feature = "replay-profile")]
                checkpoints.finish(checkpoint_start);
                max_checkpoint = max_checkpoint.max(checkpoint.elapsed());
                checkpoint_drops += counters.queue_loss.load(Relaxed) - before;
            }
        }
    }
    let finished = task
        .join()
        .map_err(|_| Error::Invalid("capture reader failed"))
        .and_then(|res| res);
    let Decoder {
        mut status,
        mut flows,
        packets,
        mut error,
        ..
    } = owner.finish()?;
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
        #[cfg(feature = "replay-profile")]
        {
            timing.profile.get_or_insert_with(Box::default).checkpoint = checkpoints;
        }
    }
    update(&mut status);
    if let (Some(store), Some(stats)) = (&mut flows, &mut status.flows)
        && let Err(e) = checkpoint_span!(flow_drain, store.flush(now_ms(), stats))
    {
        error = Some(e);
    }
    #[cfg(feature = "replay-profile")]
    if let Some(timing) = &mut status.pacing {
        timing.profile.get_or_insert_with(Box::default).phases = profile::CheckpointProfile::take();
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
    fn wire_clock_matches_wide_arithmetic_through_the_replay_limit() {
        for rate in [1, 7, 1000, 99_999, 100_000] {
            let limit = 86_400_000_000_000u64 * u64::from(rate) / 8_000;
            for bytes in [0, 64, 65, 1500, limit - 1, limit, limit + 1, u64::MAX] {
                let wide = u128::from(bytes) * 8000 / u128::from(rate);
                assert_eq!(
                    wire_time_ns(bytes, rate),
                    wide.min(86_400_000_000_000) as u64
                );
            }
        }
    }

    #[test]
    fn status_is_rewritten_less_often_as_a_run_gets_longer() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        // Counters that change all the time, checked at every checkpoint.
        let mut publisher = Publisher::new(start, 0);
        let written: Vec<u64> = (1..=8 * 3600 * 4)
            .map(|n| n * 250)
            .filter(|&ms| publisher.due(ms, at(ms)))
            .collect();
        // Short runs keep the old rate of one status per checkpoint.
        assert!(
            written[..100]
                .iter()
                .copied()
                .eq((1..=100).map(|n| n * 250))
        );
        // Later ones stay within 1% of the running time and 5 seconds.
        for pair in written.windows(2) {
            let limit = (pair[1] / 100).clamp(250, 5000) + 250;
            assert!(pair[1] - pair[0] <= limit, "{pair:?}");
        }
        assert!(written.len() < 6500, "{} rewrites in 8 h", written.len());
    }

    #[test]
    fn a_postponed_status_change_is_published_after_traffic_stops() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut publisher = Publisher::new(start, 0);
        assert!(!publisher.due(0, at(250)), "nothing changed");
        assert!(publisher.due(1, at(1_000_000)));
        // The last packets arrive just after a rewrite, then nothing follows.
        assert!(!publisher.due(2, at(1_000_250)));
        assert!(!publisher.due(2, at(1_004_750)));
        assert!(publisher.due(2, at(1_005_000)));
        assert!(!publisher.due(2, at(1_010_000)), "already published");
    }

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
