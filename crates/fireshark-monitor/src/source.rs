//! A capture reader runs independently of the decoding and storage thread.
use super::*;
use fireshark_core::{CaptureInterface, CaptureTimestamp, FrameOrigin};
use fireshark_file::CaptureReader;
use std::io::{BufReader, Read};
use std::process::{Child, ChildStdout};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

pub(crate) trait CaptureSource: Send {
    fn next_record(&mut self, stats: &Counters) -> Result<Option<Frame>>;
}

#[derive(Default)]
pub(crate) struct Counters {
    pub received: AtomicU64,
    pub queue_loss: AtomicU64,
    pub kernel: std::sync::Mutex<Option<Kernel>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Kernel {
    pub received: u64,
    pub dropped: u64,
    pub interface_dropped: u64,
}

pub(crate) struct Feed {
    pub source: Box<dyn CaptureSource>,
    pub child: Option<Child>,
    pub delay: Duration,
}

impl Drop for Feed {
    fn drop(&mut self) {
        if let Some(c) = &mut self.child {
            drop(c.stdin.take());
            if let Ok(None) = c.try_wait() {
                let _ = c.kill();
            }
            let _ = c.wait();
        }
    }
}

struct Replay {
    reader: CaptureReader,
    snap: usize,
}
impl CaptureSource for Replay {
    fn next_record(&mut self, _: &Counters) -> Result<Option<Frame>> {
        let Some(f) = self.reader.next().transpose()? else {
            return Ok(None);
        };
        if f.captured_len() <= self.snap {
            return Ok(Some(f));
        }
        let mut b = Frame::builder()
            .data(&f.data()[..self.snap])
            .original_len(f.original_len());
        if let Some(t) = f.timestamp() {
            b = b.timestamp(t);
        }
        if let Some(o) = f.origin() {
            b = b.origin(o.clone());
        }
        Ok(Some(
            b.build()
                .map_err(|_| Error::Invalid("invalid frame extent"))?,
        ))
    }
}

struct Pipe<R> {
    reader: R,
    interface: CaptureInterface,
    seq: u64,
    snap: usize,
}

fn header(reader: &mut impl Read) -> Result<[u64; 5]> {
    let mut row = [0; 5];
    for word in &mut row {
        let mut bytes = [0; 8];
        reader.read_exact(&mut bytes)?;
        *word = u64::from_ne_bytes(bytes);
    }
    Ok(row)
}

impl<R: Read + Send> CaptureSource for Pipe<R> {
    fn next_record(&mut self, stats: &Counters) -> Result<Option<Frame>> {
        loop {
            match header(&mut self.reader)? {
                [1, sec, micro, cap, wire]
                    if micro < 1_000_000
                        && cap <= wire
                        && cap <= self.snap as u64
                        && wire <= u64::from(u32::MAX) =>
                {
                    let ticks = sec
                        .checked_mul(1_000_000)
                        .and_then(|v| v.checked_add(micro))
                        .ok_or(Error::Invalid("invalid capture time"))?;
                    let mut data = vec![0; cap as usize];
                    self.reader.read_exact(&mut data)?;
                    self.seq += 1;
                    let origin = FrameOrigin {
                        source: "monitor".into(),
                        frame_number: self.seq,
                        section_id: 0,
                        interface_id: 0,
                        interface: self.interface.clone(),
                        metadata: Default::default(),
                        record_offset: 0,
                        clock: Some(CaptureTimestamp {
                            ticks,
                            resolution: 6,
                            offset_seconds: 0,
                        }),
                    };
                    let frame = Frame::builder()
                        .data(data)
                        .original_len(wire as usize)
                        .origin(origin)
                        .timestamp(Duration::from_micros(ticks))
                        .build()
                        .map_err(|_| Error::Invalid("invalid packet"))?;
                    return Ok(Some(frame));
                }
                [2, ok, a, b, c] => {
                    let mut value = stats
                        .kernel
                        .lock()
                        .map_err(|_| Error::Invalid("statistics unavailable"))?;
                    // libpcap counters are 32-bit and may wrap on long captures.
                    if ok != 0 {
                        let prev = value.get_or_insert(Kernel {
                            received: 0,
                            dropped: 0,
                            interface_dropped: 0,
                        });
                        let extend = |old: u64, next: u64| {
                            old + u64::from((next as u32).wrapping_sub(old as u32))
                        };
                        prev.received = extend(prev.received, a);
                        prev.dropped = extend(prev.dropped, b);
                        prev.interface_dropped = extend(prev.interface_dropped, c);
                    } else {
                        *value = None;
                    }
                }
                [3, count, ..] if count == self.seq => return Ok(None),
                _ => return Err(Error::Invalid("invalid or incomplete collector record")),
            }
        }
    }
}

impl Grant {
    pub(crate) fn open(&self) -> Result<Feed> {
        let snap = self.snaplen as usize;
        match &self.source {
            Source::Replay { path, delay_ms, .. } => {
                if !path.is_file() {
                    return Err(Error::Invalid("replay requires a regular capture file"));
                }
                let reader = CaptureReader::open(path)?;
                Ok(Feed {
                    source: Box::new(Replay { reader, snap }),
                    child: None,
                    delay: Duration::from_millis(*delay_ms),
                })
            }
            Source::Live { interface, bpf } => {
                let exe = std::env::current_exe()?.with_file_name("fireshark-collector");
                let mut child = Command::new(exe)
                    .env_clear()
                    .args([
                        "--live",
                        interface,
                        bpf,
                        &self.snaplen.to_string(),
                        &self.duration_secs.to_string(),
                        &self.max_packets.unwrap_or(0).to_string(),
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()?;
                let output: ChildStdout = child
                    .stdout
                    .take()
                    .ok_or(Error::Invalid("collector pipe unavailable"))?;
                let mut reader = BufReader::new(output);
                let link_type = match header(&mut reader) {
                    Ok([0, link @ (0 | 1 | 101 | 108), ..]) => link as u32,
                    _ => {
                        drop(child.stdin.take());
                        let code = child.wait()?.code();
                        return Err(Error::Invalid(match code {
                            Some(10) => "interface unavailable or process has elevated privileges",
                            Some(13) => "unsupported capture interface link type",
                            Some(14) => "invalid BPF expression",
                            Some(15) => "cannot install filter or wait for packets",
                            _ => "collector startup failed; check interface and BPF device access",
                        }));
                    }
                };
                let interface = CaptureInterface {
                    link_type,
                    name: Some(Arc::from(interface.as_str())),
                    little_endian: cfg!(target_endian = "little"),
                };
                Ok(Feed {
                    source: Box::new(Pipe {
                        reader,
                        interface,
                        seq: 0,
                        snap,
                    }),
                    child: Some(child),
                    delay: Duration::ZERO,
                })
            }
        }
    }
}

pub(crate) fn enqueue(
    sender: &std::sync::mpsc::SyncSender<(Frame, Option<u64>)>,
    frame: Frame,
    received_ms: Option<u64>,
    stats: &Counters,
) -> bool {
    stats.received.fetch_add(1, Relaxed);
    match sender.try_send((frame, received_ms)) {
        Ok(()) => true,
        Err(std::sync::mpsc::TrySendError::Full(_)) => {
            stats.queue_loss.fetch_add(1, Relaxed);
            true
        }
        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pipe_validates_extents_and_counts_separate_loss_stages() {
        let raw = [
            2u64, 1, 81, 3, 7, 1, 100, 2, 0, 45, 1, 100, 3, 0, 50, 1, 100, 4, 129, 130,
        ];
        let bytes: Vec<_> = raw.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let mut pipe = Pipe {
            reader: bytes.as_slice(),
            interface: CaptureInterface {
                link_type: 1,
                name: None,
                little_endian: true,
            },
            seq: 0,
            snap: 128,
        };
        let counters = Counters::default();
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        for ts in 1..=2 {
            assert!(enqueue(
                &sender,
                pipe.next_record(&counters).unwrap().unwrap(),
                Some(ts),
                &counters
            ));
        }
        assert_eq!(receiver.recv().unwrap().1, Some(1));
        assert!(pipe.next_record(&counters).is_err());
        assert_eq!(counters.queue_loss.load(Relaxed), 1);
        let kernel = counters.kernel.lock().unwrap();
        let k = kernel.as_ref().unwrap();
        assert_eq!((k.received, k.dropped, k.interface_dropped), (81, 3, 7));
    }
}
