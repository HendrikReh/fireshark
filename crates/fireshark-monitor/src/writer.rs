//! Queue ownership of frames in bounded batches. The decode thread never
//! waits for packet encryption or SQLite until final drain.
use super::*;
use packets::{PacketStats, Recorder};
use std::sync::{
    Mutex,
    mpsc::{SyncSender, TrySendError, sync_channel},
};
use std::thread::JoinHandle;

// Reserve equal shares of the 16 MiB queue. Small frames can share a
// batch, even when the grant also permits maximum-length snapshots.
const QUEUE_SLOTS: usize = 128;
const BATCH_BYTES: usize = 16 * 1024 * 1024 / QUEUE_SLOTS;
const MAX_FRAMES: usize = 512;
type TimedFrame = (u64, Frame);

#[derive(Default)]
struct Batch {
    frames: Vec<TimedFrame>,
    bytes: usize,
}

impl Batch {
    // The first frame determines the allocation. Keep all reserved vector
    // slots in the budget when later frames are larger than the first.
    fn fits(&self, frame: &Frame) -> bool {
        self.frames.is_empty()
            || (self.frames.len() < self.frames.capacity()
                && self.bytes + frame.owned_buffer_bytes() <= BATCH_BYTES)
    }

    fn push(&mut self, frame: Frame, ts: u64) -> Result<()> {
        let buffers = frame.owned_buffer_bytes();
        let stride = std::mem::size_of::<TimedFrame>();
        if self.frames.is_empty() {
            let capacity = (BATCH_BYTES / (stride + buffers)).min(MAX_FRAMES);
            if capacity == 0 {
                return Err(Error::Invalid("frame exceeds recording batch budget"));
            }
            self.frames = Vec::with_capacity(capacity);
            self.bytes = self.frames.capacity() * stride;
        }
        self.bytes += buffers;
        self.frames.push((ts, frame));
        Ok(())
    }
}

struct Checkpoint {
    time: u64,
    queue: u64,
    kernel: Option<source::Kernel>,
}
struct Job {
    batch: Batch,
    checkpoint: Option<Checkpoint>,
    lost: Option<(u64, u64, u64)>,
}

pub(crate) struct Writer {
    sender: SyncSender<Job>,
    task: JoinHandle<Result<PacketStats>>,
    snapshot: Arc<Mutex<PacketStats>>,
    batch: Batch,
    lost: Option<(u64, u64, u64)>,
}

impl Writer {
    pub fn spawn(mut recorder: Recorder, mut stats: PacketStats) -> Self {
        let (sender, rx) = sync_channel::<Job>(QUEUE_SLOTS);
        let snapshot = Arc::new(Mutex::new(stats.clone()));
        let report = snapshot.clone();
        let task = std::thread::spawn(move || {
            for job in rx {
                if let Some((first, last, n)) = job.lost {
                    stats.writer_queue_loss += n;
                    stats.storage_loss += n;
                    recorder.gap(&mut stats, first, last, "writer_queue_loss", Some(n))?;
                }
                if !job.batch.frames.is_empty() {
                    stats.writer_batches += 1;
                    stats.largest_batch_frames =
                        stats.largest_batch_frames.max(job.batch.frames.len());
                    stats.largest_batch_bytes = stats.largest_batch_bytes.max(job.batch.bytes);
                }
                for (ts, frame) in job.batch.frames {
                    recorder.push(&frame, ts, &mut stats)?;
                }
                if let Some(c) = job.checkpoint {
                    recorder.tick(c.time, c.queue, c.kernel.as_ref(), &mut stats)?;
                    *report
                        .lock()
                        .map_err(|_| Error::Invalid("writer state unavailable"))? = stats.clone();
                }
            }
            recorder.flush(&mut stats)?;
            Ok(stats)
        });
        Self {
            sender,
            task,
            snapshot,
            batch: Batch::default(),
            lost: None,
        }
    }

    pub fn push(&mut self, frame: Frame, ts: u64) -> Result<()> {
        if !self.batch.fits(&frame) {
            self.dispatch(None)?;
        }
        self.batch.push(frame, ts)?;
        if self.batch.frames.len() == self.batch.frames.capacity() {
            self.dispatch(None)?;
        }
        Ok(())
    }

    fn job(&mut self, checkpoint: Option<Checkpoint>) -> Job {
        Job {
            batch: std::mem::take(&mut self.batch),
            checkpoint,
            lost: self.lost.take(),
        }
    }

    fn dispatch(&mut self, checkpoint: Option<Checkpoint>) -> Result<()> {
        let job = self.job(checkpoint);
        match self.sender.try_send(job) {
            Ok(()) => Ok(()),
            Err(TrySendError::Disconnected(_)) => Err(Error::Invalid("packet writer stopped")),
            Err(TrySendError::Full(job)) => {
                self.lost = job.lost;
                if let (Some((first, _)), Some((last, _))) =
                    (job.batch.frames.first(), job.batch.frames.last())
                {
                    let loss = self.lost.get_or_insert((*first, *last, 0));
                    loss.1 = *last;
                    loss.2 += job.batch.frames.len() as u64;
                }
                Ok(())
            }
        }
    }

    pub fn tick(
        &mut self,
        queue: u64,
        kernel: Option<source::Kernel>,
        stats: &mut PacketStats,
    ) -> Result<()> {
        self.dispatch(Some(Checkpoint {
            time: now_ms(),
            queue,
            kernel,
        }))?;
        *stats = self
            .snapshot
            .lock()
            .map_err(|_| Error::Invalid("writer state unavailable"))?
            .clone();
        Ok(())
    }

    pub fn finish(mut self, queue: u64, kernel: Option<source::Kernel>) -> Result<PacketStats> {
        let job = self.job(Some(Checkpoint {
            time: now_ms(),
            queue,
            kernel,
        }));
        // Preserve the original storage error when the receiver has failed.
        let _ = self.sender.send(job);
        drop(self.sender);
        self.task
            .join()
            .map_err(|_| Error::Invalid("packet writer failed"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn frame(len: usize) -> Frame {
        Frame::builder().data(vec![0; len]).build().unwrap()
    }

    fn writer(slots: usize) -> (Writer, std::sync::mpsc::Receiver<Job>) {
        let (sender, rx) = sync_channel(slots);
        let writer = Writer {
            sender,
            task: std::thread::spawn(|| Ok(PacketStats::default())),
            snapshot: Arc::new(Mutex::new(PacketStats::default())),
            batch: Batch::default(),
            lost: None,
        };
        (writer, rx)
    }

    #[test]
    fn full_writer_queue_reports_lost_range_on_drain() {
        let (mut writer, rx) = writer(1);
        for ts in 1..=4 {
            writer.push(frame(3), ts).unwrap();
            writer.dispatch(None).unwrap();
        }
        assert_eq!(rx.recv().unwrap().batch.frames.len(), 1);
        writer.dispatch(None).unwrap();
        assert_eq!(rx.recv().unwrap().lost, Some((2, 4, 3)));
    }

    #[test]
    fn mixed_snapshots_obey_byte_limit_and_preserve_order() {
        let (mut writer, rx) = writer(QUEUE_SLOTS);
        let sizes: Vec<_> = std::iter::repeat_n(64, 1000)
            .chain([65535, 64, 1500, 65535, 65535, 128])
            .collect();
        for (i, &n) in sizes.iter().enumerate() {
            writer.push(frame(n), i as u64).unwrap();
        }
        writer.dispatch(None).unwrap();
        let mut i = 0;
        for job in rx.try_iter() {
            let b = job.batch;
            assert!(job.lost.is_none());
            assert!(b.bytes <= BATCH_BYTES);
            let actual = b.frames.capacity() * std::mem::size_of::<TimedFrame>()
                + b.frames
                    .iter()
                    .map(|(_, f)| f.owned_buffer_bytes())
                    .sum::<usize>();
            assert_eq!(b.bytes, actual);
            if i == 0 {
                assert!(b.frames.len() > 128);
            }
            for (ts, f) in b.frames {
                assert_eq!((ts, f.captured_len()), (i as u64, sizes[i]));
                i += 1;
            }
        }
        assert_eq!(i, sizes.len());
    }

    #[test]
    fn spare_payload_capacity_is_charged() {
        let mut data = Vec::with_capacity(65535);
        data.push(1);
        let f = Frame::builder().data(data).build().unwrap();
        let mut b = Batch::default();
        b.push(f, 1).unwrap();
        assert!(!b.fits(&frame(65535)));
    }
}
