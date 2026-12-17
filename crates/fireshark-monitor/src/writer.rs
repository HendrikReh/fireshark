//! Queue ownership of frames in bounded batches. The decode thread never
//! waits for packet encryption or SQLite until final drain.
use super::*;
use packets::{PacketStats, Recorder};
use std::sync::{
    Mutex,
    mpsc::{SyncSender, TrySendError, sync_channel},
};
use std::thread::JoinHandle;

struct Checkpoint {
    time: u64,
    queue: u64,
    kernel: Option<source::Kernel>,
}
struct Job {
    frames: Vec<(u64, Frame)>,
    checkpoint: Option<Checkpoint>,
    lost: Option<(u64, u64, u64)>,
}

pub(crate) struct Writer {
    sender: SyncSender<Job>,
    task: JoinHandle<Result<PacketStats>>,
    snapshot: Arc<Mutex<PacketStats>>,
    batch: Vec<(u64, Frame)>,
    batch_len: usize,
    lost: Option<(u64, u64, u64)>,
}

impl Writer {
    pub fn spawn(mut recorder: Recorder, snap: u32, mut stats: PacketStats) -> Self {
        // Limit both packet data and count. Interface/process references
        // travel with frames and never enter the database as packet metadata.
        let frame_cost = snap as usize + std::mem::size_of::<(u64, Frame)>();
        let batch_len = (256 * 1024 / frame_cost).clamp(1, 128);
        let capacity = (16 * 1024 * 1024 / frame_cost / batch_len).clamp(1, 128);
        let (sender, rx) = sync_channel::<Job>(capacity);
        let snapshot = Arc::new(Mutex::new(stats.clone()));
        let report = snapshot.clone();
        let task = std::thread::spawn(move || {
            for job in rx {
                if let Some((first, last, n)) = job.lost {
                    stats.writer_queue_loss += n;
                    stats.storage_loss += n;
                    recorder.gap(&mut stats, first, last, "writer_queue_loss", Some(n))?;
                }
                for (ts, frame) in job.frames {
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
            batch: Vec::with_capacity(batch_len),
            batch_len,
            lost: None,
        }
    }

    pub fn push(&mut self, frame: Frame, ts: u64) -> Result<()> {
        self.batch.push((ts, frame));
        if self.batch.len() >= self.batch_len {
            self.dispatch(None)?;
        }
        Ok(())
    }

    fn job(&mut self, checkpoint: Option<Checkpoint>) -> Job {
        Job {
            frames: std::mem::replace(&mut self.batch, Vec::with_capacity(self.batch_len)),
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
                if let (Some((first, _)), Some((last, _))) = (job.frames.first(), job.frames.last())
                {
                    let loss = self.lost.get_or_insert((*first, *last, 0));
                    loss.1 = *last;
                    loss.2 += job.frames.len() as u64;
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
    #[test]
    fn full_writer_queue_reports_lost_range_on_drain() {
        let (sender, rx) = sync_channel(1);
        let stats = PacketStats::default();
        let mut writer = Writer {
            sender,
            task: std::thread::spawn(|| Ok(PacketStats::default())),
            snapshot: Arc::new(Mutex::new(stats)),
            batch: vec![],
            batch_len: 1,
            lost: None,
        };
        for ts in 1..=4 {
            writer
                .push(Frame::builder().data([1, 2, 3]).build().unwrap(), ts)
                .unwrap();
        }
        assert_eq!(rx.recv().unwrap().frames.len(), 1);
        writer.dispatch(None).unwrap();
        assert_eq!(rx.recv().unwrap().lost, Some((2, 4, 3)));
    }
}
