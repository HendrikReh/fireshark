//! The writer may prepare the next section while a loss snapshot is
//! published. There is only one copy of the rolling history. It must come
//! back successfully before the next gap, checkpoint or packet commit.
use super::*;
use std::sync::mpsc::{self, Receiver, SyncSender};

pub(crate) const FILE_NAME: &str = "packet-gaps.json";

pub(super) fn recent(dir: &Path) -> Result<Vec<Gap>> {
    let path = dir.join(FILE_NAME);
    if !path.try_exists()? {
        return Ok(vec![]);
    }
    Ok(serde_json::from_reader(File::open(path)?.take(65536))?)
}

fn remember(list: &mut Vec<Gap>, gap: Gap) {
    list.push(gap);
    if list.len() > 32 {
        list.remove(0);
    }
}

pub(super) struct Log {
    dir: PathBuf,
    recent: Vec<Gap>,
    worker: Option<Publisher>,
}

impl Log {
    pub(super) fn open(dir: &Path) -> Result<Self> {
        Ok(Self {
            dir: dir.into(),
            recent: recent(dir)?,
            worker: None,
        })
    }

    pub(super) fn record(
        &mut self,
        stats: &mut PacketStats,
        gap: Gap,
        overlap: bool,
    ) -> Result<()> {
        self.wait()?;
        remember(&mut stats.gaps, gap.clone());
        remember(&mut self.recent, gap);
        writer_span!(gap_report, self.submit(overlap))
    }

    fn submit(&mut self, overlap: bool) -> Result<()> {
        if overlap && self.worker.is_none() {
            let dir = self.dir.clone();
            self.worker = Publisher::spawn(move |list| publish(&dir, list)).ok();
        }
        if overlap && let Some(worker) = &mut self.worker {
            worker
                .tx
                .as_ref()
                .ok_or_else(stopped)?
                .send(std::mem::take(&mut self.recent))
                .map_err(|_| stopped())?;
            worker.pending = true;
            return Ok(());
        }
        publish(&self.dir, &self.recent)
    }

    pub(super) fn wait(&mut self) -> Result<()> {
        if let Some(worker) = &mut self.worker
            && worker.pending
        {
            let reply = writer_span!(gap_wait, worker.rx.recv()).map_err(|_| stopped())??;
            worker.pending = false;
            self.recent = reply.history;
            #[cfg(feature = "replay-profile")]
            reply.times.merge_helper();
        }
        Ok(())
    }
}

fn publish(dir: &Path, list: &[Gap]) -> Result<()> {
    writer_span!(gap_publish, write_json(dir, FILE_NAME, &list))
}

fn stopped() -> Error {
    Error::Invalid("packet gap publisher stopped")
}

struct Reply {
    history: Vec<Gap>,
    #[cfg(feature = "replay-profile")]
    times: Box<crate::profile::WriterProfile>,
}

struct Publisher {
    tx: Option<SyncSender<Vec<Gap>>>,
    rx: Receiver<Result<Reply>>,
    task: Option<std::thread::JoinHandle<()>>,
    pending: bool,
}

impl Publisher {
    fn spawn(publish: impl Fn(&[Gap]) -> Result<()> + Send + 'static) -> std::io::Result<Self> {
        let (tx, jobs) = mpsc::sync_channel::<Vec<Gap>>(1);
        let (results, rx) = mpsc::sync_channel(1);
        let task = std::thread::Builder::new()
            .name("packet-gaps".into())
            .spawn(move || {
                for history in jobs {
                    let result = publish(&history).map(|()| Reply {
                        history,
                        #[cfg(feature = "replay-profile")]
                        times: Box::new(crate::profile::WriterProfile::take()),
                    });
                    let failed = result.is_err();
                    if results.send(result).is_err() || failed {
                        break;
                    }
                }
            })?;
        Ok(Self {
            tx: Some(tx),
            rx,
            pending: false,
            task: Some(task),
        })
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        // Even when another operation fails, no task may publish after
        // the worker releases its lease. The one reply fits without a reader.
        self.tx.take();
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packets::tests::{sample, setup};

    #[test]
    fn pending_publication_allows_encoding_and_finishes_before_checkpoint() {
        let (_tmp, grant) = setup();
        let mut stats = PacketStats::default();
        let mut recorder = Recorder::new(
            grant.packets.as_ref().unwrap(),
            &grant.directory,
            "stall",
            grant.snaplen,
            &mut stats,
        )
        .unwrap();
        recorder.writer_loss(&mut stats, 10, 12, 3).unwrap();
        assert!(recorder.gaps.worker.is_none());

        // Block exactly one publication. Use a handshake instead of
        // relying on the relative speed of the two threads.
        let (entered, publishing) = mpsc::sync_channel(1);
        let (release, proceed) = mpsc::sync_channel(1);
        let dir = grant.directory.clone();
        let timeout = Duration::from_secs(5);
        recorder.gaps.worker = Some(
            Publisher::spawn(move |list| {
                entered.send(()).unwrap();
                proceed.recv_timeout(timeout).unwrap();
                publish(&dir, list)
            })
            .unwrap(),
        );
        recorder.writer_loss(&mut stats, 20, 25, 4).unwrap();
        publishing.recv_timeout(timeout).unwrap();
        recorder
            .push(&sample(), recorder.last_tick, &mut stats)
            .unwrap();
        assert_eq!(recorder.batch.as_ref().unwrap().frames, 1);
        assert_eq!(recent(&grant.directory).unwrap().len(), 1);
        release.send(()).unwrap();
        let now = recorder.last_tick;
        recorder.tick(now, 0, None, &mut stats).unwrap();
        assert!(!recorder.gaps.worker.as_ref().unwrap().pending);
        assert_eq!(recent(&grant.directory).unwrap().len(), 2);
    }

    #[test]
    fn failed_replacement_reaches_serial_flush_empty_drain_and_checkpoint() {
        for step in ["serial", "empty", "checkpoint"] {
            let (_tmp, grant) = setup();
            let mut stats = PacketStats::default();
            let dir = &grant.directory;
            let mut r = Recorder::new(
                grant.packets.as_ref().unwrap(),
                dir,
                step,
                grant.snaplen,
                &mut stats,
            )
            .unwrap();
            r.writer_loss(&mut stats, 10, 11, 2).unwrap();
            // A directory at the destination makes atomic replacement fail.
            std::fs::rename(dir.join(FILE_NAME), dir.join("previous")).unwrap();
            std::fs::create_dir(dir.join(FILE_NAME)).unwrap();
            r.writer_loss(&mut stats, 13, 14, 2).unwrap();
            if step == "serial" {
                r.push(&sample(), r.last_tick, &mut stats).unwrap();
            }
            let result = if step == "checkpoint" {
                r.tick(r.last_tick, 0, None, &mut stats)
            } else {
                r.flush(&mut stats)
            };
            assert!(matches!(result, Err(Error::Io(_))));
            assert_eq!(stats.stored_frames, 0);
        }
    }

    #[test]
    fn ordered_reports_survive_empty_drain_and_restart() {
        let (_tmp, grant) = setup();
        let mut stats = PacketStats::default();
        let dir = &grant.directory;
        let policy = grant.packets.as_ref().unwrap();
        let mut r = Recorder::new(policy, dir, "gaps", grant.snaplen, &mut stats).unwrap();
        #[cfg(feature = "replay-profile")]
        crate::profile::WriterProfile::take();
        for n in 1..=35 {
            r.writer_loss(&mut stats, n * 10, n * 10 + 2, n).unwrap();
        }
        // A synchronous report between two writer losses must also
        // wait for its predecessor, even when its clock goes backwards.
        r.gap(&mut stats, 1, 2, "queue_loss", Some(7)).unwrap();
        r.writer_loss(&mut stats, 400, 400, 1).unwrap();
        r.flush(&mut stats).unwrap();
        assert_eq!((stats.writer_queue_loss, stats.storage_loss), (631, 631));
        let disk = grant.window(0).unwrap().recent_gaps;
        assert_eq!(disk.len(), 32);
        for (n, gap) in (6..=35).zip(&disk) {
            assert_eq!(gap.reason, "writer_queue_loss");
            assert_eq!(
                (gap.start_ms, gap.end_ms, gap.count),
                (n * 10, n * 10 + 2, Some(n))
            );
        }
        assert_eq!(disk[30].reason, "queue_loss");
        assert_eq!(disk[31].start_ms, 400);
        assert_eq!(
            serde_json::to_vec(&stats.gaps).unwrap(),
            serde_json::to_vec(&disk).unwrap()
        );
        #[cfg(feature = "replay-profile")]
        {
            let p = crate::profile::WriterProfile::take();
            assert_eq!(
                (
                    p.gap_report.samples,
                    p.gap_publish.samples,
                    p.gap_wait.samples
                ),
                (37, 37, 35)
            );
            for stage in [
                p.gap_create,
                p.gap_encode,
                p.gap_write,
                p.gap_replace,
                p.gap_close,
            ] {
                assert_eq!(stage.samples, 37);
            }
        }
        drop(r);
        let mut next = PacketStats::default();
        let mut r = Recorder::new(policy, dir, "restart", grant.snaplen, &mut next).unwrap();
        r.writer_loss(&mut next, 500, 500, 2).unwrap();
        let disk = recent(dir).unwrap();
        assert_eq!(
            (disk.len(), disk[30].start_ms, disk[31].start_ms),
            (32, 400, 500)
        );
        assert_eq!(next.gaps.len(), 1);
    }

    #[test]
    fn failed_publication_rolls_back_the_section_and_its_eviction() {
        let (_tmp, mut grant) = setup();
        let policy = grant.packets.as_mut().unwrap();
        policy.max_bytes = 4 << 20;
        policy.segment_bytes = 1 << 20;
        let mut stats = PacketStats::default();
        let mut r = Recorder::new(
            policy,
            &grant.directory,
            "failed",
            grant.snaplen,
            &mut stats,
        )
        .unwrap();
        let f = sample();
        let now = now_ms();
        for n in 0..8 {
            for _ in 0..240 {
                r.push(&f, now + n, &mut stats).unwrap();
            }
            if n < 7 {
                r.flush(&mut stats).unwrap();
            }
        }
        assert!(stats.expired_segments > 0 && r.sealer.is_some());
        let before = grant.window(0).unwrap().segments;
        let counters = (stats.expired_segments, stats.stored_frames);
        let changes = r.store.db.total_changes();
        r.writer_loss(&mut stats, 1, 3, 5).unwrap();
        r.gaps.worker =
            Some(Publisher::spawn(|_| Err(Error::Invalid("failed publication"))).unwrap());
        r.writer_loss(&mut stats, 6, 8, 2).unwrap();
        assert!(matches!(
            r.flush(&mut stats),
            Err(Error::Invalid("failed publication"))
        ));
        assert!(r.store.db.total_changes() >= changes + 2);
        assert_eq!(counters, (stats.expired_segments, stats.stored_frames));
        drop(r);
        let window = grant.window(0).unwrap();
        assert_eq!(window.recent_gaps.len(), 1);
        assert_eq!(
            serde_json::to_vec(&before).unwrap(),
            serde_json::to_vec(&window.segments).unwrap()
        );
    }
}
