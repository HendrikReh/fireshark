//! Overlap sealing a single large section with the eviction needed to
//! replace it. The writer owns SQLite and waits before filling the reserved row.
use super::*;
use std::sync::mpsc::{self, Receiver, SyncSender};

pub(super) struct Sealer {
    tx: Option<SyncSender<Job>>,
    task: Option<std::thread::JoinHandle<()>>,
}

struct Job {
    first: u64,
    last: u64,
    frames: u64,
    data: Vec<u8>,
    reply: SyncSender<Result<Sealed>>,
}

struct Sealed {
    data: Vec<u8>,
    #[cfg(feature = "replay-profile")]
    times: Box<crate::profile::WriterProfile>,
    #[cfg(test)]
    timing: (Option<Instant>, Instant),
}

fn run(rx: Receiver<Job>, key: Arc<Key>, run: String) {
    for mut job in rx {
        let row = Record {
            run: &run,
            first: job.first,
            last: job.last,
            frames: job.frames,
            data: &[],
        };
        let result = writer_span!(seal, key.seal(&row, &mut job.data));
        let sealed = Sealed {
            data: job.data,
            #[cfg(feature = "replay-profile")]
            times: Box::new(crate::profile::WriterProfile::take()),
            #[cfg(test)]
            timing: (super::profile::ENCRYPTED.take(), Instant::now()),
        };
        // A failed transaction can withdraw its own reply channel.
        let _ = job.reply.send(result.map(|()| sealed));
    }
}

impl Sealer {
    pub(super) fn spawn(key: Arc<Key>, id: String) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(1);
        let task = std::thread::Builder::new()
            .name("packet-seal".into())
            .spawn(move || run(rx, key, id))?;
        Ok(Self {
            tx: Some(tx),
            task: Some(task),
        })
    }

    pub(super) fn replace(
        &self,
        store: &mut Store,
        row: Record<'_>,
        buffer: &mut Vec<u8>,
        expired: &mut u64,
        gaps: &mut gaps::Log,
    ) -> Result<()> {
        let len = buffer.len() + crypto::OVERHEAD - crypto::PREFIX;
        let (reply, result) = mpsc::sync_channel(1);
        let stopped = || Error::Invalid("packet sealer stopped");
        self.tx
            .as_ref()
            .ok_or_else(stopped)?
            .send(Job {
                first: row.first,
                last: row.last,
                frames: row.frames,
                data: std::mem::take(buffer),
                reply,
            })
            .map_err(|_| stopped())?;
        writer_span!(
            store,
            store.append_when_ready(&[row], len, expired, move || {
                let sealed = writer_span!(seal_wait, result.recv()).map_err(|_| stopped())??;
                *buffer = sealed.data;
                #[cfg(feature = "replay-profile")]
                sealed.times.merge_helper();
                #[cfg(test)]
                {
                    super::profile::ENCRYPTED.set(sealed.timing.0);
                    super::profile::STORED.set(Some(sealed.timing.1));
                }
                // A failed gap publication rolls back the reservation and eviction.
                gaps.wait()?;
                Ok(buffer.as_slice())
            })
        )
    }
}

impl Drop for Sealer {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}
