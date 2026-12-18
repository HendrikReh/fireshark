//! Queue captured bytes in reusable, bounded batches. The decode thread never
//! waits for packet encryption or SQLite until final drain.
use super::*;
use packets::{Origin, PacketStats, Recorder, Snapshot};
use std::sync::{
    Mutex,
    mpsc::{SyncSender, TrySendError, sync_channel},
};
use std::thread::JoinHandle;

// At most 126 jobs wait for the writer. With one batch on each
// thread this uses at most 128 slots. Returned batches are drawn from
// those same slots, not allocated in addition to the queue.
const QUEUE_SLOTS: usize = 128;
const WAITING: usize = QUEUE_SLOTS - 2;
// A 1 MiB rotation consumes about nine 512-byte or sixteen short-frame
// batches in quick succession before the writer waits on storage again.
const RECYCLE: usize = 16;
const BATCH_BYTES: usize = 16 * 1024 * 1024 / QUEUE_SLOTS;
const DEFAULT_FRAMES: usize = 512;
// A 16 KiB block of frame metadata and 48 KiB of payload pages on
// Apple silicon. Keep the 64 KiB short-batch footprint.
const SHORT_FRAMES: usize = 16 * 1024 / size_of::<Snapshot>();
// Keep the larger-frame batching boundaries. A 512-byte run still
// hands off at 224 frames (seven 16 KiB payload pages).
const SLOT_OVERHEAD: usize = 72;
const _: () = assert!(size_of::<Snapshot>() + size_of::<(usize, Origin)>() <= SLOT_OVERHEAD);

// A batch at this size fills its frame slots before its byte allowance.
pub(super) const FULL_BATCH_PAYLOAD: usize = BATCH_BYTES / DEFAULT_FRAMES - SLOT_OVERHEAD;

#[derive(Default)]
struct Batch {
    frames: Vec<Snapshot>,
    origins: Vec<(usize, Origin)>,
    data: Vec<u8>,
}

impl Batch {
    fn bytes(&self) -> usize {
        self.frames.capacity() * size_of::<Snapshot>()
            + self.origins.capacity() * size_of::<(usize, Origin)>()
            + self.data.capacity()
    }

    fn fits(&self, n: usize) -> bool {
        self.frames.len() < self.frames.capacity() && n <= self.payload_limit() - self.data.len()
    }

    fn payload_limit(&self) -> usize {
        BATCH_BYTES - self.frames.capacity() * SLOT_OVERHEAD
    }

    fn push(&mut self, frame: &Frame, ts: u64) -> Result<()> {
        let (origin, header) = Snapshot::from_frame(frame, ts)?;
        if self.frames.is_empty() {
            let capacity = if header.len <= 64 {
                SHORT_FRAMES
            } else {
                (BATCH_BYTES / (SLOT_OVERHEAD + header.len as usize)).min(DEFAULT_FRAMES)
            };
            if capacity == 0 {
                return Err(Error::Invalid("frame exceeds recording batch budget"));
            }
            // A recycled jumbo batch might have space for only one header.
            // Rebalance only on large changes in the first frame's size.
            if !self.fits(header.len as usize)
                || self.frames.capacity() * 2 < capacity
                || capacity * 2 < self.frames.capacity()
            {
                self.frames = Vec::with_capacity(capacity);
                self.origins = Vec::with_capacity(1);
                // Size the first allocation to a uniform batch. For 224
                // 512-byte frames this avoids crossing a page boundary.
                let bytes = (capacity * (header.len as usize).max(64)).min(self.payload_limit());
                self.data = Vec::with_capacity(bytes);
            }
        } else if !self.fits(header.len as usize) {
            return Err(Error::Invalid("recording batch full"));
        }
        // A short-frame batch need not reserve the entire slot. For a
        // mixed batch grow once, wiping the old copy before releasing it.
        if frame.data().len() > self.data.capacity() - self.data.len() {
            let mut larger = Vec::with_capacity(self.payload_limit());
            larger.extend_from_slice(&self.data);
            clear_bytes(&mut self.data);
            self.data = larger;
        }
        // Charge every frame for a possible interface change, but allocate
        // just one entry for the common single-interface batch.
        if self
            .origins
            .last()
            .is_none_or(|(_, prior)| !prior.matches(origin))
        {
            if self.origins.len() == self.origins.capacity() {
                self.origins
                    .reserve_exact(self.frames.capacity() - self.origins.len());
            }
            self.origins.push((self.frames.len(), origin.into()));
        }
        self.data.extend_from_slice(frame.data());
        self.frames.push(header);
        debug_assert!(self.bytes() <= BATCH_BYTES);
        Ok(())
    }

    fn packets(&self) -> impl Iterator<Item = (&Origin, &Snapshot, &[u8])> {
        let mut data = self.data.as_slice();
        let mut origins = self.origins.as_slice();
        self.frames.iter().enumerate().map(move |(index, meta)| {
            if origins.get(1).is_some_and(|(start, _)| *start == index) {
                origins = &origins[1..];
            }
            // Each header length was taken from the very slice appended above.
            let (current, rest) = data.split_at(meta.len as usize);
            data = rest;
            (&origins[0].1, meta, current)
        })
    }

    fn reset(&mut self) {
        self.origins.clear();
        self.frames.clear();
        clear_bytes(&mut self.data);
        self.data.clear();
    }
}

// Wipe the used bytes before either queue can reuse the allocation. Darwin
// provides a bulk wipe that avoids a volatile store per captured byte.
fn clear_bytes(bytes: &mut [u8]) {
    use zeroize::Zeroize;
    #[cfg(target_os = "macos")]
    if !bytes.is_empty() {
        let n = bytes.len();
        // SAFETY: the unique slice is writable for exactly n bytes. Both
        // the destination size and the overwrite count are bounded by it.
        if unsafe { libc::memset_s(bytes.as_mut_ptr().cast(), n, 0, n) } == 0 {
            return;
        }
    }
    bytes.zeroize();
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
    spares: std::sync::mpsc::Receiver<Batch>,
    #[cfg(feature = "replay-profile")]
    probe: profile::Queue,
    task: JoinHandle<Result<PacketStats>>,
    snapshot: Arc<Mutex<PacketStats>>,
    batch: Batch,
    lost: Option<(u64, u64, u64)>,
}

impl Writer {
    pub fn spawn(mut recorder: Recorder, mut stats: PacketStats) -> Self {
        let (sender, rx) = sync_channel::<Job>(WAITING);
        let (recycle, spares) = sync_channel(RECYCLE);
        let snapshot = Arc::new(Mutex::new(stats.clone()));
        let report = snapshot.clone();
        #[cfg(feature = "replay-profile")]
        let probe = profile::Queue::default();
        #[cfg(feature = "replay-profile")]
        let progress = probe.progress.clone();
        let task = std::thread::spawn(move || {
            #[cfg(feature = "replay-profile")]
            let (start, mut discarded) = (Instant::now(), 0);
            for mut job in rx {
                #[cfg(feature = "replay-profile")]
                progress
                    .dequeued
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if let Some((first, last, n)) = job.lost {
                    recorder.writer_loss(&mut stats, first, last, n)?;
                }
                if !job.batch.frames.is_empty() {
                    stats.writer_batches += 1;
                    stats.largest_batch_frames =
                        stats.largest_batch_frames.max(job.batch.frames.len());
                    stats.largest_batch_bytes = stats.largest_batch_bytes.max(job.batch.bytes());
                    #[cfg(feature = "replay-profile")]
                    let batch = profile::Start::now();
                    for (origin, header, bytes) in job.batch.packets() {
                        recorder.record(origin, header, bytes, &mut stats)?;
                    }
                    #[cfg(feature = "replay-profile")]
                    batch.finish(|p| &mut p.batch);
                    job.batch.reset();
                    let _returned = recycle.try_send(job.batch);
                    #[cfg(feature = "replay-profile")]
                    if _returned.is_err() {
                        discarded += 1;
                    }
                }
                #[cfg(feature = "replay-profile")]
                profile::WriterProfile::observe(
                    &stats, &progress, WAITING, start, discarded, false,
                );
                if let Some(c) = job.checkpoint {
                    recorder.tick(c.time, c.queue, c.kernel.as_ref(), &mut stats)?;
                    *report
                        .lock()
                        .map_err(|_| Error::Invalid("writer state unavailable"))? = stats.clone();
                }
            }
            recorder.flush(&mut stats)?;
            #[cfg(feature = "replay-profile")]
            {
                profile::WriterProfile::observe(&stats, &progress, WAITING, start, discarded, true);
                stats.writer_profile = Some(Box::new(profile::WriterProfile::take()));
            }
            Ok(stats)
        });
        Self {
            sender,
            spares,
            task,
            #[cfg(feature = "replay-profile")]
            probe,
            snapshot,
            batch: Batch::default(),
            lost: None,
        }
    }

    pub fn push(&mut self, frame: &Frame, ts: u64) -> Result<()> {
        if !self.batch.frames.is_empty() && !self.batch.fits(frame.data().len()) {
            self.dispatch(None)?;
        }
        // Only allocate a fresh batch after observing an empty return
        // channel. At that point at most WAITING jobs and one in-flight
        // batch exist. A failed send reuses its own batch.
        if self.batch.frames.capacity() == 0
            && let Ok(spare) = self.spares.try_recv()
        {
            self.batch = spare;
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
            Ok(()) => {
                #[cfg(feature = "replay-profile")]
                self.probe.sent(WAITING);
                Ok(())
            }
            Err(TrySendError::Disconnected(_)) => Err(Error::Invalid("packet writer stopped")),
            Err(TrySendError::Full(mut job)) => {
                #[cfg(feature = "replay-profile")]
                {
                    self.probe.full += 1;
                    self.probe.peak = WAITING;
                }
                self.lost = job.lost;
                if let (Some(first), Some(last)) =
                    (job.batch.frames.first(), job.batch.frames.last())
                {
                    let loss = self.lost.get_or_insert((first.received, last.received, 0));
                    loss.1 = last.received;
                    loss.2 += job.batch.frames.len() as u64;
                    job.batch.reset();
                    self.batch = job.batch;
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
        #[cfg(feature = "replay-profile")]
        let drain = Instant::now();
        #[cfg(feature = "replay-profile")]
        self.probe
            .progress
            .draining
            .store(true, std::sync::atomic::Ordering::Relaxed);
        // Preserve the original storage error when the receiver has failed.
        let _ = self.sender.send(job);
        drop(self.sender);
        let result = self
            .task
            .join()
            .map_err(|_| Error::Invalid("packet writer failed"))?;
        #[cfg(feature = "replay-profile")]
        let result = result.map(|mut stats| {
            if let Some(p) = stats.writer_profile.as_mut() {
                p.peak_queued = self.probe.peak;
                p.full = self.probe.full;
                p.drain_ns = drain.elapsed().as_nanos() as u64;
            }
            stats
        });
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn frame(len: usize) -> Frame {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/smoke/apple-history.pcapng");
        let orig = fireshark_file::CaptureReader::open(path)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        Frame::builder()
            .origin(orig.origin().unwrap().clone())
            .timestamp(orig.timestamp().unwrap())
            .data(vec![len as u8; len])
            .build()
            .unwrap()
    }

    fn writer(slots: usize) -> (Writer, std::sync::mpsc::Receiver<Job>) {
        let (sender, rx) = sync_channel(slots);
        let writer = Writer {
            sender,
            spares: sync_channel(0).1,
            #[cfg(feature = "replay-profile")]
            probe: profile::Queue::default(),
            task: std::thread::spawn(|| Ok(PacketStats::default())),
            snapshot: Arc::new(Mutex::new(PacketStats::default())),
            batch: Batch::default(),
            lost: None,
        };
        (writer, rx)
    }

    #[test]
    fn wipe_only_clears_the_used_slice() {
        let mut bytes = vec![1; BATCH_BYTES];
        clear_bytes(&mut bytes[1..BATCH_BYTES - 1]);
        assert!(bytes[1..BATCH_BYTES - 1].iter().all(|b| *b == 0));
        assert_eq!((bytes[0], bytes[BATCH_BYTES - 1]), (1, 1));
        clear_bytes(&mut []);
    }

    #[cfg(feature = "replay-profile")]
    #[test]
    fn queue_peak_excludes_a_job_taken_before_the_receiver_counts_it() {
        let slots = WAITING;
        let (mut writer, rx) = writer(slots);
        for _ in 0..slots {
            writer.dispatch(None).unwrap();
        }
        let _in_flight = rx.try_recv().unwrap();
        writer.dispatch(None).unwrap();
        assert_eq!(writer.probe.full, 0);
        assert_eq!(writer.probe.peak, slots);
    }

    #[test]
    fn stalled_writer_loses_only_batches_beyond_the_existing_budget() {
        let slots = WAITING;
        for (len, per_batch) in [(64, SHORT_FRAMES), (512, 224), (1500, 83)] {
            let (mut writer, rx) = writer(slots);
            let f = frame(len);
            let queued = slots * per_batch;
            // Do not schedule a receiver until the producer has submitted
            // two full batches beyond capacity and started the final batch.
            let end = queued + 2 * per_batch;
            for ts in 0..=end {
                writer.push(&f, ts as u64).unwrap();
            }
            #[cfg(feature = "replay-profile")]
            {
                assert_eq!(writer.probe.full, 2);
                assert_eq!(writer.probe.peak, slots);
            }
            let mut retained = 0;
            let mut reserved = 0;
            for job in rx.try_iter() {
                retained += job.batch.frames.len();
                reserved += job.batch.bytes();
                assert!(job.lost.is_none());
            }
            assert_eq!(retained, queued);
            assert!(reserved <= slots * BATCH_BYTES);
            writer.dispatch(None).unwrap();
            let last = rx.try_recv().unwrap();
            assert_eq!(
                last.lost,
                Some((queued as u64, (end - 1) as u64, (2 * per_batch) as u64))
            );
            assert_eq!(last.batch.frames[0].received, end as u64);
        }
    }

    #[test]
    fn a_rotation_reuses_returned_buffers_without_growing_the_backlog() {
        let (mut writer, rx) = writer(WAITING);
        let (recycle, spares) = sync_channel(RECYCLE);
        writer.spares = spares;
        let f = frame(512);
        for n in 0..WAITING {
            writer.push(&f, n as u64).unwrap();
            writer.dispatch(None).unwrap();
        }

        // Simulate the consumer racing through a section before COMMIT.
        let mut returned = Vec::new();
        for _ in 0..RECYCLE {
            let mut batch = rx.try_recv().unwrap().batch;
            assert_eq!(batch.data.capacity(), 224 * 512);
            batch.reset();
            returned.push(batch.data.as_ptr());
            recycle.try_send(batch).unwrap();
        }
        for (i, address) in returned.into_iter().enumerate() {
            writer.push(&f, (WAITING + i) as u64).unwrap();
            assert_eq!(writer.batch.data.as_ptr(), address);
            writer.dispatch(None).unwrap();
        }
        writer.push(&f, 999).unwrap();
        writer.dispatch(None).unwrap();
        assert_eq!(writer.lost, Some((999, 999, 1)));
        assert_eq!(rx.try_iter().count(), WAITING);
    }

    #[test]
    fn full_writer_queue_reports_lost_range_on_drain() {
        let (mut writer, rx) = writer(1);
        let f = frame(3);
        for ts in 1..=4 {
            writer.push(&f, ts).unwrap();
            writer.dispatch(None).unwrap();
        }
        assert_eq!(rx.recv().unwrap().batch.frames.len(), 1);
        writer.dispatch(None).unwrap();
        assert_eq!(rx.recv().unwrap().lost, Some((2, 4, 3)));
    }

    #[test]
    fn short_batches_start_compact_and_grow_only_for_mixed_payloads() {
        let short = frame(64);
        let mut batch = Batch::default();
        for n in 0..SHORT_FRAMES {
            batch.push(&short, n as u64).unwrap();
        }
        assert_eq!(batch.frames.len(), SHORT_FRAMES);
        assert_eq!(batch.origins.capacity(), 1);
        assert_eq!(batch.data.capacity(), SHORT_FRAMES * 64);
        assert!(batch.bytes() <= BATCH_BYTES / 2);
        assert!(!batch.fits(0));
        batch.reset();
        batch.push(&short, 1).unwrap();
        let jumbo = frame(65535);
        assert!(batch.fits(jumbo.captured_len()));
        batch.push(&jumbo, 2).unwrap();
        assert!(batch.bytes() <= BATCH_BYTES);
        assert!(!batch.fits(65535));
        let mut packets = batch.packets();
        assert_eq!(packets.next().unwrap().2, short.data());
        assert_eq!(packets.next().unwrap().2, jumbo.data());
        assert!(packets.next().is_none());
    }

    #[test]
    fn interface_runs_are_bounded_and_reset_on_reuse() {
        let a = frame(64);
        let mut origin = a.origin().unwrap().clone();
        origin.interface.little_endian = !origin.interface.little_endian;
        let b = Frame::builder()
            .origin(origin.clone())
            .data(vec![23; 64])
            .build()
            .unwrap();
        origin.interface_id += 1;
        let c = Frame::builder()
            .origin(origin)
            .data(vec![42; 64])
            .build()
            .unwrap();
        let mut batch = Batch::default();
        for pattern in [[&a, &a, &b, &c, &a], [&b, &a, &b, &a, &c], [&c; 5]] {
            for i in 0..SHORT_FRAMES {
                batch.push(pattern[i % pattern.len()], i as u64).unwrap();
            }
            assert!(batch.bytes() <= BATCH_BYTES);
            assert_eq!(batch.packets().count(), SHORT_FRAMES);
            for (i, (origin, meta, data)) in batch.packets().enumerate() {
                let frame = pattern[i % pattern.len()];
                assert!(origin.matches(frame.origin().unwrap()));
                assert_eq!(meta.received, i as u64);
                assert_eq!(data, frame.data());
            }
            batch.reset();
        }
    }

    #[test]
    fn mixed_snapshots_obey_byte_limit_and_preserve_order() {
        let (mut writer, rx) = writer(QUEUE_SLOTS);
        let sizes: Vec<_> = std::iter::repeat_n(64, 1000)
            .chain([65535, 64, 1500, 65535, 65535, 128, 0])
            .collect();
        let short = frame(64);
        for (i, &n) in sizes.iter().enumerate() {
            if n == 64 {
                writer.push(&short, i as u64).unwrap();
            } else {
                writer.push(&frame(n), i as u64).unwrap();
            }
        }
        writer.dispatch(None).unwrap();
        let mut i = 0;
        for job in rx.try_iter() {
            let b = job.batch;
            assert!(job.lost.is_none());
            assert!(b.bytes() <= BATCH_BYTES);
            if i == 0 {
                assert!(b.frames.len() > 128);
            }
            for (_, header, bytes) in b.packets() {
                assert_eq!((header.received, bytes.len()), (i as u64, sizes[i]));
                assert!(bytes.iter().all(|&b| b == sizes[i] as u8));
                i += 1;
            }
        }
        assert_eq!(i, sizes.len());
    }

    #[test]
    fn recycled_jumbo_batch_adapts_to_short_frames() {
        let mut b = Batch::default();
        let jumbo = frame(65535);
        let short = frame(64);
        b.push(&jumbo, 0).unwrap();
        b.reset();
        for i in 1..=256 {
            b.push(&short, i).unwrap();
        }
        assert!(b.bytes() <= BATCH_BYTES);
        b.reset();
        b.push(&jumbo, 257).unwrap();
        assert!(b.bytes() <= BATCH_BYTES);
        assert_eq!(b.data, jumbo.data());
    }

    #[test]
    fn reuse_keeps_only_the_captured_bytes_and_resets_metadata() {
        let f = frame(1);
        let mut data = Vec::with_capacity(65535);
        data.push(9);
        let large_allocation = Frame::builder()
            .origin(f.origin().unwrap().clone())
            .data(data)
            .build()
            .unwrap();
        let mut b = Batch::default();
        b.push(&large_allocation, 1).unwrap();
        assert_eq!(b.data, [9]);
        let ptr = b.data.as_ptr();
        b.reset();
        b.push(&f, 2).unwrap();
        assert_eq!(b.data.as_ptr(), ptr);
        assert_eq!(b.frames.len(), 1);
        assert_eq!(b.frames[0].received, 2);
        assert_eq!(b.data, [1]);
    }
}
