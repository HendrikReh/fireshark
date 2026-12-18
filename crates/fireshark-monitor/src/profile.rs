//! Optional measurements. Both ticks in a sample must come from the same
//! thread. CPU time is unavailable when either thread-clock read fails.
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct ReplayProfile {
    /// Eligible groups left for the worker because the decoder was busy
    /// or the group could require a synchronous flow flush.
    pub declined_groups: u64,
    pub reading: Stage,
    pub inline: Stage,
    pub worker: Stage,
    pub checkpoint: Stage,
    #[serde(default)]
    pub phases: CheckpointProfile,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct CheckpointProfile {
    pub held: Stage,
    pub stop_read: Stage,
    pub publish: Stage,
    pub writer_tick: Stage,
    pub flow_flush: Stage,
    pub flow_drain: Stage,
    pub flow_journal_sync: Stage,
    pub flow_database_sync: Stage,
}

thread_local! {
    static CHECKPOINT: std::cell::RefCell<CheckpointProfile> = std::cell::RefCell::default();
}

impl CheckpointProfile {
    pub(super) fn take() -> Self {
        CHECKPOINT.take()
    }
}

impl Start {
    pub(super) fn checkpoint(self, field: impl FnOnce(&mut CheckpointProfile) -> &mut Stage) {
        let elapsed = self.wall.elapsed();
        CHECKPOINT.with_borrow_mut(|stats| field(stats).record(self, elapsed));
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct Stage {
    pub samples: u64,
    pub wall_ns: u64,
    pub cpu_ns: Option<u64>,
    pub max_wall_ns: u64,
    pub cpu_at_max_ns: Option<u64>,
}

#[derive(Default)]
pub(super) struct Reads {
    pub stage: Stage,
    pub declined: u64,
    pub active: Option<Start>,
}

pub(super) struct Start {
    pub wall: Instant,
    cpu: Option<u64>,
}

impl Start {
    pub fn now() -> Self {
        let cpu = thread_cpu_ns();
        Self {
            wall: Instant::now(),
            cpu,
        }
    }
}

impl Stage {
    pub(super) fn record(&mut self, start: Start, elapsed: Duration) {
        let ns = elapsed.as_nanos() as u64;
        let cpu = start.cpu.and_then(|t| thread_cpu_ns()?.checked_sub(t));
        self.add(ns, cpu);
    }

    fn add(&mut self, ns: u64, cpu: Option<u64>) {
        let total = if self.samples == 0 {
            Some(0)
        } else {
            self.cpu_ns
        };
        self.samples += 1;
        self.wall_ns += ns;
        self.cpu_ns = total.zip(cpu).map(|(sum, delta)| sum + delta);
        if ns > self.max_wall_ns {
            self.max_wall_ns = ns;
            self.cpu_at_max_ns = cpu;
        }
    }

    pub(super) fn finish(&mut self, start: Start) {
        let elapsed = start.wall.elapsed();
        self.record(start, elapsed);
    }
}

fn thread_cpu_ns() -> Option<u64> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let mut time = std::mem::MaybeUninit::uninit();
        // SAFETY: the thread CPU clock identifies the caller and time is a
        // writable timespec. Only read it on success.
        if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, time.as_mut_ptr()) } == 0 {
            let time = unsafe { time.assume_init() };
            return Some(time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64);
        }
    }
    None
}

/// Per-call latency distribution. Each bin counts durations at or below
/// its upper bound, excluding all smaller bins. The final bin is overflow.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct SyncLatency {
    pub counts: [u64; 15],
}

impl SyncLatency {
    pub const UPPER_US: [u64; 14] = [
        125, 250, 500, 1_000, 2_000, 4_000, 8_000, 12_000, 16_000, 24_000, 32_000, 64_000, 128_000,
        256_000,
    ];

    fn record(&mut self, elapsed: Duration) {
        let ns = elapsed.as_nanos();
        let bucket = Self::UPPER_US.partition_point(|&us| u128::from(us) * 1_000 < ns);
        self.counts[bucket] += 1;
    }
}

/// Aggregate per thread. Commit, eviction and native
/// I/O are nested in store time. No frame data or per-job logs escape.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct WriterProfile {
    #[serde(default)]
    pub gap_publish: Stage,
    #[serde(default)]
    pub gap_report: Stage,
    #[serde(default)]
    pub gap_wait: Stage,
    #[serde(default)]
    pub gap_create: Stage,
    #[serde(default)]
    pub gap_encode: Stage,
    #[serde(default)]
    pub gap_write: Stage,
    #[serde(default)]
    pub gap_replace: Stage,
    #[serde(default)]
    pub gap_close: Stage,
    #[serde(default)]
    pub seal_wait: Stage,
    #[serde(default)]
    pub reserve: Stage,
    pub batch: Stage,
    pub rotation: Stage,
    pub seal: Stage,
    pub encrypt: Stage,
    pub digest: Stage,
    pub store: Stage,
    pub eviction: Stage,
    pub commit: Stage,
    pub journal_write: Stage,
    pub database_write: Stage,
    pub journal_sync: Stage,
    pub database_sync: Stage,
    #[serde(default)]
    pub journal_latency: SyncLatency,
    #[serde(default)]
    pub database_latency: SyncLatency,
    #[serde(default)]
    pub lock_wait: Stage,
    pub peak_queued: usize,
    pub full: u64,
    pub drain_ns: u64,
    #[serde(default)]
    pub timeline: Vec<WriterSample>,
}

thread_local! {
    static WRITER: std::cell::RefCell<WriterProfile> = std::cell::RefCell::default();
}

impl WriterProfile {
    pub(super) fn take() -> Self {
        WRITER.take()
    }

    // Each helper returns a fresh profile for a single submission. Transfer
    // individual samples only after timing both ends on that helper thread.
    pub(crate) fn merge_helper(&self) {
        WRITER.with_borrow_mut(|writer| {
            for (dst, src) in [
                (&mut writer.seal, &self.seal),
                (&mut writer.encrypt, &self.encrypt),
                (&mut writer.digest, &self.digest),
                (&mut writer.gap_publish, &self.gap_publish),
                (&mut writer.gap_encode, &self.gap_encode),
                (&mut writer.gap_create, &self.gap_create),
                (&mut writer.gap_write, &self.gap_write),
                (&mut writer.gap_replace, &self.gap_replace),
                (&mut writer.gap_close, &self.gap_close),
            ] {
                if src.samples == 1 {
                    dst.add(src.wall_ns, src.cpu_ns);
                }
            }
        });
    }
}

pub(super) fn lock_wait_ns() -> u64 {
    WRITER.with_borrow(|p| p.lock_wait.wall_ns)
}

impl Start {
    #[cfg(unix)]
    pub(super) fn sync(self, database: bool) {
        let elapsed = self.wall.elapsed();
        WRITER.with_borrow_mut(|p| {
            if database {
                p.database_latency.record(elapsed);
                p.database_sync.record(self, elapsed);
            } else {
                p.journal_latency.record(elapsed);
                p.journal_sync.record(self, elapsed);
            }
        });
    }

    pub(super) fn finish(self, field: impl FnOnce(&mut WriterProfile) -> &mut Stage) {
        let elapsed = self.wall.elapsed();
        WRITER.with_borrow_mut(|stats| field(stats).record(self, elapsed));
    }
}

/// Cumulative observations from the packet writer. Use differences between
/// adjacent samples for throughput and sync time over the same interval.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct WriterSample {
    pub elapsed_ns: u64,
    pub segments: u64,
    pub stored: u64,
    pub expired: u64,
    pub draining: bool,
    pub queued: usize,
    pub discarded_buffers: u64,
    pub commit_ns: u64,
    pub journal_sync_ns: u64,
    pub database_sync_ns: u64,
    #[serde(default)]
    pub lock_wait_ns: u64,
    pub footprint_bytes: Option<u64>,
    pub resident_bytes: Option<u64>,
}

#[derive(Default)]
pub(super) struct Progress {
    pub dequeued: AtomicUsize,
    sent: AtomicUsize,
    pub draining: AtomicBool,
}

impl WriterProfile {
    // Limit the serialized history even on a day-long grant. Leave room
    // for the drain transition and final totals in the 64 KiB status file.
    pub(super) fn observe(
        stats: &packets::PacketStats,
        progress: &Progress,
        capacity: usize,
        start: Instant,
        discarded: u64,
        done: bool,
    ) {
        let draining = done || progress.draining.load(Relaxed);
        WRITER.with_borrow_mut(|writer| {
            let history = &mut writer.timeline;
            if !done && let Some(last) = history.last() {
                let drain_start = draining && !last.draining;
                let rotating = last.expired == 0 && stats.expired_segments > 0;
                if !drain_start
                    && (history.len() >= 38 || (!rotating && stats.segments - last.segments < 16))
                {
                    return;
                }
            }
            let usage = usage::Usage::sample();
            history.push(WriterSample {
                elapsed_ns: start.elapsed().as_nanos() as u64,
                segments: stats.segments,
                stored: stats.stored_frames,
                expired: stats.expired_segments,
                draining,
                queued: progress
                    .sent
                    .load(Relaxed)
                    .saturating_sub(progress.dequeued.load(Relaxed))
                    .min(capacity),
                discarded_buffers: discarded,
                commit_ns: writer.commit.wall_ns,
                journal_sync_ns: writer.journal_sync.wall_ns,
                database_sync_ns: writer.database_sync.wall_ns,
                lock_wait_ns: writer.lock_wait.wall_ns,
                footprint_bytes: usage.footprint_bytes,
                resident_bytes: usage.resident_bytes,
            });
        });
    }
}

// Sample outstanding jobs after a successful send. A simultaneous dequeue
// can lower a sample or free a slot before the receiver increments its
// counter. A failed try_send observes a full queue directly.
#[derive(Default)]
pub(super) struct Queue {
    pub progress: Arc<Progress>,
    sent: usize,
    pub peak: usize,
    pub full: u64,
}

impl Queue {
    pub fn sent(&mut self, capacity: usize) {
        self.sent += 1;
        self.progress.sent.store(self.sent, Relaxed);
        let received = self.progress.dequeued.load(Relaxed);
        self.peak = self.peak.max((self.sent - received).min(capacity));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_latency_counts_exact_boundaries_and_overflow_once() {
        let mut latency = SyncLatency::default();
        for us in SyncLatency::UPPER_US {
            let at = Duration::from_micros(us);
            latency.record(at);
            latency.record(at + Duration::from_nanos(1));
        }
        latency.record(Duration::ZERO);
        latency.record(Duration::MAX);
        assert_eq!(latency.counts, [2; 15]);
    }

    #[test]
    fn bounded_samples_leave_room_for_drain_and_keep_cumulative_counts() {
        let _ = WriterProfile::take();
        let progress = Progress::default();
        let mut stats = packets::PacketStats::default();
        let start = Instant::now();
        for n in 0..1_000 {
            stats.segments = n;
            stats.expired_segments = n.saturating_sub(31);
            WriterProfile::observe(&stats, &progress, 126, start, n, false);
        }
        progress.draining.store(true, Relaxed);
        WriterProfile::observe(&stats, &progress, 126, start, 999, false);
        stats.segments += 1;
        WriterProfile::observe(&stats, &progress, 126, start, 999, true);
        let profile = WriterProfile::take();
        assert_eq!(profile.timeline.len(), 40);
        assert!(profile.timeline.iter().any(|s| s.expired == 1));
        assert!(profile.timeline[38].draining);
        assert_eq!(profile.timeline[39].segments, 1_000);
        assert!(serde_json::to_vec(&profile).unwrap().len() < 24 * 1024);
    }

    #[test]
    fn unavailable_cpu_does_not_invalidate_other_samples_or_bias_the_total() {
        let mut stage = Stage::default();
        stage.add(8, Some(4));
        stage.add(10, None);
        stage.add(7, Some(6));
        assert_eq!((stage.samples, stage.wall_ns, stage.cpu_ns), (3, 25, None));
        assert_eq!((stage.max_wall_ns, stage.cpu_at_max_ns), (10, None));
        stage.add(11, Some(2));
        assert_eq!((stage.max_wall_ns, stage.cpu_at_max_ns), (11, Some(2)));
        assert_eq!(stage.cpu_ns, None);
    }
}
