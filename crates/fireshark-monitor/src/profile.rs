//! Optional measurements. Both ticks in a sample must come from the same
//! thread. CPU time is unavailable when either thread-clock read fails.
use super::*;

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
    pub peak_queued: usize,
    pub full: u64,
    pub drain_ns: u64,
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

impl Start {
    pub(super) fn finish(self, field: impl FnOnce(&mut WriterProfile) -> &mut Stage) {
        let elapsed = self.wall.elapsed();
        WRITER.with_borrow_mut(|stats| field(stats).record(self, elapsed));
    }
}

// Sample outstanding jobs after a successful send. A simultaneous dequeue
// can lower a sample or free a slot before the receiver increments its
// counter. A failed try_send observes a full queue directly.
#[derive(Default)]
pub(super) struct Queue {
    pub dequeued: Arc<std::sync::atomic::AtomicUsize>,
    sent: usize,
    pub peak: usize,
    pub full: u64,
}

impl Queue {
    pub fn sent(&mut self, capacity: usize) {
        self.sent += 1;
        let received = self.dequeued.load(std::sync::atomic::Ordering::Relaxed);
        self.peak = self.peak.max((self.sent - received).min(capacity));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
