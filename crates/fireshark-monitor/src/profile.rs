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
