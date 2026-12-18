//! Worker-local counters sampled at startup and after draining the queue.
use super::*;

#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct Usage {
    pub cpu_us: Option<u64>,
    pub logical_write_bytes: Option<u64>,
    pub disk_write_bytes: Option<u64>,
    pub interrupt_wakeups: Option<u64>,
    pub initial_footprint_bytes: Option<u64>,
    pub footprint_bytes: Option<u64>,
    pub peak_footprint_bytes: Option<u64>,
    #[cfg(feature = "replay-profile")]
    pub resident_bytes: Option<u64>,
}

impl Usage {
    pub fn sample() -> Self {
        let mut sample = Self::default();
        #[cfg(unix)]
        {
            let mut r = std::mem::MaybeUninit::<libc::rusage>::zeroed();
            // SAFETY: r points to writable storage for exactly one rusage.
            if unsafe { libc::getrusage(libc::RUSAGE_SELF, r.as_mut_ptr()) } == 0 {
                // SAFETY: getrusage initialized r on success.
                let r = unsafe { r.assume_init() };
                let micros = |t: libc::timeval| (t.tv_sec as u64) * 1_000_000 + t.tv_usec as u64;
                sample.cpu_us = Some(micros(r.ru_utime) + micros(r.ru_stime));
            }
        }
        #[cfg(target_os = "macos")]
        {
            let mut buf = std::mem::MaybeUninit::<libc::rusage_info_v4>::zeroed();
            // SAFETY: Darwin's flavor selects the size of the opaque output
            // buffer. Use the matching v4 layout for this process only.
            let rc = unsafe {
                libc::proc_pid_rusage(
                    libc::getpid(),
                    libc::RUSAGE_INFO_V4,
                    buf.as_mut_ptr().cast(),
                )
            };
            if rc == 0 {
                // SAFETY: successful v4 call initialized the supplied buffer.
                let r = unsafe { buf.assume_init() };
                sample.logical_write_bytes = Some(r.ri_logical_writes);
                sample.disk_write_bytes = Some(r.ri_diskio_byteswritten);
                sample.interrupt_wakeups = Some(r.ri_interrupt_wkups);
                #[cfg(feature = "replay-profile")]
                {
                    sample.resident_bytes = Some(r.ri_resident_size);
                }
                sample.footprint_bytes = Some(r.ri_phys_footprint);
                sample.peak_footprint_bytes = Some(r.ri_lifetime_max_phys_footprint);
            }
        }
        sample
    }

    pub fn since(mut self, start: &Self) -> Self {
        let delta = |a: Option<u64>, b: Option<u64>| a.zip(b).and_then(|(v, s)| v.checked_sub(s));
        self.cpu_us = delta(self.cpu_us, start.cpu_us);
        self.logical_write_bytes = delta(self.logical_write_bytes, start.logical_write_bytes);
        self.disk_write_bytes = delta(self.disk_write_bytes, start.disk_write_bytes);
        self.interrupt_wakeups = delta(self.interrupt_wakeups, start.interrupt_wakeups);
        self.initial_footprint_bytes = start.footprint_bytes;
        self
    }
}
