//! Explicitly authorized monitoring. The capture helper owns the only live handle.
// The expression is evaluated once with no clock reads in normal builds.
macro_rules! writer_span {
    ($field:ident, $work:expr) => {
        writer_span!(|p| &mut p.$field, $work)
    };
    ($selector:expr, $work:expr) => {{
        #[cfg(feature = "replay-profile")]
        let start = crate::profile::Start::now();
        let result = $work;
        #[cfg(feature = "replay-profile")]
        start.finish($selector);
        result
    }};
}

// Checkpoint phases run on the decoder thread, separately from packet I/O.
macro_rules! checkpoint_span {
    ($field:ident, $work:expr) => {{
        #[cfg(feature = "replay-profile")]
        let start = crate::profile::Start::now();
        let result = $work;
        #[cfg(feature = "replay-profile")]
        start.checkpoint(|p| &mut p.$field);
        result
    }};
}

mod crypto;
pub mod flows;
mod input;
pub mod packets;
#[cfg(feature = "replay-profile")]
pub mod profile;
pub use crypto::keygen;
mod source;
mod store;
mod usage;
mod worker;
mod writer;

use fireshark_core::Frame;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Pcap(#[from] pcap_file::PcapError),
    #[error(transparent)]
    Database(#[from] rusqlite::Error),
    #[error("{0}")]
    Invalid(&'static str),
    #[error("{0}")]
    Worker(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Capture(#[from] fireshark_file::CaptureError),
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum Source {
    Live {
        interface: String,
        bpf: String,
    },
    Replay {
        path: PathBuf,
        #[serde(default)]
        delay_ms: u64,
        #[serde(default)]
        rate_mbps: u32,
        #[serde(default)]
        idle_secs: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub directory: PathBuf,
    pub flows: Option<flows::FlowPolicy>,
    pub packets: Option<packets::PacketPolicy>,
    pub source: Source,
    pub duration_secs: u32,
    pub snaplen: u32,
    #[serde(default)]
    pub max_packets: Option<u64>,
    #[serde(default = "capacity")]
    pub queue_capacity: usize,
}
fn capacity() -> usize {
    256
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Launch {
    pub grant: Grant,
    allow_live: bool,
    allow_packets: bool,
    pub allow_export: bool,
}

impl Grant {
    pub fn read(path: &Path) -> Result<Self> {
        let file = File::open(path)?;
        if !file.metadata()?.is_file() || file.metadata()?.len() > 65536 {
            return Err(Error::Invalid("invalid monitor grant file"));
        }
        Ok(serde_json::from_reader(file.take(65537))?)
    }
}
impl Launch {
    pub fn load(
        path: &Path,
        allow_live: bool,
        allow_packets: bool,
        allow_export: bool,
    ) -> Result<Self> {
        let grant = Grant::read(path)?;
        let launch = Self {
            grant,
            allow_live,
            allow_packets,
            allow_export,
        };
        launch.validate()?;
        Ok(launch)
    }

    fn validate(&self) -> Result<()> {
        let g = &self.grant;
        if !g.directory.is_absolute() {
            return Err(Error::Invalid("monitor directory must be absolute"));
        }
        if !(1..=86400).contains(&g.duration_secs)
            || !(64..=65535).contains(&g.snaplen)
            || g.max_packets == Some(0)
            || !(1..=1024).contains(&g.queue_capacity)
        {
            return Err(Error::Invalid(
                "expected 1–86400 seconds, snaplen 64–65535, positive packet limit and queue capacity 1–1024",
            ));
        }
        if let Some(p) = &g.packets {
            if !self.allow_packets {
                return Err(Error::Invalid("packet recording requires --allow-packets"));
            }
            p.validate(g.snaplen)?;
        }
        if self.allow_export
            && g.packets
                .as_ref()
                .and_then(|p| p.export_path.as_ref())
                .is_none()
        {
            return Err(Error::Invalid(
                "export permission requires packet policy and export_path",
            ));
        }
        if let Some(p) = &g.flows {
            store::validate(p.max_bytes, p.max_age_secs)?;
        }
        match &g.source {
            Source::Live { interface, bpf } => {
                if !self.allow_live {
                    return Err(Error::Invalid("live capture requires --allow-live"));
                }
                if interface.is_empty()
                    || interface.len() > 15
                    || !interface
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    || interface == "any"
                {
                    return Err(Error::Invalid("select one named interface"));
                }
                if bpf.trim().is_empty() || bpf.len() > 4096 || bpf.chars().any(char::is_control) {
                    return Err(Error::Invalid(
                        "provide a nonempty BPF expression of at most 4096 bytes",
                    ));
                }
                if !cfg!(target_os = "macos") {
                    return Err(Error::Invalid("live capture is available on macOS only"));
                }
            }
            Source::Replay {
                path,
                delay_ms,
                rate_mbps,
                idle_secs,
            } if !path.is_absolute()
                || *delay_ms > 1000
                || *rate_mbps > 100_000
                || (*rate_mbps > 0 && *delay_ms > 0)
                || *idle_secs > g.duration_secs =>
            {
                return Err(Error::Invalid(
                    "use an absolute path, either delay_ms <= 1000 or rate_mbps <= 100000, and idle_secs <= duration_secs",
                ));
            }
            Source::Replay { .. } => {}
        }
        Ok(())
    }

    /// The worker receives the validated grant by pipe. It never rereads a
    /// caller-controlled policy path after authorization.
    pub fn start(&self) -> Result<Status> {
        self.validate()?;
        let mut cmd = Command::new(std::env::current_exe()?);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        cmd.env_clear();
        if self.grant.flows.is_some() {
            // Forward selectors only to the analysis worker. The collector
            // has a separate empty environment and never receives keys.
            for name in [
                "HOME",
                fireshark_backend::storage::KEY_FILE,
                fireshark_backend::storage::KEYCHAIN,
            ] {
                if let Some(value) = std::env::var_os(name) {
                    cmd.env(name, value);
                }
            }
        }
        let mut child = cmd
            .arg(WORKER)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let input = child
            .stdin
            .take()
            .ok_or(Error::Invalid("worker input unavailable"))?;
        serde_json::to_writer(input, &self)?;
        let out = child
            .stdout
            .take()
            .ok_or(Error::Invalid("worker output unavailable"))?;
        let (send, recv) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let result = BufReader::new(out.take(65536))
                .read_line(&mut line)
                .map(|_| line);
            let _ = send.send(result);
        });
        let result = recv.recv_timeout(Duration::from_secs(10));
        if result.is_err() {
            let _ = child.kill();
        }
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        let line = result.map_err(|_| Error::Invalid("monitor did not start in time"))??;
        let reply: std::result::Result<Status, String> = serde_json::from_str(&line)?;
        reply.map_err(Error::Worker)
    }
}

/// Timing of a completed rate-paced file replay, excluding setup, idle and drain.
#[derive(Clone, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ReplayTiming {
    /// Per-thread measurements from builds with replay-profile enabled.
    #[cfg(feature = "replay-profile")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<Box<profile::ReplayProfile>>,
    /// Frames decoded on the paced reader while the worker was idle.
    pub inline_frames: u64,
    pub scheduled_ns: u64,
    pub delivery_ns: u64,
    /// Frames accepted after waiting for a full input queue.
    pub recovered: u64,
    /// Full-queue drops already past the admission cutoff before waiting.
    pub expired_on_arrival: u64,
    /// CPU time on the decoder thread for the longest group (diagnostic builds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_at_max_decode_ns: Option<u64>,
    /// Worst lateness before requesting input space, including previous stalls.
    pub max_reader_lag_ns: u64,
    /// Worst overshoot of a planned pacing sleep.
    pub max_wake_lag_ns: u64,
    /// Longest time from dispatch to the start of decoding a group.
    pub max_queue_ns: u64,
    /// Longest group processing time, including flow and writer handoff.
    pub max_decode_ns: u64,
    /// Longest periodic checkpoint on the decoder thread.
    pub max_checkpoint_ns: u64,
    /// Input drops counted while the decoder was servicing checkpoints.
    pub checkpoint_drops: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct Status {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pacing: Option<ReplayTiming>,
    pub id: String,
    pub state: String,
    pub live: bool,
    pub started_ms: u64,
    pub elapsed_ms: u64,
    pub usage: Option<usage::Usage>,
    pub received: u64,
    pub processed: u64,
    pub captured_bytes: u64,
    pub wire_bytes: u64,
    pub truncated: u64,
    pub queue_loss: u64,
    pub decode_failures: u64,
    pub flows: Option<flows::FlowStats>,
    pub packets: Option<packets::PacketStats>,
    pub kernel: Option<source::Kernel>,
    pub error: Option<String>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn private_dir(dir: &Path, create: bool) -> Result<()> {
    if create && !dir.try_exists()? {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir)?;
    }
    let m = dir.symlink_metadata()?;
    if !m.is_dir() {
        return Err(Error::Invalid("monitor path must be a private directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no arguments or preconditions.
        if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
            return Err(Error::Invalid(
                "monitor directory must be owner-only (0700)",
            ));
        }
    }
    Ok(())
}

fn lease(dir: &Path, create: bool) -> Result<File> {
    private_dir(dir, create)?;
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    Ok(options
        .create(create)
        .read(true)
        .write(true)
        .truncate(false)
        .open(dir.join("worker.lock"))?)
}

fn write_json(dir: &Path, name: &str, v: &impl Serialize) -> Result<()> {
    // Only the packet writer collects gap timings. The status and stop
    // files use the same atomic replacement without those measurements.
    macro_rules! step {
        ($field:ident, $work:expr) => {{
            #[cfg(feature = "replay-profile")]
            let start = (name == packets::gaps::FILE_NAME).then(profile::Start::now);
            let result = $work;
            #[cfg(feature = "replay-profile")]
            if let Some(start) = start {
                start.finish(|p| &mut p.$field);
            }
            result
        }};
    }
    let mut file = step!(gap_create, tempfile::NamedTempFile::new_in(dir))?;
    let data = step!(gap_encode, serde_json::to_vec(v))?;
    step!(gap_write, file.write_all(&data))?;
    let published = step!(gap_replace, file.persist(dir.join(name))).map_err(|e| e.error)?;
    step!(gap_close, drop(published));
    Ok(())
}

/// Take the worker's exclusive lease. A status probe can hold a shared lock
/// for one file read, so only a lock that outlasts `patience` means busy.
fn claim(lock: &File, patience: Duration) -> Result<()> {
    let start = Instant::now();
    while lock.try_lock().is_err() {
        if start.elapsed() >= patience {
            return Err(Error::Invalid("monitor directory is busy"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

fn read_status(dir: &Path) -> Result<Status> {
    Ok(serde_json::from_reader(
        File::open(dir.join("status.json"))?.take(65536),
    )?)
}

pub fn status(dir: &Path) -> Result<Status> {
    let lock = lease(dir, false)?;
    let mut s = read_status(dir)?;
    // A shared probe cannot be mistaken for a worker by another status call.
    if s.state == "running" && lock.try_lock_shared().is_ok() {
        // The worker may have published its final status and exited since the
        // first read. No worker can write while this lock is held.
        s = read_status(dir)?;
        if s.state == "running" {
            s.state = "interrupted".into();
        }
    }
    Ok(s)
}

pub fn stop(dir: &Path) -> Result<Status> {
    let current = status(dir)?;
    if current.state != "running" {
        return Ok(current);
    }
    write_json(dir, "stop.json", &current.id)?;
    let start = Instant::now();
    loop {
        let s = status(dir)?;
        if s.id != current.id {
            return Err(Error::Invalid("monitor generation changed"));
        }
        if s.state != "running" {
            return Ok(s);
        }
        if start.elapsed() > Duration::from_secs(5) {
            return Err(Error::Invalid(
                "stop requested; check status for final counters",
            ));
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

const WORKER: &str = "__fireshark_monitor_worker";
/// Run before starting any command parser or MCP runtime.
pub fn worker_entry() -> bool {
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new(WORKER)) {
        return false;
    }
    let mut announced = false;
    let result = worker::run(&mut announced);
    if !announced && let Err(err) = result {
        let message: std::result::Result<(), _> = Err(err.to_string());
        let _ = serde_json::to_writer(std::io::stdout(), &message);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A monitor directory and status snapshot without a worker behind it.
    fn abandoned() -> (tempfile::TempDir, PathBuf, serde_json::Value) {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("monitor");
        lease(&dir, true).unwrap();
        let running = serde_json::json!({
            "id":"1-1","state":"running","live":false,"started_ms":1,"elapsed_ms":0,
            "received":0,"processed":0,"captured_bytes":0,"wire_bytes":0,"truncated":0,
            "queue_loss":0,"decode_failures":0
        });
        write_json(&dir, "status.json", &running).unwrap();
        (temp, dir, running)
    }

    // The first read of status.json is a FIFO, so the worker's final write and
    // lock release always happen between that read and the lock probe.
    #[cfg(unix)]
    #[test]
    fn worker_finishing_during_a_status_read_is_not_interrupted() {
        use std::os::unix::ffi::OsStrExt;
        let (_temp, dir, running) = abandoned();
        let worker = lease(&dir, false).unwrap();
        worker.try_lock().unwrap();
        let path = dir.join("status.json");
        std::fs::remove_file(&path).unwrap();
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);

        let reader = std::thread::spawn({
            let dir = dir.clone();
            move || status(&dir)
        });
        // Opening the write end waits until status() has opened the read end.
        let mut stale = OpenOptions::new().write(true).open(&path).unwrap();
        let mut last = running.clone();
        last["state"] = "stopped".into();
        last["received"] = 9.into();
        write_json(&dir, "status.json", &last).unwrap();
        drop(worker);
        stale
            .write_all(&serde_json::to_vec(&running).unwrap())
            .unwrap();
        drop(stale);

        let seen = reader.join().unwrap().unwrap();
        assert_eq!((seen.state.as_str(), seen.received), ("stopped", 9));
    }

    #[test]
    fn dead_worker_is_interrupted_even_during_another_status_probe() {
        let (_temp, dir, _) = abandoned();
        let state = || status(&dir).unwrap().state;
        assert_eq!(state(), "interrupted");
        assert_eq!(stop(&dir).unwrap().state, "interrupted");
        let probe = lease(&dir, false).unwrap();
        probe.try_lock_shared().unwrap();
        assert_eq!(state(), "interrupted");
        drop(probe);
        let worker = lease(&dir, false).unwrap();
        worker.try_lock().unwrap();
        assert_eq!(state(), "running");
    }

    #[test]
    fn worker_waits_for_a_status_probe_but_not_for_another_worker() {
        let (_temp, dir, _) = abandoned();
        let probe = lease(&dir, false).unwrap();
        probe.try_lock_shared().unwrap();
        let worker = lease(&dir, false).unwrap();
        assert!(claim(&worker, Duration::ZERO).is_err());
        // The long limit keeps a loaded machine from failing this test.
        let starting = std::thread::spawn(move || {
            claim(&worker, Duration::from_secs(60)).unwrap();
            worker
        });
        std::thread::sleep(Duration::from_millis(50));
        assert!(!starting.is_finished());
        drop(probe);
        let _worker = starting.join().unwrap();
        let second = lease(&dir, false).unwrap();
        assert!(claim(&second, Duration::from_millis(20)).is_err());
    }

    #[test]
    fn failed_checkpoint_serialization_preserves_the_published_file() {
        let dir = tempfile::tempdir().unwrap();
        let name = "status.json";
        let initial = serde_json::json!({"state":"running","received":42});
        write_json(dir.path(), name, &initial).unwrap();
        let invalid = std::collections::BTreeMap::from([((1, 2), 3)]);
        assert!(write_json(dir.path(), name, &invalid).is_err());
        let published = std::fs::read(dir.path().join(name)).unwrap();
        assert_eq!(published, serde_json::to_vec(&initial).unwrap());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn prior_replay_timing_is_readable_without_stall_counters() {
        let old = serde_json::json!({"scheduled_ns":512,"delivery_ns":520,"recovered":1});
        let timing: ReplayTiming = serde_json::from_value(old).unwrap();
        assert_eq!(
            (timing.scheduled_ns, timing.delivery_ns, timing.recovered),
            (512, 520, 1)
        );
        assert_eq!(timing.inline_frames, 0);
        assert_eq!(timing.max_checkpoint_ns, 0);
        assert_eq!(timing.checkpoint_drops, 0);
    }

    #[test]
    fn permission_is_separate_from_policy_and_all_limits_are_checked() {
        let mut grant:Grant=serde_json::from_str(r#"{"directory":"/tmp/monitor","duration_secs":5,"snaplen":128,"source":{"kind":"live","interface":"lo0","bpf":"udp"}}"#).unwrap();
        assert!(
            Launch {
                grant: grant.clone(),
                allow_packets: false,
                allow_export: false,
                allow_live: false
            }
            .validate()
            .is_err()
        );
        for (seconds, snap, queue) in [
            (0, 128, 100),
            (86401, 128, 100),
            (1, 63, 100),
            (1, 65536, 100),
            (1, 128, 0),
            (1, 128, 1025),
        ] {
            grant.duration_secs = seconds;
            grant.snaplen = snap;
            grant.queue_capacity = queue;
            assert!(
                Launch {
                    grant: grant.clone(),
                    allow_packets: false,
                    allow_export: false,
                    allow_live: true
                }
                .validate()
                .is_err()
            );
        }
    }
}
