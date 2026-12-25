use std::io::{self, Read};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use crate::TsharkError;

/// Default timeout for tshark subprocess execution (5 minutes).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);

/// Output is held in memory. This is room for several million packets.
const MAX_STDOUT: u64 = 1 << 30;

/// How much of tshark's own messages to keep for an error.
const MAX_STDERR: u64 = 64 << 10;

/// The tshark fields extracted via `-T fields`.
///
/// Order must match the `-e` flags passed to tshark in [`run_fields`].
pub const FIELD_NAMES: &[&str] = &[
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.cap_len",
    "_ws.col.Protocol",
    "_ws.col.Info",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
];

/// A tshark command that never looks up names, which could reveal the addresses
/// in a capture, and never reads our own standard input.
pub fn tshark(path: &Path) -> Command {
    let mut cmd = Command::new(path);
    cmd.arg("-n").stdin(Stdio::null());
    cmd
}

/// Run tshark with `-T fields` output on the given capture file.
///
/// Returns the raw TSV stdout (header line + one data line per packet).
///
/// # Safety
///
/// `capture_path` is passed to `Command::arg`, which hands it directly to
/// `execve` without shell interpretation. This is safe from command injection
/// even if the path contains spaces, semicolons, or other shell metacharacters.
pub fn run_fields(tshark_path: &Path, capture_path: &Path) -> Result<String, TsharkError> {
    let mut cmd = tshark(tshark_path);
    cmd.arg("-r").arg(capture_path);
    cmd.arg("-T").arg("fields");
    cmd.arg("-E").arg("separator=\t");
    cmd.arg("-E").arg("header=y");

    for field in FIELD_NAMES {
        cmd.arg("-e").arg(field);
    }

    let output = run_with_timeout(cmd, DEFAULT_TIMEOUT)?;

    String::from_utf8(output.stdout)
        .map_err(|e| TsharkError::ParseOutput(format!("tshark output is not valid UTF-8: {e}")))
}

/// Run a command to its end and collect its output. The deadline also covers
/// pipes that a grandchild holds open. On any error the child is killed.
pub fn run_with_timeout(mut cmd: Command, timeout: Duration) -> Result<Output, TsharkError> {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| TsharkError::Execution(format!("failed to spawn tshark: {e}")))?;
    let output = collect(&mut child, timeout);
    if output.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    output
}

fn collect(child: &mut Child, timeout: Duration) -> Result<Output, TsharkError> {
    let deadline = Instant::now() + timeout;
    let timed_out = || TsharkError::Execution(format!("tshark timed out after {timeout:?}"));
    let receive = |output: Receiver<io::Result<Vec<u8>>>| {
        output
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|e| match e {
                RecvTimeoutError::Timeout => timed_out(),
                RecvTimeoutError::Disconnected => {
                    TsharkError::Execution("tshark output reader stopped".into())
                }
            })?
            .map_err(|e| TsharkError::Execution(format!("failed to read tshark output: {e}")))
    };

    // Read both pipes at once: tshark blocks when either one is full.
    let stdout = in_background(child.stdout.take(), |pipe| read_limited(pipe, MAX_STDOUT));
    let stderr = in_background(child.stderr.take(), |pipe| read_start(pipe, MAX_STDERR));
    let stdout = receive(stdout)?;
    let stderr = receive(stderr)?;

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => return Err(timed_out()),
            Ok(None) => thread::sleep(Duration::from_millis(5)),
            Err(e) => {
                return Err(TsharkError::Execution(format!(
                    "failed to wait for tshark: {e}"
                )));
            }
        }
    };
    if !status.success() {
        return Err(TsharkError::Execution(format!(
            "tshark exited with {status}: {}",
            String::from_utf8_lossy(&stderr).trim()
        )));
    }
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn in_background<P: Read + Send + 'static>(
    pipe: Option<P>,
    read: fn(P) -> io::Result<Vec<u8>>,
) -> Receiver<io::Result<Vec<u8>>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        // Nobody listens any more after a timeout.
        let _ = sender.send(pipe.map_or_else(|| Ok(Vec::new()), read));
    });
    receiver
}

fn read_limited(pipe: impl Read, limit: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    pipe.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(io::Error::other(format!("more than {limit} bytes")));
    }
    Ok(data)
}

fn read_start(mut pipe: impl Read, limit: u64) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    pipe.by_ref().take(limit).read_to_end(&mut data)?;
    io::copy(&mut pipe, &mut io::sink())?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn run_with_timeout_drains_stdout_while_child_runs() {
        let mut cmd = Command::new("dd");
        cmd.arg("if=/dev/zero").arg("bs=1024").arg("count=128");

        let output = run_with_timeout(cmd, Duration::from_secs(2))
            .expect("child writing 128 KiB should complete before timeout");

        assert_eq!(output.stdout.len(), 128 * 1024);
    }

    /// A child that exits can leave a process behind that keeps its pipes open.
    #[cfg(unix)]
    #[test]
    fn the_deadline_covers_pipes_held_by_a_grandchild() {
        for script in ["sleep 5", "sleep 5 &"] {
            let mut cmd = Command::new("sh");
            cmd.arg("-c").arg(script);
            let start = Instant::now();
            let error = run_with_timeout(cmd, Duration::from_millis(200)).unwrap_err();
            assert!(error.to_string().contains("timed out after 200ms"));
            assert!(start.elapsed() < Duration::from_secs(3), "{script}");
        }
    }

    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("read failed"))
        }
    }

    #[test]
    fn output_is_limited_and_read_errors_are_reported() {
        assert_eq!(read_limited(&b"abc"[..], 3).unwrap(), b"abc");
        let error = read_limited(&b"abcd"[..], 3).unwrap_err();
        assert!(error.to_string().contains("more than 3 bytes"));
        assert!(read_limited(Broken, 3).is_err());
        // Messages are cut, but read to the end so that tshark can finish.
        let mut messages = &b"abcd"[..];
        assert_eq!(read_start(&mut messages, 3).unwrap(), b"abc");
        assert!(messages.is_empty());
    }

    #[test]
    fn tshark_never_resolves_names_or_reads_our_input() {
        let cmd = tshark(Path::new("tshark"));
        assert_eq!(cmd.get_args().collect::<Vec<_>>(), ["-n"]);
    }
}
