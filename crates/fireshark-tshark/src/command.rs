use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::TsharkError;

/// Default timeout for tshark subprocess execution (5 minutes).
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_STDOUT: u64 = 256 * 1024 * 1024;
const MAX_STDERR: u64 = 1024 * 1024;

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
    let mut cmd = Command::new(tshark_path);
    cmd.arg("-n").arg("-r").arg(capture_path);
    cmd.arg("-T").arg("fields");
    cmd.arg("-E").arg("separator=\t");
    cmd.arg("-E").arg("header=y");

    for field in FIELD_NAMES {
        cmd.arg("-e").arg(field);
    }

    run_utf8(cmd)
}

pub(crate) fn run_utf8(cmd: Command) -> Result<String, TsharkError> {
    let output = run_with_timeout(cmd, DEFAULT_TIMEOUT)?;

    String::from_utf8(output.stdout)
        .map_err(|e| TsharkError::ParseOutput(format!("tshark output is not valid UTF-8: {e}")))
}

/// Drain both pipes concurrently. The deadline also covers pipes held open
/// by descendants after the immediate child exits.
pub fn run_with_timeout(mut cmd: Command, timeout: Duration) -> Result<Output, TsharkError> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| TsharkError::Execution(format!("failed to spawn tshark: {e}")))?;
    let result = collect_output(&mut child, timeout);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn read_limited(reader: impl Read, limit: u64, name: &str) -> Result<Vec<u8>, TsharkError> {
    let mut buf = Vec::new();
    reader
        .take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| TsharkError::Execution(format!("failed to read {name}: {e}")))?;
    if buf.len() as u64 > limit {
        return Err(TsharkError::Execution(format!(
            "tshark {name} exceeded {limit} bytes"
        )));
    }
    Ok(buf)
}

fn collect_output(child: &mut Child, timeout: Duration) -> Result<Output, TsharkError> {
    let start = Instant::now();
    let timed_out = || TsharkError::Execution(format!("tshark timed out after {timeout:?}"));
    let (tx, rx) = mpsc::channel();
    let mut buffers = [Vec::new(), Vec::new()];
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| TsharkError::Execution("missing stdout".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| TsharkError::Execution("missing stderr".into()))?;
    let pipes: [Box<dyn Read + Send>; 2] = [Box::new(stdout), Box::new(stderr)];
    for (index, pipe) in pipes.into_iter().enumerate() {
        let tx = tx.clone();
        let (limit, name) = [(MAX_STDOUT, "stdout"), (MAX_STDERR, "stderr")][index];
        thread::Builder::new()
            .spawn(move || {
                let _ = tx.send((index, read_limited(pipe, limit, name)));
            })
            .map_err(|e| TsharkError::Execution(format!("failed to start {name} reader: {e}")))?;
    }
    drop(tx);
    for _ in 0..2 {
        let (index, result) = rx
            .recv_timeout(timeout.saturating_sub(start.elapsed()))
            .map_err(|err| match err {
                mpsc::RecvTimeoutError::Timeout => timed_out(),
                mpsc::RecvTimeoutError::Disconnected => {
                    TsharkError::Execution("tshark output reader stopped".into())
                }
            })?;
        buffers[index] = result?;
    }
    let [stdout, stderr] = buffers;
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| TsharkError::Execution(format!("failed to wait for tshark: {e}")))?
        {
            if !status.success() {
                return Err(TsharkError::Execution(format!(
                    "tshark exited with {status}: {}",
                    String::from_utf8_lossy(&stderr).trim().escape_debug()
                )));
            }
            return Ok(Output {
                status,
                stdout,
                stderr,
            });
        }
        let remaining = timeout.checked_sub(start.elapsed()).ok_or_else(timed_out)?;
        thread::sleep(remaining.min(Duration::from_millis(10)));
    }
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

    #[test]
    fn output_limit_includes_exact_boundary_and_propagates_errors() {
        assert_eq!(read_limited(&b"abc"[..], 3, "stdout").unwrap(), b"abc");
        assert!(read_limited(&b"abcd"[..], 3, "stderr").is_err());
        assert!(read_limited(BrokenReader, 3, "stdout").is_err());
    }

    struct BrokenReader;
    impl Read for BrokenReader {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("read failed"))
        }
    }

    #[cfg(unix)]
    #[test]
    fn child_deadline_is_enforced() {
        let mut cmd = Command::new("sleep");
        cmd.arg("5");
        assert!(
            run_with_timeout(cmd, Duration::from_millis(25))
                .unwrap_err()
                .to_string()
                .contains("timed out")
        );
    }
}
