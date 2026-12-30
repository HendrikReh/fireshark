//! A reader such as `head` may leave before a command finishes writing.
#![cfg(unix)]

mod support;

use std::io::Read;
use std::process::{Command, Stdio};

/// Close the reading ends before the command starts writing, so the result does
/// not depend on timing or on the size of the pipe buffer.
fn run_unread(args: &[&str], close_stderr: bool) -> (Option<i32>, String) {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut command = Command::new(env!("CARGO_BIN_EXE_fireshark"));
    command
        .args(args)
        .current_dir(support::repo_root().join("fixtures/smoke"))
        .stdin(Stdio::null());
    if close_stderr {
        command.stderr(writer.try_clone().unwrap());
    } else {
        command.stderr(Stdio::piped());
    }
    let mut child = command.stdout(writer).spawn().unwrap();
    let mut errors = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        stderr.read_to_string(&mut errors).unwrap();
    }
    (child.wait().unwrap().code(), errors)
}

#[test]
fn commands_stop_quietly_when_the_reader_leaves() {
    let dir = tempfile::tempdir().unwrap();
    let index = dir.path().join("index");
    let index = index.to_str().unwrap();
    // The build completes before it prints, so the later index commands can run.
    for args in [
        &["index", "build", index, "minimal.pcap"][..],
        &["index", "verify", index],
        &["summary", "minimal.pcap"],
        &["summary", "minimal.pcap", "--json"],
        &["detail", "minimal.pcap", "1"],
        &["detail", "minimal.pcap", "1", "--json"],
        &["stats", "minimal.pcap"],
        &["stats", "minimal.pcap", "--json"],
        &["issues", "udp-headers.pcapng"],
        &["issues", "udp-headers.pcapng", "--json"],
        &["audit", "ppa-synscan.pcapng"],
        &["audit", "ppa-synscan.pcapng", "--json"],
        &["search", "minimal.pcap", "--port", "443"],
        &["follow", "minimal.pcap", "0"],
        &["history", "apple-history.pcapng"],
        &["history", "apple-history.pcapng", "--json"],
        &["services", "services.pcap"],
        &["services", "services.pcap", "--json"],
        &["diff", "minimal.pcap", "ppa-synscan.pcapng"],
    ] {
        assert_eq!(
            run_unread(args, false),
            (Some(0), String::new()),
            "{args:?}"
        );
    }
}

#[test]
fn warnings_do_not_panic_when_stderr_is_closed_too() {
    let warned = ["summary", "mixed-interfaces.pcapng"];
    assert_eq!(run_unread(&warned, true).0, Some(0));
    // A real failure keeps its exit code even when nobody can read it.
    assert_eq!(run_unread(&["summary", "missing.pcap"], true).0, Some(1));
}

#[test]
fn failures_before_any_output_are_still_reported() {
    let (code, errors) = run_unread(&["summary", "missing.pcap"], false);
    assert_eq!(code, Some(1));
    assert!(errors.starts_with("error: failed to read capture file"));
}

#[test]
fn a_closed_report_pipe_cannot_turn_a_replay_failure_into_success() {
    let args = [
        "case",
        "verify",
        "minimal.pcap",
        "quic-v1.0.3.json",
        "--report",
    ];
    assert_eq!(run_unread(&args, true).0, Some(1));
}
