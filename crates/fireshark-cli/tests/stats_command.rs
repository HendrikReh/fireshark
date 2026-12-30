mod support;

use assert_cmd::Command;
use predicates::str::contains;
use serde_json::Value;

fn has_tshark() -> bool {
    match fireshark_tshark::discover() {
        Ok(_) => true,
        Err(error) if std::env::var_os("FIRESHARK_REQUIRE_TSHARK").is_some() => {
            panic!("stats tests require TShark: {error}")
        }
        Err(error) => {
            eprintln!("skipping: {error}");
            false
        }
    }
}

fn mixed_stats(args: &[&str]) -> Value {
    let result = Command::cargo_bin("fireshark")
        .unwrap()
        .args(["stats", "--json"])
        .args(args)
        .arg(support::repo_root().join("fixtures/smoke/mixed-streams.pcapng"))
        .assert()
        .success();
    serde_json::from_slice(&result.get_output().stdout).unwrap()
}

#[test]
fn native_stats_match_the_release_and_preserve_measured_counts() {
    let mut released: Value = serde_json::from_str(include_str!(
        "../../../fixtures/smoke/mixed-streams-stats-native-v1.0.3.json"
    ))
    .unwrap();
    assert_eq!(mixed_stats(&["--json-version", "1"]), released);
    released["schema_version"] = 2.into();
    let current = mixed_stats(&[]);
    assert_eq!(current, released);
    assert_eq!(mixed_stats(&["--json-version", "2"]), current);
    assert_eq!(current["stream_count"], 3);
    assert_eq!(current["skipped_frames"], 0);
}

#[test]
fn current_stats_preserve_a_measured_zero() {
    // A valid ARP frame is decoded, but does not create a TCP or UDP stream.
    let arp = support::write_single_packet_pcap(include_bytes!(
        "../../../fixtures/bytes/ethernet_arp.bin"
    ));
    let result = Command::cargo_bin("fireshark")
        .unwrap()
        .args(["stats", "--json"])
        .arg(arp.path())
        .assert()
        .success();
    let zero: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(zero["schema_version"], 2);
    assert_eq!(zero["packet_count"], 1);
    assert_eq!(zero["stream_count"], 0);
}

#[test]
fn tshark_stats_distinguish_unavailable_counts_from_the_legacy_placeholder() {
    let released: Value = serde_json::from_str(include_str!(
        "../../../fixtures/smoke/mixed-streams-stats-tshark-v1.0.3.json"
    ))
    .unwrap();
    assert!(released.get("schema_version").is_none());
    assert_eq!(released["stream_count"], 0);
    assert_eq!(released["skipped_frames"], 0);
    if !has_tshark() {
        return;
    }

    // Protocol labels can vary by TShark version. Compare both formats from
    // the same installation, and check the legacy counts against the release.
    let mut legacy = mixed_stats(&["--backend", "tshark", "--json-version", "1"]);
    assert!(legacy.get("schema_version").is_none());
    for key in ["packet_count", "stream_count", "skipped_frames"] {
        assert_eq!(legacy[key], released[key]);
    }
    legacy["schema_version"] = 2.into();
    legacy["stream_count"] = Value::Null;
    legacy["skipped_frames"] = Value::Null;
    assert_eq!(mixed_stats(&["--backend", "tshark"]), legacy);
}

#[test]
fn invalid_stats_version_or_version_without_json_is_rejected() {
    for args in [
        &["--json", "--json-version", "3"][..],
        &["--json-version", "1"],
    ] {
        Command::cargo_bin("fireshark")
            .unwrap()
            .arg("stats")
            .args(args)
            .arg(support::repo_root().join("fixtures/smoke/minimal.pcap"))
            .assert()
            .code(2)
            .stdout("")
            .stderr(contains("--json-version"));
    }
}

#[test]
fn stats_command_shows_protocol_distribution() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("stats").arg(&fixture);
    cmd.assert()
        .success()
        .stdout(contains("Capture Statistics"))
        .stdout(contains("Protocol Distribution"))
        .stdout(contains("Packets:"))
        .stdout(contains("Streams:"));
}

#[test]
fn stats_command_works_with_minimal_pcap() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("stats").arg(&fixture);
    cmd.assert()
        .success()
        .stdout(contains("Capture Statistics"))
        .stdout(contains("TCP"))
        .stdout(contains("Top Endpoints"));
}

#[test]
fn stats_command_with_native_backend() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("stats")
        .arg("--backend")
        .arg("native")
        .arg(&fixture);
    cmd.assert()
        .success()
        .stdout(contains("Capture Statistics"))
        .stdout(contains("TCP"));
}

#[test]
fn stats_command_with_tshark_backend() {
    if !has_tshark() {
        return;
    }
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("stats")
        .arg("--backend")
        .arg("tshark")
        .arg(&fixture);
    cmd.assert()
        .success()
        .stdout(contains("Capture Statistics"))
        .stdout(contains("Streams:    -"))
        .stdout(contains("TCP"));
}

#[test]
fn stats_command_excludes_undecodable_frames_from_packet_count() {
    let tmp = support::write_single_packet_pcap(&support::truncated_ethernet_packet());

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("stats").arg(tmp.path());
    cmd.assert()
        .success()
        .stdout(contains("Packets:    0"))
        .stdout(contains("Streams:    0"))
        .stderr(contains("warning: packet 1: decode error"));
}
