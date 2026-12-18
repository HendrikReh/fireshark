mod support;

use assert_cmd::Command;
use predicates::str::contains;

#[test]
fn handshake_alone_is_not_evidence_of_cleartext_http() {
    let fixture = support::repo_root().join("fixtures/smoke/ppa-tcp-handshake.pcapng");
    Command::cargo_bin("fireshark")
        .unwrap()
        .arg("audit")
        .arg(fixture)
        .args(["--json", "--profile", "security"])
        .assert()
        .success()
        .stdout("");
}

#[test]
fn http_without_auth_is_a_protocol_observation_only() {
    let file = support::write_single_packet_pcap(include_bytes!(
        "../../../fixtures/bytes/ethernet_ipv4_tcp_http_get.bin"
    ));
    let output = Command::cargo_bin("fireshark")
        .unwrap()
        .arg("audit")
        .arg(file.path())
        .args(["--json", "--profile", "security"])
        .assert()
        .success();
    let finding: serde_json::Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    assert_eq!(finding["category"], "cleartext_protocol");
    assert_eq!(finding["severity"], "low");
    assert_eq!(finding["evidence_count"], 1);
}

#[test]
fn audit_command_shows_findings() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("audit").arg(&fixture);
    cmd.assert().success().stdout(contains("Security Audit"));
}

#[test]
fn audit_command_works_with_minimal_pcap() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("audit").arg(&fixture);
    cmd.assert().success().stdout(contains("Security Audit"));
}

#[test]
fn audit_command_rejects_tshark_backend() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("audit")
        .arg("--backend")
        .arg("tshark")
        .arg(&fixture);
    cmd.assert()
        .failure()
        .stderr(contains("requires the native backend"));
}

#[test]
fn audit_command_with_security_profile_succeeds() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("audit")
        .arg("--profile")
        .arg("security")
        .arg(&fixture);
    cmd.assert().success().stdout(contains("Security Audit"));
}

#[test]
fn audit_command_with_quality_profile_succeeds() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("audit")
        .arg("--profile")
        .arg("quality")
        .arg(&fixture);
    cmd.assert().success().stdout(contains("Security Audit"));
}

#[test]
fn audit_command_with_dns_profile_succeeds() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("audit").arg("--profile").arg("dns").arg(&fixture);
    cmd.assert().success().stdout(contains("Security Audit"));
}

#[test]
fn audit_command_with_invalid_profile_fails() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("audit")
        .arg("--profile")
        .arg("invalid")
        .arg(&fixture);
    cmd.assert()
        .failure()
        .stderr(contains("unknown audit profile"));
}
