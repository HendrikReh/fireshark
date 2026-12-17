mod support;

use assert_cmd::Command;
use predicates::str::contains;

#[test]
fn payload_follows_the_native_stream_after_udp() {
    if !fireshark_tshark::is_available() {
        return;
    }
    let path = support::repo_root().join("fixtures/smoke/mixed-streams.pcapng");
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("follow").arg(&path).args(["1", "--payload"]);
    cmd.assert()
        .success()
        .stdout(contains(
            "Stream 1: 172.16.16.128:2826 <-> 212.58.226.142:80",
        ))
        .stdout(contains("(no payload data)"));
}

#[test]
fn http_follow_preserves_endpoints_when_there_are_no_http_messages() {
    if !fireshark_tshark::is_available() {
        return;
    }
    let path = support::repo_root().join("fixtures/smoke/mixed-streams.pcapng");
    Command::cargo_bin("fireshark")
        .unwrap()
        .arg("follow")
        .arg(path)
        .args(["1", "--http"])
        .assert()
        .success()
        .stdout(contains(
            "Stream 1: 172.16.16.128:2826 <-> 212.58.226.142:80",
        ))
        .stdout(contains("(no HTTP data)"));
}

#[test]
fn payload_rejects_udp_and_missing_native_ids() {
    let path = support::repo_root().join("fixtures/smoke/mixed-streams.pcapng");
    for (id, message) in [("0", "not TCP"), ("99", "not found")] {
        Command::cargo_bin("fireshark")
            .unwrap()
            .arg("follow")
            .arg(&path)
            .args([id, "--payload"])
            .assert()
            .failure()
            .stderr(contains(message))
            .stdout("");
    }
}

#[test]
fn payload_rejects_reused_tuple_when_tshark_separates_connections() {
    if !fireshark_tshark::is_available() {
        return;
    }
    let path = support::repo_root().join("fixtures/smoke/reused-tcp.pcap");
    Command::cargo_bin("fireshark")
        .unwrap()
        .arg("follow")
        .arg(path)
        .args(["0", "--payload"])
        .assert()
        .failure()
        .stderr(contains("ambiguous TCP stream"))
        .stdout("");
}

#[test]
fn payload_tracks_tcp_after_an_ipv6_extension() {
    if !fireshark_tshark::is_available() {
        return;
    }
    let path = support::repo_root().join("fixtures/smoke/ipv6-hop-tcp.pcap");
    Command::cargo_bin("fireshark")
        .unwrap()
        .arg("follow")
        .arg(path)
        .args(["0", "--payload"])
        .assert()
        .success()
        .stdout(contains("(no payload data)"));
}

#[test]
fn follows_both_payload_and_http_from_the_same_frames() {
    if !fireshark_tshark::is_available() {
        return;
    }
    let file = support::write_single_packet_pcap(include_bytes!(
        "../../../fixtures/bytes/ethernet_ipv4_tcp_http_get.bin"
    ));
    Command::cargo_bin("fireshark")
        .unwrap()
        .arg("follow")
        .arg(file.path())
        .args(["0", "--payload", "--http"])
        .assert()
        .success()
        .stdout(contains("0000  47 45 54"))
        .stdout(contains("GET / HTTP/1.1"));
}

#[test]
fn follow_command_shows_stream_packets() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("follow").arg(&fixture).arg("0");
    cmd.assert()
        .success()
        .stdout(contains("Stream 0"))
        .stdout(contains("TCP"));
}

#[test]
fn follow_command_fails_for_invalid_stream() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("follow").arg(&fixture).arg("999");
    cmd.assert().failure().stderr(contains("valid IDs: 0.."));
}

#[test]
fn follow_command_rejects_tshark_backend() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("follow")
        .arg("--backend")
        .arg("tshark")
        .arg(&fixture)
        .arg("0");
    cmd.assert()
        .failure()
        .stderr(contains("requires the native backend"));
}
