mod support;

use assert_cmd::Command;
use predicates::str::contains;

#[test]
fn summary_command_prints_one_packet_row() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary").arg(&fixture);
    cmd.assert()
        .success()
        .stdout(contains("TCP"))
        .stdout(contains("T00:")) // ISO 8601 time separator
        .stdout(contains("Z")); // UTC suffix
}

#[test]
fn filtered_summary_keeps_original_frame_after_bad_ethernet() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("short.pcap");
    let mut bytes =
        std::fs::read(support::repo_root().join("fixtures/smoke/minimal.pcap")).unwrap();
    bytes.splice(24..24, [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 60, 0, 0, 0, 0]);
    std::fs::write(&path, bytes).unwrap();
    let out = Command::cargo_bin("fireshark")
        .unwrap()
        .args(["summary", "--json", "--filter", "tcp"])
        .arg(path)
        .assert()
        .success();
    let row: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(row["index"], 2);
    assert_eq!(row["frame"]["frame_number"], 2);
    assert_eq!(row["frame"]["source"], "short.pcap");
    assert_eq!(row["frame"]["record_offset"], 41);
    assert_eq!(row["frame"]["timestamp_ticks"], "1000000");
}

#[test]
fn summary_command_works_with_pcapng() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcapng");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary").arg(&fixture);
    cmd.assert().success().stdout(contains("TCP"));
}

#[test]
fn summary_command_with_native_backend() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary")
        .arg("--backend")
        .arg("native")
        .arg(&fixture);
    cmd.assert().success().stdout(contains("TCP"));
}

#[test]
fn summary_command_with_tshark_backend() {
    if std::process::Command::new("tshark")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("skipping: tshark not available");
        return;
    }
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary")
        .arg("--backend")
        .arg("tshark")
        .arg(&fixture);
    cmd.assert().success().stdout(contains("TCP"));
}

/// Expected values are eth.src and eth.dst from TShark.
#[test]
fn summary_shows_mac_addresses_for_undecoded_ethernet_frames() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");
    let out = Command::cargo_bin("fireshark")
        .unwrap()
        .args(["summary", "--json"])
        .arg(&fixture)
        .assert()
        .success();
    let rows: Vec<serde_json::Value> =
        serde_json::Deserializer::from_slice(&out.get_output().stdout)
            .into_iter()
            .collect::<Result<_, _>>()
            .unwrap();
    let endpoints = |number: u64| {
        let row = rows.iter().find(|row| row["index"] == number).unwrap();
        assert_eq!(row["protocol"], "Unknown");
        (
            row["source"].as_str().unwrap(),
            row["destination"].as_str().unwrap(),
        )
    };
    // An unsupported EtherType, then an IPv4 header damaged by the fuzzer.
    assert_eq!(endpoints(12), ("00:e0:ed:01:6e:bd", "00:30:54:00:34:56"));
    assert_eq!(endpoints(45), ("00:30:54:00:34:56", "00:e0:ed:01:6e:bd"));
    assert!(rows.iter().all(|row| row["source"] != ""));
}
