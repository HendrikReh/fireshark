mod support;
use assert_cmd::Command;
use serde_json::Value;

#[test]
fn mixed_capture_keeps_source_offsets_and_skips_only_unsupported_records() {
    let path = support::repo_root().join("fixtures/smoke/mixed-interfaces.pcapng");
    let out = Command::cargo_bin("fireshark")
        .unwrap()
        .args(["summary", "--json"])
        .arg(&path)
        .assert()
        .success();
    let rows = serde_json::Deserializer::from_slice(&out.get_output().stdout)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(rows.len(), 4);
    for (row, (n, section, interface, name, link)) in rows.iter().zip([
        (1, 0, 0, "en0", 1),
        (2, 0, 1, "lo0", 0),
        (4, 0, 2, "utun3", 101),
        (5, 1, 0, "lo0", 108),
    ]) {
        assert_eq!(row["frame"]["frame_number"], n);
        assert_eq!(row["frame"]["section_id"], section);
        assert_eq!(row["frame"]["interface_id"], interface);
        assert_eq!(row["frame"]["interface_name"], name);
        assert_eq!(row["frame"]["link_type"], link);
    }
    assert_eq!(rows[0]["source"], rows[2]["source"]);
    assert_eq!(rows[0]["source"], rows[3]["source"]);
    assert_eq!(rows[1]["protocol"], "ICMP");
    assert_ne!(rows[0]["stream_id"], rows[2]["stream_id"]);
    assert_ne!(rows[0]["stream_id"], rows[3]["stream_id"]);
    assert!(String::from_utf8_lossy(&out.get_output().stderr).contains("258"));
    let stats = Command::cargo_bin("fireshark")
        .unwrap()
        .args(["stats", "--json"])
        .arg(&path)
        .assert()
        .success();
    let stats: Value = serde_json::from_slice(&stats.get_output().stdout).unwrap();
    assert_eq!(stats["packet_count"], 4);
    assert_eq!(stats["skipped_frames"], 1);
    if fireshark_tshark::is_available() {
        Command::cargo_bin("fireshark")
            .unwrap()
            .arg("follow")
            .arg(&path)
            .args(["1", "--payload"])
            .assert()
            .success();
    }
}
