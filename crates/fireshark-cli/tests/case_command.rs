mod support;

use assert_cmd::Command;
use predicates::str::contains;
use serde_json::Value;
use std::fs;

fn case() -> Command {
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("case");
    cmd
}

#[test]
fn round_trip_is_reproducible_and_never_overwrites_sources() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("trace.pcap");
    let file = temp.path().join("evidence.json");
    let again = temp.path().join("again.json");
    let original =
        fs::read(support::repo_root().join("fixtures/smoke/cleartext-observations.pcap")).unwrap();
    fs::write(&path, &original).unwrap();
    case()
        .arg("export")
        .arg(&path)
        .arg(&path)
        .assert()
        .failure();
    assert_eq!(fs::read(&path).unwrap(), original);
    for output in [&file, &again] {
        case()
            .arg("export")
            .arg(&path)
            .arg(output)
            .args(["--profile", "security", "--filter", "udp"])
            .assert()
            .success();
    }
    let bytes = fs::read(&file).unwrap();
    assert_eq!(bytes, fs::read(again).unwrap());
    case()
        .arg("export")
        .arg(&path)
        .arg(&file)
        .assert()
        .failure();
    let mut manifest: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        manifest["source_sha256"],
        "2d9514f65d53eab3b1c84abdee1ce03ce3ba230c49daa8ba60c1837350bbecbd"
    );
    assert_eq!(manifest["query"]["profile"], "security");
    assert_eq!(manifest["query"]["filter"], "udp");
    assert_eq!(manifest["frames"][0]["matches_filter"], false);
    assert_eq!(manifest["findings"].as_array().unwrap().len(), 7);
    assert!(manifest["findings"][0].get("notes").is_none());
    let result = case()
        .arg("verify")
        .arg(&path)
        .arg(&file)
        .assert()
        .success();
    let verified: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["findings"], manifest["findings"]);
    manifest["findings"][0]["severity"] = "changed".into();
    fs::write(&file, serde_json::to_vec(&manifest).unwrap()).unwrap();
    case()
        .arg("verify")
        .arg(&path)
        .arg(&file)
        .assert()
        .failure()
        .stderr(contains("replay"));
    fs::write(&file, bytes).unwrap();
    let mut changed = original;
    changed[24] ^= 1;
    fs::write(&path, changed).unwrap();
    case()
        .arg("verify")
        .arg(&path)
        .arg(&file)
        .assert()
        .failure()
        .stderr(contains("SHA-256"));
}

#[test]
fn maps_failed_decodes_and_truncation_before_filtering() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("short.pcap");
    let file = temp.path().join("case.json");
    let mut bytes = fs::read(support::repo_root().join("fixtures/smoke/minimal.pcap")).unwrap();
    bytes.splice(24..24, [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 60, 0, 0, 0, 0]);
    fs::write(&path, bytes).unwrap();
    for invalid in [
        ["--max-packets", "1"],
        ["--profile", "bad"],
        ["--filter", "("],
    ] {
        case()
            .arg("export")
            .arg(&path)
            .arg(&file)
            .args(invalid)
            .assert()
            .failure();
        assert!(!file.exists());
    }
    case()
        .arg("export")
        .arg(&path)
        .arg(&file)
        .assert()
        .success();
    let manifest: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    let frames = &manifest["frames"];
    assert_eq!(frames[0]["truncated"], true);
    assert_eq!(frames[0]["frame"]["original_len"], 60);
    assert!(frames[0]["decode_error"].is_string());
    assert!(frames[0]["packet_index"].is_null());
    assert_eq!(frames[1]["packet_index"], 0);
    assert_eq!(frames[1]["frame"]["frame_number"], 2);
    assert_eq!(
        manifest["findings"][0]["evidence"][0]["frame_numbers"][0],
        2
    );
    assert!(manifest["drop_reports"].is_null());
    case()
        .arg("verify")
        .arg(&path)
        .arg(&file)
        .assert()
        .success();
}
