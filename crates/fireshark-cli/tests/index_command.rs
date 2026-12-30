mod support;

use assert_cmd::Command;
use serde_json::Value;

fn index(command: &str) -> Command {
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.args(["index", command]);
    cmd
}

#[test]
fn provisional_output_is_opt_in_and_never_publishes_a_partial_index() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let source = support::repo_root().join("fixtures/smoke/apple-history.pcapng");
    let damaged = dir.path().join("bad.pcap");
    std::fs::write(&damaged, b"broken").unwrap();
    let result = index("build")
        .arg("--progress")
        .arg(&path)
        .arg(&source)
        .arg(&damaged)
        .assert()
        .failure()
        .stdout("");
    let bytes = &result.get_output().stderr;
    let first: Value =
        serde_json::from_slice(bytes.split(|b| *b == b'\n').next().unwrap()).unwrap();
    assert_eq!(first["provisional"], true);
    assert_eq!(first["segment"], 0);
    assert_eq!(first["frame"], 1);
    assert_eq!(first["protocol"], "DNS");
    assert!(!path.exists());
    index("build")
        .arg(&path)
        .arg(&source)
        .assert()
        .success()
        .stderr("");
}

#[test]
fn index_cli_continues_filtered_pages() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let source = support::repo_root().join("fixtures/smoke/apple-history.pcapng");
    index("build").arg(&path).arg(source).assert().success();
    let query = |cursor: Option<&str>| {
        let mut cmd = index("query");
        cmd.arg(&path)
            .args(["--name", "example.com", "--limit", "1"]);
        if let Some(token) = cursor {
            cmd.args(["--after", token]);
        }
        serde_json::from_slice::<Value>(&cmd.assert().success().get_output().stdout).unwrap()
    };
    let first = query(None);
    assert_eq!(first["hits"][0]["frame"]["frame_number"], 1);
    let second = query(first["next_cursor"].as_str());
    assert_eq!(second["hits"][0]["frame"]["frame_number"], 5);
    assert!(second["next_cursor"].is_null());
}

#[test]
fn build_verify_seek_and_audit_across_processes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("my index.db");
    let source = support::repo_root().join("fixtures/smoke/cleartext-observations.pcap");
    let output = index("build")
        .arg(&path)
        .arg(&source)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    index("verify").arg(&path).assert().success().stdout(output);
    index("build").arg(&path).arg(&source).assert().failure();
    let detail = index("detail")
        .arg(&path)
        .args(["0", "1"])
        .arg(&source)
        .arg("--json")
        .assert()
        .success();
    let row: Value = serde_json::from_slice(&detail.get_output().stdout).unwrap();
    assert_eq!(row["frame"]["frame_number"], 1);
    let result = index("audit")
        .arg(&path)
        .args(["0", "--limit", "1"])
        .assert()
        .success();
    let page: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(page["next_offset"], 1);
    assert!(
        !page["findings"][0]["frame_numbers"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        !std::fs::read(path)
            .unwrap()
            .windows(14)
            .any(|s| s == b"fixture-marker")
    );
}

#[test]
fn display_filter_requires_each_selected_source_and_pages_only_matches() {
    use predicates::str::contains;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db");
    let fixtures = support::repo_root().join("fixtures/smoke");
    let first = fixtures.join("apple-history.pcapng");
    let second = fixtures.join("mixed-interfaces.pcapng");
    index("build")
        .arg(&db)
        .arg(&first)
        .arg(&second)
        .assert()
        .success();
    index("query")
        .arg(&db)
        .args(["-f", "dns"])
        .assert()
        .failure()
        .stdout("")
        .stderr(contains("--source"));
    index("query")
        .arg(&db)
        .args(["--segment", "0", "-f", "frame.len == 0", "--source"])
        .arg(&first)
        .assert()
        .failure()
        .stdout("")
        .stderr(contains("every indexed source"));
    let query = |text: &str| {
        let mut cmd = index("query");
        cmd.arg(&db)
            .args(["--filter", text, "--source"])
            .arg(&first)
            .arg("--source")
            .arg(&second)
            .args(["--segment", "0", "--name", "example.com", "--limit", "1"]);
        cmd
    };
    query("tcp.port == 65536")
        .assert()
        .failure()
        .stdout("")
        .stderr(contains("position 12"));
    let first: Value =
        serde_json::from_slice(&query("tls.sni").assert().success().get_output().stdout).unwrap();
    assert_eq!(first["hits"][0]["frame"]["frame_number"], 5);
    assert!(first["next_cursor"].is_null());
}
