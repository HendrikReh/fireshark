mod support;
use assert_cmd::Command;
use serde_json::Value;

fn frames(file: &str) -> Vec<Value> {
    let out = Command::cargo_bin("fireshark")
        .unwrap()
        .args(["summary", "--json"])
        .arg(support::repo_root().join("fixtures/smoke").join(file))
        .assert()
        .success();
    serde_json::Deserializer::from_slice(&out.get_output().stdout)
        .into_iter::<Value>()
        .map(|r| r.unwrap()["frame"].clone())
        .collect()
}

#[test]
fn distinguishes_direct_and_effective_processes_pid_reuse_and_missing_identity() {
    let rows = frames("apple-processes.pcapng");
    assert_eq!(rows[0]["process"]["pid"], 52);
    assert_eq!(rows[0]["process"]["index"], 1);
    assert_eq!(rows[0]["effective_process"]["name"], "TraceClient");
    assert_eq!(
        rows[0]["effective_process"]["uuid"],
        "00112233-4455-6677-8899-aabbccddeeff"
    );
    assert_eq!(
        rows[0]["effective_process"]["path"],
        "/Applications/Trace.app/Contents/MacOS/TraceClient"
    );
    assert_eq!(rows[0]["direction"], "outbound");
    assert_eq!(rows[0]["flow_id"], 99);
    assert_eq!(rows[1]["direction"], "inbound");
    assert_eq!(rows[1]["process"]["pid"], 41);
    assert_eq!(rows[2]["process"]["status"], "missing");
    assert_eq!(rows[3]["process"]["pid"], 41);
    assert_eq!(rows[3]["process"]["name"], "NewProcess");
    assert_eq!(rows[3]["section_id"], 1);
}

#[test]
fn unresolved_invalid_and_conflicting_references_never_inherit_an_identity() {
    let rows = frames("apple-conflicts.pcapng");
    for (row, status) in rows.iter().zip([
        "conflicting",
        "invalid",
        "unresolved",
        "invalid",
        "observed",
    ]) {
        assert_eq!(row["process"]["status"], status);
        if status != "observed" {
            assert!(row["process"]["pid"].is_null());
        }
    }
    assert_eq!(rows[0]["effective_process"]["name"], "TraceHelper");
    assert_eq!(rows[3]["effective_process"]["name"], "ReusedPID");
    assert_eq!(rows[4]["process"]["pid"], 9);
    assert_eq!(rows[4]["flow_id"], 123);
}
