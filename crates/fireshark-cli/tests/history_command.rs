mod support;
use assert_cmd::Command;
use serde_json::Value;

fn history(args: &[&str]) -> Value {
    let path = support::repo_root().join("fixtures/smoke/apple-history.pcapng");
    let out = Command::cargo_bin("fireshark")
        .unwrap()
        .arg("history")
        .arg(path)
        .arg("--json")
        .args(args)
        .assert()
        .success();
    serde_json::from_slice(&out.get_output().stdout).unwrap()
}

#[test]
fn quic_filter_selects_only_the_visible_header() {
    let path = support::repo_root().join("fixtures/smoke/apple-history.pcapng");
    let out = Command::cargo_bin("fireshark")
        .unwrap()
        .args(["summary", "--json", "--filter", "quic"])
        .arg(path)
        .assert()
        .success();
    let row: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(row["frame"]["frame_number"], 7);
    assert_eq!(row["protocol"], "QUIC");
}

#[test]
fn app_history_preserves_evidence_and_scopes_dns_by_interface_and_ttl() {
    let all = history(&[]);
    let coverage = &all["coverage"];
    assert_eq!(coverage["decoded_frames"], 9);
    assert_eq!(coverage["direct_observed"], 7);
    assert_eq!(coverage["effective_observed"], 3);
    assert_eq!(coverage["missing_both"], 1);
    assert_eq!(coverage["ambiguous_frames"], 1);
    let groups = all["connections"].as_array().unwrap();
    let vpn = groups
        .iter()
        .find(|g| g["interface_name"] == "utun3")
        .unwrap();
    assert_eq!(vpn["frame_numbers"], serde_json::json!([4]));
    assert_eq!(vpn["process"]["status"], "missing");
    assert_eq!(vpn["dns_candidates"], serde_json::json!([]));
    let result = history(&["--app", "Trace"]);
    assert_eq!(result["total_connections"], 2);
    let first = &result["connections"][0];
    assert_eq!(first["frame_numbers"], serde_json::json!([3, 5, 6]));
    assert_eq!(first["packet_indexes"], serde_json::json!([2, 4, 5]));
    assert_eq!(first["outbound"]["packets"], 2);
    assert_eq!(first["inbound"]["packets"], 1);
    assert_eq!(first["outbound"]["captured_bytes"], 265);
    assert_eq!(first["duration_ns"], "1000000000");
    assert_eq!(first["outcome"], "reset_observed");
    assert_eq!(first["effective_app_candidate"], "Trace");
    assert_eq!(first["dns_candidates"].as_array().unwrap().len(), 2);
    assert_eq!(first["tls"][0]["sni"], "example.com");
    assert_eq!(first["tls"][0]["frame_number"], 5);
    let second = &result["connections"][1];
    assert_eq!(second["dns_candidates"], serde_json::json!([]));
    assert_eq!(second["quic"][0]["packet_type"], "handshake");
    assert_eq!(second["quic"][0]["frame_number"], 7);
}

#[test]
fn process_selectors_match_one_role_and_keep_pid_instances_separate() {
    let both = history(&["--pid", "41", "--role", "direct"]);
    assert_eq!(both["total_connections"], 2);
    assert_eq!(both["connections"][0]["section_id"], 0);
    assert_eq!(both["connections"][1]["section_id"], 1);
    assert_eq!(
        history(&["--process", "TraceHelper", "--pid", "41"])["total_connections"],
        0
    );
    assert_eq!(
        history(&[
            "--section",
            "0",
            "--process-index",
            "0",
            "--role",
            "effective"
        ])["total_connections"],
        1
    );
    assert_eq!(
        history(&["--app", "Trace", "--offset", "1", "--limit", "1"])["connections"][0]["frame_numbers"],
        serde_json::json!([7])
    );
}
