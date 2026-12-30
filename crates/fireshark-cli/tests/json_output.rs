mod support;

use assert_cmd::Command;
use predicates::prelude::PredicateBooleanExt;
use predicates::str::contains;
use serde_json::Value;

fn has_tshark() -> bool {
    fireshark_tshark::is_available()
}

#[test]
fn filtered_summary_preserves_released_json_lines_and_frame_numbers() {
    let result = Command::cargo_bin("fireshark")
        .unwrap()
        .args(["summary", "--json", "-f", "tls.sni"])
        .arg(support::repo_root().join("fixtures/smoke/split-tls.pcapng"))
        .assert()
        .success();
    let rows = |text: &str| {
        text.lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>()
    };
    let released = rows(include_str!(
        "../../../fixtures/contracts/v1.0.3/summary.jsonl"
    ));
    let actual = rows(std::str::from_utf8(&result.get_output().stdout).unwrap());
    assert_eq!(actual, released);
    assert_eq!(
        actual
            .iter()
            .map(|row| row["index"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [3, 8, 14]
    );
}

#[test]
fn quic_detail_adds_only_the_decoded_hello_to_the_released_frame() {
    let result = Command::cargo_bin("fireshark")
        .unwrap()
        .args(["detail", "--json"])
        .arg(support::repo_root().join("fixtures/smoke/quic.pcapng"))
        .arg("12")
        .assert()
        .success();
    let mut actual: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    let current: Value = serde_json::from_str(include_str!(
        "../../../fixtures/contracts/current/detail.json"
    ))
    .unwrap();
    let released: Value = serde_json::from_str(include_str!(
        "../../../fixtures/contracts/v1.0.3/detail.json"
    ))
    .unwrap();
    assert_eq!(actual, current);
    let hello = actual["layers"].as_array_mut().unwrap().pop().unwrap();
    assert_eq!(hello["name"], "TLS");
    // CLI detail contains presentation fields. MCP has the typed nullable field.
    assert!(
        !hello["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field["name"] == "Record version")
    );
    assert_eq!(actual, released);
}

#[test]
fn summary_json_outputs_valid_jsonl() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary").arg("--json").arg(&fixture);
    let output = cmd.output().unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.is_empty(), "expected at least one JSON line");

    for line in stdout.lines() {
        let value: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("invalid JSON line: {e}\nline: {line}"));
        assert!(value.get("index").is_some(), "missing 'index' field");
        assert!(value.get("protocol").is_some(), "missing 'protocol' field");
        assert!(value.get("source").is_some(), "missing 'source' field");
        assert!(
            value.get("destination").is_some(),
            "missing 'destination' field"
        );
        assert!(value.get("length").is_some(), "missing 'length' field");
        // stream_id may be null but should be present
        assert!(
            value.get("stream_id").is_some(),
            "missing 'stream_id' field"
        );
    }
}

#[test]
fn stats_json_outputs_single_object() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("stats").arg("--json").arg(&fixture);
    let output = cmd.output().unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "stats --json should output exactly one line"
    );

    let value: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert!(
        value.get("packet_count").is_some(),
        "missing 'packet_count' field"
    );
    assert!(
        value.get("stream_count").is_some(),
        "missing 'stream_count' field"
    );
    assert!(
        value.get("protocols").is_some(),
        "missing 'protocols' field"
    );
    assert!(
        value.get("top_endpoints").is_some(),
        "missing 'top_endpoints' field"
    );
}

#[test]
fn issues_json_outputs_jsonl() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("issues").arg("--json").arg(&fixture);
    let output = cmd.output().unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).unwrap();
    // The fuzz fixture should produce at least one issue
    assert!(!stdout.is_empty(), "expected at least one JSON line");

    for line in stdout.lines() {
        let value: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("invalid JSON line: {e}\nline: {line}"));
        assert!(
            value.get("packet_index").is_some(),
            "missing 'packet_index' field"
        );
        assert!(value.get("kind").is_some(), "missing 'kind' field");
        assert!(value.get("offset").is_some(), "missing 'offset' field");
    }
}

#[test]
fn audit_json_outputs_jsonl() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("audit").arg("--json").arg(&fixture);
    let output = cmd.output().unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).unwrap();
    // The fuzz fixture may or may not produce findings, but output should be valid JSON
    for line in stdout.lines() {
        let value: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("invalid JSON line: {e}\nline: {line}"));
        assert!(value.get("id").is_some(), "missing 'id' field");
        assert!(value.get("severity").is_some(), "missing 'severity' field");
        assert!(value.get("category").is_some(), "missing 'category' field");
        assert!(value.get("title").is_some(), "missing 'title' field");
        assert!(
            value.get("evidence_count").is_some(),
            "missing 'evidence_count' field"
        );
    }
}

#[test]
fn summary_json_suppresses_color() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary").arg("--json").arg(&fixture);
    let output = cmd.output().unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).unwrap();
    // ANSI escape sequences start with ESC (0x1B)
    assert!(
        !stdout.contains('\x1b'),
        "JSON output should not contain ANSI escape sequences"
    );
}

#[test]
fn summary_json_with_filter() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary")
        .arg("--json")
        .arg("-f")
        .arg("tcp")
        .arg(&fixture);
    let output = cmd.output().unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).unwrap();
    for line in stdout.lines() {
        let value: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("invalid JSON line: {e}\nline: {line}"));
        assert_eq!(value["protocol"], "TCP");
    }
}

#[test]
fn summary_json_with_tshark_backend() {
    if !has_tshark() {
        eprintln!("skipping: tshark not available");
        return;
    }
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary")
        .arg("--json")
        .arg("--backend")
        .arg("tshark")
        .arg(&fixture);
    let output = cmd.output().unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.is_empty(), "expected at least one JSON line");

    for line in stdout.lines() {
        let value: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("invalid JSON line: {e}\nline: {line}"));
        assert!(value.get("index").is_some());
        assert!(value.get("protocol").is_some());
        // The adapter omits native frame metadata but explicitly marks
        // unavailable stream identity and issue status.
        assert!(value.get("frame").is_none());
        assert_eq!(value.get("stream_id"), Some(&Value::Null));
        assert_eq!(value.get("has_issues"), Some(&Value::Null));
    }
}

#[test]
fn summary_json_with_tshark_backend_preserves_first_packet_index() {
    if !has_tshark() {
        eprintln!("skipping: tshark not available");
        return;
    }
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary")
        .arg("--json")
        .arg("--backend")
        .arg("tshark")
        .arg(&fixture);
    let output = cmd.output().unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).unwrap();
    let first_line = stdout.lines().next().expect("expected first JSON line");
    let value: serde_json::Value = serde_json::from_str(first_line).unwrap();

    assert_eq!(value["index"], 1);
}

#[test]
fn stats_json_no_human_text() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("stats").arg("--json").arg(&fixture);
    cmd.assert()
        .success()
        .stdout(predicates::str::contains("Capture Statistics").not())
        .stdout(predicates::str::contains("Protocol Distribution").not());
}

#[test]
fn issues_json_no_human_text() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("issues").arg("--json").arg(&fixture);
    cmd.assert()
        .success()
        .stdout(contains("Decode Issues").not())
        .stdout(contains("issues in").not());
}

#[test]
fn audit_json_no_human_text() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("audit").arg("--json").arg(&fixture);
    cmd.assert()
        .success()
        .stdout(contains("Security Audit").not());
}

#[test]
fn summary_json_marks_packets_with_decode_issues() {
    let root = support::repo_root().join("fixtures/smoke");
    for (fixture, expected) in [("minimal.pcap", false), ("fuzz-2006-06-26-2594.pcap", true)] {
        let output = Command::cargo_bin("fireshark")
            .unwrap()
            .arg("summary")
            .arg(root.join(fixture))
            .arg("--json")
            .output()
            .unwrap();
        let first = output.stdout.split(|&byte| byte == b'\n').next().unwrap();
        let packet: serde_json::Value = serde_json::from_slice(first).unwrap();
        assert_eq!(packet["has_issues"], expected, "{fixture}");
    }
}
