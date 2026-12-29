mod support;

use std::path::Path;

use assert_cmd::Command;
use serde_json::{Value, json};

/// Send all requests at once. Returns the overview, one reply for each request
/// and the raw reply lines.
fn browse(path: &Path, requests: &[Value]) -> (Value, Vec<Value>) {
    let input: String = requests.iter().map(|r| format!("{r}\n")).collect();
    let mut command = Command::cargo_bin("fireshark").unwrap();
    let output = command.arg("browse").arg(path).write_stdin(input).assert();
    let output = output.success().get_output().stdout.clone();
    let mut lines = output
        .split(|&b| b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice::<Value>(line).unwrap())
        .skip_while(|line| line.get("progress").is_some());
    let overview = lines.next().unwrap()["overview"].clone();
    (overview, lines.collect())
}

fn json_lines(command: &str, path: &Path, packet: Option<&str>) -> Vec<Value> {
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg(command).arg("--json").arg(path).args(packet);
    let output = cmd.output().unwrap().stdout;
    let lines = output.split(|&b| b == b'\n').filter(|l| !l.is_empty());
    lines.map(|l| serde_json::from_slice(l).unwrap()).collect()
}

#[test]
fn rows_and_details_equal_the_summary_and_detail_commands() {
    let path = support::repo_root().join("fixtures/smoke/apple-history.pcapng");
    let (overview, replies) = browse(
        &path,
        &[
            json!({"find": {}}),
            json!({"rows": {"offset": 0, "limit": 100}}),
            json!({"rows": {"offset": 7, "limit": 100}}),
            json!({"detail": 5}),
        ],
    );
    let summary = json_lines("summary", &path, None);
    assert_eq!(overview["packets"], 9);
    assert_eq!(
        replies[0]["found"],
        json!({"total": 9, "position": null, "conversation": null})
    );
    assert_eq!(replies[1]["rows"], json!(summary));
    assert_eq!(replies[2]["rows"], json!(summary[7..]));
    assert_eq!(
        replies[3]["detail"],
        json_lines("detail", &path, Some("5"))[0]
    );
}

#[test]
fn a_bad_request_gets_an_error_and_the_session_goes_on() {
    let path = support::repo_root().join("fixtures/smoke/apple-history.pcapng");
    let query = json!({
        "protocol": "TCP", "text": "tracehelper", "selected": 6,
        "sort": [{"column": "number", "descending": true}],
    });
    let (_, replies) = browse(
        &path,
        &[
            json!({"detail": 99}),
            json!({"find": {"sort": [{"column": "color"}]}}),
            json!("nonsense"),
            json!({"find": query}),
            json!({"rows": {"offset": 0, "limit": 1}}),
        ],
    );
    assert_eq!(replies[0]["error"], "packet 99 is not in this capture");
    assert!(replies[1]["error"].is_string() && replies[2]["error"].is_string());
    assert_eq!(replies[3]["found"]["total"], 2);
    assert_eq!(replies[3]["found"]["position"], 0);
    let rows = replies[4]["rows"].as_array().unwrap();
    assert_eq!((rows.len(), &rows[0]["index"]), (1, &json!(6)));
}

#[test]
fn an_unreadable_file_fails_before_any_reply() {
    let path = support::repo_root().join("fixtures/smoke/PROVENANCE.md");
    let mut command = Command::cargo_bin("fireshark").unwrap();
    let assert = command.arg("browse").arg(path).assert().failure();
    let output = assert.get_output();
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: unsupported capture file format\n"
    );
}
