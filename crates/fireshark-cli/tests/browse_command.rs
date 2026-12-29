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
fn services_equal_the_services_command_and_open_their_packets() {
    let path = support::repo_root().join("fixtures/smoke/services.pcap");
    let options = json!({"by": "service", "sort": "bytes", "reversed": false, "failures": false});
    let page = json!({"offset": 0, "limit": 100});
    let (_, replies) = browse(
        &path,
        &[
            json!({"find": {}}),
            json!({"services": {"options": options, "locate": [1]}}),
            json!({"groups": page}),
            json!({"entries": {"group": 0, "offset": 0, "limit": 100}}),
            json!({"find": {"scope": {"packets": [5], "by": "service"}}}),
            json!({"find": {"scope": {"packets": [5], "by": null}}}),
            json!({"services": {"options": {"sort": "color"}}}),
            json!({"entries": {"group": 2, "offset": 1, "limit": 1}}),
        ],
    );
    let mut command = Command::cargo_bin("fireshark").unwrap();
    command.args(["services", "--json", "--sort", "bytes"]);
    let output = command.arg(&path).output().unwrap().stdout;
    let expected: Value = serde_json::from_slice(&output).unwrap();
    let summary = &replies[1]["services"];
    assert_eq!(summary["groups"], expected["total_groups"]);
    assert!(summary["places"][0]["group"].is_number());
    let groups = replies[2]["groups"].as_array().unwrap();
    for (group, expected) in groups.iter().zip(expected["groups"].as_array().unwrap()) {
        for key in ["name", "kind", "packets", "wire_bytes", "failed"] {
            assert_eq!(group[key], expected[key]);
        }
    }
    let api = &expected["groups"][0];
    assert_eq!(api["name"], "api.example");
    let entries = replies[3]["entries"].as_array().unwrap();
    assert_eq!(json!(entries.len()), api["total_entries"]);
    assert_eq!(entries[2]["stream_id"], api["entries"][2]["stream_id"]);
    assert_eq!(replies[4]["found"]["total"], api["packets"]);
    assert_eq!(replies[5]["found"]["total"], 2);
    assert!(replies[6]["error"].is_string());
    // The bad request before it changed nothing.
    let lookups = replies[7]["entries"].as_array().unwrap();
    assert_eq!(lookups.len(), 1);
    let frame = &expected["groups"][2]["entries"][1]["first_frame"];
    assert!(frame.is_number());
    assert_eq!(&lookups[0]["first_frame"], frame);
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
