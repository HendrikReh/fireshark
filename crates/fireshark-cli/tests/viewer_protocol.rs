mod support;

use assert_cmd::Command;
use serde_json::{Value, json};

fn helper(capability: &str, viewer: bool) -> Command {
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg(capability);
    if viewer {
        cmd.arg("--viewer");
    }
    let fixtures = support::repo_root().join("fixtures/smoke");
    if capability == "browse" {
        cmd.arg(fixtures.join("apple-history.pcapng"));
    } else {
        cmd.args(["--interactive", "--json", "--limit", "2"])
            .arg(fixtures.join("changes-before.pcapng"))
            .arg(fixtures.join("changes-after.pcapng"));
    }
    cmd
}

fn replies(capability: &str, viewer: bool, requests: &[Value]) -> Vec<Value> {
    let mut input = String::new();
    if viewer {
        let offer = json!({
            "protocol_versions": [2, 1], "capability": capability, "result_versions": [1, 3]
        });
        input.push_str(&format!("{offer}\n"));
    }
    for request in requests {
        input.push_str(&format!("{request}\n"));
    }
    let output = helper(capability, viewer)
        .write_stdin(input)
        .assert()
        .success();
    let mut lines = output
        .get_output()
        .stdout
        .split(|b| *b == b'\n')
        .filter(|s| !s.is_empty())
        .map(|s| serde_json::from_slice::<Value>(s).unwrap());
    if !viewer {
        return lines.collect();
    }
    assert_eq!(
        lines.next().unwrap(),
        json!({
            "protocol_version": 1, "capability": capability, "result_version": 1
        })
    );
    lines
        .map(|mut line| {
            assert_eq!(line["result_version"], 1);
            line["result"].take()
        })
        .collect()
}

#[test]
fn browse_matches_legacy_except_for_stable_detail_keys() {
    let requests = [
        json!({"find": {}}),
        json!({"rows":{"offset":0,"limit":2}}),
        json!({"services": {}}),
        json!({"groups":{"offset":0,"limit":2}}),
        json!({"entries":{"group":0,"offset":0,"limit":2}}),
        json!({"detail":5}),
        json!({"detail":0}),
    ];
    let mut current = replies("browse", true, &requests);
    let mut keys = Vec::new();
    for reply in &mut current {
        if let Some(detail) = reply.get_mut("detail") {
            for layer in detail["layers"].as_array_mut().unwrap() {
                for field in layer["fields"].as_array_mut().unwrap() {
                    if let Some(id) = field.as_object_mut().unwrap().remove("id") {
                        keys.push(id);
                    }
                }
            }
        }
    }
    assert_eq!(
        keys,
        [
            "viewer.eth.dst",
            "viewer.eth.src",
            "ip.src",
            "ip.dst",
            "tcp.srcport",
            "tcp.dstport",
            "tcp.flags",
            "viewer.primary",
            "viewer.secondary"
        ]
    );
    assert_eq!(current, replies("browse", false, &requests));
    assert!(current.last().unwrap()["error"].is_string());
}

#[test]
fn comparison_and_pages_match_legacy() {
    let requests = [
        json!({"text":"","offset":2}),
        json!({"text":"metrics","offset":0}),
    ];
    let results = replies("changes", true, &requests);
    assert_eq!(results.len(), 3);
    assert_eq!(results, replies("changes", false, &requests));
}

#[test]
fn negotiation_rejects_mismatches_before_reading_any_capture() {
    for (protocol, capability, result) in [(2, "browse", 1), (1, "changes", 1), (1, "browse", 2)] {
        let offer = json!({"protocol_versions":[protocol],"capability":capability,"result_versions":[result]});
        Command::cargo_bin("fireshark")
            .unwrap()
            .args(["browse", "--viewer", "missing.pcap"])
            .write_stdin(format!("{offer}\n"))
            .assert()
            .failure()
            .stdout("")
            .stderr(predicates::str::contains("incompatible viewer"));
    }
    for input in [String::new(), " ".repeat(4096) + "\n", "bad\n".into()] {
        helper("changes", true)
            .write_stdin(input)
            .assert()
            .failure()
            .stdout("");
    }
}
