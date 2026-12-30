mod support;

use assert_cmd::Command;
use predicates::str::contains;
use serde_json::Value;

fn cli() -> Command {
    Command::cargo_bin("fireshark").unwrap()
}

#[test]
fn validate_before_opening_a_capture_and_match_with_an_integer() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("unopened.pcap");
    let case = dir.path().join("case.json");
    for command in ["summary", "search", "services", "case"] {
        let mut cmd = cli();
        cmd.arg(command);
        if command == "case" {
            cmd.arg("export").arg(&missing).arg(&case);
        } else {
            cmd.arg(&missing);
        }
        cmd.args(["-f", r#"tcp.port == "443""#])
            .assert()
            .failure()
            .stdout("")
            .stderr(contains("expected integer for 'tcp.port' at position 12"));
    }
    assert!(!case.exists());

    let result = cli()
        .arg("summary")
        .arg(support::repo_root().join("fixtures/smoke/minimal.pcap"))
        .args(["-f", "tcp.port == 443", "--json"])
        .assert()
        .success();
    let row: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(row["index"], 1);
    assert_eq!(row["protocol"], "TCP");
}

#[test]
fn old_queries_keep_their_answers_even_if_rejected_for_new_exports() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("legacy.json");
    let capture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let mut saved: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/contracts/filter-untyped-v1.json"
    ))
    .unwrap();
    assert_eq!(saved["field_version"], 1);
    assert_eq!(saved["frames"][0]["matches_filter"], true);
    for marked in [true, false] {
        if !marked {
            saved.as_object_mut().unwrap().remove("field_version");
            saved["query"]["filter"] = r#"not (tcp.port == "443" or ip.src & 1)"#.into();
        }
        let text = saved["query"]["filter"].as_str().unwrap();
        cli()
            .args(["case", "export"])
            .arg(&capture)
            .arg(dir.path().join("new.json"))
            .args(["--filter", text])
            .assert()
            .failure()
            .stderr(contains("expected integer"));
        for correct in [true, false] {
            saved["frames"][0]["matches_filter"] = correct.into();
            std::fs::write(&file, serde_json::to_vec(&saved).unwrap()).unwrap();
            let result = cli()
                .args(["case", "verify"])
                .arg(&capture)
                .arg(&file)
                .assert();
            if correct {
                result.success();
            } else {
                result.failure().stderr(contains("replay"));
            }
        }
    }
}
