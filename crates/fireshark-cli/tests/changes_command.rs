mod support;

use assert_cmd::Command;
use serde_json::Value;

fn changes(args: &[&str]) -> std::process::Output {
    Command::cargo_bin("fireshark")
        .unwrap()
        .env("NO_COLOR", "1")
        .current_dir(support::repo_root().join("fixtures/smoke"))
        .arg("changes")
        .args(args)
        .output()
        .unwrap()
}

fn text(args: &[&str]) -> String {
    let output = changes(args);
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn json(args: &[&str]) -> Value {
    serde_json::from_str(&text(&[args, &["--json"]].concat())).unwrap()
}

const DAYS: [&str; 2] = ["changes-before.pcapng", "changes-after.pcapng"];

#[test]
fn shows_each_change_with_its_packets() {
    let text = text(&DAYS);
    for lines in [
        "Before: 2027-01-15T08:00:00.000Z · 600.009 s · 121 packets · 12 connections\n",
        "10 changes\nUpdated between the recordings: Chatter\n",
        "Chatter contacts a new server: metrics.co.uk
  names: in50004.metrics.co.uk, in50005.metrics.co.uk
  after  frame 39 · stream 4 · TLS 1.3 203.0.113.5:443 · in50004.metrics.co.uk · 10 packets · 986 bytes\n",
        "log.chatter.example no longer works for Chatter: connection refused
  before frame 19 · stream 2 · TLS 1.3 198.51.100.11:443 · log.chatter.example · 10 packets · 984 bytes
  after  frame 69 · stream 7 · TCP 198.51.100.11:443 · 2 packets · 108 bytes · connection refused\n",
        "GET / → 503 · 1.0 ms · HTTP 503\n",
        "macOS contacts a new server: vendor.example\n  names: updates.vendor.example · processes: nsurlsessiond\n",
        "Good to know\n  The first recording has only a part of 1 packet,",
        "  Only in the first recording: Notes Sync (1 connection), Old Tool (1 connection)\n",
    ] {
        assert!(text.contains(lines), "{lines}\n{text}");
    }
}

#[test]
fn mixed_attempts_show_the_refusal_first() {
    let files = [DAYS[0], "changes-mixed.pcapng"];
    let output = text(&files);
    assert!(output.contains("Of 4 attempts by Chatter to reach log.chatter.example, 1 failed (connection refused) and 3 remain unresolved"), "{output}");
    assert!(!output.contains("no longer works"));
    let first = output
        .lines()
        .find(|line| line.starts_with("  after "))
        .unwrap();
    assert!(
        first.starts_with("  after  frame 4 · stream 3 ·") && first.ends_with("connection refused"),
        "{first}"
    );
    let result = json(&files);
    let after = &result["changes"][0]["after"];
    assert_eq!(after["failed"], 1);
    assert_eq!(after["unresolved"], 3);
    assert_eq!(after["evidence"][0]["first_frame"], 4);
}

#[test]
fn says_so_if_nothing_changed() {
    let text = text(&[DAYS[0], DAYS[0]]);
    assert!(text.contains("\nNo changes found\n"), "{text}");
}

#[test]
fn selects_apps() {
    let summaries = |args: &[&str]| -> Vec<String> {
        let list = json(&[&DAYS[..], args].concat());
        let changes = list["changes"].as_array().unwrap().iter();
        changes
            .map(|c| c["summary"].as_str().unwrap().into())
            .collect()
    };
    let photos = ["Photo Sync sends 90 times as much per hour: 32 MB, before 360 kB"];
    assert_eq!(summaries(&["--app", "photo sync"]), photos);
    let ignore = ["--ignore-new-servers", "Chatter", "--ignore-new-servers"];
    let rest = summaries(&[&ignore[..], &["macos"]].concat());
    assert_eq!(rest.len(), 6);
    assert!(!rest.iter().any(|s| s.contains("new server")), "{rest:?}");
}

#[test]
fn names_the_file_that_cannot_be_read() {
    let output = changes(&[DAYS[0], "missing.pcapng"]);
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("missing.pcapng"), "{error}");
}

#[test]
fn searches_the_complete_comparison_before_paging() {
    let all = json(&DAYS);
    for (words, expected) in [
        ("  CHATTER  metrics  ", vec![1]),
        ("in50005", vec![1]),
        ("longer works", vec![3, 5, 7, 9]),
        ("nsurlsessiond", vec![8]),
        ("unencrypted ping", vec![4]),
        ("missing", vec![]),
    ] {
        let args = [&DAYS[..], &["--text", words, "--limit", "1"]].concat();
        let first = json(&args);
        assert_eq!(first["total_changes"], expected.len(), "{words}");
        for (offset, index) in expected.iter().enumerate() {
            let page = json(&[&args[..], &["--offset", &offset.to_string()]].concat());
            assert_eq!(page["changes"], serde_json::json!([all["changes"][*index]]));
        }
    }
    let mixed = [DAYS[0], "changes-mixed.pcapng", "--text"];
    assert_eq!(
        json(&[&mixed[..], &["Failed unresolved"]].concat())["total_changes"],
        1
    );
    assert_eq!(
        json(&[&mixed[..], &["no longer works"]].concat())["total_changes"],
        0
    );
}

#[test]
fn viewer_pages_keep_the_original_positions_and_the_full_match_count() {
    let output = Command::cargo_bin("fireshark")
        .unwrap()
        .current_dir(support::repo_root().join("fixtures/smoke"))
        .args(["changes", "--interactive", "--json", "--limit", "2"])
        .args(DAYS)
        .write_stdin(concat!(
            "{\"text\":\"longer WORKS\",\"offset\":0}\n",
            "{\"text\":\"longer WORKS\",\"offset\":2}\n",
            "{\"text\":\"longer WORKS\",\"offset\":4}\n",
            "{\"text\":\" \",\"offset\":8}\n",
        ))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let pages: Vec<Value> = serde_json::Deserializer::from_slice(&output)
        .into_iter()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(pages.len(), 5);
    let all = json(&DAYS);
    assert_eq!(pages[0]["total_changes"], 10);
    assert_eq!(pages[0]["changes"].as_array().unwrap().len(), 2);
    for (page, positions) in pages[1..]
        .iter()
        .zip([vec![3, 5], vec![7, 9], vec![], vec![8, 9]])
    {
        assert_eq!(page["positions"], serde_json::json!(positions));
        let expected: Vec<_> = positions.iter().map(|&i| &all["changes"][i]).collect();
        assert_eq!(page["changes"], serde_json::json!(expected));
    }
    for page in &pages[1..4] {
        assert_eq!(page["total_matches"], 4);
    }
    assert_eq!(pages[4]["total_matches"], 10);
}

#[test]
fn a_page_says_how_to_go_on() {
    let page = text(&[&DAYS[..], &["--limit", "3"]].concat());
    assert!(page.contains("7 more changes not shown. Continue with --offset 3."));
    let rest = json(&[&DAYS[..], &["--offset", "3"]].concat());
    assert_eq!(rest["total_changes"], 10);
    assert_eq!(rest["changes"].as_array().unwrap().len(), 7);
}
