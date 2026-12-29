mod support;

use assert_cmd::Command;
use serde_json::Value;

fn services(capture: &str, args: &[&str]) -> std::process::Output {
    Command::cargo_bin("fireshark")
        .unwrap()
        .env("NO_COLOR", "1")
        .current_dir(support::repo_root().join("fixtures/smoke"))
        .args(["services", capture])
        .args(args)
        .output()
        .unwrap()
}

fn text(capture: &str, args: &[&str]) -> String {
    let output = services(capture, args);
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn json(capture: &str, args: &[&str]) -> Value {
    let args = [args, &["--json"]].concat();
    serde_json::from_str(&text(capture, &args)).unwrap()
}

fn names(list: &Value) -> Vec<&str> {
    let groups = list["groups"].as_array().unwrap().iter();
    groups.map(|g| g["name"].as_str().unwrap()).collect()
}

#[test]
fn shows_where_names_come_from_and_what_failed() {
    let text = text("services.pcap", &[]);
    for line in [
        "12 groups in a capture of 79 packets",
        "quic.example (inferred from DNS)",
        "198.51.100.40 (possible names from DNS: one.example, two.example)",
        "A missing.example · 10.0 ms · 2 packets · frame 53 · DNS: NXDOMAIN",
        "A lost.example · 2 packets · frame 55 · no reply recorded",
        "stream 6 · connection refused",
        "stream 9 · unreachable",
        "stream 2 · reset later",
        "stream 12 · HTTP 404, 503",
        "GET /missing → 404 · 2.0 ms",
        "GET /unanswered → no response recorded",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
}

#[test]
fn says_how_to_see_what_a_page_leaves_out() {
    let text = text("services.pcap", &["--limit", "2", "--entry-limit", "2"]);
    assert!(text.contains("  … 4 more. Use --name with --entry-offset or --entry-limit."));
    assert!(text.contains("10 more groups not shown. Continue with --offset 2."));
    let rest = json("services.pcap", &["--offset", "2"]);
    assert_eq!(rest["groups"].as_array().unwrap().len(), 10);
}

#[test]
fn options_select_and_order_groups() {
    let failed = json("services.pcap", &["--failures", "--sort", "name"]);
    assert_eq!(
        names(&failed),
        [
            "198.51.100.60",
            "198.51.100.70",
            "198.51.100.80",
            "198.51.100.90",
            "DNS lookups without a connection",
            "www.example",
        ]
    );
    let named = json("services.pcap", &["--name", "Api.Example", "-f", "tls"]);
    assert_eq!(names(&named), ["api.example"]);
    assert_eq!(named["groups"][0]["connections"], 3);
    assert_eq!(named["groups"][0]["lookups"], 0);

    let unknown = services("services.pcap", &["-f", "tcp.nonsense == 1"]);
    assert!(!unknown.status.success());
}

#[test]
fn groups_by_app_only_if_the_capture_names_processes() {
    let by_app = json("apple-history.pcapng", &["--by", "app"]);
    assert_eq!(
        names(&by_app),
        ["Resolver", "Trace", "Unknown app", "NewProcess"]
    );
    let without = text("minimal.pcap", &["--by", "app"]);
    assert!(without.starts_with("This capture does not name any processes.\n"));
}

#[test]
fn packets_that_cannot_be_decoded_are_counted_and_reported() {
    let output = services("wifi-ppp.pcapng", &["--json"]);
    let list: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(list["packets"], 13);
    assert_eq!(list["skipped_frames"], 1);
    let warning = String::from_utf8(output.stderr).unwrap();
    assert!(warning.starts_with("warning: packet 8: "), "{warning}");
}
