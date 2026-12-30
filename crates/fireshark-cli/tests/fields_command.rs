use assert_cmd::Command;
use predicates::str::contains;
use serde_json::{Value, json};

#[test]
fn fields_without_a_capture_describe_native_filter_semantics() {
    let output = Command::cargo_bin("fireshark")
        .unwrap()
        .args(["fields", "--json"])
        .assert()
        .success();
    let catalog: Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    assert_eq!(catalog["schema_version"], 1);
    assert_eq!(
        catalog["field_version"],
        fireshark_filter::catalog::FIELD_VERSION
    );
    let protocols = catalog["protocols"].as_array().unwrap();
    assert!(protocols.iter().any(|p| p["keyword"] == "ip"));
    assert!(protocols.iter().any(|p| p["keyword"] == "quic"));
    let fields = catalog["fields"].as_array().unwrap();
    assert_eq!(fields.len(), fireshark_filter::catalog::FIELDS.len());
    let field = |name| fields.iter().find(|f| f["name"] == name).unwrap();
    assert!(
        field("ip.src")["help"]
            .as_str()
            .unwrap()
            .contains("2001:db8::/32")
    );
    assert_eq!(field("dns.answer")["value_type"], "boolean");
    assert_eq!(field("dns.answer")["multiplicity"], "single");
    assert_eq!(
        field("dns.answer")["operators"],
        json!(["bare", "==", "!=", "in", "contains", "matches"])
    );
    assert_eq!(field("dns.acount")["value_type"], "integer");
    for name in ["tcp.port", "udp.port"] {
        assert_eq!(field(name)["multiplicity"], "port_pair");
        assert!(
            field(name)["operators"]
                .as_array()
                .unwrap()
                .contains(&json!("&"))
        );
    }
    assert_eq!(field("tcp.urgent_pointer")["presence"], "tcp_urg");
    assert_eq!(field("tcp.urgent_pointer.raw")["presence"], "layer");

    let single = Command::cargo_bin("fireshark")
        .unwrap()
        .args(["fields", "dns.answer", "--json"])
        .assert()
        .success();
    let one: Value = serde_json::from_slice(&single.get_output().stdout).unwrap();
    assert_eq!(one["fields"], json!([field("dns.answer")]));
}

#[test]
fn field_help_and_errors_are_actionable() {
    Command::cargo_bin("fireshark")
        .unwrap()
        .args(["fields", "tcp.urgent_pointer"])
        .assert()
        .success()
        .stdout(contains("only when URG is set"))
        .stdout(contains("Operators"));
    Command::cargo_bin("fireshark")
        .unwrap()
        .args(["fields", "dns.answr"])
        .assert()
        .failure()
        .stderr(contains("unknown field 'dns.answr'"))
        .stderr(contains("fireshark fields"));
}
