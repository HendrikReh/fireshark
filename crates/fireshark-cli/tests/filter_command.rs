mod support;

use assert_cmd::Command;
use predicates::prelude::PredicateBooleanExt;
use predicates::str::contains;

#[test]
fn summary_filter_tcp_excludes_non_tcp() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary").arg(&fixture).arg("-f").arg("tcp");
    cmd.assert()
        .success()
        .stdout(predicates::str::contains("TCP"))
        .stdout(predicates::str::contains("UDP").not())
        .stdout(predicates::str::contains("ARP").not());
}

#[test]
fn summary_filter_invalid_expression_exits_nonzero() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary").arg(&fixture).arg("-f").arg("invalid $$");
    cmd.assert().failure();
}

#[test]
fn summary_no_filter_still_works() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary").arg(&fixture);
    cmd.assert().success().stdout(contains("TCP"));
}

#[test]
fn summary_filter_port_works() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary").arg(&fixture).arg("-f").arg("port 443");
    cmd.assert().success().stdout(contains("TCP"));
}

#[test]
fn summary_filter_dns_shows_only_dns() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary").arg(&fixture).arg("-f").arg("dns");
    cmd.assert().success().stdout(contains("DNS"));
}

#[test]
fn summary_filter_dns_qname_contains_string() {
    let fixture = support::repo_root().join("fixtures/smoke/wireshark-dns.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary")
        .arg(&fixture)
        .arg("-f")
        .arg(r#"dns.qname contains "google""#);
    cmd.assert().success().stdout(contains("DNS"));
}

#[test]
fn summary_filter_dns_qname_contains_no_match() {
    let fixture = support::repo_root().join("fixtures/smoke/wireshark-dns.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("summary")
        .arg(&fixture)
        .arg("-f")
        .arg(r#"dns.qname contains "nonexistent-domain-xyz""#);
    // Should succeed but produce no DNS lines
    cmd.assert().success().stdout(contains("DNS").not());
}

#[test]
fn wifi_filters_select_frames_by_type_and_address() {
    let numbers = |filter: &str| -> Vec<u64> {
        let out = Command::cargo_bin("fireshark")
            .unwrap()
            .args(["summary", "--json", "-f", filter])
            .arg(support::repo_root().join("fixtures/smoke/wifi-ppp.pcapng"))
            .assert()
            .success();
        serde_json::Deserializer::from_slice(&out.get_output().stdout)
            .into_iter::<serde_json::Value>()
            .map(|row| row.unwrap()["frame"]["frame_number"].as_u64().unwrap())
            .collect()
    };
    assert_eq!(numbers("wlan"), [1, 2, 3, 4, 5, 6, 7, 9, 10]);
    assert_eq!(numbers("wlan.fc.type == 0 and wlan.fc.subtype == 8"), [1]);
    assert_eq!(numbers("wlan.fc.protected"), [4]);
    assert_eq!(numbers("wlan.fc.retry == true"), [3]);
    // MAC addresses work with or without quotes and in either case.
    assert_eq!(numbers("wlan.da == FF:ff:ff:ff:ff:ff"), [1]);
    assert_eq!(numbers("wlan.da == \"ff:ff:ff:ff:ff:ff\""), [1]);
    assert_eq!(numbers("wlan.ta == 02:00:00:00:00:04"), [10]);
    assert_eq!(numbers("wlan.ra contains \"00:02\""), [3, 5]);
    assert_eq!(
        numbers("wlan.bssid != 02:00:00:00:00:01"),
        Vec::<u64>::new()
    );
    assert_eq!(numbers("ipv6"), [3, 12]);
}

#[test]
fn server_name_filter_finds_a_hello_split_across_packets() {
    let fixture = support::repo_root().join("fixtures/smoke/split-tls.pcapng");
    let run = |args: &[&str]| {
        let mut cmd = Command::cargo_bin("fireshark").unwrap();
        cmd.arg(args[0]).arg(&fixture).args(&args[1..]);
        cmd.assert().success()
    };
    run(&["summary", "--json", "-f", "tls.sni == \"in-order.example\""])
        .stdout(contains("\"index\":3").and(contains("\"index\":2,").not()));
    run(&["detail", "2"]).stdout(contains("Starts here and continues in another packet"));
    run(&["detail", "3"])
        .stdout(contains("SNI: in-order.example").and(contains("Joined from several packets")));
    run(&["detail", "3", "--json"]).stdout(contains("Split handshake"));
    // Only the frame that the recording cut short is a problem.
    run(&["issues"]).stdout(contains("Packet 16").and(contains("Packet 2 ").not()));
}

#[test]
fn server_name_filter_finds_quic_connections() {
    let fixture = support::repo_root().join("fixtures/smoke/quic.pcapng");
    let numbers = |filter: &str| -> Vec<u64> {
        let mut cmd = Command::cargo_bin("fireshark").unwrap();
        cmd.arg("summary").arg(&fixture);
        let output = cmd.args(["--json", "-f", filter]).output().unwrap();
        assert!(output.status.success());
        let lines = output.stdout.split(|&b| b == b'\n');
        lines
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice::<serde_json::Value>(line).unwrap())
            .map(|row| {
                assert_eq!(row["protocol"], "QUIC");
                row["index"].as_u64().unwrap()
            })
            .collect()
    };
    assert_eq!(numbers("tls.sni == \"split.example\""), [12]);
    assert_eq!(numbers("quic and tls and not tls.sni"), [37]);
    // QUIC has no TLS records.
    assert_eq!(numbers("tls.record_version"), Vec::<u64>::new());

    let detail = |number: &str| {
        let mut cmd = Command::cargo_bin("fireshark").unwrap();
        cmd.arg("detail")
            .arg(&fixture)
            .arg(number)
            .assert()
            .success()
    };
    detail("11")
        .stdout(contains("Starts here and continues in another packet").and(contains("SNI").not()));
    detail("12")
        .stdout(contains("SNI: split.example").and(contains("Joined from several packets")));
    detail("36").stdout(contains(
        "Encrypted Client Hello: Present, so the server name can be",
    ));
}

#[test]
fn misspelled_filter_fields_are_rejected() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    for command in ["summary", "search"] {
        let mut cmd = Command::cargo_bin("fireshark").unwrap();
        cmd.arg(command).arg(&fixture).args(["-f", "tcp.prot == 5"]);
        cmd.assert()
            .failure()
            .stderr(contains("unknown field 'tcp.prot'"));
    }
}

#[test]
fn linux_cooked_fields_match_like_in_wireshark() {
    let fixture = support::repo_root().join("fixtures/smoke/linux-cooked.pcapng");
    for (filter, expected) in [
        ("sll", 10),
        ("sll.pkttype == 4", 3),
        ("sll.hatype == 772", 1),
        ("sll.ifindex == 2", 3),
        ("sll.src.eth == 02:00:00:00:00:03", 2),
        ("sll.etype == 0x0806", 2),
        ("sll.etype", 9),
        ("not sll", 1),
    ] {
        let output = Command::cargo_bin("fireshark")
            .unwrap()
            .arg("summary")
            .arg(&fixture)
            .args(["-f", filter])
            .assert()
            .success();
        let lines = String::from_utf8_lossy(&output.get_output().stdout)
            .lines()
            .count();
        assert_eq!(lines, expected, "{filter}");
    }
}

#[test]
fn summary_filter_takes_every_ipv6_spelling() {
    let packet = include_bytes!("../../../fixtures/bytes/ethernet_ipv6_icmp.bin");
    let mut packet = packet.to_vec();
    // Send it from the loopback address.
    packet[22..38].copy_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
    let capture = support::write_single_packet_pcap(&packet);
    for (filter, shown) in [
        ("ip.src == ::1", true),
        ("src ::1", true),
        ("ip.src == ::", false),
        ("ip.src == ::ffff:192.0.2.1", false),
    ] {
        let output = Command::cargo_bin("fireshark")
            .unwrap()
            .arg("summary")
            .arg(capture.path())
            .args(["-f", filter])
            .output()
            .unwrap();
        assert!(output.status.success(), "{filter}: {output:?}");
        assert_eq!(!output.stdout.is_empty(), shown, "{filter}");
    }
}

#[test]
fn summary_filter_with_too_many_terms_is_an_error() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    Command::cargo_bin("fireshark")
        .unwrap()
        .arg("summary")
        .arg(&fixture)
        .arg("-f")
        .arg(vec!["ip"; 100_000].join(" and "))
        .assert()
        .code(1)
        .stderr(contains("filter has more than 65536 terms"));
}
