mod support;

use assert_cmd::Command;
use predicates::prelude::PredicateBooleanExt;
use predicates::str::contains;

#[test]
fn detail_command_shows_layer_tree_and_hex() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("detail").arg(&fixture).arg("1");
    cmd.assert()
        .success()
        .stdout(contains("Ethernet"))
        .stdout(contains("IPv4"))
        .stdout(contains("TCP"))
        .stdout(contains("51514"))
        .stdout(contains("443"))
        .stdout(contains("[SYN]"))
        .stdout(contains("0000"))
        .stdout(contains("Hex Dump"));
}

#[test]
fn detail_command_fails_for_out_of_range_packet() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("detail").arg(&fixture).arg("999");
    cmd.assert().failure();
}

#[test]
fn detail_command_fails_for_zero_packet_number() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("detail").arg(&fixture).arg("0");
    cmd.assert().failure();
}

#[test]
fn detail_command_works_with_pcapng() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcapng");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("detail").arg(&fixture).arg("1");
    cmd.assert().success().stdout(contains("Ethernet"));
}

#[test]
fn detail_command_renders_unknown_ethertype() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");

    // Packet 12 has unknown EtherType 0x6d00 — only Ethernet layer decoded
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("detail").arg(&fixture).arg("12");
    cmd.assert()
        .success()
        .stdout(contains("Ethernet"))
        .stdout(contains("Unknown"))
        .stdout(contains("Hex Dump"))
        .stdout(contains("0000"));
}

#[test]
fn detail_command_renders_arp_layer() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");

    // Packet 4 is ARP — exercises a different layer path through detail
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("detail").arg(&fixture).arg("4");
    cmd.assert()
        .success()
        .stdout(contains("Ethernet"))
        .stdout(contains("ARP"));
}

#[test]
fn detail_command_renders_malformed_decode_issue() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");

    // Packet 45 has a malformed IPv4 header (version != 4) — triggers ⚠ Malformed
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("detail").arg(&fixture).arg("45");
    cmd.assert()
        .success()
        .stdout(contains("Ethernet"))
        .stdout(contains("Malformed"));
}

#[test]
fn detail_command_renders_truncated_decode_issue() {
    // Inline pcap: valid Ethernet + IPv4 claiming total_len=100 but only 20 bytes
    // present — triggers ⚠ Truncated for the missing TCP payload
    let mut pcap = Vec::new();
    pcap.extend_from_slice(&[
        0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, // magic, version
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // thiszone, sigfigs
        0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // snaplen, ethernet
    ]);
    let pkt: Vec<u8> = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // eth dst
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, // eth src
        0x08, 0x00, // IPv4
        0x45, 0x00, 0x00, 0x64, // ver+ihl, tos, total_len=100 (truncated!)
        0x00, 0x01, 0x40, 0x00, // id, flags+offset
        0x40, 0x06, 0x00, 0x00, // ttl, proto=TCP, checksum
        0xc0, 0x00, 0x02, 0x0a, // src
        0xc6, 0x33, 0x64, 0x14, // dst
    ]
    .to_vec();
    let pkt_len = pkt.len() as u32;
    pcap.extend_from_slice(&1u32.to_le_bytes()); // ts_sec
    pcap.extend_from_slice(&0u32.to_le_bytes()); // ts_usec
    pcap.extend_from_slice(&pkt_len.to_le_bytes());
    pcap.extend_from_slice(&pkt_len.to_le_bytes());
    pcap.extend_from_slice(&pkt);

    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), &pcap).unwrap();

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("detail").arg(tmp.path()).arg("1");
    cmd.assert()
        .success()
        .stdout(contains("Ethernet"))
        .stdout(contains("IPv4"))
        .stdout(contains("Truncated"));
}

#[test]
fn detail_command_renders_dns_layer() {
    let fixture = support::repo_root().join("fixtures/smoke/wireshark-dns.pcap");

    // Packet 1 should be a DNS query — verify DNS layer fields are rendered
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("detail").arg(&fixture).arg("1");
    cmd.assert()
        .success()
        .stdout(contains("DNS"))
        .stdout(contains("Transaction ID"))
        .stdout(contains("Query"));
}

#[test]
fn detail_command_rejects_tshark_backend() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");

    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("detail")
        .arg("--backend")
        .arg("tshark")
        .arg(&fixture)
        .arg("1");
    cmd.assert()
        .failure()
        .stderr(contains("requires the native backend"));
}

fn detail_json(fixture: &str, packet: &str) -> serde_json::Value {
    let path = support::repo_root().join("fixtures/smoke").join(fixture);
    let output = Command::cargo_bin("fireshark")
        .unwrap()
        .arg("detail")
        .arg(path)
        .args([packet, "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    serde_json::from_slice(&output).unwrap()
}

fn values<'a>(packet: &'a serde_json::Value, layer: &str, field: &str) -> &'a serde_json::Value {
    let named = |list: &'a serde_json::Value, name: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap_or_else(|| panic!("missing {name}"))
    };
    &named(&named(&packet["layers"], layer)["fields"], field)["values"]
}

#[test]
fn detail_json_carries_labeled_layers_spans_and_bytes() {
    let packet = detail_json("minimal.pcap", "1");
    assert_eq!(packet["index"], 1);
    assert_eq!(packet["stream_id"], 0);
    assert_eq!(packet["layers"][1]["name"], "IPv4");
    assert_eq!(packet["layers"][1]["offset"], 14);
    assert_eq!(packet["layers"][1]["length"], 20);
    assert_eq!(values(&packet, "TCP", "Flags"), &serde_json::json!(["SYN"]));
    let bytes = packet["bytes"].as_str().unwrap();
    assert_eq!(bytes.len(), packet["length"].as_u64().unwrap() as usize * 2);
    assert!(bytes.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

#[test]
fn detail_json_keeps_lists_and_process_evidence() {
    let packet = detail_json("apple-history.pcapng", "5");
    let tls = packet["layers"].as_array().unwrap().last().unwrap()["name"]
        .as_str()
        .unwrap();
    assert_eq!(
        values(&packet, tls, "Server name (SNI)"),
        &serde_json::json!(["example.com"])
    );
    assert_eq!(
        values(&packet, tls, "Cipher suites")
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(packet["frame"]["process"]["name"], "TraceHelper");
}

#[test]
fn failures_are_sentences_with_their_cause() {
    let root = support::repo_root();
    for (path, expected) in [
        ("missing.pcap", "error: failed to read capture file: "),
        ("README.md", "error: unsupported capture file format\n"),
    ] {
        Command::cargo_bin("fireshark")
            .unwrap()
            .arg("summary")
            .arg(root.join(path))
            .assert()
            .code(1)
            .stderr(predicates::str::starts_with(expected))
            .stderr(predicates::str::contains("Os {").not());
    }
    Command::cargo_bin("fireshark")
        .unwrap()
        .arg("summary")
        .arg(root.join("fixtures/smoke/minimal.pcap"))
        .args(["-f", "tcp and"])
        .assert()
        .code(1)
        .stderr("error: filter error: unexpected end of expression at position 7\n");
}

#[test]
fn icmpv6_messages_use_their_own_type_names() {
    for (packet, expected) in [
        ("8", "Type: 8 (Echo Request)"),
        ("11", "Type: 128 (Echo Request)"),
        ("13", "Type: 1 (Destination Unreachable)"),
        ("14", "MTU: 1280"),
        ("15", "Type: 3 (Time Exceeded)"),
        ("16", "Type: 135 (Neighbor Solicitation)"),
    ] {
        Command::cargo_bin("fireshark")
            .unwrap()
            .arg("detail")
            .arg(support::repo_root().join("fixtures/smoke/checksums.pcap"))
            .arg(packet)
            .assert()
            .success()
            .stdout(predicates::str::contains(expected));
    }
}

#[test]
fn detail_shows_the_contents_of_icmp_messages_and_dns_answers() {
    for (fixture, packet, expected) in [
        ("icmp-details.pcap", "1", "Gateway:     192.0.2.1\n"),
        (
            "icmp-details.pcap",
            "2",
            "Caused by:   192.0.2.10:51514 → 198.51.100.20:443, TCP\n",
        ),
        ("icmp-details.pcap", "3", "Error at:    Byte 20\n"),
        (
            "icmp-details.pcap",
            "6",
            "Caused by:   192.0.2.10 → 198.51.100.20, protocol 47\n",
        ),
        (
            "icmp-details.pcap",
            "14",
            "Lifetime:    1800 s\n    Hop limit:   64\n    DHCPv6:      For addresses\n    MAC address: 02:00:00:00:00:01\n",
        ),
        (
            "icmp-details.pcap",
            "17",
            "Target:      2001:db8::2\n    Flags:       Router, Solicited, Override\n",
        ),
        (
            "icmp-details.pcap",
            "19",
            "Next hop:    fe80::fffe\n    Redirected:  2001:db8::2\n",
        ),
        ("icmp-details.pcap", "23", "Urgent Pointer: 5\n"),
        (
            "dns-records.pcap",
            "1",
            "Answer: CNAME www.example.com (TTL 300)\n",
        ),
        (
            "dns-records.pcap",
            "7",
            "Answer: SRV 10 5 5060 sip.example.com (TTL 300)\n",
        ),
        ("dns-records.pcap", "8", "Answer: Type 5 (6 bytes)\n"),
        // Control characters from the network do not reach the terminal.
        ("dns-records.pcap", "6", "B\\u{1b}\" (TTL 300)\n"),
    ] {
        Command::cargo_bin("fireshark")
            .unwrap()
            .arg("detail")
            .arg(support::repo_root().join("fixtures/smoke").join(fixture))
            .arg(packet)
            .assert()
            .success()
            .stdout(contains(expected));
    }
    let packet = detail_json("icmp-details.pcap", "10");
    assert_eq!(
        values(&packet, "ICMP", "Caused by"),
        &serde_json::json!(["[2001:db8::1]:51514 → [2001:db8::2]:443, TCP"])
    );
    let packet = detail_json("dns-records.pcap", "4");
    assert_eq!(
        values(&packet, "DNS", "Answers"),
        &serde_json::json!(["MX 10 mail.example.com (TTL 300)", "MX 0 . (TTL 300)"])
    );
    // Without the URG flag, the pointer has no meaning.
    let packet = detail_json("icmp-details.pcap", "24");
    assert!(!packet.to_string().contains("Urgent pointer"));
}

#[test]
fn detail_shows_the_linux_cooked_header() {
    let show = |json: bool| {
        let mut cmd = Command::cargo_bin("fireshark").unwrap();
        cmd.arg("detail")
            .arg(support::repo_root().join("fixtures/smoke/linux-cooked.pcapng"))
            .arg("8");
        if json {
            cmd.arg("--json");
        }
        cmd.assert().success()
    };
    show(false)
        .stdout(contains("Direction:   Sent by this host (4)"))
        .stdout(contains("Interface:   2"));
    show(true).stdout(contains("Sent by this host (4)"));
}
