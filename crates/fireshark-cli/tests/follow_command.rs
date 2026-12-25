mod support;

use assert_cmd::Command;
use predicates::str::contains;

#[test]
fn payload_follows_the_native_stream_after_udp() {
    if !fireshark_tshark::is_available() {
        return;
    }
    let path = support::repo_root().join("fixtures/smoke/mixed-streams.pcapng");
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("follow").arg(&path).args(["1", "--payload"]);
    cmd.assert()
        .success()
        .stdout(contains(
            "Stream 1: 172.16.16.128:2826 <-> 212.58.226.142:80",
        ))
        .stdout(contains("(no payload data)"));
}

#[test]
fn http_follow_preserves_endpoints_when_there_are_no_http_messages() {
    if !fireshark_tshark::is_available() {
        return;
    }
    let path = support::repo_root().join("fixtures/smoke/mixed-streams.pcapng");
    Command::cargo_bin("fireshark")
        .unwrap()
        .arg("follow")
        .arg(path)
        .args(["1", "--http"])
        .assert()
        .success()
        .stdout(contains(
            "Stream 1: 172.16.16.128:2826 <-> 212.58.226.142:80",
        ))
        .stdout(contains("(no HTTP data)"));
}

#[test]
fn payload_rejects_udp_and_missing_native_ids() {
    let path = support::repo_root().join("fixtures/smoke/mixed-streams.pcapng");
    for (id, message) in [("0", "not TCP"), ("99", "not found")] {
        Command::cargo_bin("fireshark")
            .unwrap()
            .arg("follow")
            .arg(&path)
            .args([id, "--payload"])
            .assert()
            .failure()
            .stderr(contains(message))
            .stdout("");
    }
}

#[test]
fn reused_tcp_tuple_has_two_independently_followable_native_ids() {
    let path = support::repo_root().join("fixtures/smoke/reused-tcp.pcap");
    let rows = Command::cargo_bin("fireshark")
        .unwrap()
        .args(["summary", "--json"])
        .arg(&path)
        .assert()
        .success();
    let ids = serde_json::Deserializer::from_slice(&rows.get_output().stdout)
        .into_iter::<serde_json::Value>()
        .map(|row| row.unwrap()["stream_id"].as_u64().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(ids, [0, 0, 1]);
    if !fireshark_tshark::is_available() {
        return;
    }
    for id in ["0", "1"] {
        Command::cargo_bin("fireshark")
            .unwrap()
            .arg("follow")
            .arg(&path)
            .args([id, "--payload"])
            .assert()
            .success()
            .stdout(contains(format!("Stream {id}:")))
            .stdout(contains("(no payload data)"));
    }
}

#[test]
fn refuses_a_selection_with_disagreeing_tshark_membership() {
    let Ok((binary, _)) = fireshark_tshark::discover() else {
        return;
    };
    let path = support::repo_root().join("fixtures/smoke/reused-tcp.pcap");
    let error = fireshark_tshark::follow::follow_selection(
        &binary,
        std::fs::File::open(path).unwrap(),
        3,
        42,
        fireshark_tshark::FollowMode::Tcp,
    )
    .unwrap_err();
    assert!(error.to_string().contains("ambiguous TCP stream 42"));
}

#[test]
fn payload_tracks_tcp_after_an_ipv6_extension() {
    if !fireshark_tshark::is_available() {
        return;
    }
    let path = support::repo_root().join("fixtures/smoke/ipv6-hop-tcp.pcap");
    Command::cargo_bin("fireshark")
        .unwrap()
        .arg("follow")
        .arg(path)
        .args(["0", "--payload"])
        .assert()
        .success()
        .stdout(contains("(no payload data)"));
}

#[test]
fn follows_both_payload_and_http_from_the_same_frames() {
    if !fireshark_tshark::is_available() {
        return;
    }
    let file = support::write_single_packet_pcap(include_bytes!(
        "../../../fixtures/bytes/ethernet_ipv4_tcp_http_get.bin"
    ));
    Command::cargo_bin("fireshark")
        .unwrap()
        .arg("follow")
        .arg(file.path())
        .args(["0", "--payload", "--http"])
        .assert()
        .success()
        .stdout(contains("0000  47 45 54"))
        .stdout(contains("GET / HTTP/1.1"));
}

#[test]
fn every_http_line_shows_its_direction() {
    if !fireshark_tshark::is_available() {
        return;
    }
    let line = "=".repeat(67);
    let expected = format!(
        "\
>>> POST /first HTTP/1.1
>>> Host: example.com
>>> Content-Type: text/plain
>>> Content-Length: 13
>>>
>>> one
>>> .7
>>>
>>> 3
>>> two
<<< HTTP/1.1 200 OK
<<< Content-Type: text/plain
<<< Content-Length: 162
<<<
<<< first
<<<
<<< .starts with a tab
<<< 42
<<< .17
<<< caf.. ...
<<< {line}
<<< Node 1: text
<<<
<<< lone\\rreturn
<<< no line break at the end
>>> POST /second HTTP/1.1
>>> Host: example.com
>>> Content-Type: text/plain
>>> Content-Length: 11
>>>
>>> three
>>> four
<<< HTTP/1.1 200 OK
<<< Content-Type: text/plain
<<< Content-Length: 75
<<<
<<<
<<< five
<<< {line}
<<<
"
    );
    let output = Command::cargo_bin("fireshark")
        .unwrap()
        .arg("follow")
        .arg(support::repo_root().join("fixtures/smoke/http-chunks.pcap"))
        .args(["0", "--http"])
        .assert()
        .success();
    let text = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    let shown: String = text
        .lines()
        .skip(2)
        .map(|line| format!("{}\n", line.trim_end()))
        .collect();
    assert_eq!(shown, expected);
}

#[test]
fn payload_and_http_agree_on_the_client() {
    if !fireshark_tshark::is_available() {
        return;
    }
    let (web, other) = ("198.51.100.20:80", "198.51.100.20:7777");
    let streams = [
        ("192.0.2.10:51514", web, vec!["<<< 71", ">>> 96"]),
        ("192.0.2.10:51515", web, vec!["<<< 71", ">>> 96"]),
        ("192.0.2.10:51516", web, vec![">>> 96"]),
        ("192.0.2.10:51517", web, vec!["<<< 71", ">>> 96"]),
        ("192.0.2.10:51518", web, vec!["<<< 71"]),
        ("192.0.2.10:51519", web, vec!["<<< 71", ">>> 96"]),
        ("192.0.2.10:51520", other, vec!["<<< 10", ">>> 14"]),
        // Neither a handshake nor HTTP: the sender of the first packet
        (other, "192.0.2.10:51521", vec![">>> 10", "<<< 14"]),
        ("192.0.2.10:51522", web, vec!["<<< 96", ">>> 71"]),
        ("192.0.2.10:51523", other, vec!["<<< 10", ">>> 14"]),
    ];
    for (id, (client, server, sizes)) in streams.into_iter().enumerate() {
        let follow = |mode: &str| {
            let output = Command::cargo_bin("fireshark")
                .unwrap()
                .arg("follow")
                .arg(support::repo_root().join("fixtures/smoke/http-server-first.pcap"))
                .args([&id.to_string(), mode])
                .assert()
                .success()
                .stdout(contains(format!("Stream {id}: {client} <-> {server}\n")));
            String::from_utf8(output.get_output().stdout.clone()).unwrap()
        };
        let payload = follow("--payload");
        let shown: Vec<_> = payload
            .lines()
            .filter_map(|line| line.strip_suffix(" bytes"))
            .collect();
        assert_eq!(shown, sizes, "stream {id}");

        // Responses have 71 bytes and requests 96. The other segments are not HTTP.
        let expected: Vec<_> = sizes
            .iter()
            .filter_map(|size| match size.split_at(4) {
                (label, "71") => Some(format!("{label}HTTP/1.1 200 OK")),
                (label, "96") => Some(format!("{label}POST /next HTTP/1.1")),
                _ => None,
            })
            .collect();
        let http = follow("--http");
        let shown: Vec<_> = http
            .lines()
            .filter(|line| line.contains("HTTP/1.1"))
            .collect();
        assert_eq!(shown, expected, "stream {id}");
    }
}

#[test]
fn follow_command_shows_stream_packets() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("follow").arg(&fixture).arg("0");
    cmd.assert()
        .success()
        .stdout(contains("Stream 0"))
        .stdout(contains("TCP"));
}

#[test]
fn follow_command_fails_for_invalid_stream() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("follow").arg(&fixture).arg("999");
    cmd.assert().failure().stderr(contains("valid IDs: 0.."));
}

#[test]
fn follow_command_rejects_tshark_backend() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("follow")
        .arg("--backend")
        .arg("tshark")
        .arg(&fixture)
        .arg("0");
    cmd.assert()
        .failure()
        .stderr(contains("requires the native backend"));
}

#[test]
fn follow_separates_ipv6_addresses_from_ports() {
    Command::cargo_bin("fireshark")
        .unwrap()
        .arg("follow")
        .arg(support::repo_root().join("fixtures/smoke/declared-lengths.pcap"))
        .arg("4")
        .assert()
        .success()
        .stdout(contains(
            "TCP [2001:db8::10]:50004 \u{2194} [2001:db8::20]:443",
        ));
}
