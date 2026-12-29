//! Text from packets must reach the terminal as text, never as commands to it.
//! JSON output keeps the original value.

mod support;

use assert_cmd::Command;

const TCP_HEADERS_END: usize = 54;

fn fireshark() -> Command {
    let mut command = Command::cargo_bin("fireshark").unwrap();
    command.env("NO_COLOR", "1");
    command
}

/// Whether a terminal could act on this character instead of showing it.
fn acts(c: char) -> bool {
    (c.is_control() && c != '\n') || ('\u{202a}'..='\u{202e}').contains(&c)
}

fn run(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains(acts), "{text:?}");
    text
}

/// An HTTP packet: the fixture's headers with another payload.
fn http(payload: &[u8]) -> tempfile::NamedTempFile {
    let fixture = include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp_http_get.bin");
    let mut packet = fixture[..TCP_HEADERS_END].to_vec();
    packet.extend_from_slice(payload);
    let ip_len = u16::try_from(packet.len() - 14).unwrap();
    packet[16..18].copy_from_slice(&ip_len.to_be_bytes());
    support::write_single_packet_pcap(&packet)
}

/// A fixture in which one byte of `name` became an escape character.
fn with_escape(fixture: &[u8], name: &[u8]) -> tempfile::NamedTempFile {
    let mut packet = fixture.to_vec();
    let start = packet.windows(name.len()).position(|s| s == name).unwrap();
    packet[start] = 0x1b;
    support::write_single_packet_pcap(&packet)
}

#[test]
fn detail_escapes_http_text_and_json_keeps_it() {
    let request = http(
        b"GET /\x1b[2J HTTP/1.1\x08\r\nHost: x\x1b[31mRED\x07.example\r\nContent-Type: a\x7fb\r\n\r\n",
    );
    let text = run(fireshark().arg("detail").arg(request.path()).arg("1"));
    assert!(text.contains(r"GET /\u{1b}[2J HTTP/1.1\u{8}"), "{text}");
    assert!(text.contains(r"Host: x\u{1b}[31mRED\u{7}.example"));
    assert!(text.contains(r"Content-Type: a\u{7f}b"));

    let json = fireshark()
        .arg("detail")
        .arg(request.path())
        .args(["1", "--json"])
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let host = json["layers"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|layer| layer["fields"].as_array().unwrap())
        .find(|field| field["name"] == "Host")
        .unwrap();
    assert_eq!(host["values"][0], "x\x1b[31mRED\x07.example");

    let response = http(b"HTTP/1.1 200 \x1b]0;title\x07\r\n\r\n");
    let text = run(fireshark().arg("detail").arg(response.path()).arg("1"));
    assert!(text.contains(r"200 \u{1b}]0;title\u{7}"), "{text}");
}

#[test]
fn detail_escapes_dns_and_tls_names() {
    let dns = with_escape(
        include_bytes!("../../../fixtures/bytes/ethernet_ipv4_udp_dns.bin"),
        b"example",
    );
    let text = run(fireshark().arg("detail").arg(dns.path()).arg("1"));
    assert!(text.contains(r"Query: \u{1b}xample"), "{text}");

    let tls = with_escape(
        include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp_tls_client_hello.bin"),
        b"example.com",
    );
    let text = run(fireshark().arg("detail").arg(tls.path()).arg("1"));
    assert!(text.contains(r"SNI: \u{1b}xample.com"), "{text}");
}

#[test]
fn services_escape_names_and_requests() {
    let request = http(b"GET /\x1b[2J HTTP/1.1\r\nHost: x\x1b[31m.example\r\n\r\n");
    let text = run(fireshark().arg("services").arg(request.path()));
    assert!(text.contains("\nx\\u{1b}[31m.example"), "{text}");
    assert!(text.contains(r"GET /\u{1b}[2J"), "{text}");

    let dns = with_escape(
        include_bytes!("../../../fixtures/bytes/ethernet_ipv4_udp_dns.bin"),
        b"example",
    );
    let text = run(fireshark().arg("services").arg(dns.path()));
    assert!(text.contains(r"A \u{1b}xample"), "{text}");
}

/// Commands that print what tshark reports, fed by a stand-in for tshark.
#[cfg(unix)]
mod tshark {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    /// Put a `tshark` that runs `script` first on the PATH.
    fn stand_in(dir: &Path, script: &str) -> String {
        let path = dir.join("tshark");
        let version = "[ \"$1\" = --version ] && { echo 'TShark 4.6.4'; exit; }";
        std::fs::write(&path, format!("#!/bin/sh\n{version}\n{script}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        format!("{}:{}", dir.display(), std::env::var("PATH").unwrap())
    }

    fn capture() -> PathBuf {
        support::repo_root().join("fixtures/smoke/minimal.pcap")
    }

    #[test]
    fn packet_lists_and_rankings_are_escaped() {
        let dir = tempfile::tempdir().unwrap();
        let row = r"1\t1.0\t54\t54\tX\033[31m\tinfo\t192.0.2.1\033[2J\t192.0.2.2\t\t\t1\t2\t\t";
        let path = stand_in(dir.path(), &format!("printf 'header\\n{row}\\n'"));
        for command in ["summary", "stats"] {
            let text = run(fireshark()
                .env("PATH", &path)
                .arg(command)
                .arg(capture())
                .args(["--backend", "tshark"]));
            assert!(text.contains(r"X\u{1b}[31m"), "{text}");
            assert!(text.contains(r"192.0.2.1\u{1b}[2J"), "{text}");
        }
    }

    #[test]
    fn certificates_are_escaped_and_json_keeps_them() {
        let dir = tempfile::tempdir().unwrap();
        let script = r"printf '1\tcn\033[31m\ta.example,b\302\233.example\torg\007\n'";
        let path = stand_in(dir.path(), script);
        let text = run(fireshark()
            .env("PATH", &path)
            .arg("certificates")
            .arg(capture()));
        assert!(text.contains(r"CN:  cn\u{1b}[31m"), "{text}");
        assert!(text.contains(r"SAN: a.example, b\u{9b}.example"), "{text}");
        assert!(text.contains(r"Org: org\u{7}"), "{text}");

        let json = fireshark()
            .env("PATH", &path)
            .arg("certificates")
            .arg(capture())
            .arg("--json")
            .output()
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        assert_eq!(json["common_name"], "cn\x1b[31m");
        assert_eq!(json["san_dns_names"][1], "b\u{9b}.example");
    }

    #[test]
    fn followed_http_text_is_escaped() {
        let dir = tempfile::tempdir().unwrap();
        let line = "=====";
        let script = format!(
            "cat >/dev/null; printf '1\\t0\\n{line}\\nFollow: http,ascii\\nFilter: x\\n\
             Node 0: 192.0.2.10:51514\\nNode 1: 198.51.100.20:443\\n10\\nGET /\\033[2J\\n\\n\\t15\\none\\nbody\\rover\\tx\\n{line}\\n'"
        );
        let path = stand_in(dir.path(), &script);
        let output = fireshark()
            .env("PATH", &path)
            .arg("follow")
            .arg(capture())
            .args(["0", "--http"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(">>> GET /\\u{1b}[2J\n"), "{text}");
        // Tabs only indent a body, so they stay readable.
        assert!(text.contains("<<< one\n<<< body\\rover\tx\n"), "{text}");
    }

    #[test]
    fn error_text_is_escaped_line_by_line() {
        let dir = tempfile::tempdir().unwrap();
        let script = r"printf 'first\033[31m\nsecond\n' >&2; exit 2";
        let path = stand_in(dir.path(), script);
        let output = fireshark()
            .env("PATH", &path)
            .arg("certificates")
            .arg(capture())
            .output()
            .unwrap();
        assert!(!output.status.success());
        let text = String::from_utf8(output.stderr).unwrap();
        assert!(text.contains("first\\u{1b}[31m\nsecond"), "{text}");
    }
}

#[cfg(unix)]
#[test]
fn compared_file_names_are_escaped() {
    let dir = tempfile::tempdir().unwrap();
    let capture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let copy = dir.path().join("a\x1b[31m.pcap");
    std::fs::copy(&capture, &copy).unwrap();
    let text = run(fireshark().arg("diff").arg(&copy).arg(&capture));
    assert!(text.contains(r"File A: a\u{1b}[31m.pcap"), "{text}");
}
