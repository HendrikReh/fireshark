//! Stream reassembly via tshark's `-z follow` statistics.

use std::path::Path;

use crate::command::{DEFAULT_TIMEOUT, run_with_timeout, tshark};
use crate::reassembly::{Direction, FollowMode, StreamPayload, StreamSegment};

use crate::TsharkError;

/// Read a capture containing only the selected native frames. Require every
/// frame to belong to the same TCP stream, including when a tuple is reused.
pub fn follow_selection(
    tshark_path: &Path,
    input: std::fs::File,
    frame_count: usize,
    native_id: u32,
    mode: FollowMode,
) -> Result<StreamPayload, TsharkError> {
    let follow = match mode {
        FollowMode::Tcp => "follow,tcp,raw,0",
        FollowMode::Http => "follow,http,ascii,0",
    };
    // Collect membership and payload in one dissection, using the same profile.
    let mut cmd = tshark(tshark_path);
    cmd.stdin(input).args([
        "-r",
        "-",
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-e",
        "tcp.stream",
        "-z",
        follow,
    ]);
    let output = run_with_timeout(cmd, DEFAULT_TIMEOUT)?;
    let stdout =
        std::str::from_utf8(&output.stdout).map_err(|e| TsharkError::ParseOutput(e.to_string()))?;
    let start = stdout
        .find("===")
        .ok_or_else(|| TsharkError::ParseOutput("missing follow output".into()))?;
    let (rows, report) = stdout.split_at(start);
    let mut count = 0;
    for row in rows.lines().filter(|line| !line.is_empty()) {
        count += 1;
        if !matches!(row.split_once('\t'), Some((number, "0")) if number.parse::<usize>() == Ok(count))
        {
            return Err(TsharkError::ParseOutput(format!(
                "ambiguous TCP stream {native_id}: tshark disagrees on frame membership"
            )));
        }
    }
    if count == 0 || count != frame_count {
        return Err(TsharkError::ParseOutput(format!(
            "incomplete TCP stream {native_id}: expected {frame_count} frames, got {count}"
        )));
    }
    match mode {
        FollowMode::Tcp => parse_follow_raw(report, native_id),
        FollowMode::Http => parse_follow_ascii(report, native_id),
    }
}

/// Execute follow using TShark's own TCP index. Fireshark stream IDs belong
/// to a different namespace. Use [`follow_selection`] for native selections.
///
/// For [`FollowMode::Tcp`], runs `tshark -z follow,tcp,raw,<stream_id> -q`
/// and decodes hex-encoded payload lines.
///
/// For [`FollowMode::Http`], runs `tshark -z follow,http,ascii,<stream_id> -q`
/// and collects ASCII payload lines.
///
/// Paths are passed via `Command::arg` (no shell), so injection is not possible.
pub fn follow_stream(
    tshark_path: &Path,
    capture_path: &Path,
    stream_id: u32,
    mode: FollowMode,
) -> Result<StreamPayload, TsharkError> {
    let follow_arg = match mode {
        FollowMode::Tcp => format!("follow,tcp,raw,{stream_id}"),
        FollowMode::Http => format!("follow,http,ascii,{stream_id}"),
    };

    let mut cmd = tshark(tshark_path);
    cmd.arg("-r")
        .arg(capture_path)
        .arg("-z")
        .arg(&follow_arg)
        .arg("-q");

    let output = run_with_timeout(cmd, DEFAULT_TIMEOUT)?;

    let stdout = String::from_utf8(output.stdout)
        .map_err(|e| TsharkError::ParseOutput(format!("tshark output is not valid UTF-8: {e}")))?;

    match mode {
        FollowMode::Tcp => parse_follow_raw(&stdout, stream_id),
        FollowMode::Http => parse_follow_ascii(&stdout, stream_id),
    }
}

/// Parse output from `tshark -z follow,tcp,raw,N -q`.
///
/// The output is structured as:
/// ```text
/// ===================================================================
/// Follow: tcp,raw
/// Filter: tcp.stream eq 0
/// Node 0: 192.168.1.2:51514
/// Node 1: 198.51.100.20:443
/// ===================================================================
/// 48656c6c6f
/// \t576f726c64
/// ===================================================================
/// ```
///
/// Lines between the header and the last `===` marker contain the stream data.
/// Tab-prefixed lines are server-to-client (Node 1); others are client-to-server (Node 0).
/// Each line is a hex-encoded byte string.
pub fn parse_follow_raw(output: &str, stream_id: u32) -> Result<StreamPayload, TsharkError> {
    let (client, server, data) = split_follow_output(output)?;

    let mut segments = Vec::new();
    for line in data.lines() {
        if line.is_empty() {
            continue;
        }
        let (direction, hex_str) = if let Some(stripped) = line.strip_prefix('\t') {
            (Direction::ServerToClient, stripped)
        } else {
            (Direction::ClientToServer, line)
        };

        let data = decode_hex(hex_str)
            .map_err(|e| TsharkError::ParseOutput(format!("invalid hex in follow output: {e}")))?;

        segments.push(StreamSegment { direction, data });
    }

    Ok(StreamPayload {
        stream_id,
        client,
        server,
        segments,
    })
}

/// Parse output from `tshark -z follow,http,ascii,N -q`.
///
/// Each header block and each body is one segment. TShark prints them as chunks:
/// a line with the length in bytes, the data, and a line break that is not part
/// of the data. Only the length line starts with a tab if the chunk is from
/// Node 1. The data can hold line breaks and lines that look like a length.
/// TShark has already replaced each byte outside printable ASCII, except line
/// breaks and carriage returns, with a dot.
pub fn parse_follow_ascii(output: &str, stream_id: u32) -> Result<StreamPayload, TsharkError> {
    let (client, server, mut data) = split_follow_output(output)?;

    let mut segments = Vec::new();
    while !data.is_empty() {
        let (segment, rest) = read_chunk(data).ok_or_else(|| {
            TsharkError::ParseOutput("chunk does not match its length in follow output".into())
        })?;
        segments.push(segment);
        data = rest;
    }

    Ok(StreamPayload {
        stream_id,
        client,
        server,
        segments,
    })
}

/// Read the first chunk of ASCII follow data and return it with the rest.
fn read_chunk(data: &str) -> Option<(StreamSegment, &str)> {
    let (length, rest) = data.split_once('\n')?;
    let (direction, length) = match length.strip_prefix('\t') {
        Some(length) => (Direction::ServerToClient, length),
        None => (Direction::ClientToServer, length),
    };
    let (chunk, rest) = rest.split_at_checked(length.parse().ok()?)?;
    let segment = StreamSegment {
        direction,
        data: chunk.as_bytes().to_vec(),
    };
    Some((segment, rest.strip_prefix('\n')?))
}

/// Split tshark follow output into the two nodes and the data between the
/// header and the last line. Returns `(client, server, data)`.
///
/// The output opens and closes with the same `===` line. The header ends at
/// "Node 1:", in some versions with another such line. Everything after that is
/// data, which can itself look like a `===` line or a header.
fn split_follow_output(output: &str) -> Result<(String, String, &str), TsharkError> {
    let output = output.trim_end_matches(['\n', '\r']);
    let start = if output.starts_with("===") {
        Some(0)
    } else {
        output.find("\n===").map(|i| i + 1)
    };
    let (separator, mut rest) = start
        .and_then(|start| output[start..].split_once('\n'))
        .map(|(separator, rest)| (separator.trim_end(), rest))
        .and_then(|(separator, rest)| Some((separator, rest.strip_suffix(separator)?)))
        .filter(|(_, rest)| rest.is_empty() || rest.ends_with('\n'))
        .ok_or_else(|| {
            TsharkError::ParseOutput("follow output missing expected === delimiters".into())
        })?;

    let mut client = String::new();
    let mut server = String::new();
    while let Some((line, tail)) = rest.split_once('\n') {
        if let Some(addr) = line.strip_prefix("Node 0: ") {
            client = addr.trim().to_string();
        } else if let Some(addr) = line.strip_prefix("Node 1: ") {
            server = addr.trim().to_string();
            rest = tail;
            break;
        } else if !line.starts_with("Follow:") && !line.starts_with("Filter:") {
            break;
        }
        rest = tail;
    }
    if let Some((line, tail)) = rest.split_once('\n')
        && line.trim_end() == separator
    {
        rest = tail;
    }

    Ok((client, server, rest))
}

/// Decode a hex string into bytes.
fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let hex = hex.trim();
    if let Some(i) = hex.bytes().position(|b| !b.is_ascii_hexdigit()) {
        return Err(format!("invalid hex at offset {i}"));
    }
    if !hex.len().is_multiple_of(2) {
        return Err(format!("odd-length hex string: {}", hex.len()));
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|e| format!("invalid hex at offset {i}: {e}"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_raw_output() -> String {
        [
            "===================================================================",
            "Follow: tcp,raw",
            "Filter: tcp.stream eq 0",
            "Node 0: 192.168.1.2:51514",
            "Node 1: 198.51.100.20:443",
            "===================================================================",
            "48656c6c6f",
            "\t576f726c64",
            "===================================================================",
        ]
        .join("\n")
    }

    /// Unmodified output of TShark 5.0.1 for http-chunks.pcap.
    const HTTP_CHUNKS: &str = include_str!("../../../fixtures/smoke/http-chunks-tshark-5.0.1.txt");

    #[test]
    fn parse_raw_follow_output() {
        let payload = parse_follow_raw(&sample_raw_output(), 0).unwrap();
        assert_eq!(payload.stream_id, 0);
        assert_eq!(payload.client, "192.168.1.2:51514");
        assert_eq!(payload.server, "198.51.100.20:443");
        assert_eq!(payload.segments.len(), 2);

        assert_eq!(payload.segments[0].direction, Direction::ClientToServer);
        assert_eq!(payload.segments[0].data, b"Hello");

        assert_eq!(payload.segments[1].direction, Direction::ServerToClient);
        assert_eq!(payload.segments[1].data, b"World");
    }

    #[test]
    fn chunks_are_read_by_their_length() {
        use Direction::{ClientToServer, ServerToClient};
        let payload = parse_follow_ascii(HTTP_CHUNKS, 7).unwrap();
        assert_eq!(payload.stream_id, 7);
        assert_eq!(payload.client, "192.0.2.10:51514");
        assert_eq!(payload.server, "198.51.100.20:80");

        let head = |start: &str, length: usize| {
            format!("{start}\r\nContent-Type: text/plain\r\nContent-Length: {length}\r\n\r\n")
        };
        let line = "=".repeat(67);
        // TShark prints a dot for each tab and each byte outside printable ASCII.
        let expected = [
            (
                ClientToServer,
                head("POST /first HTTP/1.1\r\nHost: example.com", 13),
            ),
            (ClientToServer, "one\n.7\n\n3\ntwo".into()),
            (ServerToClient, head("HTTP/1.1 200 OK", 162)),
            (
                ServerToClient,
                format!(
                    "first\n\n.starts with a tab\n42\n.17\ncaf.. ...\n{line}\nNode 1: text\n\
                     \r\nlone\rreturn\nno line break at the end"
                ),
            ),
            (
                ClientToServer,
                head("POST /second HTTP/1.1\r\nHost: example.com", 11),
            ),
            (ClientToServer, "three\nfour\n".into()),
            (ServerToClient, head("HTTP/1.1 200 OK", 75)),
            (ServerToClient, format!("\nfive\n{line}\n\n")),
        ];
        let actual: Vec<_> = payload
            .segments
            .into_iter()
            .map(|s| (s.direction, String::from_utf8(s.data).unwrap()))
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn chunks_that_do_not_fit_their_length_are_an_error() {
        let line = "=".repeat(67);
        let parse = |data: &str| {
            let header = "Follow: http,ascii\nFilter: tcp.stream eq 0\nNode 0: a\nNode 1: b";
            parse_follow_ascii(&format!("\n{line}\n{header}\n{data}{line}\n"), 0)
        };
        assert_eq!(parse("").unwrap().segments.len(), 0);
        assert_eq!(parse("3\none\n\t3\ntwo\n").unwrap().segments.len(), 2);
        // Too long, too short, no length, cut inside a character, larger than any file.
        for data in [
            "9\none\n",
            "2\none\n",
            "one\n",
            "\n",
            "1\n\u{e9}\n",
            "99999999999999999999\none\n",
        ] {
            assert!(parse(data).is_err(), "{data:?}");
        }
    }

    #[test]
    fn parse_empty_stream() {
        let output = [
            "===================================================================",
            "Follow: tcp,raw",
            "Filter: tcp.stream eq 5",
            "Node 0: 10.0.0.1:1234",
            "Node 1: 10.0.0.2:80",
            "===================================================================",
            "===================================================================",
        ]
        .join("\n");

        let payload = parse_follow_raw(&output, 5).unwrap();
        assert_eq!(payload.stream_id, 5);
        assert!(payload.segments.is_empty());
    }

    #[test]
    fn decode_hex_basic() {
        assert_eq!(decode_hex("48656c6c6f").unwrap(), b"Hello");
        assert_eq!(decode_hex("").unwrap(), Vec::<u8>::new());
        assert!(decode_hex("zz").is_err());
        assert!(decode_hex("abc").is_err()); // odd length
    }

    #[test]
    fn missing_delimiters_errors() {
        let output = "no delimiters here";
        assert!(parse_follow_raw(output, 0).is_err());
    }

    #[test]
    fn decode_hex_rejects_other_characters() {
        for text in ["a\u{e9}0", "+f", "0x"] {
            assert!(decode_hex(text).unwrap_err().contains("invalid hex"));
        }
    }

    /// TShark 5.0.1 prints no separator between the nodes and the data.
    #[test]
    fn a_separator_before_the_data_is_optional() {
        let (header, data) = HTTP_CHUNKS.split_once("89\n").unwrap();
        let line = "=".repeat(67);
        let output = format!("{header}{line}\n89\n{data}");
        let payload = parse_follow_ascii(&output, 0).unwrap();
        assert_eq!(payload.server, "198.51.100.20:80");
        assert_eq!(payload.segments.len(), 8);
    }

    #[test]
    fn raw_output_may_have_carriage_returns() {
        let output = sample_raw_output().replace('\n', "\r\n");
        let payload = parse_follow_raw(&output, 0).unwrap();
        assert_eq!(payload.server, "198.51.100.20:443");
        assert_eq!(payload.segments[1].data, b"World");
    }

    #[test]
    fn output_without_its_last_line_is_an_error() {
        let output = sample_raw_output();
        let cut = &output[..output.rfind('\n').unwrap()];
        assert!(parse_follow_raw(cut, 0).is_err());
    }
}
