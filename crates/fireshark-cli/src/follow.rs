//! Follow a single stream by ID, showing its header and all matching packets.

use std::net::SocketAddr;
use std::path::Path;

use fireshark_backend::reassembly::{Direction, FollowMode, SelectedStream};
use fireshark_core::TrackingPipeline;
use fireshark_dissectors::CaptureDecoder;
use fireshark_file::CaptureReader;

use crate::color;

pub fn run(path: &Path, stream_id: u32) -> Result<(), Box<dyn std::error::Error>> {
    let reader = CaptureReader::open(path)?;
    let mut pipeline = TrackingPipeline::new(reader, CaptureDecoder::default());

    // Collect all decoded frames, skipping errors with a warning.
    let mut frames = Vec::new();
    let mut packet_index: usize = 0;
    for result in pipeline.by_ref() {
        packet_index += 1;
        match result {
            Ok(decoded) => {
                if decoded.stream_id() == Some(stream_id) {
                    frames.push((packet_index, decoded));
                }
            }
            Err(fireshark_core::PipelineError::Frame(error)) => return Err(error.into()),
            Err(e) => {
                errln!("warning: packet {packet_index}: {e}");
            }
        }
    }

    let tracker = pipeline.into_tracker();

    let meta = match tracker.get(stream_id) {
        Some(meta) => meta,
        None => {
            let count = tracker.stream_count();
            let hint = if count == 0 {
                "capture has no streams".to_string()
            } else {
                format!("valid IDs: 0..{}", count - 1)
            };
            return Err(format!("stream {stream_id} not found ({hint})").into());
        }
    };

    // Print stream header.
    let key = &meta.key;
    outln!(
        "Stream {}: {} {} \u{2194} {}",
        stream_id,
        key.protocol_name(),
        SocketAddr::new(key.addr_lo, key.port_lo),
        SocketAddr::new(key.addr_hi, key.port_hi),
    );

    let duration = match (meta.first_seen, meta.last_seen) {
        (Some(first), Some(last)) => {
            let dur = last.saturating_sub(first);
            format!("{:.3}s", dur.as_secs_f64())
        }
        _ => String::from("-"),
    };

    outln!(
        "{} packets, {} bytes, duration {}",
        meta.packet_count,
        meta.byte_count,
        duration,
    );
    outln!("{}", "\u{2500}".repeat(38));

    // Print packets belonging to this stream.
    for (index, decoded) in &frames {
        let summary = decoded.summary();
        let line = crate::summary::format_line(
            *index,
            summary.timestamp,
            &summary.protocol,
            &summary.source,
            &summary.destination,
            summary.length,
        );
        outln!("{}", color::colorize(&summary.protocol, &line));
    }

    Ok(())
}

/// Reassemble and display stream payload via the tshark backend.
///
/// When `payload` is true, shows a hex dump of the reassembled TCP stream.
/// When `http` is true, shows the HTTP request/response exchange.
pub fn run_reassembly(
    path: &Path,
    stream_id: u32,
    payload: bool,
    http: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut stream = SelectedStream::open(path, stream_id)?;

    if payload {
        let stream_payload = stream.follow(FollowMode::Tcp)?;

        outln!(
            "Stream {}: {} <-> {}",
            stream_payload.stream_id,
            color::terminal_text(&stream_payload.client),
            color::terminal_text(&stream_payload.server)
        );
        outln!("{}", "\u{2500}".repeat(38));

        if stream_payload.segments.is_empty() {
            outln!("(no payload data)");
        }
        for segment in &stream_payload.segments {
            let dir_label = match segment.direction {
                Direction::ClientToServer => ">>>",
                Direction::ServerToClient => "<<<",
            };
            outln!("{dir_label} {} bytes", segment.data.len());
            print_hex_dump(&segment.data)?;
        }
    }

    if http {
        let stream_payload = stream.follow(FollowMode::Http)?;

        outln!(
            "Stream {}: {} <-> {}",
            stream_payload.stream_id,
            color::terminal_text(&stream_payload.client),
            color::terminal_text(&stream_payload.server)
        );
        outln!("{}", "\u{2500}".repeat(38));

        if stream_payload.segments.is_empty() {
            outln!("(no HTTP data)");
        }
        for segment in &stream_payload.segments {
            let dir_label = match segment.direction {
                Direction::ClientToServer => ">>>",
                Direction::ServerToClient => "<<<",
            };
            let text = String::from_utf8_lossy(&segment.data);
            for line in text.lines() {
                outln!("{dir_label} {}", color::terminal_lines(line));
            }
        }
    }

    Ok(())
}

/// Print a hex dump of the given bytes, 16 bytes per line.
fn print_hex_dump(data: &[u8]) -> std::io::Result<()> {
    for (offset, chunk) in data.chunks(16).enumerate() {
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        outln!("  {:04x}  {:<48}  {}", offset * 16, hex.join(" "), ascii);
    }
    Ok(())
}
