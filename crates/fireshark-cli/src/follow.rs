//! Follow a single stream by ID, showing its header and all matching packets.

use crate::color::terminal_text;
use std::path::Path;

use fireshark_backend::reassembly::{Direction, FollowMode};
use fireshark_core::TrackingPipeline;
use fireshark_dissectors::decode_packet;
use fireshark_file::CaptureReader;

pub fn run(path: &Path, stream_id: u32) -> Result<(), Box<dyn std::error::Error>> {
    let reader = CaptureReader::open(path)?;
    let mut pipeline = TrackingPipeline::new(reader, decode_packet);

    // Retain only the summaries needed after the stream header is known.
    let mut frames = Vec::new();
    for entry in crate::decoded_frames(&mut pipeline) {
        let (index, decoded) = entry?;
        if decoded.stream_id() == Some(stream_id) {
            frames.push((index, decoded.summary()));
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
    println!(
        "Stream {}: {} {} \u{2194} {}",
        stream_id,
        key.protocol_name(),
        std::net::SocketAddr::new(key.addr_lo, key.port_lo),
        std::net::SocketAddr::new(key.addr_hi, key.port_hi),
    );

    let duration = match (meta.first_seen, meta.last_seen) {
        (Some(first), Some(last)) => {
            let dur = last.saturating_sub(first);
            format!("{:.3}s", dur.as_secs_f64())
        }
        _ => String::from("-"),
    };

    println!(
        "{} packets, {} bytes, duration {}",
        meta.packet_count, meta.byte_count, duration,
    );
    println!("{}", "\u{2500}".repeat(38));

    // Print packets belonging to this stream.
    for (index, summary) in frames {
        crate::summary::print_summary(index, &summary, Some(stream_id), false)?;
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
    let (tshark_path, _version) =
        fireshark_tshark::discover().map_err(|e| format!("tshark required for reassembly: {e}"))?;

    for (enabled, mode, label) in [
        (payload, FollowMode::Tcp, "payload"),
        (http, FollowMode::Http, "HTTP"),
    ] {
        if !enabled {
            continue;
        }
        let stream =
            fireshark_tshark::follow::follow_stream(&tshark_path, path, stream_id, mode.clone())?;
        println!(
            "Stream {}: {} <-> {}",
            stream.stream_id,
            terminal_text(&stream.client),
            terminal_text(&stream.server)
        );
        println!("{}", "\u{2500}".repeat(38));
        if stream.segments.is_empty() {
            println!("(no {label} data)");
        }
        for segment in &stream.segments {
            let arrow = match segment.direction {
                Direction::ClientToServer => ">>>",
                Direction::ServerToClient => "<<<",
            };
            match mode {
                FollowMode::Tcp => {
                    println!("{arrow} {} bytes", segment.data.len());
                    print_hex_dump(&segment.data);
                }
                FollowMode::Http => {
                    let text = String::from_utf8_lossy(&segment.data);
                    println!(
                        "{arrow} {}",
                        terminal_text(text.strip_suffix('\n').unwrap_or(&text))
                    );
                }
            }
        }
    }

    Ok(())
}

/// Print a hex dump of the given bytes, 16 bytes per line.
fn print_hex_dump(data: &[u8]) {
    for (offset, chunk) in data.chunks(16).enumerate() {
        let hex: Vec<_> = chunk
            .iter()
            .map(|&b| crate::hexdump::HEX_TABLE[b as usize])
            .collect();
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
        println!("  {:04x}  {:<48}  {}", offset * 16, hex.join(" "), ascii);
    }
}
