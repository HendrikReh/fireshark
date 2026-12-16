//! Decode issue listing with colored severity.

use std::path::Path;

use colored::Colorize;
use fireshark_core::Pipeline;
use fireshark_dissectors::decode_packet;
use fireshark_file::CaptureReader;

use crate::json::IssueJson;

pub fn run(path: &Path, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let reader = CaptureReader::open(path)?;

    let mut decoded_packet_count = 0usize;
    let mut count = 0usize;
    if !json {
        println!("Decode Issues");
        println!("{}", "\u{2500}".repeat(38));
    }
    for result in crate::decoded_frames(Pipeline::new(reader, decode_packet)) {
        let (packet_index, decoded) = result?;
        decoded_packet_count += 1;
        for issue in decoded.packet().issues() {
            count += 1;
            let kind = issue.kind().to_string();
            let offset = issue.offset();
            if json {
                crate::json::write_line(&IssueJson {
                    packet_index,
                    kind,
                    offset,
                })?;
            } else {
                let colored = match issue.kind() {
                    fireshark_core::DecodeIssueKind::Malformed => kind.red(),
                    _ => kind.yellow(),
                };
                println!("  Packet {packet_index:<5} {colored:<10} at offset {offset}");
            }
        }
    }

    if !json {
        println!("\n{count} issues in {decoded_packet_count} packets");
    }
    Ok(())
}
