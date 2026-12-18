//! Decode issue listing with colored severity.

use std::path::Path;

use colored::Colorize;
use fireshark_core::Pipeline;
use fireshark_dissectors::CaptureDecoder;
use fireshark_file::CaptureReader;

use crate::json::IssueJson;

pub fn run(path: &Path, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let reader = CaptureReader::open(path)?;

    let mut frame_index: usize = 0;
    let mut decoded_packet_count: usize = 0;
    let mut issues = Vec::new();

    for result in Pipeline::new(reader, CaptureDecoder) {
        frame_index += 1;
        let decoded = match result {
            Ok(d) => d,
            Err(fireshark_core::PipelineError::Frame(error)) => return Err(error.into()),
            Err(e) => {
                eprintln!("warning: packet {frame_index}: {e}");
                continue;
            }
        };

        decoded_packet_count += 1;

        for issue in decoded.packet().issues() {
            let kind = issue.kind().to_string();
            issues.push(IssueJson {
                packet_index: frame_index,
                frame: fireshark_backend::FrameReference::from_frame(decoded.frame()),
                kind,
                offset: issue.offset(),
            });
        }
    }

    if json {
        for issue in &issues {
            println!("{}", serde_json::to_string(issue)?);
        }
    } else {
        println!("Decode Issues");
        println!("{}", "\u{2500}".repeat(38));

        for IssueJson {
            packet_index: packet_num,
            kind,
            offset,
            ..
        } in &issues
        {
            let kind_colored = match kind.as_str() {
                "Malformed" => kind.red().to_string(),
                _ => kind.yellow().to_string(),
            };
            println!("  Packet {packet_num:<5} {kind_colored:<10} at offset {offset}");
        }

        println!();
        println!("{} issues in {decoded_packet_count} packets", issues.len());
    }

    Ok(())
}
