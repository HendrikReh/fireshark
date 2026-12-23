//! Packet summary listing with protocol coloring and optional display filter.

use std::path::Path;
use std::time::Duration;

use fireshark_backend::{BackendCapture, BackendKind};
use fireshark_core::{TrackingPipeline, format_utc};
use fireshark_dissectors::CaptureDecoder;
use fireshark_file::CaptureReader;

use crate::color;
use crate::json::PacketJson;

/// Format a single summary line with fixed column widths.
pub fn format_line(
    index: usize,
    timestamp: Option<Duration>,
    protocol: &str,
    source: &str,
    destination: &str,
    length: usize,
) -> String {
    let ts = match timestamp {
        Some(d) => format_utc(d),
        None => String::from("-"),
    };
    format!(
        "{:>4}  {:<24}  {:<7}  {:<22} -> {:<22} {:>4}",
        index, ts, protocol, source, destination, length
    )
}

pub fn run(
    path: &Path,
    filter: Option<&str>,
    backend: &str,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let kind: BackendKind = backend
        .parse()
        .map_err(|e: String| -> Box<dyn std::error::Error> { e.into() })?;

    match kind {
        BackendKind::Native => run_native(path, filter, json),
        BackendKind::Tshark => run_tshark(path, filter, json),
    }
}

fn run_native(
    path: &Path,
    filter: Option<&str>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let filter_expr = filter.map(fireshark_filter::compile_known).transpose()?;

    let reader = CaptureReader::open(path)?;
    for (index, decoded) in TrackingPipeline::new(reader, CaptureDecoder::default()).enumerate() {
        let decoded = match decoded {
            Ok(d) => d,
            Err(fireshark_core::PipelineError::Frame(error)) => return Err(error.into()),
            Err(e) => {
                errln!("warning: packet {}: {e}", index + 1);
                continue;
            }
        };

        if let Some(ref expr) = filter_expr
            && !fireshark_filter::matches(expr, &decoded)
        {
            continue;
        }

        let summary = decoded.summary();

        if json {
            let ts = summary.timestamp.map(format_utc);
            let pkt = PacketJson {
                index: index + 1,
                frame: fireshark_backend::FrameReference::from_frame(decoded.frame()),
                timestamp: ts,
                protocol: summary.protocol,
                source: summary.source,
                destination: summary.destination,
                length: summary.length,
                stream_id: decoded.stream_id(),
                has_issues: Some(!decoded.packet().issues().is_empty()),
            };
            outln!("{}", serde_json::to_string(&pkt).unwrap());
        } else {
            let line = format_line(
                index + 1,
                summary.timestamp,
                &summary.protocol,
                &summary.source,
                &summary.destination,
                summary.length,
            );
            outln!("{}", color::colorize(&summary.protocol, &line));
        }
    }

    Ok(())
}

fn run_tshark(
    path: &Path,
    filter: Option<&str>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if filter.is_some() {
        return Err("display filters are not yet supported with the tshark backend".into());
    }

    let capture = BackendCapture::open(path, BackendKind::Tshark)?;

    for packet in capture.packets() {
        if json {
            let ts = packet.summary.timestamp.map(format_utc);
            let pkt = PacketJson {
                index: packet.index + 1,
                frame: None,
                timestamp: ts,
                protocol: packet.summary.protocol.clone(),
                source: packet.summary.source.clone(),
                destination: packet.summary.destination.clone(),
                length: packet.summary.length,
                stream_id: None,
                has_issues: None,
            };
            outln!("{}", serde_json::to_string(&pkt).unwrap());
        } else {
            let line = format_line(
                packet.index + 1,
                packet.summary.timestamp,
                &packet.summary.protocol,
                &packet.summary.source,
                &packet.summary.destination,
                packet.summary.length,
            );
            outln!("{}", color::colorize(&packet.summary.protocol, &line));
        }
    }

    Ok(())
}
