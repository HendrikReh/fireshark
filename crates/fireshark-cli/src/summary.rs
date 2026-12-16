//! Packet summary listing with protocol coloring and optional display filter.

use std::path::Path;

use fireshark_backend::{BackendCapture, BackendKind};
use fireshark_core::{PacketSummary, TrackingPipeline, format_utc};
use fireshark_dissectors::decode_packet;
use fireshark_file::CaptureReader;
use fireshark_filter::{FieldMatch, PacketSearch};

use crate::color;
use crate::json::PacketJson;

pub fn print_summary(
    index: usize,
    summary: &PacketSummary,
    stream_id: Option<u32>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let timestamp = summary.timestamp.map(format_utc);
    if json {
        crate::json::write_line(&PacketJson {
            index,
            timestamp,
            protocol: &summary.protocol,
            source: &summary.source,
            destination: &summary.destination,
            length: summary.length,
            stream_id,
        })?;
    } else {
        let line = format!(
            "{:>4}  {:<24}  {:<5}  {:<22} -> {:<22} {:>4}",
            index,
            timestamp.as_deref().unwrap_or("-"),
            summary.protocol,
            summary.source,
            summary.destination,
            summary.length
        );
        println!("{}", color::colorize(&summary.protocol, &line));
    }
    Ok(())
}

pub fn run(
    path: &Path,
    filter: Option<&str>,
    backend: BackendKind,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    match backend {
        BackendKind::Native => run_native(path, filter, &PacketSearch::default(), json),
        BackendKind::Tshark => run_tshark(path, filter, json),
    }
}

pub fn run_native(
    path: &Path,
    filter: Option<&str>,
    search: &PacketSearch<'_>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let filter_expr = filter.map(fireshark_filter::compile).transpose()?;

    let reader = CaptureReader::open(path)?;
    for entry in crate::decoded_frames(TrackingPipeline::new(reader, decode_packet)) {
        let (index, decoded) = entry?;
        if let Some(expr) = &filter_expr
            && !fireshark_filter::matches(expr, &decoded)
        {
            continue;
        }
        if let Some(summary) = search.matching_summary(&decoded, FieldMatch::Substring) {
            print_summary(index, &summary, decoded.stream_id(), json)?;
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
        print_summary(packet.index + 1, &packet.summary, None, json)?;
    }
    Ok(())
}
