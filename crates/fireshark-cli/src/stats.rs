//! Capture statistics: packet count, duration, protocol distribution, top endpoints.

use std::path::Path;
use std::time::Duration;

use fireshark_backend::{BackendCapture, BackendKind, CaptureStats};
use fireshark_core::{TrackingPipeline, format_utc};
use fireshark_dissectors::decode_packet;
use fireshark_file::CaptureReader;

use crate::color::terminal_text;
use crate::json::{EndpointJson, ProtocolJson, StatsJson};

pub fn collect(
    path: &Path,
    backend: BackendKind,
) -> Result<CaptureStats, Box<dyn std::error::Error>> {
    if backend == BackendKind::Tshark {
        return Ok(CaptureStats::from(&BackendCapture::open(path, backend)?));
    }
    let mut pipeline = TrackingPipeline::new(CaptureReader::open(path)?, decode_packet);
    let mut stats = CaptureStats::default();
    for entry in crate::decoded_frames(&mut pipeline) {
        let (_, packet) = entry?;
        stats.record(&packet);
    }
    stats.stream_count = pipeline.tracker().stream_count();
    Ok(stats)
}

pub fn run(
    path: &Path,
    backend: BackendKind,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let stats = collect(path, backend)?;
    let protocols = stats.ranked_protocols();
    let endpoints = stats.top_endpoints(10);
    let percentage = |count: usize| {
        if stats.packet_count == 0 {
            0.0
        } else {
            count as f64 / stats.packet_count as f64 * 100.0
        }
    };
    if json {
        let duration_seconds = match (stats.first_ts, stats.last_ts) {
            (Some(first), Some(last)) => Some(last.saturating_sub(first).as_secs_f64()),
            _ => None,
        };
        let output = StatsJson {
            packet_count: stats.packet_count,
            stream_count: stats.stream_count,
            duration_seconds,
            first_timestamp: stats.first_ts.map(format_utc),
            last_timestamp: stats.last_ts.map(format_utc),
            protocols: protocols
                .into_iter()
                .map(|(name, count)| ProtocolJson {
                    name,
                    count,
                    percent: percentage(count),
                })
                .collect(),
            top_endpoints: endpoints
                .into_iter()
                .map(|(endpoint, count)| EndpointJson { endpoint, count })
                .collect(),
        };
        crate::json::write_line(&output)?;
    } else {
        println!("Capture Statistics");
        println!("{}", "\u{2500}".repeat(38));
        println!("Packets:    {}", stats.packet_count);
        match backend {
            BackendKind::Native => println!("Streams:    {}", stats.stream_count),
            BackendKind::Tshark => println!("Streams:    -"),
        }

        match (stats.first_ts, stats.last_ts) {
            (Some(first), Some(last)) => {
                let duration = last.saturating_sub(first);
                println!(
                    "Duration:   {} ({} \u{2192} {})",
                    format_duration(duration),
                    format_utc(first),
                    format_utc(last)
                );
            }
            _ => {
                println!("Duration:   -");
            }
        }

        println!();
        println!("Protocol Distribution:");

        for (protocol, count) in protocols {
            let pct = percentage(count);
            println!(
                "  {:<10} {count:>4}  ({pct:>4.1}%)",
                terminal_text(&protocol)
            );
        }

        println!();
        println!("Top Endpoints (10):");

        for (endpoint, count) in endpoints {
            println!("  {:<22} {count:>4} packets", terminal_text(&endpoint));
        }
    }
    Ok(())
}

fn format_duration(duration: Duration) -> String {
    let total_secs = duration.as_secs();
    if total_secs >= 3600 {
        let hours = total_secs / 3600;
        let minutes = (total_secs % 3600) / 60;
        let seconds = total_secs % 60;
        format!("{hours}h {minutes:02}m {seconds:02}s")
    } else if total_secs >= 60 {
        let minutes = total_secs / 60;
        let seconds = total_secs % 60;
        format!("{minutes}m {seconds:02}s")
    } else {
        format!("{total_secs}s")
    }
}
