//! Capture statistics: packet count, duration, protocol distribution, top endpoints.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use fireshark_backend::{BackendCapture, BackendKind};
use fireshark_core::{TrackingPipeline, format_utc};
use fireshark_dissectors::CaptureDecoder;
use fireshark_file::CaptureReader;

use crate::color::terminal_text;
use crate::json::{EndpointJson, ProtocolJson, StatsJson};

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum JsonVersion {
    #[value(name = "1")]
    V1,
    #[value(name = "2")]
    V2,
}

/// Computed statistics ready for rendering.
struct CaptureStats {
    skipped_frames: Option<usize>,
    packet_count: usize,
    stream_count: Option<usize>,
    first_ts: Option<Duration>,
    last_ts: Option<Duration>,
    protocols: Vec<(String, usize)>,
    endpoints: Vec<(String, usize)>,
}

impl CaptureStats {
    fn render_json(&self, version: JsonVersion) -> std::io::Result<()> {
        let duration_seconds = match (self.first_ts, self.last_ts) {
            (Some(first), Some(last)) => Some(last.saturating_sub(first).as_secs_f64()),
            _ => None,
        };
        // Only the legacy representation substitutes zero for unavailable data.
        let (schema_version, stream_count, skipped_frames) = match version {
            JsonVersion::V1 => (
                None,
                self.stream_count.or(Some(0)),
                self.skipped_frames.or(Some(0)),
            ),
            JsonVersion::V2 => (Some(2), self.stream_count, self.skipped_frames),
        };
        let stats = StatsJson {
            schema_version,
            skipped_frames,
            packet_count: self.packet_count,
            stream_count,
            duration_seconds,
            first_timestamp: self.first_ts.map(format_utc),
            last_timestamp: self.last_ts.map(format_utc),
            protocols: self
                .protocols
                .iter()
                .map(|(name, count)| {
                    let pct = if self.packet_count > 0 {
                        (*count as f64 / self.packet_count as f64) * 100.0
                    } else {
                        0.0
                    };
                    ProtocolJson {
                        name: name.clone(),
                        count: *count,
                        percent: pct,
                    }
                })
                .collect(),
            top_endpoints: self
                .endpoints
                .iter()
                .map(|(endpoint, count)| EndpointJson {
                    endpoint: endpoint.clone(),
                    count: *count,
                })
                .collect(),
        };
        outln!("{}", serde_json::to_string(&stats)?);
        Ok(())
    }

    fn render_human(&self) -> std::io::Result<()> {
        outln!("Capture Statistics");
        outln!("{}", "\u{2500}".repeat(38));

        outln!("Packets:    {}", self.packet_count);
        if let Some(skipped) = self.skipped_frames.filter(|&n| n != 0) {
            outln!("Skipped:    {skipped}");
        }
        match self.stream_count {
            Some(n) => outln!("Streams:    {n}"),
            None => outln!("Streams:    -"),
        }

        match (self.first_ts, self.last_ts) {
            (Some(first), Some(last)) => {
                let duration = last.saturating_sub(first);
                outln!(
                    "Duration:   {} ({} \u{2192} {})",
                    format_duration(duration),
                    format_utc(first),
                    format_utc(last)
                );
            }
            _ => {
                outln!("Duration:   -");
            }
        }

        outln!();
        outln!("Protocol Distribution:");

        for (protocol, count) in &self.protocols {
            let pct = if self.packet_count > 0 {
                (*count as f64 / self.packet_count as f64) * 100.0
            } else {
                0.0
            };
            let protocol = terminal_text(protocol);
            outln!("  {protocol:<10} {count:>4}  ({pct:>4.1}%)");
        }

        outln!();
        outln!("Top Endpoints (10):");

        for (endpoint, count) in &self.endpoints {
            let endpoint = terminal_text(endpoint);
            outln!("  {endpoint:<22} {count:>4} packets");
        }
        Ok(())
    }
}

pub fn run(
    path: &Path,
    backend: BackendKind,
    json: Option<JsonVersion>,
) -> Result<(), Box<dyn std::error::Error>> {
    let stats = match backend {
        BackendKind::Native => native_stats(path)?,
        BackendKind::Tshark => tshark_stats(path)?,
    };
    match json {
        Some(version) => stats.render_json(version)?,
        None => stats.render_human()?,
    }
    Ok(())
}

fn native_stats(path: &Path) -> Result<CaptureStats, Box<dyn std::error::Error>> {
    let reader = CaptureReader::open(path)?;

    let mut frame_count: usize = 0;
    let mut packet_count: usize = 0;
    let mut first_ts: Option<Duration> = None;
    let mut last_ts: Option<Duration> = None;
    let mut protocol_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut endpoint_counts: BTreeMap<String, usize> = BTreeMap::new();

    let mut pipeline = TrackingPipeline::new(reader, CaptureDecoder::default());

    for result in pipeline.by_ref() {
        frame_count += 1;
        let decoded = match result {
            Ok(d) => d,
            Err(fireshark_core::PipelineError::Frame(error)) => return Err(error.into()),
            Err(e) => {
                errln!("warning: packet {frame_count}: {e}");
                continue;
            }
        };

        packet_count += 1;

        if let Some(ts) = decoded.frame().timestamp() {
            if first_ts.is_none() || Some(ts) < first_ts {
                first_ts = Some(ts);
            }
            if last_ts.is_none() || Some(ts) > last_ts {
                last_ts = Some(ts);
            }
        }

        let summary = decoded.summary();
        *protocol_counts.entry(summary.protocol).or_insert(0) += 1;

        for endpoint in [summary.source, summary.destination] {
            if endpoint.is_empty() {
                continue;
            }
            *endpoint_counts.entry(endpoint).or_insert(0) += 1;
        }
    }

    let tracker = pipeline.into_tracker();

    let mut protocols: Vec<(String, usize)> = protocol_counts.into_iter().collect();
    protocols.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut endpoints: Vec<(String, usize)> = endpoint_counts.into_iter().collect();
    endpoints.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    endpoints.truncate(10);

    Ok(CaptureStats {
        packet_count,
        skipped_frames: Some(frame_count - packet_count),
        stream_count: Some(tracker.stream_count()),
        first_ts,
        last_ts,
        protocols,
        endpoints,
    })
}

fn tshark_stats(path: &Path) -> Result<CaptureStats, Box<dyn std::error::Error>> {
    let capture = BackendCapture::open(path, BackendKind::Tshark)?;

    let mut first_ts: Option<Duration> = None;
    let mut last_ts: Option<Duration> = None;
    for pkt in capture.packets() {
        if let Some(ts) = pkt.summary.timestamp {
            if first_ts.is_none() || Some(ts) < first_ts {
                first_ts = Some(ts);
            }
            if last_ts.is_none() || Some(ts) > last_ts {
                last_ts = Some(ts);
            }
        }
    }

    Ok(CaptureStats {
        packet_count: capture.packet_count(),
        skipped_frames: None,
        stream_count: None,
        first_ts,
        last_ts,
        protocols: capture.protocol_counts().to_vec(),
        endpoints: capture.endpoint_counts().iter().take(10).cloned().collect(),
    })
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
