use crate::BackendCapture;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use fireshark_core::{DecodedFrame, PipelineError, StreamTracker, TrackingPipeline};
use fireshark_dissectors::{DecodeError, decode_packet};
use fireshark_file::{CaptureError, CaptureReader};
use thiserror::Error;

pub const DEFAULT_MAX_PACKETS: usize = 100_000;

#[derive(Debug, Error)]
pub enum AnalysisError {
    #[error(transparent)]
    Capture(#[from] CaptureError),

    #[error(transparent)]
    Decode(#[from] DecodePipelineError),

    #[error("capture exceeds maximum packet count ({max_packets})")]
    TooLarge { max_packets: usize },
}

type DecodePipelineError = PipelineError<CaptureError, DecodeError>;

/// Aggregate facts shared by streaming CLI commands and in-memory sessions.
#[derive(Debug, Clone, Default)]
pub struct CaptureStats {
    pub packet_count: usize,
    pub stream_count: usize,
    pub decode_issue_count: usize,
    pub first_ts: Option<Duration>,
    pub last_ts: Option<Duration>,
    pub protocol_counts: BTreeMap<String, usize>,
    pub endpoint_counts: BTreeMap<String, usize>,
}

impl CaptureStats {
    pub fn record(&mut self, packet: &DecodedFrame) {
        self.packet_count += 1;
        self.decode_issue_count += packet.packet().issues().len();
        let summary = packet.summary();
        self.record_timestamp(summary.timestamp);
        *self.protocol_counts.entry(summary.protocol).or_default() += 1;
        for endpoint in [summary.source, summary.destination] {
            if !endpoint.is_empty() {
                *self.endpoint_counts.entry(endpoint).or_default() += 1;
            }
        }
    }

    fn record_timestamp(&mut self, ts: Option<Duration>) {
        if let Some(ts) = ts {
            self.first_ts = Some(self.first_ts.map_or(ts, |t| t.min(ts)));
            self.last_ts = Some(self.last_ts.map_or(ts, |t| t.max(ts)));
        }
    }

    pub fn ranked_protocols(&self) -> Vec<(String, usize)> {
        ranked(&self.protocol_counts, usize::MAX)
    }

    pub fn top_endpoints(&self, limit: usize) -> Vec<(String, usize)> {
        ranked(&self.endpoint_counts, limit)
    }
}

impl From<&BackendCapture> for CaptureStats {
    fn from(capture: &BackendCapture) -> Self {
        let mut stats = Self {
            packet_count: capture.packet_count(),
            stream_count: capture.stream_count(),
            protocol_counts: capture.protocol_counts().iter().cloned().collect(),
            endpoint_counts: capture.endpoint_counts().iter().cloned().collect(),
            ..Self::default()
        };
        for packet in capture.packets() {
            stats.record_timestamp(packet.summary.timestamp);
            stats.decode_issue_count += packet.issues.len();
        }
        stats
    }
}

fn ranked(counts: &BTreeMap<String, usize>, limit: usize) -> Vec<(String, usize)> {
    if limit == 0 {
        return Vec::new();
    }
    let mut entries: Vec<_> = counts
        .iter()
        .map(|(key, &n)| (std::cmp::Reverse(n), key))
        .collect();
    if entries.len() > limit {
        entries.select_nth_unstable(limit);
        entries.truncate(limit);
    }
    entries.sort_unstable();
    entries
        .into_iter()
        .map(|(std::cmp::Reverse(n), key)| (key.clone(), n))
        .collect()
}

#[derive(Debug, Clone)]
pub struct AnalyzedCapture {
    packets: Vec<DecodedFrame>,
    stats: CaptureStats,
    tracker: StreamTracker,
}

impl AnalyzedCapture {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AnalysisError> {
        Self::open_with_limit(path, DEFAULT_MAX_PACKETS)
    }

    pub fn open_with_limit(
        path: impl AsRef<Path>,
        max_packets: usize,
    ) -> Result<Self, AnalysisError> {
        let reader = CaptureReader::open(path)?;
        let mut packets = Vec::new();
        let mut stats = CaptureStats::default();
        let mut pipeline = TrackingPipeline::new(reader, decode_packet);
        for (index, result) in pipeline.by_ref().enumerate() {
            if index >= max_packets {
                return Err(AnalysisError::TooLarge { max_packets });
            }
            let frame = match result {
                Ok(f) => f,
                Err(PipelineError::Decode(_)) => continue,
                Err(PipelineError::Frame(e)) => return Err(AnalysisError::Capture(e)),
            };
            stats.record(&frame);
            packets.push(frame);
        }
        let tracker = pipeline.into_tracker();

        stats.stream_count = tracker.stream_count();
        Ok(Self {
            packets,
            tracker,
            stats,
        })
    }

    pub fn from_packets(packets: Vec<DecodedFrame>) -> Self {
        Self::from_packets_with_tracker(packets, StreamTracker::default())
    }

    pub fn from_packets_with_tracker(packets: Vec<DecodedFrame>, tracker: StreamTracker) -> Self {
        let mut stats = CaptureStats {
            stream_count: tracker.stream_count(),
            ..Default::default()
        };
        for packet in &packets {
            stats.record(packet);
        }
        Self {
            packets,
            tracker,
            stats,
        }
    }

    pub fn stats(&self) -> &CaptureStats {
        &self.stats
    }

    pub fn packets(&self) -> &[DecodedFrame] {
        &self.packets
    }

    pub fn packet_count(&self) -> usize {
        self.packets.len()
    }

    pub fn protocol_counts(&self) -> &BTreeMap<String, usize> {
        &self.stats.protocol_counts
    }

    pub fn endpoint_counts(&self) -> &BTreeMap<String, usize> {
        &self.stats.endpoint_counts
    }

    /// All stream metadata in ID order.
    pub fn streams(&self) -> &[fireshark_core::StreamMetadata] {
        self.tracker.streams()
    }

    /// The underlying stream tracker.
    pub fn tracker(&self) -> &StreamTracker {
        &self.tracker
    }

    /// Return all packets belonging to a given stream, with their indices.
    pub fn stream_packets(&self, stream_id: u32) -> Vec<(usize, &DecodedFrame)> {
        self.packets
            .iter()
            .enumerate()
            .filter(|(_, pkt)| pkt.stream_id() == Some(stream_id))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranking_breaks_cutoff_ties_by_name() {
        let counts = BTreeMap::from([("c".into(), 5), ("b".into(), 3), ("a".into(), 3)]);
        assert_eq!(ranked(&counts, 2), vec![("c".into(), 5), ("a".into(), 3)]);
        assert!(ranked(&counts, 0).is_empty());
    }
}
