use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;

use fireshark_core::{DecodedFrame, PipelineError, StreamTracker};
use fireshark_dissectors::{CaptureDecodeError, decode_frame};
use fireshark_file::{CaptureError, CaptureReader};
use thiserror::Error;

pub const DEFAULT_MAX_PACKETS: usize = 100_000;

#[derive(Debug, Error)]
pub enum AnalysisError {
    #[error("capture source evidence is incomplete")]
    MissingEvidence,

    #[error(transparent)]
    Capture(#[from] CaptureError),

    #[error(transparent)]
    Decode(#[from] DecodePipelineError),

    #[error("capture exceeds maximum packet count ({max_packets})")]
    TooLarge { max_packets: usize },
}

type DecodePipelineError = PipelineError<CaptureError, CaptureDecodeError>;

#[derive(Debug, Clone)]
pub struct AnalyzedCapture {
    unsupported: BTreeMap<u32, usize>,
    pub(crate) source: Option<fireshark_file::SourceEvidence>,
    pub(crate) decode_failures: Vec<(crate::FrameReference, String)>,
    packets: Vec<DecodedFrame>,
    protocol_counts: BTreeMap<String, usize>,
    endpoint_counts: BTreeMap<String, usize>,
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
        let mut reader = CaptureReader::open_for_analysis(path)?;
        let mut packets = Vec::new();
        let mut failures = Vec::new();
        let mut unsupported = BTreeMap::new();
        let mut tracker = StreamTracker::new();
        for (index, frame) in reader.by_ref().enumerate() {
            if index >= max_packets {
                return Err(AnalysisError::TooLarge { max_packets });
            }
            let frame = frame?;
            match decode_frame(&frame) {
                Ok(packet) => {
                    let decoded = DecodedFrame::new(frame, packet);
                    let stream_id = tracker.assign(&decoded);
                    packets.push(decoded.with_stream_id(stream_id));
                }
                Err(error) => {
                    if let CaptureDecodeError::UnsupportedLinkType(link) = &error {
                        *unsupported.entry(*link).or_default() += 1;
                    }
                    let reference = crate::FrameReference::from_frame(&frame)
                        .ok_or(AnalysisError::MissingEvidence)?;
                    failures.push((reference, error.to_string()));
                }
            }
        }
        let mut capture = Self::from_packets_with_tracker(packets, tracker);
        capture.source = Some(
            reader
                .into_evidence()
                .ok_or(AnalysisError::MissingEvidence)?,
        );
        capture.decode_failures = failures;
        capture.unsupported = unsupported;
        Ok(capture)
    }

    pub fn from_packets(packets: Vec<DecodedFrame>) -> Self {
        Self::from_packets_with_tracker(packets, StreamTracker::default())
    }

    pub fn from_packets_with_tracker(packets: Vec<DecodedFrame>, tracker: StreamTracker) -> Self {
        let mut protocol_counts = BTreeMap::new();
        let mut endpoint_counts = BTreeMap::new();

        for packet in &packets {
            let summary = packet.summary();
            *protocol_counts.entry(summary.protocol).or_insert(0) += 1;

            for endpoint in [summary.source, summary.destination] {
                if endpoint.is_empty() {
                    continue;
                }

                *endpoint_counts.entry(endpoint).or_insert(0) += 1;
            }
        }

        Self {
            source: None,
            unsupported: BTreeMap::new(),
            decode_failures: Vec::new(),
            packets,
            protocol_counts,
            endpoint_counts,
            tracker,
        }
    }

    /// Re-run stream assignment for a schema 1 replay. Only copy the retained
    /// capture if packet IDs actually changed, leaving the MCP session intact.
    pub(crate) fn legacy_streams(&self) -> Cow<'_, Self> {
        let mut tracker = StreamTracker::new();
        let ids: Vec<_> = self
            .packets
            .iter()
            .map(|p| tracker.assign_legacy(p))
            .collect();
        if ids
            .iter()
            .zip(&self.packets)
            .all(|(id, p)| *id == p.stream_id())
        {
            return Cow::Borrowed(self);
        }
        let mut legacy = self.clone();
        legacy.tracker = tracker;
        legacy.packets = legacy
            .packets
            .into_iter()
            .zip(ids)
            .map(|(p, id)| p.with_stream_id(id))
            .collect();
        Cow::Owned(legacy)
    }

    pub fn packets(&self) -> &[DecodedFrame] {
        &self.packets
    }

    /// Translate dense analysis indexes to original capture records.
    pub fn frame_numbers(&self, indexes: &[usize]) -> Vec<u64> {
        indexes
            .iter()
            .filter_map(|&i| Some(self.packets.get(i)?.frame().origin()?.frame_number))
            .collect()
    }

    pub fn skipped_frames(&self) -> usize {
        self.decode_failures.len()
    }

    pub fn unsupported_link_types(&self) -> &BTreeMap<u32, usize> {
        &self.unsupported
    }

    pub fn packet_count(&self) -> usize {
        self.packets.len()
    }

    pub fn protocol_counts(&self) -> &BTreeMap<String, usize> {
        &self.protocol_counts
    }

    pub fn endpoint_counts(&self) -> &BTreeMap<String, usize> {
        &self.endpoint_counts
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
