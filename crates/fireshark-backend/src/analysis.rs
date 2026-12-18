use std::collections::BTreeMap;
use std::path::Path;

use fireshark_core::{DecodedFrame, PacketSummary, PipelineError, ProcessReference, StreamTracker};
use fireshark_dissectors::{CaptureDecodeError, decode_frame};
use fireshark_file::{CaptureError, CaptureReader};
use thiserror::Error;

pub const DEFAULT_MAX_PACKETS: usize = 100_000;

/// The CLI and MCP search the same summary fields. Only a directly observed
/// process name is eligible, never a path, guessed app or unresolved reference.
pub struct PacketText(String);

impl PacketText {
    pub fn new(text: &str) -> Self {
        Self(text.to_lowercase())
    }

    pub fn matches(&self, frame: &DecodedFrame, summary: &PacketSummary) -> bool {
        let matches = |s: &str| s.to_lowercase().contains(&self.0);
        matches(&summary.protocol)
            || matches(&summary.source)
            || matches(&summary.destination)
            || frame
                .packet()
                .layers()
                .iter()
                .any(|layer| matches(layer.name()))
            || matches!(
                frame.frame().origin().map(|origin| &origin.metadata.process),
                Some(ProcessReference::Observed { info, .. }) if info.name.as_deref().is_some_and(matches)
            )
    }
}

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
