use crate::budget::{self, AnalysisBudget, BudgetError, Reservation};
use crate::index::{ImportSummary, Index, IndexError};
use crate::reference::stamp;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use fireshark_core::{DecodedFrame, FrameDecoder, PipelineError, StreamTracker};
use fireshark_dissectors::{CaptureDecodeError, CaptureDecoder};
use fireshark_file::{CaptureError, CaptureReader};
use thiserror::Error;

pub const DEFAULT_MAX_PACKETS: usize = 100_000;

#[derive(Debug, Error)]
pub enum AnalysisError {
    #[error(transparent)]
    Budget(#[from] BudgetError),
    #[error(transparent)]
    Index(#[from] IndexError),
    #[error("capture open cancelled")]
    Cancelled,

    #[error("capture source evidence is incomplete")]
    MissingEvidence,

    #[error(transparent)]
    Capture(#[from] CaptureError),

    #[error(transparent)]
    Decode(#[from] DecodePipelineError),

    #[error("capture exceeds maximum packet count ({max_packets})")]
    TooLarge { max_packets: usize },
}

/// Capability boundary for a retained investigation. The caller authorizes
/// the source before opening and supplies a separate temporary storage limit.
/// The streaming reader remains available to commands that need only one pass.
pub enum CaptureStorage {
    Memory(AnalyzedCapture),
    Indexed(Index, ImportSummary),
}

impl CaptureStorage {
    pub fn open(
        source: &Path,
        max_packets: usize,
        budget: &AnalysisBudget,
        temporary_bytes: Option<u64>,
        cancelled: impl Fn() -> bool,
    ) -> Result<Self, AnalysisError> {
        let Some(bytes) = temporary_bytes.filter(|&n| n > 0) else {
            return AnalyzedCapture::open_budgeted(source, max_packets, budget, cancelled)
                .map(Self::Memory);
        };
        let identity = stamp(&source.metadata().map_err(IndexError::Io)?);
        let check = || {
            if cancelled() {
                return Err(IndexError::Invalid("capture open cancelled"));
            }
            if !source.metadata().is_ok_and(|m| stamp(&m) == identity) {
                return Err(IndexError::Stale(0));
            }
            Ok(())
        };
        match AnalyzedCapture::open_budgeted(source, max_packets, budget, &cancelled) {
            Ok(capture) => {
                check()?;
                Ok(Self::Memory(capture))
            }
            Err(AnalysisError::Budget(_)) => {
                // Failed admission has released all partial allocations. Retry
                // only the same file, preserving packet and cancellation limits.
                let (index, summary) = Index::temporary(source, max_packets, bytes, budget, check)?;
                Ok(Self::Indexed(index, summary))
            }
            Err(error) => Err(error),
        }
    }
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
    charge: Option<Arc<Reservation>>,
}

impl AnalyzedCapture {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AnalysisError> {
        Self::open_with_limit(path, DEFAULT_MAX_PACKETS)
    }

    pub fn open_with_limit(
        path: impl AsRef<Path>,
        max_packets: usize,
    ) -> Result<Self, AnalysisError> {
        Self::open_budgeted(path, max_packets, AnalysisBudget::shared(), || false)
    }

    pub fn open_budgeted(
        path: impl AsRef<Path>,
        max_packets: usize,
        budget: &AnalysisBudget,
        cancelled: impl Fn() -> bool,
    ) -> Result<Self, AnalysisError> {
        if cancelled() {
            return Err(AnalysisError::Cancelled);
        }
        let _job = budget.reserve(budget::IMPORT_BYTES)?;
        let mut charge = budget.reserve(4096)?;
        let mut reader = CaptureReader::open_for_analysis(path)?;
        let mut packets = Vec::new();
        let mut failures = Vec::new();
        let mut unsupported = BTreeMap::new();
        let mut tracker = StreamTracker::new();
        let mut decoder = CaptureDecoder::default();
        for (index, frame) in reader.by_ref().enumerate() {
            if index.is_multiple_of(256) && cancelled() {
                return Err(AnalysisError::Cancelled);
            }
            if index >= max_packets {
                return Err(AnalysisError::TooLarge { max_packets });
            }
            let frame = frame?;
            match decoder.decode(&frame) {
                Ok(packet) => {
                    let decoded = DecodedFrame::new(frame, packet);
                    charge.grow(budget::retained_bytes(&decoded))?;
                    let previous = tracker.stream_count();
                    let stream_id = tracker.assign(&decoded);
                    if tracker.stream_count() > previous {
                        charge.grow(budget::FLOW_BYTES)?;
                    }
                    packets.push(decoded.with_stream_id(stream_id));
                }
                Err(error) => {
                    if let CaptureDecodeError::UnsupportedLinkType(link) = &error {
                        *unsupported.entry(*link).or_default() += 1;
                    }
                    charge.grow(
                        2 * size_of::<(crate::FrameReference, String)>()
                            + 256
                            + frame.origin().map_or(0, budget::metadata_bytes),
                    )?;
                    let reference = crate::FrameReference::from_frame(&frame)
                        .ok_or(AnalysisError::MissingEvidence)?;
                    failures.push((reference, error.to_string()));
                }
            }
        }
        if cancelled() {
            return Err(AnalysisError::Cancelled);
        }
        let mut capture = Self::from_packets_with_tracker(packets, tracker);
        capture.charge = Some(Arc::new(charge));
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
            charge: None,
            source: None,
            unsupported: BTreeMap::new(),
            decode_failures: Vec::new(),
            packets,
            protocol_counts,
            endpoint_counts,
            tracker,
        }
    }

    /// Bytes reserved by a file-backed open. Caller-supplied packets are external.
    pub fn reserved_bytes(&self) -> usize {
        self.charge.as_ref().map_or(0, |c| c.bytes())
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
