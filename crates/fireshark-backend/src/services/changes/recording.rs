//! Reads one recording, so that it can be compared with another.

use std::error::Error;
use std::path::Path;
use std::time::Duration;

use fireshark_core::{DecodedFrame, PipelineError, TrackingPipeline};
use fireshark_dissectors::CaptureDecoder;
use fireshark_file::{CaptureError, CaptureReader};

use super::super::Services;
use super::super::entry::{Connection, Entry, Kind};
use crate::AnalyzedCapture;

/// What a comparison needs of a recording. It keeps no packets, so that a file
/// can be larger than the memory.
#[derive(Default)]
pub struct Recording {
    pub(super) services: Services,
    pub(super) first: Option<Duration>,
    pub(super) last: Option<Duration>,
    /// Packets that the recorder stored only in part.
    pub(super) cut_packets: usize,
    /// `None` if the file does not say.
    pub(super) lost_packets: Option<u64>,
}

impl Recording {
    /// Read a file. `skipped` gets the number and the error of each packet that
    /// cannot be decoded.
    pub fn read(
        path: impl AsRef<Path>,
        mut skipped: impl FnMut(usize, &dyn Error),
    ) -> Result<Self, CaptureError> {
        let mut recording = Self::default();
        let mut reader = CaptureReader::open_counting_losses(path)?;
        let frames = TrackingPipeline::new(reader.by_ref(), CaptureDecoder::default());
        for (index, frame) in frames.enumerate() {
            match frame {
                Ok(frame) => recording.observe(&frame),
                Err(PipelineError::Frame(error)) => return Err(error),
                Err(error) => {
                    recording.services.skipped_frames += 1;
                    skipped(index + 1, &error);
                }
            }
        }
        recording.lost_packets = reader.lost_packets();
        recording.services.finish();
        Ok(recording)
    }

    pub fn from_capture(capture: &AnalyzedCapture) -> Self {
        let mut recording = Self::default();
        for frame in capture.packets() {
            recording.observe(frame);
        }
        recording.services.skipped_frames = capture.skipped_frames();
        let source = capture.source.as_ref();
        recording.lost_packets = source.and_then(|source| source.reports.lost_packets());
        recording.services.finish();
        recording
    }

    fn observe(&mut self, frame: &DecodedFrame) {
        self.services.observe(frame);
        let frame = frame.frame();
        if let Some(at) = frame.timestamp() {
            self.first = Some(self.first.map_or(at, |first| first.min(at)));
            self.last = self.last.max(Some(at));
        }
        self.cut_packets += usize::from(frame.captured_len() < frame.original_len());
    }

    pub(super) fn duration(&self) -> Option<Duration> {
        Some(self.last?.saturating_sub(self.first?))
    }

    pub(super) fn entries(&self) -> impl Iterator<Item = (usize, &Entry)> {
        self.services.entries.iter().enumerate()
    }

    pub(super) fn connections(&self) -> impl Iterator<Item = &Connection> {
        self.entries().filter_map(|(_, entry)| match &entry.kind {
            Kind::Connection(connection) => Some(connection.as_ref()),
            _ => None,
        })
    }
}
