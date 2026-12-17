/// Stream reassembly types re-exported from `fireshark-tshark`.
///
/// These types are defined in the tshark crate (which produces them) and
/// re-exported here so consumers of the backend API have a single import path.
pub use fireshark_tshark::reassembly::{
    Direction, FollowMode, HttpExchange, StreamPayload, StreamSegment, TlsCertInfo,
};

use std::fs::File;
use std::io::{BufWriter, Seek};
use std::net::SocketAddr;
use std::path::Path;

use fireshark_core::{
    Frame, PipelineError, StreamKey, StreamMetadata, StreamTracker, TrackingPipeline,
};
use fireshark_dissectors::decode_packet;
use fireshark_file::CaptureReader;
use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};

use crate::AnalyzedCapture;

#[derive(Debug, thiserror::Error)]
pub enum ReassemblyError {
    #[error("stream {0} not found")]
    Missing(u32),
    #[error("stream {0} is not TCP, cannot reassemble TCP or HTTP payload")]
    NotTcp(u32),
    #[error("tshark endpoints do not match native stream {0}")]
    Endpoints(u32),
    #[error(transparent)]
    Capture(#[from] fireshark_file::CaptureError),
    #[error("could not write stream capture: {0}")]
    Write(#[from] pcap_file::PcapError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Tshark(#[from] fireshark_tshark::TsharkError),
}

/// Only frames identified by the native tracker are offered to tshark. The
/// anonymous file bounds memory and lets multiple follow modes share one scan.
pub struct SelectedStream {
    input: File,
    meta: StreamMetadata,
}

impl SelectedStream {
    pub fn open(path: &Path, id: u32) -> Result<Self, ReassemblyError> {
        let reader = CaptureReader::open(path)?;
        let mut pipeline = TrackingPipeline::new(reader, decode_packet);
        let mut writer = stream_writer()?;
        for result in pipeline.by_ref() {
            let decoded = match result {
                Ok(frame) => frame,
                Err(PipelineError::Decode(_)) => continue,
                Err(PipelineError::Frame(err)) => return Err(err.into()),
            };
            if decoded.stream_id() == Some(id) {
                write_frame(&mut writer, decoded.frame())?;
            }
        }
        Self::finish(writer, pipeline.tracker(), id)
    }

    pub fn from_capture(capture: &AnalyzedCapture, id: u32) -> Result<Self, ReassemblyError> {
        let mut writer = stream_writer()?;
        for decoded in capture.packets() {
            if decoded.stream_id() == Some(id) {
                write_frame(&mut writer, decoded.frame())?;
            }
        }
        Self::finish(writer, capture.tracker(), id)
    }

    fn finish(
        mut writer: PcapWriter<BufWriter<File>>,
        tracker: &StreamTracker,
        id: u32,
    ) -> Result<Self, ReassemblyError> {
        let meta = tracker.get(id).ok_or(ReassemblyError::Missing(id))?;
        if meta.key.protocol != 6 {
            return Err(ReassemblyError::NotTcp(id));
        }
        writer.flush()?;
        let input = writer
            .into_writer()
            .into_inner()
            .map_err(|e| e.into_error())?;
        Ok(Self {
            input,
            meta: meta.clone(),
        })
    }

    pub fn follow(&mut self, mode: FollowMode) -> Result<StreamPayload, ReassemblyError> {
        let (tshark, _) = fireshark_tshark::discover()?;
        self.input.rewind()?;
        let payload = fireshark_tshark::follow::follow_selection(
            &tshark,
            self.input.try_clone()?,
            self.meta.packet_count,
            self.meta.id,
            mode,
        )?;
        let parse = |text: &str| {
            text.parse::<SocketAddr>()
                .map_err(|_| ReassemblyError::Endpoints(self.meta.id))
        };
        let a = parse(&payload.client)?;
        let b = parse(&payload.server)?;
        if StreamKey::new(a.ip(), a.port(), b.ip(), b.port(), 6) != self.meta.key {
            return Err(ReassemblyError::Endpoints(self.meta.id));
        }
        Ok(payload)
    }
}

// CaptureReader currently accepts Ethernet only. Keep the original frame bytes
// and timestamps, including sub-microsecond precision, in this transient input.
fn stream_writer() -> Result<PcapWriter<BufWriter<File>>, ReassemblyError> {
    let header = PcapHeader {
        ts_resolution: pcap_file::TsResolution::NanoSecond,
        snaplen: 262_144,
        ..PcapHeader::default()
    };
    Ok(PcapWriter::with_header(
        BufWriter::new(tempfile::tempfile()?),
        header,
    )?)
}

fn write_frame(
    writer: &mut PcapWriter<BufWriter<File>>,
    frame: &Frame,
) -> Result<(), ReassemblyError> {
    let len = u32::try_from(frame.original_len())
        .map_err(|_| pcap_file::PcapError::InvalidField("frame length exceeds u32"))?;
    writer.write_packet(&PcapPacket::new(
        frame.timestamp().unwrap_or_default(),
        len,
        frame.data(),
    ))?;
    Ok(())
}
