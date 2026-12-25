/// Stream reassembly types re-exported from `fireshark-tshark`.
///
/// These types are defined in the tshark crate (which produces them) and
/// re-exported here so consumers of the backend API have a single import path.
pub use fireshark_tshark::reassembly::{
    Direction, FollowMode, HttpExchange, StreamPayload, StreamSegment, TlsCertInfo,
};

use std::borrow::Borrow;
use std::fs::File;
use std::io::{BufWriter, Seek};
use std::net::SocketAddr;
use std::path::Path;

use fireshark_core::{DecodedFrame, Layer, Packet, PipelineError, TrackingPipeline};
use fireshark_dissectors::CaptureDecoder;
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
    id: u32,
    count: usize,
    client: SocketAddr,
    server: SocketAddr,
}

/// How a frame shows which side of its stream is the client, best evidence first.
/// HTTP counts only if the message starts at the start of a TCP segment.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ClientEvidence {
    /// The client sends the SYN and receives the SYN+ACK.
    Handshake,
    HttpRequest,
    HttpResponse,
    /// None of these. Take the sender for the client.
    Sender,
}

impl ClientEvidence {
    /// Return the evidence in this packet and whether its sender is the client.
    fn find(packet: &Packet) -> (Self, bool) {
        packet
            .layers()
            .iter()
            .find_map(|layer| match layer {
                Layer::Tcp(tcp) if tcp.flags.syn => Some((Self::Handshake, !tcp.flags.ack)),
                // The dissector checks only the first word. Other protocols use it too.
                Layer::Http(http) if http.is_request && http.version.starts_with("HTTP/") => {
                    Some((Self::HttpRequest, true))
                }
                Layer::Http(http) if http.status_code.is_some() => {
                    Some((Self::HttpResponse, false))
                }
                _ => None,
            })
            .unwrap_or((Self::Sender, true))
    }
}

impl SelectedStream {
    pub fn open(path: &Path, id: u32) -> Result<Self, ReassemblyError> {
        let reader = CaptureReader::open(path)?;
        let pipeline = TrackingPipeline::new(reader, CaptureDecoder::default());
        let frames = pipeline.filter_map(|result| match result {
            Ok(frame) => Some(Ok(frame)),
            Err(PipelineError::Decode(_)) => None,
            Err(PipelineError::Frame(err)) => Some(Err(err)),
        });
        Self::from_frames(frames, id)
    }

    pub fn from_capture(capture: &AnalyzedCapture, id: u32) -> Result<Self, ReassemblyError> {
        Self::from_frames(capture.packets().iter().map(Ok), id)
    }

    // CLI streams owned frames, MCP borrows frames from its immutable snapshot.
    fn from_frames<F: Borrow<DecodedFrame>>(
        frames: impl Iterator<Item = Result<F, fireshark_file::CaptureError>>,
        id: u32,
    ) -> Result<Self, ReassemblyError> {
        let mut writer = stream_writer()?;
        let mut sides: Option<(ClientEvidence, SocketAddr, SocketAddr)> = None;
        let mut count = 0;
        for result in frames {
            let frame = result?;
            let decoded = frame.borrow();
            if decoded.stream_id() != Some(id) {
                continue;
            }
            let (src, dst, 6) = decoded
                .packet()
                .transport_endpoints()
                .ok_or(ReassemblyError::Endpoints(id))?
            else {
                return Err(ReassemblyError::NotTcp(id));
            };
            let (evidence, from_client) = ClientEvidence::find(decoded.packet());
            // The first frame with the best evidence decides.
            if sides.is_none_or(|(best, ..)| evidence < best) {
                let (client, server) = if from_client { (src, dst) } else { (dst, src) };
                sides = Some((evidence, client, server));
            }
            write_frame(&mut writer, decoded)?;
            count += 1;
        }
        let (_, client, server) = sides.ok_or(ReassemblyError::Missing(id))?;
        let input = writer
            .into_writer()
            .into_inner()
            .map_err(|e| e.into_error())?;
        Ok(Self {
            input,
            id,
            count,
            client,
            server,
        })
    }

    /// Reassemble the stream. The native frames decide which side is the client, so
    /// it is the same in every mode: the side that sent the SYN or received the
    /// SYN+ACK. If neither was recorded, it is the sender of the first HTTP request
    /// or, without a request, the receiver of the first response. Without any of
    /// these it is the sender of the first packet, which can be the actual server.
    pub fn follow(&mut self, mode: FollowMode) -> Result<StreamPayload, ReassemblyError> {
        let (tshark, _) = fireshark_tshark::discover()?;
        self.input.rewind()?;
        let http = matches!(mode, FollowMode::Http);
        let mut payload = fireshark_tshark::follow::follow_selection(
            &tshark,
            self.input.try_clone()?,
            self.count,
            self.id,
            mode,
        )?;
        let (client, server) = (self.client, self.server);
        // TShark has no HTTP nodes when there were no HTTP messages.
        if http && payload.segments.is_empty() && payload.client == ":0" && payload.server == ":0" {
            payload.client = client.to_string();
            payload.server = server.to_string();
            return Ok(payload);
        }
        let parse = |text: &str| {
            text.parse::<SocketAddr>()
                .map_err(|_| ReassemblyError::Endpoints(self.id))
        };
        let pair = (parse(&payload.client)?, parse(&payload.server)?);
        if pair == (client, server) {
            return Ok(payload);
        }
        if pair != (server, client) {
            return Err(ReassemblyError::Endpoints(self.id));
        }
        // TShark starts with the sender of the first packet or HTTP message.
        std::mem::swap(&mut payload.client, &mut payload.server);
        for segment in &mut payload.segments {
            segment.direction = match segment.direction {
                Direction::ClientToServer => Direction::ServerToClient,
                Direction::ServerToClient => Direction::ClientToServer,
            };
        }
        Ok(payload)
    }
}

// A stream may cross link types. Normalize only the transient TShark input
// to raw IP using the decoded network span. Preserve original frames in memory.
fn stream_writer() -> Result<PcapWriter<BufWriter<File>>, ReassemblyError> {
    let header = PcapHeader {
        ts_resolution: pcap_file::TsResolution::NanoSecond,
        datalink: pcap_file::DataLink::RAW,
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
    decoded: &DecodedFrame,
) -> Result<(), ReassemblyError> {
    let frame = decoded.frame();
    let offset = decoded
        .packet()
        .layers()
        .iter()
        .zip(decoded.packet().spans())
        .find_map(|(layer, span)| {
            matches!(layer, Layer::Ipv4(_) | Layer::Ipv6(_)).then_some(span.offset)
        })
        .ok_or(pcap_file::PcapError::InvalidField("missing network span"))?;
    let data = frame
        .data()
        .get(offset..)
        .ok_or(pcap_file::PcapError::InvalidField("invalid network span"))?;
    let len = u32::try_from(frame.original_len() - offset)
        .map_err(|_| pcap_file::PcapError::InvalidField("frame length exceeds u32"))?;
    writer.write_packet(&PcapPacket::new(
        frame.timestamp().unwrap_or_default(),
        len,
        data,
    ))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_frames_decide_which_side_is_the_client() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/smoke/http-server-first.pcap");
        for id in 0..10 {
            let SelectedStream { client, server, .. } = SelectedStream::open(&path, id).unwrap();
            // Stream 7 has neither a handshake nor HTTP and starts with the server.
            let (user, service) = if id == 7 {
                (server, client)
            } else {
                (client, server)
            };
            assert_eq!(user.to_string(), format!("192.0.2.10:{}", 51514 + id));
            assert_eq!(service.ip().to_string(), "198.51.100.20", "stream {id}");
        }
    }
}
