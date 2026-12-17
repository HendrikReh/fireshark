use fireshark_core::{Frame, FrameDecoder, Layer, LayerSpan, Packet};

use crate::{DecodeError, DecodeProfile, decode_ethernet, network_packet};

#[derive(Debug, thiserror::Error)]
pub enum CaptureDecodeError {
    #[error("unsupported capture link type {0}")]
    UnsupportedLinkType(u32),
    #[error(transparent)]
    Decode(#[from] DecodeError),
}

/// Dispatch by the declared LINKTYPE, never by the apparent Ethernet payload.
pub struct CaptureDecoder;

impl FrameDecoder for CaptureDecoder {
    type Error = CaptureDecodeError;
    fn decode(&self, frame: &Frame) -> Result<Packet, Self::Error> {
        decode_frame(frame)
    }
}

pub fn decode_frame(frame: &Frame) -> Result<Packet, CaptureDecodeError> {
    decode_with_buffers(frame, Vec::new(), Vec::new())
}

/// Decode into reusable layer storage. On failure the packet is empty.
#[inline]
pub fn decode_frame_into(frame: &Frame, packet: &mut Packet) -> Result<(), CaptureDecodeError> {
    let (layers, spans) = packet.take_layer_buffers();
    *packet = decode_with_buffers(frame, layers, spans)?;
    Ok(())
}

fn decode_with_buffers(
    frame: &Frame,
    layers: Vec<Layer>,
    spans: Vec<LayerSpan>,
) -> Result<Packet, CaptureDecodeError> {
    let bytes = frame.data();
    let link = frame.origin().map_or(1, |o| o.interface.link_type);
    let (version, offset) = match link {
        1 => {
            return Ok(decode_ethernet(
                bytes,
                DecodeProfile::Current,
                layers,
                spans,
            )?);
        }
        // NULL uses the capturing host's byte order. LOOP uses network order.
        0 | 108 => {
            let family = bytes.first_chunk::<4>().ok_or(DecodeError::Truncated {
                layer: "loopback",
                offset: 0,
            })?;
            let af = if link == 0 && frame.origin().is_some_and(|o| o.interface.little_endian) {
                u32::from_le_bytes(*family)
            } else {
                u32::from_be_bytes(*family)
            };
            let version = match af {
                2 => 4,
                10 | 24 | 28 | 30 => 6,
                _ => {
                    return Err(
                        DecodeError::Malformed("unsupported loopback address family").into(),
                    );
                }
            };
            (version, 4)
        }
        101 => (0, 0),
        228 => (4, 0),
        229 => (6, 0),
        _ => return Err(CaptureDecodeError::UnsupportedLinkType(link)),
    };
    let payload = &bytes[offset..];
    let actual = payload.first().ok_or(DecodeError::Truncated {
        layer: "IP",
        offset,
    })? >> 4;
    if version != 0 && version != actual {
        return Err(DecodeError::Malformed("IP version conflicts with capture link type").into());
    }
    let kind = match actual {
        4 => crate::ipv4::ETHER_TYPE,
        6 => crate::ipv6::ETHER_TYPE,
        _ => return Err(DecodeError::Malformed("invalid raw IP version").into()),
    };
    Ok(network_packet(
        payload,
        kind,
        offset,
        layers,
        spans,
        DecodeProfile::Current,
    ))
}
