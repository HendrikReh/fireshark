use fireshark_core::{Frame, FrameDecoder, Layer, LayerSpan, Packet};

use crate::hello::HelloJoiner;
use crate::quic::QuicReader;
use crate::{DecodeError, DecodeProfile, decode_ethernet, network_packet, ppp, sll, wifi};

#[derive(Debug, thiserror::Error)]
pub enum CaptureDecodeError {
    #[error("unsupported capture link type {0}")]
    UnsupportedLinkType(u32),
    #[error(transparent)]
    Decode(#[from] DecodeError),
}

/// Decodes the frames of one capture in order. Dispatches by the declared
/// LINKTYPE, never by the apparent Ethernet payload. Joins TLS hellos that
/// continue in later TCP segments, and decrypts those of QUIC clients.
#[derive(Default)]
pub struct CaptureDecoder {
    hellos: HelloJoiner,
    quic: QuicReader,
    profile: DecodeProfile,
}

impl CaptureDecoder {
    /// Report checksums as v1.0.0 and earlier did: also for packets cut by the
    /// recording or left to the network card, and never for ICMP. Used only
    /// when verifying cases exported by those versions.
    pub fn with_v1_0_checksums() -> Self {
        Self {
            profile: DecodeProfile::OldChecksums,
            ..Self::default()
        }
    }

    /// Read lengths as v1.0.2 and earlier did: check a UDP checksum over the
    /// whole IP payload, and read TLS hellos and their lists past their ends.
    /// Used only when verifying cases exported by those versions.
    pub fn with_v1_0_2_lengths() -> Self {
        Self {
            profile: DecodeProfile::OldLengths,
            ..Self::default()
        }
    }

    /// Read only the visible header of QUIC packets, as v1.0.3 and earlier did.
    /// Used only when verifying cases exported by those versions.
    pub fn with_v1_0_3_quic() -> Self {
        Self {
            profile: DecodeProfile::ClosedQuic,
            ..Self::default()
        }
    }

    /// Replay cases from before DNS over TCP, retaining joined TLS and QUIC.
    pub fn with_udp_dns_only() -> Self {
        Self {
            profile: DecodeProfile::UdpDnsOnly,
            ..Self::default()
        }
    }

    /// Decode one frame like [`decode_frame`], with the rules of this decoder.
    pub fn decode_alone(&self, frame: &Frame) -> Result<Packet, CaptureDecodeError> {
        decode_with_buffers(frame, Vec::new(), Vec::new(), self.profile)
    }
}

impl FrameDecoder for CaptureDecoder {
    type Error = CaptureDecodeError;
    fn decode(&mut self, frame: &Frame) -> Result<Packet, Self::Error> {
        let mut packet = self.decode_alone(frame)?;
        self.hellos.observe(frame, &mut packet, self.profile);
        if self.profile > DecodeProfile::ClosedQuic {
            self.quic.observe(frame, &mut packet);
        }
        Ok(packet)
    }
}

/// Decode one frame on its own. A TLS hello that continues in the next
/// segment is reported as truncated, and one in QUIC stays encrypted.
/// [`CaptureDecoder`] reads both.
pub fn decode_frame(frame: &Frame) -> Result<Packet, CaptureDecodeError> {
    decode_with_buffers(frame, Vec::new(), Vec::new(), DecodeProfile::Current)
}

/// Decode into reusable layer storage. On failure the packet is empty.
#[inline]
pub fn decode_frame_into(frame: &Frame, packet: &mut Packet) -> Result<(), CaptureDecodeError> {
    let (layers, spans) = packet.take_layer_buffers();
    *packet = decode_with_buffers(frame, layers, spans, DecodeProfile::Current)?;
    Ok(())
}

fn decode_with_buffers(
    frame: &Frame,
    layers: Vec<Layer>,
    spans: Vec<LayerSpan>,
    profile: DecodeProfile,
) -> Result<Packet, CaptureDecodeError> {
    let bytes = frame.data();
    let link = frame.origin().map_or(1, |o| o.interface.link_type);
    let (version, offset) = match link {
        1 => {
            return Ok(decode_ethernet(bytes, profile, layers, spans)?);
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
        wifi::LINK_TYPE | wifi::RADIOTAP_LINK_TYPE => {
            return Ok(wifi::decode(
                bytes,
                link == wifi::RADIOTAP_LINK_TYPE,
                frame.original_len().saturating_sub(bytes.len()),
                layers,
                spans,
                profile,
            )?);
        }
        sll::LINK_TYPE | sll::V2_LINK_TYPE => {
            let (layer, ether_type, len) = sll::parse(bytes, link == sll::V2_LINK_TYPE)?;
            let (mut layers, mut spans) = (layers, spans);
            layers.push(Layer::Sll(layer));
            spans.push(LayerSpan { offset: 0, len });
            return Ok(match ether_type {
                Some(kind) => network_packet(&bytes[len..], kind, len, layers, spans, profile),
                None => Packet::with_spans(layers, Vec::new(), spans),
            });
        }
        ppp::LINK_TYPE | ppp::HDLC_LINK_TYPE => match ppp::parse(bytes)? {
            (Some(crate::ipv4::ETHER_TYPE), offset) => (4, offset),
            (Some(_), offset) => (6, offset),
            // Link control frames carry no addresses. List them as unknown.
            (None, _) => return Ok(Packet::with_spans(layers, Vec::new(), spans)),
        },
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
        payload, kind, offset, layers, spans, profile,
    ))
}
