//! Packet-local selection. First match wins, including a match that produces
//! an error. CaptureDecoder owns the separate TLS and QUIC continuation state.

use fireshark_core::{DecodeIssue, Layer, LayerSpan};

use crate::{DecodeError, DecodeProfile, dns, http, quic, tls};

#[derive(Clone, Copy)]
pub(super) enum Parent {
    Udp {
        source: u16,
        destination: u16,
    },
    Tcp {
        source: u16,
        destination: u16,
        complete: bool,
    },
}

/// The transport header has already been checked and measured. Do not feed
/// UDP padding, or bytes past a shortened datagram, to a detector.
pub(super) struct Payload<'a> {
    pub parent: Parent,
    pub span: LayerSpan,
    pub bytes: &'a [u8],
}

impl<'a> Payload<'a> {
    pub fn from_transport(
        layer: &Layer,
        header: LayerSpan,
        transport: &'a [u8],
        complete: bool,
    ) -> Option<Self> {
        let (parent, transport) = match layer {
            Layer::Udp(udp) => (
                Parent::Udp {
                    source: udp.source_port,
                    destination: udp.destination_port,
                },
                &transport[..transport.len().min(usize::from(udp.length))],
            ),
            Layer::Tcp(tcp) => (
                Parent::Tcp {
                    source: tcp.source_port,
                    destination: tcp.destination_port,
                    complete,
                },
                transport,
            ),
            _ => return None,
        };
        let bytes = transport.get(header.len..)?;
        if bytes.is_empty() {
            return None;
        }
        let span = LayerSpan {
            offset: header.offset + header.len,
            len: bytes.len(),
        };
        Some(Self {
            parent,
            span,
            bytes,
        })
    }

    fn select(&self, profile: DecodeProfile) -> Option<Rule> {
        let rules = match self.parent {
            Parent::Udp { .. } => UDP,
            Parent::Tcp { .. } => TCP,
        };
        rules
            .iter()
            .copied()
            .find(|rule| rule.accepts(self, profile))
    }

    pub fn decode(
        &self,
        profile: DecodeProfile,
        issues: &mut Vec<DecodeIssue>,
    ) -> Option<(Result<Layer, DecodeError>, LayerSpan)> {
        let bytes = self.bytes;
        let offset = self.span.offset;
        let collect = |(layer, warnings): (Layer, Vec<DecodeIssue>)| {
            issues.extend(warnings);
            layer
        };
        let mut span = self.span;
        let result = match self.select(profile)? {
            DNS_TCP => {
                span.offset += dns::TCP_PREFIX;
                span.len -= dns::TCP_PREFIX;
                Ok(dns::parse_tcp(&bytes[dns::TCP_PREFIX..], span.offset)?)
            }
            DNS => dns::parse(bytes, offset).map(collect),
            HTTP => http::parse(bytes, offset),
            TLS => tls::parse(bytes, offset, profile).map(collect),
            QUIC => quic::parse(bytes, offset),
        };
        Some((result, span))
    }
}

/// Keep packet-only parsers distinct from those with a second, ordered
/// capture pass. The latter must still decode a frame in isolation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rule {
    PacketOnly(PacketParser),
    WithCapture(CaptureParser),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PacketParser {
    Dns,
    DnsTcp,
    Http,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CaptureParser {
    TlsHello,
    QuicLongHeader,
}

const DNS: Rule = Rule::PacketOnly(PacketParser::Dns);
const DNS_TCP: Rule = Rule::PacketOnly(PacketParser::DnsTcp);
const HTTP: Rule = Rule::PacketOnly(PacketParser::Http);
const TLS: Rule = Rule::WithCapture(CaptureParser::TlsHello);
const QUIC: Rule = Rule::WithCapture(CaptureParser::QuicLongHeader);

// Order is precedence within the parent. There is no cross-transport scan.
const UDP: &[Rule] = &[DNS, QUIC];
const TCP: &[Rule] = &[TLS, HTTP, DNS_TCP];

impl Rule {
    /// Minimum to claim a payload, independent of the full parser header.
    const fn minimum(self) -> usize {
        match self {
            DNS => 1,
            DNS_TCP => dns::MIN_TCP_PAYLOAD,
            HTTP => http::MIN_PAYLOAD_LEN,
            TLS => tls::MIN_RECORD_LEN,
            QUIC => quic::VERSION_PREFIX_LEN,
        }
    }

    fn accepts(self, payload: &Payload<'_>, profile: DecodeProfile) -> bool {
        let bytes = payload.bytes;
        if bytes.len() < self.minimum() {
            return false;
        }
        match self {
            // Even one byte on either DNS port claims the datagram. The
            // parser reports a short header, rather than trying QUIC next.
            DNS => matches!(
                payload.parent,
                Parent::Udp {
                    source: dns::PORT,
                    ..
                } | Parent::Udp {
                    destination: dns::PORT,
                    ..
                }
            ),
            DNS_TCP => {
                matches!(payload.parent, Parent::Tcp { source, destination, complete: true }
                    if source == dns::PORT || destination == dns::PORT)
                    && profile == DecodeProfile::Current
                    && dns::tcp_candidate(bytes)
            }
            HTTP => http::is_http_signature(bytes),
            TLS => tls::is_hello(bytes),
            QUIC => profile != DecodeProfile::LegacyEthernet && quic::candidate(bytes),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{decode_legacy_ethernet, decode_packet};

    fn selected(parent: Parent, bytes: &[u8]) -> Option<Rule> {
        Payload {
            parent,
            bytes,
            span: LayerSpan {
                offset: 0,
                len: bytes.len(),
            },
        }
        .select(DecodeProfile::Current)
    }

    #[test]
    fn signatures_require_their_parent_and_minimum_prefix() {
        let tcp = Parent::Tcp {
            source: 8080,
            destination: 53,
            complete: true,
        };
        let udp = Parent::Udp {
            source: 8080,
            destination: 443,
        };
        let dns = Parent::Udp {
            source: 53,
            destination: 443,
        };
        let tls =
            &include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp_tls_client_hello.bin")[54..];
        let quic = &include_bytes!("../../../fixtures/bytes/ethernet_ipv4_udp_quic.bin")[42..];
        for (parent, payload, expected) in [
            (tcp, b"GET ".as_slice(), HTTP),
            (tcp, tls, TLS),
            (udp, quic, QUIC),
            (dns, quic, DNS),
        ] {
            let minimum = expected.minimum();
            assert_eq!(selected(parent, &payload[..minimum - 1]), None);
            assert_eq!(selected(parent, &payload[..minimum]), Some(expected));
        }
        assert_eq!(selected(udp, b"GET / HTTP/1.1"), None);
        assert_eq!(selected(udp, tls), None);
        assert_eq!(selected(tcp, quic), None);
        assert_eq!(selected(tcp, b"GETX"), None);
        assert_eq!(selected(tcp, b"HTTP/"), Some(HTTP));
    }

    #[test]
    fn either_dns_port_claims_a_quic_candidate_even_if_dns_is_truncated() {
        let original = include_bytes!("../../../fixtures/bytes/ethernet_ipv4_udp_quic.bin");
        assert!(matches!(
            decode_packet(original).unwrap().layers().last(),
            Some(Layer::Quic(_))
        ));
        assert!(matches!(
            decode_legacy_ethernet(original).unwrap().layers().last(),
            Some(Layer::Udp(_))
        ));
        for port in [34, 36] {
            let mut frame = *original;
            frame[port..port + 2].copy_from_slice(&dns::PORT.to_be_bytes());
            assert!(matches!(
                decode_packet(&frame).unwrap().layers().last(),
                Some(Layer::Dns(_))
            ));
            // Five payload bytes can identify QUIC but cannot form a DNS header.
            // Leave all the trailing bytes present as padding.
            frame[38..40].copy_from_slice(&13u16.to_be_bytes());
            let packet = decode_packet(&frame).unwrap();
            assert!(matches!(packet.layers().last(), Some(Layer::Udp(_))));
            assert_eq!(packet.issues().last(), Some(&DecodeIssue::truncated(47)));
            frame[38..40].copy_from_slice(&8u16.to_be_bytes());
            let empty = decode_packet(&frame).unwrap();
            assert!(matches!(empty.layers().last(), Some(Layer::Udp(_))));
            assert!(empty.issues().is_empty());
        }
    }
}
