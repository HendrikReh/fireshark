//! Protocol dissectors for Ethernet-framed packet decoding.
//!
//! The main entry point is [`decode_packet`], which chains dissectors from
//! Ethernet through network (IPv4/IPv6/ARP) to transport (TCP/UDP/ICMP) layers.
//! Each dissector validates its header, extracts typed fields, and reports
//! decode issues (truncation, malformation) rather than panicking.

mod arp;
mod dns;
mod error;
mod ethernet;
mod http;
mod icmp;
mod ipv4;
mod ipv6;
mod tcp;
mod tls;
mod udp;

pub use error::DecodeError;

use fireshark_core::{DecodeIssue, Layer, LayerSpan, Packet};

/// Internal result from network-layer dissectors (IPv4, IPv6).
///
/// Carries the decoded layer, the transport protocol number, a payload
/// slice for the next dissector, and the absolute byte offset from
/// frame start where the payload begins. The `issues` vec collects
/// soft warnings (e.g., truncation detected from declared vs actual length).
pub(crate) struct NetworkPayload<'a> {
    /// The decoded network layer (e.g., `Layer::Ipv4`, `Layer::Ipv6`).
    pub(crate) layer: Layer,
    /// Transport protocol number: IPv4 `Protocol` field or IPv6 `Next Header`.
    pub(crate) protocol: u8,
    /// Payload bytes after the network header, up to the declared packet length.
    pub(crate) payload: &'a [u8],
    /// Absolute byte offset from frame start where `payload` begins.
    /// Used for transport-layer truncation error offsets and `LayerSpan` computation.
    pub(crate) payload_offset: usize,
    /// Soft decode issues (e.g., declared length exceeds captured bytes).
    pub(crate) issues: Vec<DecodeIssue>,
    /// True if this is a non-initial fragment (IPv4 fragment_offset > 0 or
    /// IPv6 Fragment header with offset > 0). Transport decode should be
    /// suppressed because the payload is fragment data, not a transport header.
    pub(crate) is_non_initial_fragment: bool,
    /// True if this packet is part of a fragmented upper-layer packet whose
    /// transport checksum cannot be validated from the carried bytes alone.
    /// Atomic IPv6 fragments (offset=0, M=0) are excluded because they carry
    /// the complete upper-layer payload and are processed in isolation.
    pub(crate) is_fragmented: bool,
}

pub fn decode_packet(bytes: &[u8]) -> Result<Packet, DecodeError> {
    let (ethernet, payload) = ethernet::parse(bytes)?;
    let ether_type = ethernet.ether_type;
    let mut packet = DecodedLayers::default();
    packet.push(Layer::Ethernet(ethernet), 0, ethernet::HEADER_LEN);

    let offset = ethernet::HEADER_LEN;
    match ether_type {
        arp::ETHER_TYPE => match arp::parse(payload, offset) {
            Ok(layer) => packet.push(layer, offset, arp::HEADER_LEN),
            Err(error) => packet.record_error(error, offset),
        },
        ipv4::ETHER_TYPE => packet.network(ipv4::parse(payload, offset), offset),
        ipv6::ETHER_TYPE => packet.network(ipv6::parse(payload, offset), offset),
        _ => {}
    }
    Ok(Packet::with_spans(
        packet.layers,
        packet.issues,
        packet.spans,
    ))
}

/// Keep layer ordering and byte spans in sync, including on partial decodes.
#[derive(Default)]
struct DecodedLayers {
    layers: Vec<Layer>,
    spans: Vec<LayerSpan>,
    issues: Vec<DecodeIssue>,
}

impl DecodedLayers {
    fn push(&mut self, layer: Layer, offset: usize, len: usize) {
        self.layers.push(layer);
        self.spans.push(LayerSpan { offset, len });
    }

    fn record_error(&mut self, error: DecodeError, layer_offset: usize) {
        self.issues.push(match error {
            DecodeError::Truncated { offset, .. } => DecodeIssue::truncated(offset),
            DecodeError::Malformed(_) => DecodeIssue::malformed(layer_offset),
        });
    }

    fn network(&mut self, result: Result<NetworkPayload<'_>, DecodeError>, offset: usize) {
        let network = match result {
            Ok(layer) => layer,
            Err(error) => return self.record_error(error, offset),
        };
        let NetworkPayload {
            layer,
            protocol,
            payload,
            payload_offset,
            issues,
            is_non_initial_fragment,
            is_fragmented,
        } = network;
        let truncated = issues
            .iter()
            .any(|issue| matches!(issue.kind(), fireshark_core::DecodeIssueKind::Truncated));
        self.issues.extend(issues);
        self.push(layer, offset, payload_offset - offset);
        if is_non_initial_fragment || payload.is_empty() {
            return;
        }

        let parsed = match protocol {
            tcp::IP_PROTOCOL => tcp::parse(payload, payload_offset),
            udp::IP_PROTOCOL => udp::parse(payload, payload_offset),
            icmp::IPV4_PROTOCOL | icmp::IPV6_PROTOCOL => icmp::parse(payload, payload_offset),
            _ => return,
        };
        let transport = match parsed {
            Ok(transport) => transport,
            Err(error) => return self.record_error(error, payload_offset),
        };

        // Both the checksum and application data stop at the declared UDP length.
        let (header_len, declared_len) = match &transport {
            Layer::Tcp(tcp) => (usize::from(tcp.data_offset) * 4, payload.len()),
            Layer::Udp(udp) => (udp::HEADER_LEN, usize::from(udp.length)),
            Layer::Icmp(icmp) => {
                let len = if icmp.detail.is_some() { 8 } else { 4 };
                return self.push(transport, payload_offset, len);
            }
            _ => return,
        };
        let bytes = &payload[..declared_len.min(payload.len())];
        if !is_fragmented && !truncated {
            if declared_len > payload.len() {
                self.issues
                    .push(DecodeIssue::truncated(payload_offset + payload.len()));
            } else if let Some(ip) = self.layers.last()
                && !transport_checksum_valid(ip, protocol, bytes)
            {
                self.issues
                    .push(DecodeIssue::checksum_mismatch(payload_offset));
            }
        }

        let offset = payload_offset + header_len;
        let app = bytes.get(header_len..).unwrap_or_default();
        let parsed = match &transport {
            Layer::Udp(udp)
                if !app.is_empty()
                    && (udp.source_port == dns::UDP_PORT
                        || udp.destination_port == dns::UDP_PORT) =>
            {
                Some(dns::parse(app, offset))
            }
            Layer::Tcp(_) if tls::is_hello(app) => Some(tls::parse(app, offset)),
            Layer::Tcp(_) if http::is_http_signature(app) => {
                Some(http::parse(app, offset).map(|layer| (layer, Vec::new())))
            }
            _ => None,
        };
        self.push(transport, payload_offset, header_len);
        match parsed {
            Some(Ok((layer, issues))) => {
                self.push(layer, offset, app.len());
                self.issues.extend(issues);
            }
            Some(Err(error)) => self.record_error(error, offset),
            None => {}
        }
    }
}

fn word_sum(bytes: &[u8]) -> u32 {
    let (words, tail) = bytes.as_chunks::<2>();
    let sum = words
        .iter()
        .map(|&word| u32::from(u16::from_be_bytes(word)))
        .sum::<u32>();
    sum + (u32::from(tail.first().copied().unwrap_or(0)) << 8)
}

fn checksum_valid(mut sum: u32) -> bool {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// The validated TCP/UDP header always contains the checksum field.
/// IPv4 and IPv6 pseudo-headers share the same protocol and length contribution
/// for the non-jumbo payloads supported by the native decoder.
fn transport_checksum_valid(ip: &Layer, protocol: u8, bytes: &[u8]) -> bool {
    let offset = if protocol == tcp::IP_PROTOCOL { 16 } else { 6 };
    if bytes.get(offset..offset + 2) == Some(&[0, 0]) {
        // Allow NIC offload for TCP and optional checksums for IPv4 UDP.
        return protocol != udp::IP_PROTOCOL || !matches!(ip, Layer::Ipv6(_));
    }
    let addresses = match ip {
        Layer::Ipv4(ip) => word_sum(&ip.source.octets()) + word_sum(&ip.destination.octets()),
        Layer::Ipv6(ip) => word_sum(&ip.source.octets()) + word_sum(&ip.destination.octets()),
        _ => return false,
    };
    checksum_valid(addresses + u32::from(protocol) + bytes.len() as u32 + word_sum(bytes))
}
