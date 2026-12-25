//! Protocol dissectors for Ethernet, Wi-Fi, PPP, Linux cooked, loopback and raw IP frames.
//!
//! Use [`decode_frame`] for captures or [`decode_packet`] for bytes starting at
//! Ethernet through network (IPv4/IPv6/ARP) to transport (TCP/UDP/ICMP) layers.
//! Each dissector validates its header, extracts typed fields, and reports
//! decode issues (truncation, malformation) rather than panicking.

mod link;
pub use link::{CaptureDecodeError, CaptureDecoder, decode_frame, decode_frame_into};

mod arp;
mod cleartext;
mod dns;
mod error;
mod ethernet;
mod hello;
mod http;
mod icmp;
mod ipv4;
mod ipv6;
mod ppp;
mod quic;
mod sll;
mod tcp;
mod tls;
mod udp;
mod wifi;

pub use error::DecodeError;

use std::net::{Ipv4Addr, Ipv6Addr};

use fireshark_core::{
    CleartextObservation, DecodeIssue, DecodeIssueKind, Layer, LayerSpan, Packet,
};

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

/// Decoding of released versions, oldest first. Each one includes the
/// differences of those after it.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum DecodeProfile {
    /// Before QUIC was introduced.
    LegacyEthernet,
    /// Checksums as reported up to v1.0.0. See [`CaptureDecoder::with_v1_0_checksums`].
    OldChecksums,
    /// Lengths as read up to v1.0.2. See [`CaptureDecoder::with_v1_0_2_lengths`].
    OldLengths,
    #[default]
    Current,
}

pub fn decode_packet(bytes: &[u8]) -> Result<Packet, DecodeError> {
    decode_ethernet(bytes, DecodeProfile::Current, Vec::new(), Vec::new())
}

/// Reproduce Ethernet dissection before QUIC was introduced, including all
/// transport checksums and DNS issues. Used only when verifying schema 1 cases.
pub fn decode_legacy_ethernet(bytes: &[u8]) -> Result<Packet, DecodeError> {
    decode_ethernet(bytes, DecodeProfile::LegacyEthernet, Vec::new(), Vec::new())
}

fn decode_ethernet(
    bytes: &[u8],
    profile: DecodeProfile,
    mut layers: Vec<Layer>,
    mut spans: Vec<LayerSpan>,
) -> Result<Packet, DecodeError> {
    let (ethernet, payload) = ethernet::parse(bytes)?;
    let ether_type = ethernet.ether_type;
    // The common Ethernet/IP path grows to a transport and often an
    // application layer. Allocate both parallel arrays once on this path.
    let capacity = match ether_type {
        ipv4::ETHER_TYPE | ipv6::ETHER_TYPE => 4,
        arp::ETHER_TYPE => 2,
        _ => 1,
    };
    layers.reserve_exact(capacity);
    layers.push(Layer::Ethernet(ethernet));
    spans.reserve_exact(capacity);
    spans.push(LayerSpan {
        offset: 0,
        len: ethernet::HEADER_LEN,
    });
    Ok(network_packet(
        payload,
        ether_type,
        ethernet::HEADER_LEN,
        layers,
        spans,
        profile,
    ))
}

fn network_packet(
    payload: &[u8],
    ether_type: u16,
    offset: usize,
    mut layers: Vec<Layer>,
    mut spans: Vec<LayerSpan>,
    profile: DecodeProfile,
) -> Packet {
    let mut issues = Vec::new();
    let mut observation = None;
    let mut tcp_payload = None;

    match ether_type {
        arp::ETHER_TYPE => {
            append_layer_with_span(
                arp::parse(payload, offset),
                offset,
                LayerSpan {
                    offset,
                    len: arp::HEADER_LEN,
                },
                &mut layers,
                &mut spans,
                &mut issues,
            );
        }
        ipv4::ETHER_TYPE => {
            observation = append_network_layer(
                ipv4::parse(payload, offset),
                offset,
                &mut layers,
                &mut spans,
                &mut issues,
                &mut tcp_payload,
                profile,
            );
        }
        ipv6::ETHER_TYPE => {
            observation = append_network_layer(
                ipv6::parse(payload, offset),
                offset,
                &mut layers,
                &mut spans,
                &mut issues,
                &mut tcp_payload,
                profile,
            );
        }
        _ => {}
    }

    Packet::with_spans(layers, issues, spans)
        .with_cleartext(observation)
        .with_tcp_payload(tcp_payload)
}

fn append_layer_with_span(
    layer: Result<Layer, DecodeError>,
    layer_offset: usize,
    span: LayerSpan,
    layers: &mut Vec<Layer>,
    spans: &mut Vec<LayerSpan>,
    issues: &mut Vec<DecodeIssue>,
) {
    match layer {
        Ok(layer) => {
            layers.push(layer);
            spans.push(span);
        }
        Err(DecodeError::Truncated { offset, .. }) => issues.push(DecodeIssue::truncated(offset)),
        Err(DecodeError::Malformed(_)) => issues.push(DecodeIssue::malformed(layer_offset)),
    }
}

fn transport_span(layer: &Layer, payload_offset: usize) -> LayerSpan {
    let len = match layer {
        Layer::Tcp(tcp) => usize::from(tcp.data_offset) * 4,
        Layer::Udp(_) => 8,
        // `detail.is_some()` means 8 bytes were available and consumed (type + code +
        // checksum + rest-of-header). `None` means only the 4-byte minimum (type + code +
        // checksum) was present. This correctly represents consumed bytes even for
        // unrecognized ICMP types, because `IcmpDetail::Other` is still `Some`.
        Layer::Icmp(icmp) => {
            if icmp.detail.is_some() {
                8
            } else {
                4
            }
        }
        _ => 0,
    };
    LayerSpan {
        offset: payload_offset,
        len,
    }
}

/// Address pair for transport checksum validation.
enum ChecksumAddrs {
    V4(Ipv4Addr, Ipv4Addr),
    V6(Ipv6Addr, Ipv6Addr),
}

/// Locate the transport checksum field and read it.
/// Returns `None` if transport data is too short or protocol is unrecognized.
fn locate_checksum(protocol: u8, transport_bytes: &[u8]) -> Option<u16> {
    if transport_bytes.len() < 8 {
        return None;
    }
    let checksum_offset = match protocol {
        tcp::IP_PROTOCOL => 16,
        udp::IP_PROTOCOL => 6,
        icmp::IPV4_PROTOCOL | icmp::IPV6_PROTOCOL => 2,
        _ => return None,
    };
    if transport_bytes.len() < checksum_offset + 2 {
        return None;
    }
    Some(u16::from_be_bytes([
        transport_bytes[checksum_offset],
        transport_bytes[checksum_offset + 1],
    ]))
}

fn fold(mut sum: u32) -> u32 {
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum
}

/// Fold and verify a ones' complement checksum sum.
fn verify_ones_complement(
    sum: u32,
    transport_bytes: &[u8],
    transport_offset: usize,
    issues: &mut Vec<DecodeIssue>,
) {
    let mut s = sum;
    // Sum transport header + payload.
    for i in (0..transport_bytes.len()).step_by(2) {
        let word = if i + 1 < transport_bytes.len() {
            u16::from_be_bytes([transport_bytes[i], transport_bytes[i + 1]])
        } else {
            u16::from_be_bytes([transport_bytes[i], 0])
        };
        s += word as u32;
    }
    if fold(s) != 0xFFFF {
        issues.push(DecodeIssue::checksum_mismatch(transport_offset));
    }
}

/// Validate a TCP or UDP checksum using the IPv4 pseudo-header, or an ICMP
/// checksum, which has none.
fn validate_transport_checksum_v4(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    transport_bytes: &[u8],
    transport_offset: usize,
    profile: DecodeProfile,
    issues: &mut Vec<DecodeIssue>,
) {
    let Some(checksum) = locate_checksum(protocol, transport_bytes) else {
        return;
    };
    // IPv4 UDP checksum 0 means "not computed" — skip (RFC 768).
    // TCP checksum 0 is technically invalid but skip to avoid false
    // positives from NIC offload.
    if checksum == 0 {
        return;
    }
    let mut sum: u32 = 0;
    if protocol != icmp::IPV4_PROTOCOL {
        let src = source.octets();
        let dst = destination.octets();
        sum += u16::from_be_bytes([src[0], src[1]]) as u32;
        sum += u16::from_be_bytes([src[2], src[3]]) as u32;
        sum += u16::from_be_bytes([dst[0], dst[1]]) as u32;
        sum += u16::from_be_bytes([dst[2], dst[3]]) as u32;
        sum += protocol as u32;
        sum += transport_bytes.len() as u32;
        if left_to_network_card(sum, checksum, profile) {
            return;
        }
    }
    verify_ones_complement(sum, transport_bytes, transport_offset, issues);
}

/// Validate a TCP, UDP or ICMPv6 checksum using the IPv6 pseudo-header (RFC 8200 §8.1).
///
/// Pseudo-header: src (16) + dst (16) + upper-layer length (4) + zeros (3) + next-header (1).
///
/// Unlike IPv4, IPv6 UDP checksum=0 is invalid (RFC 8200 §8.1: "IPv6 receivers
/// MUST discard UDP packets containing a zero checksum"). We flag it as a
/// checksum mismatch. TCP checksum=0 is also invalid but skipped for NIC offload.
fn validate_transport_checksum_v6(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    protocol: u8,
    transport_bytes: &[u8],
    transport_offset: usize,
    profile: DecodeProfile,
    issues: &mut Vec<DecodeIssue>,
) {
    let Some(checksum) = locate_checksum(protocol, transport_bytes) else {
        return;
    };
    if checksum == 0 {
        if protocol == 17 {
            // IPv6 UDP checksum=0 is invalid (RFC 8200 §8.1).
            issues.push(DecodeIssue::checksum_mismatch(transport_offset));
        }
        // TCP checksum=0: skip for NIC offload tolerance.
        return;
    }
    let mut sum: u32 = 0;
    let src = source.octets();
    let dst = destination.octets();
    for i in (0..16).step_by(2) {
        sum += u16::from_be_bytes([src[i], src[i + 1]]) as u32;
        sum += u16::from_be_bytes([dst[i], dst[i + 1]]) as u32;
    }
    // Upper-layer packet length as 32-bit value
    let len = transport_bytes.len() as u32;
    sum += (len >> 16) & 0xFFFF;
    sum += len & 0xFFFF;
    // Next header (protocol) in the low byte of the last 32-bit word
    sum += protocol as u32;
    if left_to_network_card(sum, checksum, profile) {
        return;
    }
    verify_ones_complement(sum, transport_bytes, transport_offset, issues);
}

/// With checksum offload, a packet captured on the sending host holds only the
/// sum of the pseudo-header. The network card fills in the rest afterwards.
fn left_to_network_card(pseudo_header: u32, checksum: u16, profile: DecodeProfile) -> bool {
    profile > DecodeProfile::OldChecksums && fold(pseudo_header) == u32::from(checksum)
}

fn append_network_layer(
    layer: Result<NetworkPayload<'_>, DecodeError>,
    layer_offset: usize,
    layers: &mut Vec<Layer>,
    spans: &mut Vec<LayerSpan>,
    issues: &mut Vec<DecodeIssue>,
    tcp_payload: &mut Option<LayerSpan>,
    profile: DecodeProfile,
) -> Option<CleartextObservation> {
    match layer {
        Ok(NetworkPayload {
            layer,
            protocol,
            payload,
            payload_offset,
            issues: network_issues,
            is_non_initial_fragment,
            is_fragmented,
        }) => {
            let network_span = LayerSpan {
                offset: layer_offset,
                len: payload_offset - layer_offset,
            };
            // Skip checksum validation when this packet carries an incomplete
            // upper-layer payload, as a fragment or cut by the recording.
            // Atomic IPv6 fragments are processed in isolation and still
            // validate checksums.
            let cut = network_issues
                .iter()
                .any(|issue| *issue.kind() == DecodeIssueKind::Truncated);
            let checksum_addrs: Option<ChecksumAddrs> =
                if is_fragmented || (cut && profile > DecodeProfile::OldChecksums) {
                    None
                } else {
                    match &layer {
                        Layer::Ipv4(ipv4) => Some(ChecksumAddrs::V4(ipv4.source, ipv4.destination)),
                        Layer::Ipv6(ipv6) => Some(ChecksumAddrs::V6(ipv6.source, ipv6.destination)),
                        _ => None,
                    }
                };
            layers.push(layer);
            spans.push(network_span);
            issues.extend(network_issues);
            if payload.is_empty() || is_non_initial_fragment {
                return None;
            }
            let parse_transport =
                |result: Result<Layer, DecodeError>,
                 layers: &mut Vec<Layer>,
                 spans: &mut Vec<LayerSpan>,
                 issues: &mut Vec<DecodeIssue>| {
                    let span = match &result {
                        Ok(layer) => transport_span(layer, payload_offset),
                        Err(_) => LayerSpan {
                            offset: payload_offset,
                            len: 0,
                        },
                    };
                    append_layer_with_span(result, payload_offset, span, layers, spans, issues);
                };
            match protocol {
                tcp::IP_PROTOCOL => {
                    parse_transport(tcp::parse(payload, payload_offset), layers, spans, issues);
                }
                udp::IP_PROTOCOL => {
                    parse_transport(udp::parse(payload, payload_offset), layers, spans, issues);
                }
                icmp::IPV4_PROTOCOL | icmp::IPV6_PROTOCOL => {
                    let v6 = protocol == icmp::IPV6_PROTOCOL;
                    parse_transport(
                        icmp::parse(payload, payload_offset, v6),
                        layers,
                        spans,
                        issues,
                    );
                }
                _ => {}
            }

            // Validate the checksum after the transport decode. A UDP datagram
            // can be shorter than the IP payload.
            let datagram = match layers.last() {
                Some(Layer::Udp(udp)) if profile > DecodeProfile::OldLengths => {
                    payload.get(..usize::from(udp.length))
                }
                _ => Some(payload),
            };
            if checksum_addrs.is_some() && datagram.is_none() {
                issues.push(DecodeIssue::truncated(payload_offset + payload.len()));
            }
            if let (Some(addrs), Some(datagram)) = (checksum_addrs, datagram) {
                let checks = |icmp| match protocol {
                    tcp::IP_PROTOCOL | udp::IP_PROTOCOL => true,
                    _ => protocol == icmp && profile > DecodeProfile::OldChecksums,
                };
                match addrs {
                    ChecksumAddrs::V4(src, dst) if checks(icmp::IPV4_PROTOCOL) => {
                        validate_transport_checksum_v4(
                            src,
                            dst,
                            protocol,
                            datagram,
                            payload_offset,
                            profile,
                            issues,
                        );
                    }
                    ChecksumAddrs::V6(src, dst) if checks(icmp::IPV6_PROTOCOL) => {
                        validate_transport_checksum_v6(
                            src,
                            dst,
                            protocol,
                            datagram,
                            payload_offset,
                            profile,
                            issues,
                        );
                    }
                    _ => {}
                }
            }

            // Application-layer dispatch: attempt to decode protocols above transport.
            // Extract port info and span details before the mutable borrow.
            let app_dispatch_info = layers.last().and_then(|last_transport| {
                let (src_port, dst_port, hdr_len, is_tcp) = match last_transport {
                    Layer::Udp(udp) => (
                        udp.source_port,
                        udp.destination_port,
                        udp::HEADER_LEN,
                        false,
                    ),
                    Layer::Tcp(tcp) => (
                        tcp.source_port,
                        tcp.destination_port,
                        usize::from(tcp.data_offset) * 4,
                        true,
                    ),
                    _ => return None,
                };
                let last_span = spans.last()?;
                let transport_end = last_span.offset + last_span.len;
                let app_payload_start = transport_end.saturating_sub(payload_offset);
                let app_payload_len = if is_tcp {
                    payload.len().saturating_sub(app_payload_start)
                } else {
                    // For UDP, respect the declared length field
                    let declared = match last_transport {
                        Layer::Udp(udp) => usize::from(udp.length).saturating_sub(hdr_len),
                        _ => 0,
                    };
                    declared.min(payload.len().saturating_sub(app_payload_start))
                };
                let app_payload_end = app_payload_start + app_payload_len;
                if transport_end > payload_offset
                    && app_payload_start <= app_payload_end
                    && app_payload_end <= payload.len()
                {
                    Some((src_port, dst_port, transport_end, app_payload_end, is_tcp))
                } else {
                    None
                }
            });
            if let Some((src_port, dst_port, transport_end, app_payload_end, is_tcp)) =
                app_dispatch_info
            {
                let app_payload = &payload[transport_end - payload_offset..app_payload_end];
                if !app_payload.is_empty() {
                    let app_span = LayerSpan {
                        offset: transport_end,
                        len: app_payload.len(),
                    };
                    if !is_tcp && (src_port == dns::UDP_PORT || dst_port == dns::UDP_PORT) {
                        match dns::parse(app_payload, transport_end) {
                            Ok((layer, app_issues)) => {
                                layers.push(layer);
                                spans.push(app_span);
                                issues.extend(app_issues);
                            }
                            Err(DecodeError::Truncated { offset, .. }) => {
                                issues.push(DecodeIssue::truncated(offset));
                            }
                            Err(DecodeError::Malformed(_)) => {
                                issues.push(DecodeIssue::malformed(transport_end));
                            }
                        }
                    } else if !is_tcp
                        && profile != DecodeProfile::LegacyEthernet
                        && quic::candidate(app_payload)
                    {
                        append_layer_with_span(
                            quic::parse(app_payload, transport_end),
                            transport_end,
                            app_span,
                            layers,
                            spans,
                            issues,
                        );
                    } else if is_tcp
                        && app_payload.len() >= 9
                        && app_payload[0] == 0x16
                        && app_payload[1] == 0x03
                        && app_payload[2] <= 0x03
                        && (app_payload[5] == 0x01 || app_payload[5] == 0x02)
                    {
                        match tls::parse(app_payload, transport_end, profile) {
                            Ok((layer, app_issues)) => {
                                layers.push(layer);
                                spans.push(app_span);
                                issues.extend(app_issues);
                            }
                            Err(DecodeError::Truncated { offset, .. }) => {
                                issues.push(DecodeIssue::truncated(offset));
                            }
                            Err(DecodeError::Malformed(_)) => {
                                issues.push(DecodeIssue::malformed(transport_end));
                            }
                        }
                    } else if is_tcp && http::is_http_signature(app_payload) {
                        append_layer_with_span(
                            http::parse(app_payload, transport_end),
                            transport_end,
                            app_span,
                            layers,
                            spans,
                            issues,
                        );
                    }
                    if is_tcp && !is_fragmented {
                        *tcp_payload = Some(app_span);
                        return cleartext::observe(layers.last()?, dst_port, app_payload);
                    }
                }
            }
        }
        Err(error) => {
            append_layer_with_span(
                Err(error),
                layer_offset,
                LayerSpan {
                    offset: layer_offset,
                    len: 0,
                },
                layers,
                spans,
                issues,
            );
        }
    }
    None
}
