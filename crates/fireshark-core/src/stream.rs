//! TCP/UDP conversation tracking by canonical 5-tuple.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use crate::{DecodedFrame, Layer, TcpLayer};

/// Canonical 5-tuple identifying a bidirectional conversation.
///
/// Both directions normalize to the same key: the "lower" endpoint
/// (by `(addr, port)` lexicographic order) always occupies `addr_lo`/`port_lo`.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
pub struct StreamKey {
    pub addr_lo: IpAddr,
    pub port_lo: u16,
    pub addr_hi: IpAddr,
    pub port_hi: u16,
    pub protocol: u8,
}

impl StreamKey {
    /// Create a normalized key from source/destination addresses and ports.
    ///
    /// The lower `(addr, port)` pair is placed first so that both directions
    /// of the same conversation produce the same key. The ordering compares
    /// `IpAddr` values directly, which places all IPv4 before IPv6 by variant
    /// discriminant. This is fine because real connections never mix IP versions.
    pub fn new(
        src_addr: IpAddr,
        src_port: u16,
        dst_addr: IpAddr,
        dst_port: u16,
        protocol: u8,
    ) -> Self {
        if (src_addr, src_port) <= (dst_addr, dst_port) {
            Self {
                addr_lo: src_addr,
                port_lo: src_port,
                addr_hi: dst_addr,
                port_hi: dst_port,
                protocol,
            }
        } else {
            Self {
                addr_lo: dst_addr,
                port_lo: dst_port,
                addr_hi: src_addr,
                port_hi: src_port,
                protocol,
            }
        }
    }

    /// Protocol name for display.
    pub fn protocol_name(&self) -> &'static str {
        match self.protocol {
            6 => "TCP",
            17 => "UDP",
            _ => "Unknown",
        }
    }
}

/// Per-stream statistics accumulated during iteration.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct StreamMetadata {
    pub id: u32,
    pub key: StreamKey,
    pub packet_count: usize,
    pub byte_count: usize,
    pub first_seen: Option<Duration>,
    pub last_seen: Option<Duration>,
    /// Bitwise OR of all TCP flag bytes seen in this stream.
    pub tcp_flags_seen: u8,
    /// Whether a SYN+ACK packet was observed in this stream.
    pub syn_ack_seen: bool,
    /// Count of packets with RST flag set.
    pub rst_count: u16,
}

/// Only the current connection for a tuple needs handshake state. Older
/// connections retain their own metadata and packet IDs.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub struct ActiveStream {
    id: u32,
    initial_seq: [Option<u32>; 2],
    closing: bool,
}

impl ActiveStream {
    fn starts_connection(&self, tcp: &TcpLayer, side: usize) -> bool {
        if !tcp.flags.syn {
            // FIN/ACK tails, retransmissions and ordinary data cannot by
            // themselves establish a new connection.
            return false;
        }
        if self.closing || self.initial_seq == [None, None] {
            return true;
        }
        // An unseen direction may be the peer's SYN+ACK or a simultaneous
        // open. An observed SYN is stronger evidence than an inferred ISN.
        self.initial_seq[side].is_some_and(|seq| seq != tcp.seq)
    }

    fn observe(&mut self, tcp: &TcpLayer, side: usize) {
        if tcp.flags.syn {
            self.initial_seq[side] = Some(tcp.seq);
            if tcp.flags.ack {
                // Capture may begin with the reply. Account for SYN consuming
                // one sequence number, including at the u32 wrap boundary.
                self.initial_seq[1 - side].get_or_insert(tcp.ack.wrapping_sub(1));
            }
        }
        self.closing |= tcp.flags.fin || tcp.flags.rst;
    }
}

/// The connection boundary decision shared by the streaming and disk-backed trackers.
pub struct StreamObservation<'a> {
    pub key: StreamKey,
    tcp: Option<&'a TcpLayer>,
    side: usize,
}

impl<'a> StreamObservation<'a> {
    pub fn from_frame(decoded: &'a DecodedFrame) -> Option<Self> {
        let (src, dst, protocol) = decoded.packet().transport_endpoints()?;
        let key = StreamKey::new(src.ip(), src.port(), dst.ip(), dst.port(), protocol);

        let tcp = decoded
            .packet()
            .layers()
            .iter()
            .find_map(|layer| match layer {
                Layer::Tcp(tcp) => Some(tcp),
                _ => None,
            });
        let side = usize::from((src.ip(), src.port()) != (key.addr_lo, key.port_lo));
        Some(Self { key, tcp, side })
    }

    pub fn starts_connection(&self, active: &ActiveStream) -> bool {
        self.tcp
            .is_some_and(|t| active.starts_connection(t, self.side))
    }

    pub fn observe(&self, active: &mut ActiveStream) {
        if let Some(tcp) = self.tcp {
            active.observe(tcp, self.side);
        }
    }
}

impl StreamMetadata {
    pub fn new(id: u32, key: StreamKey) -> Self {
        StreamMetadata {
            id,
            key,
            packet_count: 0,
            byte_count: 0,
            first_seen: None,
            last_seen: None,
            tcp_flags_seen: 0,
            syn_ack_seen: false,
            rst_count: 0,
        }
    }

    pub fn observe(&mut self, decoded: &DecodedFrame, observation: &StreamObservation<'_>) {
        let tcp = observation.tcp;
        self.packet_count += 1;
        self.byte_count += decoded.frame().captured_len();
        // Captures can be out of order, and some packets have no timestamp.
        if let Some(ts) = decoded.frame().timestamp() {
            self.first_seen = Some(self.first_seen.map_or(ts, |first| first.min(ts)));
            self.last_seen = Some(self.last_seen.map_or(ts, |last| last.max(ts)));
        }

        if let Some(tcp) = tcp {
            let flags_byte = (tcp.flags.fin as u8)
                | ((tcp.flags.syn as u8) << 1)
                | ((tcp.flags.rst as u8) << 2)
                | ((tcp.flags.psh as u8) << 3)
                | ((tcp.flags.ack as u8) << 4)
                | ((tcp.flags.urg as u8) << 5)
                | ((tcp.flags.ece as u8) << 6)
                | ((tcp.flags.cwr as u8) << 7);
            self.tcp_flags_seen |= flags_byte;
            if tcp.flags.syn && tcp.flags.ack {
                self.syn_ack_seen = true;
            }
            if tcp.flags.rst {
                self.rst_count = self.rst_count.saturating_add(1);
            }
        }
    }
}

/// Assigns monotonically increasing IDs to TCP connections and UDP tuples.
#[derive(Debug, Clone)]
pub struct StreamTracker {
    streams: HashMap<(u32, u32, StreamKey), ActiveStream>,
    metadata: Vec<StreamMetadata>,
}

impl StreamTracker {
    /// Create an empty tracker.
    pub fn new() -> Self {
        Self {
            streams: HashMap::new(),
            metadata: Vec::new(),
        }
    }

    /// Assign a stream ID to the given decoded frame.
    ///
    /// Returns `None` if the packet has no IP + transport layer pair
    /// (e.g. ARP, ICMP-only, or Ethernet-only).
    pub fn assign(&mut self, decoded: &DecodedFrame) -> Option<u32> {
        // A tuple may be observed on both sides of a VPN or reused by a
        // subsequent section. Never splice those observations in reassembly.
        let (section, interface) = decoded
            .frame()
            .origin()
            .map(|o| (o.section_id, o.interface_id))
            .unwrap_or_default();
        self.assign_scoped(decoded, section, interface)
    }

    /// Reproduce the capture-wide stream IDs saved in schema 1 Ethernet cases.
    /// Use a separate tracker for this replay so it cannot affect live analysis.
    pub fn assign_legacy(&mut self, decoded: &DecodedFrame) -> Option<u32> {
        self.assign_scoped(decoded, 0, 0)
    }

    fn assign_scoped(
        &mut self,
        decoded: &DecodedFrame,
        section: u32,
        interface: u32,
    ) -> Option<u32> {
        let observation = StreamObservation::from_frame(decoded)?;
        let key = &observation.key;
        let scoped_key = (section, interface, key.clone());
        let id = if let Some(active) = self.streams.get_mut(&scoped_key)
            && !observation.starts_connection(active)
        {
            observation.observe(active);
            active.id
        } else {
            let id = u32::try_from(self.metadata.len()).ok()?;
            let mut active = ActiveStream {
                id,
                ..Default::default()
            };
            observation.observe(&mut active);
            self.streams.insert(scoped_key, active);
            self.metadata
                .push(StreamMetadata::new(id, observation.key.clone()));
            id
        };
        self.metadata[id as usize].observe(decoded, &observation);
        Some(id)
    }

    /// All stream metadata in ID order.
    pub fn streams(&self) -> &[StreamMetadata] {
        &self.metadata
    }

    /// Look up metadata for a single stream.
    pub fn get(&self, stream_id: u32) -> Option<&StreamMetadata> {
        self.metadata.get(stream_id as usize)
    }

    /// Number of distinct streams observed.
    pub fn stream_count(&self) -> usize {
        self.metadata.len()
    }
}

impl Default for StreamTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::{Ipv4Addr, Ipv6Addr};

    // --- StreamKey normalization tests ---

    #[test]
    fn stream_key_normalizes_direction() {
        let a = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

        let forward = StreamKey::new(a, 80, b, 12345, 6);
        let reverse = StreamKey::new(b, 12345, a, 80, 6);

        assert_eq!(forward, reverse);
    }

    #[test]
    fn stream_key_same_addr_different_ports_normalizes() {
        let addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));

        let forward = StreamKey::new(addr, 1000, addr, 2000, 6);
        let reverse = StreamKey::new(addr, 2000, addr, 1000, 6);

        assert_eq!(forward, reverse);
        assert_eq!(forward.port_lo, 1000);
        assert_eq!(forward.port_hi, 2000);
    }

    #[test]
    fn stream_key_different_protocols_differ() {
        let a = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let b = IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8));

        let tcp = StreamKey::new(a, 80, b, 12345, 6);
        let udp = StreamKey::new(a, 80, b, 12345, 17);

        assert_ne!(tcp, udp);
    }

    #[test]
    fn stream_key_ipv6_normalizes() {
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));

        let forward = StreamKey::new(a, 443, b, 51234, 6);
        let reverse = StreamKey::new(b, 51234, a, 443, 6);

        assert_eq!(forward, reverse);
    }

    #[test]
    fn stream_key_protocol_name() {
        let a = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        let b = IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8));

        assert_eq!(StreamKey::new(a, 80, b, 1234, 6).protocol_name(), "TCP");
        assert_eq!(StreamKey::new(a, 53, b, 1234, 17).protocol_name(), "UDP");
        assert_eq!(StreamKey::new(a, 80, b, 1234, 1).protocol_name(), "Unknown");
    }

    // --- StreamTracker tests (no external dependencies) ---

    #[test]
    fn stream_tracker_get_returns_none_for_invalid_id() {
        let tracker = StreamTracker::new();
        assert!(tracker.get(0).is_none());
        assert!(tracker.get(999).is_none());
    }

    #[test]
    fn stream_tracker_default_is_empty() {
        let tracker = StreamTracker::default();
        assert_eq!(tracker.stream_count(), 0);
        assert!(tracker.streams().is_empty());
    }
}
