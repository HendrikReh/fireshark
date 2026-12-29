//! One-line packet summaries for display in list views.

use std::time::Duration;

use crate::Frame;
use crate::{Layer, Packet, format_mac};

/// A human-readable summary of a single captured packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketSummary {
    pub protocol: String,
    pub length: usize,
    pub source: String,
    pub destination: String,
    pub timestamp: Option<Duration>,
}

impl From<&Frame> for PacketSummary {
    fn from(frame: &Frame) -> Self {
        Self {
            protocol: frame.protocol().to_string(),
            length: frame.captured_len(),
            source: String::new(),
            destination: String::new(),
            timestamp: frame.timestamp(),
        }
    }
}

impl PacketSummary {
    /// Build a summary from a decoded packet and its originating frame.
    pub fn from_packet(packet: &Packet, frame: &Frame) -> Self {
        let protocol = packet
            .layers()
            .iter()
            .rev()
            .find_map(|layer| match layer {
                Layer::Unknown | Layer::Ethernet(_) | Layer::Sll(_) => None,
                // A hello without a TLS record is inside a QUIC packet.
                Layer::TlsClientHello(hello) if hello.record_version.is_none() => None,
                other => Some(other.name()),
            })
            .unwrap_or("Unknown")
            .to_string();

        let (source, destination) = format_endpoints(packet);

        Self {
            protocol,
            length: frame.captured_len(),
            source,
            destination,
            timestamp: frame.timestamp(),
        }
    }
}

/// Extract formatted source/destination strings from the last (innermost)
/// network layer, consistent with `Packet::transport_endpoints()`
/// and `Packet::transport_ports()`. Frames without a readable network layer,
/// such as most monitored Wi-Fi frames, fall back to MAC addresses.
fn format_endpoints(packet: &Packet) -> (String, String) {
    let ports = packet.transport_ports();
    for layer in packet.layers().iter().rev() {
        match layer {
            Layer::Ipv4(layer) => {
                return (
                    append_port(layer.source.to_string(), ports.map(|ports| ports.0)),
                    append_port(layer.destination.to_string(), ports.map(|ports| ports.1)),
                );
            }
            Layer::Ipv6(layer) => {
                return (
                    append_port(layer.source.to_string(), ports.map(|ports| ports.0)),
                    append_port(layer.destination.to_string(), ports.map(|ports| ports.1)),
                );
            }
            Layer::Arp(layer) => {
                return (
                    layer.sender_protocol_addr.to_string(),
                    layer.target_protocol_addr.to_string(),
                );
            }
            Layer::Ethernet(layer) => {
                return (format_mac(layer.source), format_mac(layer.destination));
            }
            Layer::Sll(layer) => {
                return (
                    layer.source.map(format_mac).unwrap_or_default(),
                    String::new(),
                );
            }
            Layer::Wifi(layer) => {
                let text = |mac: Option<[u8; 6]>| mac.map(format_mac).unwrap_or_default();
                return (text(layer.source), text(layer.destination));
            }
            _ => {}
        }
    }

    (String::new(), String::new())
}

fn append_port(address: String, port: Option<u16>) -> String {
    match port {
        Some(port) if address.contains(':') => format!("[{address}]:{port}"),
        Some(port) => format!("{address}:{port}"),
        None if address.contains(':') => format!("[{address}]"),
        None => address,
    }
}
