//! One-line packet summaries for display in list views.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::Frame;
use crate::{Layer, Packet};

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
        let protocol = packet.protocol().to_owned();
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
/// network layer, consistent with `extract_transport_tuple` in `stream.rs`
/// and `Packet::transport_ports()`.
fn format_endpoints(packet: &Packet) -> (String, String) {
    let ports = packet.transport_ports();
    for layer in packet.layers().iter().rev() {
        match layer {
            Layer::Ipv4(ip) => return format_pair(ip.source.into(), ip.destination.into(), ports),
            Layer::Ipv6(ip) => return format_pair(ip.source.into(), ip.destination.into(), ports),
            Layer::Arp(layer) => {
                return (
                    layer.sender_protocol_addr.to_string(),
                    layer.target_protocol_addr.to_string(),
                );
            }
            _ => {}
        }
    }

    (String::new(), String::new())
}

fn format_pair(source: IpAddr, destination: IpAddr, ports: Option<(u16, u16)>) -> (String, String) {
    match ports {
        Some((src, dst)) => (
            SocketAddr::new(source, src).to_string(),
            SocketAddr::new(destination, dst).to_string(),
        ),
        None => {
            let bare = |ip| match ip {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            };
            (bare(source), bare(destination))
        }
    }
}
