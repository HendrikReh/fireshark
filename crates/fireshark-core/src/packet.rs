//! Decoded packet model holding protocol layers, decode issues, and byte spans.

use std::net::{IpAddr, SocketAddr};

use crate::{DecodeIssue, Layer};

/// A recognized application message. Never copy credential values into metadata.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord,
)]
pub enum CleartextObservation {
    HttpRequest,
    HttpAuthorization,
    FtpPass,
    Pop3Pass,
    ImapLogin,
    TelnetNegotiation,
}

/// Byte range of a single protocol layer within the raw frame data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerSpan {
    pub offset: usize,
    pub len: usize,
}

/// A fully decoded packet composed of protocol layers.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Packet {
    layers: Vec<Layer>,
    issues: Vec<DecodeIssue>,
    spans: Vec<LayerSpan>,
    cleartext: Option<CleartextObservation>,
}

impl Packet {
    /// Reset all observations and return empty layer buffers for the next decode.
    #[inline]
    pub fn take_layer_buffers(&mut self) -> (Vec<Layer>, Vec<LayerSpan>) {
        let mut old = std::mem::take(self);
        old.layers.clear();
        old.spans.clear();
        (old.layers, old.spans)
    }

    /// Create a packet without layer byte spans.
    pub fn new(layers: Vec<Layer>, issues: Vec<DecodeIssue>) -> Self {
        Self::with_spans(layers, issues, Vec::new())
    }

    /// Create a packet with layer byte spans.
    ///
    /// `spans` should have the same length as `layers` — `spans[i]` describes
    /// the byte range of `layers[i]` within the raw frame data. Pass an empty
    /// `Vec` if spans are not available. If `spans` has a different non-zero
    /// length than `layers`, spans are silently dropped to avoid panicking on
    /// untrusted dissector output.
    pub fn with_spans(layers: Vec<Layer>, issues: Vec<DecodeIssue>, spans: Vec<LayerSpan>) -> Self {
        let spans = if !spans.is_empty() && spans.len() != layers.len() {
            Vec::new()
        } else {
            spans
        };
        Self {
            layers,
            issues,
            spans,
            cleartext: None,
        }
    }

    pub fn with_cleartext(mut self, observation: Option<CleartextObservation>) -> Self {
        self.cleartext = observation;
        self
    }

    pub fn cleartext(&self) -> Option<CleartextObservation> {
        self.cleartext
    }

    /// Protocol layers in parse order.
    pub fn layers(&self) -> &[Layer] {
        &self.layers
    }

    /// Issues encountered during decoding.
    pub fn issues(&self) -> &[DecodeIssue] {
        &self.issues
    }

    /// Byte spans for each layer, if available.
    pub fn spans(&self) -> &[LayerSpan] {
        &self.spans
    }

    /// Shorthand: names of all layers in order.
    pub fn layer_names(&self) -> Vec<&'static str> {
        self.layers.iter().map(Layer::name).collect()
    }

    /// Endpoints in packet order, with the resolved transport protocol.
    /// The first IPv6 next-header field can refer to an extension header.
    pub fn transport_endpoints(&self) -> Option<(SocketAddr, SocketAddr, u8)> {
        let (src, dst) = self.layers.iter().rev().find_map(|layer| match layer {
            Layer::Ipv4(ip) => Some((IpAddr::V4(ip.source), IpAddr::V4(ip.destination))),
            Layer::Ipv6(ip) => Some((IpAddr::V6(ip.source), IpAddr::V6(ip.destination))),
            _ => None,
        })?;
        let (sport, dport, protocol) = self.transport()?;
        Some((
            SocketAddr::new(src, sport),
            SocketAddr::new(dst, dport),
            protocol,
        ))
    }

    /// Extract the source and destination ports from the innermost transport.
    pub fn transport_ports(&self) -> Option<(u16, u16)> {
        self.transport().map(|(src, dst, _)| (src, dst))
    }

    fn transport(&self) -> Option<(u16, u16, u8)> {
        self.layers.iter().rev().find_map(|layer| match layer {
            Layer::Tcp(layer) => Some((layer.source_port, layer.destination_port, 6)),
            Layer::Udp(layer) => Some((layer.source_port, layer.destination_port, 17)),
            _ => None,
        })
    }
}
