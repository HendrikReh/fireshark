//! Decoded packet model holding protocol layers, decode issues, and byte spans.

use std::net::{IpAddr, SocketAddr};

use crate::{DecodeIssue, DecodeIssueKind, Layer};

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LayerSpan {
    pub offset: usize,
    pub len: usize,
}

/// The role of a packet in a TLS hello that spans several TCP segments or QUIC
/// packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloPart {
    /// Starts the hello. In TCP, its TLS layer has only the fields in this packet.
    /// In QUIC it has none, and it is the first packet with a part of the hello.
    Start,
    /// Completes the hello. Its TLS layer describes all of it, although its
    /// span covers only the bytes in this packet.
    End,
}

/// A fully decoded packet composed of protocol layers.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Packet {
    layers: Vec<Layer>,
    issues: Vec<DecodeIssue>,
    spans: Vec<LayerSpan>,
    cleartext: Option<CleartextObservation>,
    tcp_payload: Option<LayerSpan>,
    hello_part: Option<HelloPart>,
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
            tcp_payload: None,
            hello_part: None,
        }
    }

    pub fn with_cleartext(mut self, observation: Option<CleartextObservation>) -> Self {
        self.cleartext = observation;
        self
    }

    pub fn cleartext(&self) -> Option<CleartextObservation> {
        self.cleartext
    }

    pub fn with_tcp_payload(mut self, span: Option<LayerSpan>) -> Self {
        self.tcp_payload = span;
        self
    }

    /// Payload bytes of an unfragmented TCP segment, without link padding.
    pub fn tcp_payload(&self) -> Option<LayerSpan> {
        self.tcp_payload
    }

    /// Set when a TLS hello was split across packets.
    pub fn hello_part(&self) -> Option<HelloPart> {
        self.hello_part
    }

    /// Record that the TLS hello continues in a later segment, so its end is
    /// not a truncation. Returns `false` if other data is missing as well.
    pub fn start_split_hello(&mut self) -> bool {
        let truncated = |issue: &DecodeIssue| *issue.kind() == DecodeIssueKind::Truncated;
        if self.issues.iter().filter(|i| truncated(i)).count() != 1 {
            return false;
        }
        self.issues.retain(|issue| !truncated(issue));
        self.hello_part = Some(HelloPart::Start);
        true
    }

    /// Attach the hello that this segment completes in place of whatever its
    /// own bytes looked like.
    pub fn finish_split_hello(&mut self, layer: Layer, span: LayerSpan) {
        let tcp = |layer: &Layer| matches!(layer, Layer::Tcp(_));
        if let Some(i) = self.layers.iter().rposition(tcp)
            && self.spans.len() == self.layers.len()
        {
            self.layers.truncate(i + 1);
            self.spans.truncate(i + 1);
            self.layers.push(layer);
            self.spans.push(span);
            self.hello_part = Some(HelloPart::End);
        }
    }

    /// Record that this QUIC packet has the first recorded part of a hello.
    pub fn start_quic_hello(&mut self) {
        self.hello_part = Some(HelloPart::Start);
    }

    /// Add the decrypted hello that this QUIC packet completes. `span` covers the
    /// encrypted bytes, and `joined` says that other packets hold a part of it.
    pub fn finish_quic_hello(&mut self, layer: Layer, span: LayerSpan, joined: bool) {
        if self.spans.len() == self.layers.len() {
            self.layers.push(layer);
            self.spans.push(span);
            self.hello_part = joined.then_some(HelloPart::End);
        }
    }

    /// Heap capacity held by this decoded packet, excluding the source frame.
    /// In particular, compressed DNS names can expand beyond the wire length.
    pub fn buffer_bytes(&self) -> usize {
        fn vec_bytes<T>(v: &Vec<T>) -> usize {
            v.capacity() * size_of::<T>()
        }
        fn strings(v: &Vec<String>) -> usize {
            vec_bytes(v) + v.iter().map(String::capacity).sum::<usize>()
        }
        let text = |s: &Option<String>| s.as_ref().map_or(0, String::capacity);
        use crate::DnsAnswerData as Answer;
        vec_bytes(&self.layers)
            + vec_bytes(&self.spans)
            + vec_bytes(&self.issues)
            + self
                .layers
                .iter()
                .map(|layer| match layer {
                    Layer::Dns(d) => {
                        text(&d.query_name)
                            + vec_bytes(&d.answers)
                            + d.answers
                                .iter()
                                .map(|a| {
                                    a.name.capacity()
                                        + match &a.data {
                                            Answer::Name(s)
                                            | Answer::Mx { exchange: s, .. }
                                            | Answer::Srv { target: s, .. } => s.capacity(),
                                            Answer::Soa {
                                                primary, mailbox, ..
                                            } => primary.capacity() + mailbox.capacity(),
                                            Answer::Txt(v) => strings(v),
                                            Answer::Other(v) => vec_bytes(v),
                                            Answer::A(_) | Answer::Aaaa(_) => 0,
                                        }
                                })
                                .sum::<usize>()
                    }
                    Layer::Http(h) => {
                        text(&h.method)
                            + text(&h.uri)
                            + text(&h.reason)
                            + h.version.capacity()
                            + text(&h.host)
                            + text(&h.content_type)
                    }
                    Layer::TlsClientHello(h) => {
                        vec_bytes(&h.cipher_suites)
                            + vec_bytes(&h.compression_methods)
                            + text(&h.sni)
                            + strings(&h.alpn)
                            + vec_bytes(&h.supported_versions)
                            + vec_bytes(&h.signature_algorithms)
                            + vec_bytes(&h.key_share_groups)
                    }
                    Layer::TlsServerHello(h) => text(&h.alpn),
                    Layer::Quic(q) => q.source_id.capacity() + q.destination_id.capacity(),
                    _ => 0,
                })
                .sum::<usize>()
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
