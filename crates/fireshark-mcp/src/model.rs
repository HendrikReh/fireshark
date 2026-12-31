use fireshark_core::{
    DecodeIssue, DecodeIssueKind, IcmpDetail, Layer, cipher_suite_name, format_mac,
    named_group_name, sig_alg_name, wifi_frame_name,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TcpFlagsView {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
    pub urg: bool,
    pub ece: bool,
    pub cwr: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type")]
pub enum IcmpDetailView {
    EchoRequest {
        identifier: u16,
        sequence: u16,
    },
    EchoReply {
        identifier: u16,
        sequence: u16,
    },
    DestinationUnreachable {
        next_hop_mtu: u16,
    },
    PacketTooBig {
        mtu: u32,
    },
    Redirect {
        gateway: String,
    },
    ParameterProblem {
        pointer: u32,
    },
    RouterSolicitation {
        mac: Option<String>,
    },
    RouterAdvertisement {
        hop_limit: u8,
        managed: bool,
        other_config: bool,
        lifetime_seconds: u16,
        mac: Option<String>,
    },
    NeighborSolicitation {
        target: String,
        mac: Option<String>,
    },
    NeighborAdvertisement {
        target: String,
        router: bool,
        solicited: bool,
        replaces: bool,
        mac: Option<String>,
    },
    RouteRedirect {
        next_hop: String,
        destination: String,
    },
    Other {
        rest_of_header: u32,
    },
}

impl From<IcmpDetail> for IcmpDetailView {
    fn from(detail: IcmpDetail) -> Self {
        let mac = |address: Option<[u8; 6]>| address.map(format_mac);
        match detail {
            IcmpDetail::EchoRequest {
                identifier,
                sequence,
            } => Self::EchoRequest {
                identifier,
                sequence,
            },
            IcmpDetail::EchoReply {
                identifier,
                sequence,
            } => Self::EchoReply {
                identifier,
                sequence,
            },
            IcmpDetail::DestinationUnreachable { next_hop_mtu } => {
                Self::DestinationUnreachable { next_hop_mtu }
            }
            IcmpDetail::PacketTooBig { mtu } => Self::PacketTooBig { mtu },
            IcmpDetail::Redirect { gateway } => Self::Redirect {
                gateway: gateway.to_string(),
            },
            IcmpDetail::ParameterProblem { pointer } => Self::ParameterProblem { pointer },
            IcmpDetail::RouterSolicitation { link_address } => Self::RouterSolicitation {
                mac: mac(link_address),
            },
            IcmpDetail::RouterAdvertisement {
                hop_limit,
                managed,
                other_config,
                lifetime_seconds,
                link_address,
            } => Self::RouterAdvertisement {
                hop_limit,
                managed,
                other_config,
                lifetime_seconds,
                mac: mac(link_address),
            },
            IcmpDetail::NeighborSolicitation {
                target,
                link_address,
            } => Self::NeighborSolicitation {
                target: target.to_string(),
                mac: mac(link_address),
            },
            IcmpDetail::NeighborAdvertisement {
                target,
                router,
                solicited,
                replaces,
                link_address,
            } => Self::NeighborAdvertisement {
                target: target.to_string(),
                router,
                solicited,
                replaces,
                mac: mac(link_address),
            },
            IcmpDetail::RouteRedirect {
                next_hop,
                destination,
            } => Self::RouteRedirect {
                next_hop: next_hop.to_string(),
                destination: destination.to_string(),
            },
            IcmpDetail::Other { rest_of_header } => Self::Other { rest_of_header },
        }
    }
}

/// The packet that an ICMP error message is about.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct QuotedPacketView {
    pub source: String,
    pub destination: String,
    pub protocol: u8,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DnsAnswerView {
    pub name: String,
    pub record_type: u16,
    pub ttl: u32,
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CipherSuiteView {
    pub id: u16,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SignatureAlgorithmView {
    pub id: u16,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NamedGroupView {
    pub id: u16,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PacketSummaryView {
    pub stream_id: Option<u32>,
    pub frame: Option<fireshark_backend::FrameReference>,
    pub index: usize,
    pub timestamp: Option<String>,
    pub protocol: String,
    pub source: String,
    pub destination: String,
    pub length: usize,
    pub original_len: usize,
    pub has_issues: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PacketDetailView {
    pub stream_id: Option<u32>,
    pub frame: Option<fireshark_backend::FrameReference>,
    pub index: usize,
    pub timestamp: Option<String>,
    pub protocol: String,
    pub source: String,
    pub destination: String,
    pub length: usize,
    pub original_len: usize,
    pub has_issues: bool,
    /// For a TLS hello split across packets: "start" has only the fields in this
    /// packet, "end" completes the hello and has all of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello_part: Option<String>,
    pub layers: Vec<LayerView>,
    pub issues: Vec<DecodeIssueView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DecodeIssueView {
    pub kind: String,
    pub offset: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DecodeIssueEntryView {
    pub frame: Option<fireshark_backend::FrameReference>,
    pub packet_index: usize,
    pub kind: String,
    pub offset: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ProtocolCountView {
    pub protocol: String,
    pub packet_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EndpointCountView {
    pub endpoint: String,
    pub packet_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StreamView {
    pub id: u32,
    pub protocol: String,
    pub endpoint_a: String,
    pub endpoint_b: String,
    pub packet_count: usize,
    pub byte_count: usize,
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StreamListResponse {
    pub streams: Vec<StreamView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StreamPacketsResponse {
    pub stream: StreamView,
    pub packets: Vec<PacketSummaryView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CaptureSummaryView {
    pub packet_count: usize,
    pub stream_count: usize,
    pub first_timestamp: Option<String>,
    pub last_timestamp: Option<String>,
    pub duration_ms: Option<u64>,
    pub protocols: Vec<ProtocolCountView>,
    pub top_endpoints: Vec<EndpointCountView>,
    pub finding_count: usize,
}

impl StreamView {
    pub fn from_metadata(meta: &fireshark_core::StreamMetadata) -> Self {
        let duration_ms = match (meta.first_seen, meta.last_seen) {
            (Some(first), Some(last)) => Some(last.saturating_sub(first).as_millis() as u64),
            _ => None,
        };

        Self {
            id: meta.id,
            protocol: meta.key.protocol_name().to_string(),
            endpoint_a: format_stream_endpoint(meta.key.addr_lo, meta.key.port_lo),
            endpoint_b: format_stream_endpoint(meta.key.addr_hi, meta.key.port_hi),
            packet_count: meta.packet_count,
            byte_count: meta.byte_count,
            duration_ms,
        }
    }
}

fn format_stream_endpoint(addr: std::net::IpAddr, port: u16) -> String {
    match addr {
        std::net::IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        std::net::IpAddr::V4(v4) => format!("{v4}:{port}"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FindingView {
    pub id: String,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub summary: String,
    pub evidence: Vec<FindingEvidenceView>,
    pub escalated: bool,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FindingEvidenceView {
    pub packet_indexes: Vec<usize>,
    pub frame_numbers: Vec<u64>,
    pub description: String,
}

impl FindingView {
    pub(crate) fn from_capture(
        f: fireshark_backend::Finding,
        capture: &fireshark_backend::AnalyzedCapture,
    ) -> Self {
        Self {
            id: f.id,
            severity: f.severity,
            category: f.category,
            title: f.title,
            summary: f.summary,
            evidence: f
                .evidence
                .into_iter()
                .map(|e| FindingEvidenceView {
                    frame_numbers: capture.frame_numbers(&e.packet_indexes),
                    packet_indexes: e.packet_indexes,
                    description: e.description,
                })
                .collect(),
            escalated: f.escalated,
            notes: f.notes,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OpenCaptureResponse {
    /// Opaque temporary handle for the index tools. Absent for in-memory sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temporary_index: Option<String>,
    pub skipped_frames: usize,
    pub unsupported_link_types: std::collections::BTreeMap<u32, usize>,
    pub session_id: String,
    pub backend: String,
    pub packet_count: usize,
    pub decode_issue_count: usize,
    pub protocol_counts: Vec<ProtocolCountView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CaptureDescriptionView {
    pub skipped_frames: usize,
    pub unsupported_link_types: std::collections::BTreeMap<u32, usize>,
    pub session_id: String,
    pub packet_count: usize,
    pub decode_issue_count: usize,
    pub protocol_counts: Vec<ProtocolCountView>,
    pub top_endpoints: Vec<EndpointCountView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CloseCaptureResponse {
    pub session_id: String,
    pub closed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PacketListResponse {
    pub packets: Vec<PacketSummaryView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DecodeIssueListResponse {
    pub issues: Vec<DecodeIssueEntryView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ProtocolSummaryResponse {
    pub protocols: Vec<ProtocolCountView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EndpointListResponse {
    pub endpoints: Vec<EndpointCountView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FindingListResponse {
    pub findings: Vec<FindingView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type")]
pub enum LayerView {
    Unknown,
    Ethernet {
        source: String,
        destination: String,
        ether_type: u16,
    },
    /// Wi-Fi header. Absent addresses are null.
    #[serde(rename = "802.11")]
    Wifi {
        frame_type: u8,
        subtype: u8,
        frame_name: String,
        source: Option<String>,
        destination: Option<String>,
        bssid: Option<String>,
        receiver: Option<String>,
        transmitter: Option<String>,
        to_ds: bool,
        from_ds: bool,
        retry: bool,
        /// Encrypted. Later layers are not decoded.
        protected: bool,
        /// One fragment of a larger frame. Later layers are not decoded.
        fragmented: bool,
        /// Later layers describe only the first of several aggregated frames.
        aggregated: bool,
        ether_type: Option<u16>,
    },
    /// Linux cooked header from `tcpdump -i any`. It has no destination.
    #[serde(rename = "SLL")]
    Sll {
        /// 0 to this host, 1 broadcast, 2 multicast, 3 to another host, 4 sent by this host.
        packet_type: u16,
        /// Linux ARPHRD number.
        device_type: u16,
        /// Null in version 1 of the header.
        interface_index: Option<u32>,
        source: Option<String>,
        protocol: u16,
    },
    #[serde(rename = "ARP")]
    Arp {
        operation: u16,
        sender_protocol_addr: String,
        target_protocol_addr: String,
    },
    #[serde(rename = "IPv4")]
    Ipv4 {
        source: String,
        destination: String,
        protocol: u8,
        fragment_offset: u16,
        more_fragments: bool,
        ttl: u8,
        identification: u16,
        dscp: u8,
        ecn: u8,
        dont_fragment: bool,
        header_checksum: u16,
    },
    #[serde(rename = "IPv6")]
    Ipv6 {
        source: String,
        destination: String,
        next_header: u8,
        traffic_class: u8,
        flow_label: u32,
        hop_limit: u8,
    },
    #[serde(rename = "TCP")]
    Tcp {
        source_port: u16,
        destination_port: u16,
        seq: u32,
        ack: u32,
        data_offset: u8,
        flags: TcpFlagsView,
        window: u16,
        /// Only when the URG flag is set.
        urgent_pointer: Option<u16>,
    },
    #[serde(rename = "UDP")]
    Udp {
        source_port: u16,
        destination_port: u16,
        length: u16,
    },
    #[serde(rename = "ICMP")]
    Icmp {
        type_: u8,
        code: u8,
        detail: Option<IcmpDetailView>,
        quoted: Option<QuotedPacketView>,
    },
    #[serde(rename = "DNS")]
    Dns {
        transaction_id: u16,
        is_response: bool,
        opcode: u8,
        rcode: u8,
        question_count: u16,
        answer_count: u16,
        query_name: Option<String>,
        query_type: Option<u16>,
        answers: Vec<DnsAnswerView>,
    },
    TlsClientHello {
        /// Null for a hello in QUIC, which has no TLS record.
        record_version: Option<u16>,
        client_version: u16,
        cipher_suites: Vec<CipherSuiteView>,
        compression_methods: Vec<u8>,
        sni: Option<String>,
        alpn: Vec<String>,
        supported_versions: Vec<u16>,
        signature_algorithms: Vec<SignatureAlgorithmView>,
        key_share_groups: Vec<NamedGroupView>,
        /// The client sent an Encrypted Client Hello, so `sni` can be a cover
        /// name. Browsers also send random bytes in its place.
        encrypted_client_hello: bool,
    },
    TlsServerHello {
        record_version: u16,
        server_version: u16,
        cipher_suite: CipherSuiteView,
        compression_method: u8,
        selected_version: Option<u16>,
        alpn: Option<String>,
        key_share_group: Option<NamedGroupView>,
    },
    #[serde(rename = "QUIC")]
    Quic {
        version: u32,
        packet_type: String,
        source_id: String,
        destination_id: String,
    },
    #[serde(rename = "HTTP")]
    Http {
        is_request: bool,
        method: Option<String>,
        uri: Option<String>,
        version: String,
        status_code: Option<u16>,
        reason: Option<String>,
        host: Option<String>,
        content_type: Option<String>,
        content_length: Option<u64>,
    },
}

impl DecodeIssueView {
    pub fn from_issue(issue: &DecodeIssue) -> Self {
        Self {
            kind: format_issue_kind(issue.kind()),
            offset: issue.offset(),
        }
    }
}

impl LayerView {
    pub fn from_layer(layer: &Layer) -> Self {
        match layer {
            Layer::Unknown => Self::Unknown,
            Layer::Ethernet(layer) => Self::Ethernet {
                source: format_mac(layer.source),
                destination: format_mac(layer.destination),
                ether_type: layer.ether_type,
            },
            Layer::Wifi(layer) => Self::Wifi {
                frame_type: layer.frame_type,
                subtype: layer.subtype,
                frame_name: wifi_frame_name(layer.frame_type, layer.subtype).into(),
                source: layer.source.map(format_mac),
                destination: layer.destination.map(format_mac),
                bssid: layer.bssid.map(format_mac),
                receiver: layer.receiver.map(format_mac),
                transmitter: layer.transmitter.map(format_mac),
                to_ds: layer.to_ds,
                from_ds: layer.from_ds,
                retry: layer.retry,
                protected: layer.protected,
                fragmented: layer.fragmented,
                aggregated: layer.aggregated,
                ether_type: layer.ether_type,
            },
            Layer::Sll(layer) => Self::Sll {
                packet_type: layer.packet_type,
                device_type: layer.device_type,
                interface_index: layer.interface_index,
                source: layer.source.map(format_mac),
                protocol: layer.protocol,
            },
            Layer::Arp(layer) => Self::Arp {
                operation: layer.operation,
                sender_protocol_addr: layer.sender_protocol_addr.to_string(),
                target_protocol_addr: layer.target_protocol_addr.to_string(),
            },
            Layer::Ipv4(layer) => Self::Ipv4 {
                source: layer.source.to_string(),
                destination: layer.destination.to_string(),
                protocol: layer.protocol,
                fragment_offset: layer.fragment_offset,
                more_fragments: layer.more_fragments,
                ttl: layer.ttl,
                identification: layer.identification,
                dscp: layer.dscp,
                ecn: layer.ecn,
                dont_fragment: layer.dont_fragment,
                header_checksum: layer.header_checksum,
            },
            Layer::Ipv6(layer) => Self::Ipv6 {
                source: layer.source.to_string(),
                destination: layer.destination.to_string(),
                next_header: layer.next_header,
                traffic_class: layer.traffic_class,
                flow_label: layer.flow_label,
                hop_limit: layer.hop_limit,
            },
            Layer::Tcp(layer) => Self::Tcp {
                source_port: layer.source_port,
                destination_port: layer.destination_port,
                seq: layer.seq,
                ack: layer.ack,
                data_offset: layer.data_offset,
                flags: TcpFlagsView {
                    fin: layer.flags.fin,
                    syn: layer.flags.syn,
                    rst: layer.flags.rst,
                    psh: layer.flags.psh,
                    ack: layer.flags.ack,
                    urg: layer.flags.urg,
                    ece: layer.flags.ece,
                    cwr: layer.flags.cwr,
                },
                window: layer.window,
                urgent_pointer: layer.flags.urg.then_some(layer.urgent_pointer),
            },
            Layer::Udp(layer) => Self::Udp {
                source_port: layer.source_port,
                destination_port: layer.destination_port,
                length: layer.length,
            },
            Layer::Icmp(layer) => Self::Icmp {
                type_: layer.type_,
                code: layer.code,
                detail: layer.detail.map(IcmpDetailView::from),
                quoted: layer.quoted.map(|packet| QuotedPacketView {
                    source: packet.source.to_string(),
                    destination: packet.destination.to_string(),
                    protocol: packet.protocol,
                    source_port: packet.ports.map(|(source, _)| source),
                    destination_port: packet.ports.map(|(_, destination)| destination),
                }),
            },
            Layer::Dns(layer) => Self::Dns {
                transaction_id: layer.transaction_id,
                is_response: layer.is_response,
                opcode: layer.opcode,
                rcode: layer.rcode,
                question_count: layer.question_count,
                answer_count: layer.answer_count,
                query_name: layer.query_name.clone(),
                query_type: layer.query_type,
                answers: layer
                    .answers
                    .iter()
                    .map(|a| DnsAnswerView {
                        name: a.name.clone(),
                        record_type: a.record_type,
                        ttl: a.ttl,
                        data: a.data.to_string(),
                    })
                    .collect(),
            },
            Layer::TlsClientHello(layer) => Self::TlsClientHello {
                record_version: layer.record_version,
                client_version: layer.client_version,
                cipher_suites: layer
                    .cipher_suites
                    .iter()
                    .map(|&id| CipherSuiteView {
                        id,
                        name: cipher_suite_name(id).to_string(),
                    })
                    .collect(),
                compression_methods: layer.compression_methods.clone(),
                sni: layer.sni.clone(),
                alpn: layer.alpn.clone(),
                supported_versions: layer.supported_versions.clone(),
                signature_algorithms: layer
                    .signature_algorithms
                    .iter()
                    .map(|&id| SignatureAlgorithmView {
                        id,
                        name: sig_alg_name(id).to_string(),
                    })
                    .collect(),
                key_share_groups: layer
                    .key_share_groups
                    .iter()
                    .map(|&id| NamedGroupView {
                        id,
                        name: named_group_name(id).to_string(),
                    })
                    .collect(),
                encrypted_client_hello: layer.encrypted_client_hello,
            },
            Layer::TlsServerHello(layer) => Self::TlsServerHello {
                record_version: layer.record_version,
                server_version: layer.server_version,
                cipher_suite: CipherSuiteView {
                    id: layer.cipher_suite,
                    name: cipher_suite_name(layer.cipher_suite).to_string(),
                },
                compression_method: layer.compression_method,
                selected_version: layer.selected_version,
                alpn: layer.alpn.clone(),
                key_share_group: layer.key_share_group.map(|id| NamedGroupView {
                    id,
                    name: named_group_name(id).to_string(),
                }),
            },
            Layer::Quic(l) => Self::Quic {
                version: l.version,
                packet_type: l.packet_type.to_owned(),
                source_id: l.source_id.clone(),
                destination_id: l.destination_id.clone(),
            },
            Layer::Http(layer) => Self::Http {
                is_request: layer.is_request,
                method: layer.method.clone(),
                uri: layer.uri.clone(),
                version: layer.version.clone(),
                status_code: layer.status_code,
                reason: layer.reason.clone(),
                host: layer.host.clone(),
                content_type: layer.content_type.clone(),
                content_length: layer.content_length,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CaptureComparisonView {
    pub a_packet_count: usize,
    pub b_packet_count: usize,
    pub a_stream_count: usize,
    pub b_stream_count: usize,
    pub new_hosts: Vec<HostDiffView>,
    pub missing_hosts: Vec<HostDiffView>,
    pub new_protocols: Vec<ProtocolDiffView>,
    pub missing_protocols: Vec<ProtocolDiffView>,
    pub new_ports: Vec<PortDiffView>,
    pub missing_ports: Vec<PortDiffView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HostDiffView {
    pub host: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ProtocolDiffView {
    pub name: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PortDiffView {
    pub port: u16,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StreamSegmentView {
    pub direction: String,
    pub data_hex: String,
    pub data_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct StreamPayloadView {
    pub stream_id: u32,
    pub client: String,
    pub server: String,
    pub segments: Vec<StreamSegmentView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CertificateView {
    /// Original capture record, including the one-based frame number.
    pub frame: fireshark_backend::FrameReference,
    /// Zero-based index for get_packet in this session.
    pub packet_index: usize,
    pub common_name: Option<String>,
    pub san_dns_names: Vec<String>,
    pub organization: Option<String>,
}

impl From<fireshark_backend::certificates::CertificateObservation> for CertificateView {
    fn from(cert: fireshark_backend::certificates::CertificateObservation) -> Self {
        Self {
            frame: cert.frame,
            packet_index: cert.packet_index,
            common_name: cert.common_name,
            san_dns_names: cert.san_dns_names,
            organization: cert.organization,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CertificateListView {
    pub certificates: Vec<CertificateView>,
}

pub fn format_issue_kind(kind: &DecodeIssueKind) -> String {
    match kind {
        DecodeIssueKind::Truncated => "truncated",
        DecodeIssueKind::Malformed => "malformed",
        DecodeIssueKind::ChecksumMismatch => "checksum_mismatch",
    }
    .to_string()
}
