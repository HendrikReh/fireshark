//! Labeled display fields for each decoded layer, used by `detail --json`.
//!
//! Values are formatted for people. Clients that need raw typed fields should
//! use the MCP packet tools.

use std::net::SocketAddr;

use fireshark_core::{
    DnsAnswerData, DnsLayer, HelloPart, HttpLayer, IcmpDetail, IcmpLayer, Ipv4Layer, Layer, Packet,
    SllLayer, TcpFlags, TlsClientHelloLayer, TlsServerHelloLayer, WifiLayer, cipher_suite_name,
    dns_qtype_name, dns_rcode_name, format_mac, named_group_name, sig_alg_name, tls_version_name,
    wifi_frame_name,
};
use fireshark_filter::catalog::FieldId;
use serde::Serialize;

use crate::render::{ether_type_name, icmp_type_name, ip_protocol_name};

/// One labeled field. Lists such as cipher suites carry several values.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Field {
    /// Stable key for collapsed summaries, included only in viewer replies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<&'static str>,
    pub name: &'static str,
    pub values: Vec<String>,
}

impl Field {
    fn identified(mut self, id: &'static str) -> Self {
        self.id = Some(id);
        self
    }

    fn catalog(self, id: FieldId) -> Self {
        self.identified(id.definition().name)
    }
}

fn field(name: &'static str, value: impl ToString) -> Field {
    Field {
        id: None,
        name,
        values: vec![value.to_string()],
    }
}

pub(crate) const ENCRYPTED_HELLO: &str = "Present, so the server name can be a cover name";

/// Explain why the bytes of a packet do not match its TLS layer.
pub(crate) fn split_hello(packet: &Packet) -> Option<Field> {
    let note = match packet.hello_part()? {
        HelloPart::Start => "Starts here and continues in another packet",
        HelloPart::End => "Joined from several packets, complete here",
    };
    Some(field("Split handshake", note))
}

fn list(name: &'static str, values: Vec<String>) -> Option<Field> {
    (!values.is_empty()).then_some(Field {
        id: None,
        name,
        values,
    })
}

fn optional(name: &'static str, value: Option<impl ToString>) -> Option<Field> {
    value.map(|value| field(name, value))
}

fn named(name: &str, id: u16) -> String {
    format!("{name} (0x{id:04x})")
}

fn yes_no(value: bool) -> &'static str {
    if value { "Yes" } else { "No" }
}

/// Keep the traditional two-value summary for layers without an endpoint
/// pair. The viewer can reorder the presentation without changing these slots.
pub fn identify_fallback(layer: &Layer, fields: &mut [Field]) {
    match layer {
        Layer::Ethernet(_)
        | Layer::Ipv4(_)
        | Layer::Ipv6(_)
        | Layer::Tcp(_)
        | Layer::Udp(_)
        | Layer::Arp(_) => return,
        Layer::Wifi(wifi) if wifi.source.is_some() && wifi.destination.is_some() => return,
        _ => {}
    }
    for (field, key) in fields
        .iter_mut()
        .zip(["viewer.primary", "viewer.secondary"])
    {
        field.id = Some(key);
    }
}

pub fn layer_fields(layer: &Layer) -> Vec<Field> {
    match layer {
        Layer::Unknown => Vec::new(),
        Layer::Ethernet(l) => vec![
            field("Destination", format_mac(l.destination)).identified("viewer.eth.dst"),
            field("Source", format_mac(l.source)).identified("viewer.eth.src"),
            field(
                "EtherType",
                named(ether_type_name(l.ether_type), l.ether_type),
            ),
        ],
        Layer::Wifi(l) => wifi(l),
        Layer::Sll(l) => sll(l),
        Layer::Arp(l) => vec![
            field(
                "Operation",
                match l.operation {
                    1 => "Request (1)".to_string(),
                    2 => "Reply (2)".to_string(),
                    other => format!("Unknown ({other})"),
                },
            ),
            field("Sender IP", l.sender_protocol_addr).catalog(FieldId::ArpSender),
            field("Target IP", l.target_protocol_addr).catalog(FieldId::ArpTarget),
        ],
        Layer::Ipv4(l) => ipv4(l),
        Layer::Ipv6(l) => vec![
            field("Source", l.source).catalog(FieldId::IpSrc),
            field("Destination", l.destination).catalog(FieldId::IpDst),
            field(
                "Next header",
                format!("{} ({})", ip_protocol_name(l.next_header), l.next_header),
            ),
            field("Hop limit", l.hop_limit),
            field("Traffic class", l.traffic_class),
            field("Flow label", format!("0x{:05x}", l.flow_label)),
        ],
        Layer::Tcp(l) => {
            let mut fields = vec![
                field("Source port", l.source_port).catalog(FieldId::TcpSrcPort),
                field("Destination port", l.destination_port).catalog(FieldId::TcpDstPort),
                field("Flags", tcp_flags(&l.flags)).catalog(FieldId::TcpFlags),
                field("Sequence", l.seq),
                field("Acknowledgment", l.ack),
                field("Window", l.window),
                field(
                    "Header length",
                    format!("{} bytes", usize::from(l.data_offset) * 4),
                ),
            ];
            if l.flags.urg {
                fields.push(field("Urgent pointer", l.urgent_pointer));
            }
            fields
        }
        Layer::Udp(l) => vec![
            field("Source port", l.source_port).catalog(FieldId::UdpSrcPort),
            field("Destination port", l.destination_port).catalog(FieldId::UdpDstPort),
            field("Length", format!("{} bytes", l.length)),
        ],
        Layer::Icmp(l) => icmp(l),
        Layer::Dns(l) => dns(l),
        Layer::Quic(l) => vec![
            field("Packet type", l.packet_type),
            field("Version", format!("0x{:08x}", l.version)),
            field("Destination ID", &l.destination_id),
            field("Source ID", &l.source_id),
        ],
        Layer::TlsClientHello(l) => client_hello(l),
        Layer::TlsServerHello(l) => server_hello(l),
        Layer::Http(l) => http(l),
    }
}

/// The text renderer uses these fields too, so both views stay the same.
fn sll(l: &SllLayer) -> Vec<Field> {
    let direction = match l.packet_type {
        0 => "To this host",
        1 => "Broadcast",
        2 => "Multicast",
        3 => "To another host",
        4 => "Sent by this host",
        _ => "Unknown",
    };
    let device = match l.device_type {
        1 => "Ethernet",
        772 => "Loopback",
        65534 => "No link header",
        _ => "Other",
    };
    let protocol = match l.protocol {
        4 => "802.2 LLC",
        other => ether_type_name(other),
    };
    [
        Some(field(
            "Direction",
            format!("{direction} ({})", l.packet_type),
        )),
        Some(field(
            "Device type",
            format!("{device} ({})", l.device_type),
        )),
        optional("Interface", l.interface_index),
        optional("Source", l.source.map(format_mac)),
        Some(field("Protocol", named(protocol, l.protocol))),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The text renderer uses these fields too, so both views stay the same.
fn wifi(l: &WifiLayer) -> Vec<Field> {
    let mac = |name, address: Option<[u8; 6]>| optional(name, address.map(format_mac));
    let flags: Vec<_> = [
        (l.to_ds, "To DS"),
        (l.from_ds, "From DS"),
        (l.retry, "Retry"),
        (l.protected, "Encrypted"),
        (l.fragmented, "Fragment"),
        (l.aggregated, "Aggregated (first subframe shown)"),
    ]
    .into_iter()
    .filter(|(set, _)| *set)
    .map(|(_, name)| name.to_string())
    .collect();
    [
        Some(field(
            "Frame type",
            format!(
                "{} ({}/{})",
                wifi_frame_name(l.frame_type, l.subtype),
                l.frame_type,
                l.subtype
            ),
        )),
        mac("Destination", l.destination).map(|f| f.catalog(FieldId::WifiDestination)),
        mac("Source", l.source).map(|f| f.catalog(FieldId::WifiSource)),
        mac("BSSID", l.bssid),
        // The radios differ from the endpoints when an access point relays.
        mac(
            "Receiver",
            l.receiver.filter(|_| l.receiver != l.destination),
        ),
        mac(
            "Transmitter",
            l.transmitter.filter(|_| l.transmitter != l.source),
        ),
        list("Flags", flags).map(|f| f.identified("viewer.wlan.flags")),
        l.ether_type
            .map(|t| field("EtherType", named(ether_type_name(t), t))),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn ipv4(l: &Ipv4Layer) -> Vec<Field> {
    vec![
        field("Source", l.source).catalog(FieldId::IpSrc),
        field("Destination", l.destination).catalog(FieldId::IpDst),
        field(
            "Protocol",
            format!("{} ({})", ip_protocol_name(l.protocol), l.protocol),
        ),
        field("TTL", l.ttl),
        field("Identification", format!("0x{:04x}", l.identification)),
        field("Don't fragment", yes_no(l.dont_fragment)),
        field("More fragments", yes_no(l.more_fragments)),
        field("Fragment offset", l.fragment_offset),
        field("DSCP", l.dscp),
        field("ECN", l.ecn),
        field("Header checksum", format!("0x{:04x}", l.header_checksum)),
    ]
}

/// Set flag names, in the order the text detail view uses.
pub fn tcp_flags(flags: &TcpFlags) -> String {
    let names: Vec<&str> = [
        (flags.syn, "SYN"),
        (flags.ack, "ACK"),
        (flags.fin, "FIN"),
        (flags.rst, "RST"),
        (flags.psh, "PSH"),
        (flags.urg, "URG"),
        (flags.ece, "ECE"),
        (flags.cwr, "CWR"),
    ]
    .into_iter()
    .filter_map(|(set, name)| set.then_some(name))
    .collect();
    if names.is_empty() {
        "None".to_string()
    } else {
        names.join(", ")
    }
}

fn icmp(l: &IcmpLayer) -> Vec<Field> {
    let mut fields = vec![
        field(
            "Type",
            format!("{} ({})", icmp_type_name(l.v6, l.type_), l.type_),
        ),
        field("Code", l.code),
    ];
    match l.detail {
        Some(
            IcmpDetail::EchoRequest {
                identifier,
                sequence,
            }
            | IcmpDetail::EchoReply {
                identifier,
                sequence,
            },
        ) => {
            fields.push(field("Identifier", format!("0x{identifier:04x}")));
            fields.push(field("Sequence", sequence));
        }
        Some(IcmpDetail::DestinationUnreachable { next_hop_mtu }) => {
            fields.push(field("Next hop MTU", next_hop_mtu));
        }
        Some(IcmpDetail::PacketTooBig { mtu }) => fields.push(field("MTU", mtu)),
        Some(IcmpDetail::Other { rest_of_header }) => {
            fields.push(field("Rest of header", format!("0x{rest_of_header:08x}")));
        }
        Some(_) => fields.extend(icmp_contents(l)),
        None => {}
    }
    fields.extend(quoted_packet(l));
    fields
}

/// Messages other than the common ones above. The text renderer uses these
/// fields too, so both views stay the same.
pub(crate) fn icmp_contents(l: &IcmpLayer) -> Vec<Field> {
    let mac = |address: Option<[u8; 6]>| optional("MAC address", address.map(format_mac));
    let fields = match l.detail {
        Some(IcmpDetail::Redirect { gateway }) => vec![Some(field("Gateway", gateway))],
        Some(IcmpDetail::ParameterProblem { pointer }) => {
            vec![Some(field("Error at", format!("Byte {pointer}")))]
        }
        Some(IcmpDetail::RouterSolicitation { link_address }) => vec![mac(link_address)],
        Some(IcmpDetail::RouterAdvertisement {
            hop_limit,
            managed,
            other_config,
            lifetime_seconds,
            link_address,
        }) => vec![
            Some(field("Lifetime", format!("{lifetime_seconds} s"))),
            Some(field("Hop limit", hop_limit)),
            Some(field(
                "DHCPv6",
                match (managed, other_config) {
                    (true, _) => "For addresses",
                    (false, true) => "For other settings",
                    (false, false) => "Not used",
                },
            )),
            mac(link_address),
        ],
        Some(IcmpDetail::NeighborSolicitation {
            target,
            link_address,
        }) => vec![Some(field("Target", target)), mac(link_address)],
        Some(IcmpDetail::NeighborAdvertisement {
            target,
            router,
            solicited,
            replaces,
            link_address,
        }) => {
            let flags = [
                (router, "Router"),
                (solicited, "Solicited"),
                (replaces, "Override"),
            ];
            let set = flags.into_iter().filter(|(set, _)| *set);
            vec![
                Some(field("Target", target)),
                list("Flags", set.map(|(_, name)| name.to_string()).collect()),
                mac(link_address),
            ]
        }
        Some(IcmpDetail::RouteRedirect {
            next_hop,
            destination,
        }) => vec![
            Some(field("Next hop", next_hop)),
            Some(field("Redirected", destination)),
        ],
        _ => Vec::new(),
    };
    fields.into_iter().flatten().collect()
}

pub(crate) fn quoted_packet(l: &IcmpLayer) -> Option<Field> {
    let packet = l.quoted?;
    let protocol = ip_protocol_name(packet.protocol);
    let protocol = match protocol {
        "Unknown" => format!("protocol {}", packet.protocol),
        name => name.to_string(),
    };
    let (source, destination) = match packet.ports {
        Some((source, destination)) => (
            SocketAddr::new(packet.source, source).to_string(),
            SocketAddr::new(packet.destination, destination).to_string(),
        ),
        None => (packet.source.to_string(), packet.destination.to_string()),
    };
    Some(field(
        "Caused by",
        format!("{source} → {destination}, {protocol}"),
    ))
}

fn dns(l: &DnsLayer) -> Vec<Field> {
    let mut fields = vec![field(
        "Message",
        if l.is_response { "Response" } else { "Query" },
    )];
    fields.push(match (&l.query_name, l.query_type) {
        (Some(name), Some(kind)) => field("Question", format!("{name} ({})", dns_qtype_name(kind))),
        (Some(name), None) => field("Question", name),
        (None, _) => field("Question", "Could not be parsed"),
    });
    if l.is_response {
        fields.push(field(
            "Response code",
            format!("{} ({})", dns_rcode_name(l.rcode), l.rcode),
        ));
    }
    let answers = l
        .answers
        .iter()
        .map(|answer| match &answer.data {
            DnsAnswerData::Other(bytes) => format!(
                "{} record, {} bytes",
                dns_qtype_name(answer.record_type),
                bytes.len()
            ),
            data => format!(
                "{} {data} (TTL {})",
                dns_qtype_name(answer.record_type),
                answer.ttl
            ),
        })
        .collect();
    fields.extend(list("Answers", answers));
    fields.push(field("Question count", l.question_count));
    fields.push(field("Answer count", l.answer_count));
    fields.push(field(
        "Transaction ID",
        format!("0x{:04x}", l.transaction_id),
    ));
    fields
}

fn versions(ids: &[u16]) -> Vec<String> {
    ids.iter()
        .map(|&id| named(tls_version_name(id), id))
        .collect()
}

fn client_hello(l: &TlsClientHelloLayer) -> Vec<Field> {
    let mut fields = Vec::new();
    fields.extend(optional("Server name (SNI)", l.sni.as_ref()));
    if l.encrypted_client_hello {
        fields.push(field("Encrypted Client Hello", ENCRYPTED_HELLO));
    }
    fields.extend(list("ALPN", l.alpn.clone()));
    fields.extend(list("Supported versions", versions(&l.supported_versions)));
    fields.extend(list(
        "Cipher suites",
        l.cipher_suites
            .iter()
            .map(|&id| named(cipher_suite_name(id), id))
            .collect(),
    ));
    fields.extend(list(
        "Key share groups",
        l.key_share_groups
            .iter()
            .map(|&id| named(named_group_name(id), id))
            .collect(),
    ));
    fields.extend(list(
        "Signature algorithms",
        l.signature_algorithms
            .iter()
            .map(|&id| named(sig_alg_name(id), id))
            .collect(),
    ));
    fields.push(field(
        "Client version",
        named(tls_version_name(l.client_version), l.client_version),
    ));
    fields.extend(optional(
        "Record version",
        l.record_version.map(|id| named(tls_version_name(id), id)),
    ));
    fields
}

fn server_hello(l: &TlsServerHelloLayer) -> Vec<Field> {
    let mut fields = vec![field(
        "Cipher suite",
        named(cipher_suite_name(l.cipher_suite), l.cipher_suite),
    )];
    fields.extend(optional(
        "Selected version",
        l.selected_version.map(|id| named(tls_version_name(id), id)),
    ));
    fields.extend(optional("ALPN", l.alpn.as_ref()));
    fields.extend(optional(
        "Key share group",
        l.key_share_group.map(|id| named(named_group_name(id), id)),
    ));
    fields.push(field(
        "Server version",
        named(tls_version_name(l.server_version), l.server_version),
    ));
    fields.push(field(
        "Record version",
        named(tls_version_name(l.record_version), l.record_version),
    ));
    fields
}

fn http(l: &HttpLayer) -> Vec<Field> {
    let mut fields = vec![field(
        "Message",
        if l.is_request { "Request" } else { "Response" },
    )];
    fields.extend(optional("Method", l.method.as_ref()));
    fields.extend(optional("URI", l.uri.as_ref()));
    fields.extend(optional(
        "Status",
        l.status_code.map(|code| {
            format!("{code} {}", l.reason.as_deref().unwrap_or_default())
                .trim_end()
                .to_string()
        }),
    ));
    fields.extend(optional("Host", l.host.as_ref()));
    fields.extend(optional("Content type", l.content_type.as_ref()));
    fields.extend(optional("Content length", l.content_length));
    fields.push(field("Version", &l.version));
    fields
}
