//! Protocol layer types used throughout the dissection pipeline.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpFlags {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
    pub urg: bool,
    pub ece: bool,
    pub cwr: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpDetail {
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
    /// ICMPv6 only.
    PacketTooBig {
        mtu: u32,
    },
    /// ICMP for IPv4 only. The quoted packet names the redirected destination.
    Redirect {
        gateway: Ipv4Addr,
    },
    /// Position in the quoted packet of the byte that caused the error.
    ParameterProblem {
        pointer: u32,
    },
    /// The variants from here to `RouteRedirect` are IPv6 neighbor discovery
    /// (RFC 4861). `link_address` is the MAC address that the sender announces.
    RouterSolicitation {
        link_address: Option<[u8; 6]>,
    },
    RouterAdvertisement {
        hop_limit: u8,
        /// Addresses are available from DHCPv6.
        managed: bool,
        /// Other settings are available from DHCPv6.
        other_config: bool,
        /// Zero when the sender is not a default router.
        lifetime_seconds: u16,
        link_address: Option<[u8; 6]>,
    },
    NeighborSolicitation {
        target: Ipv6Addr,
        link_address: Option<[u8; 6]>,
    },
    NeighborAdvertisement {
        target: Ipv6Addr,
        router: bool,
        solicited: bool,
        /// Replaces an address that the receiver already knows.
        replaces: bool,
        link_address: Option<[u8; 6]>,
    },
    RouteRedirect {
        next_hop: Ipv6Addr,
        destination: Ipv6Addr,
    },
    Other {
        rest_of_header: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetLayer {
    pub destination: [u8; 6],
    pub source: [u8; 6],
    pub ether_type: u16,
}

/// An IEEE 802.11 MAC header. Which addresses exist depends on the frame type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiLayer {
    /// 0 management, 1 control, 2 data, 3 extension.
    pub frame_type: u8,
    pub subtype: u8,
    pub to_ds: bool,
    pub from_ds: bool,
    pub retry: bool,
    /// The body is encrypted.
    pub protected: bool,
    /// The body is one fragment of a larger frame.
    pub fragmented: bool,
    /// The body is an A-MSDU. Later layers and the source and destination
    /// describe its first subframe only.
    pub aggregated: bool,
    /// Next radio on the air, as opposed to the final destination.
    pub receiver: Option<[u8; 6]>,
    pub transmitter: Option<[u8; 6]>,
    pub destination: Option<[u8; 6]>,
    pub source: Option<[u8; 6]>,
    pub bssid: Option<[u8; 6]>,
    /// Present when the payload was readable and names a protocol.
    pub ether_type: Option<u16>,
}

/// A Linux "cooked" header, which stands in for the real link header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SllLayer {
    /// 0 to this host, 1 broadcast, 2 multicast, 3 to another host, 4 sent by
    /// this host.
    pub packet_type: u16,
    /// Linux ARPHRD number of the interface.
    pub device_type: u16,
    /// Present when the sender has a MAC address. The header has no destination.
    pub source: Option<[u8; 6]>,
    /// EtherType, or a smaller Linux number for other payloads.
    pub protocol: u16,
    /// Only in version 2 of the header.
    pub interface_index: Option<u32>,
}

impl SllLayer {
    pub fn ether_type(&self) -> Option<u16> {
        (self.protocol >= 0x0600).then_some(self.protocol)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpLayer {
    pub operation: u16,
    pub sender_protocol_addr: Ipv4Addr,
    pub target_protocol_addr: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Layer {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub protocol: u8,
    pub ttl: u8,
    pub identification: u16,
    pub dscp: u8,
    pub ecn: u8,
    pub dont_fragment: bool,
    pub fragment_offset: u16,
    pub more_fragments: bool,
    pub header_checksum: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Layer {
    pub source: Ipv6Addr,
    pub destination: Ipv6Addr,
    pub next_header: u8,
    pub traffic_class: u8,
    pub flow_label: u32,
    pub hop_limit: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpLayer {
    pub source_port: u16,
    pub destination_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_offset: u8,
    pub flags: TcpFlags,
    /// All 12 flag bits as sent, with the AE bit and the three reserved ones
    /// that `flags` leaves out.
    pub flag_bits: u16,
    pub window: u16,
    /// Has a meaning only when the URG flag is set.
    pub urgent_pointer: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpLayer {
    pub source_port: u16,
    pub destination_port: u16,
    pub length: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpLayer {
    /// ICMPv6, which numbers its types differently.
    pub v6: bool,
    pub type_: u8,
    pub code: u8,
    pub detail: Option<IcmpDetail>,
    /// The packet that an error message is about.
    pub quoted: Option<QuotedPacket>,
}

/// The start of a packet that an ICMP error message quotes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotedPacket {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    /// Source and destination port, if the quote includes a TCP or UDP header.
    pub ports: Option<(u16, u16)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub name: String,
    pub record_type: u16,
    pub ttl: u32,
    pub data: DnsAnswerData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsAnswerData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    /// The name in a CNAME, NS or PTR record.
    Name(String),
    Mx {
        preference: u16,
        exchange: String,
    },
    Soa {
        primary: String,
        /// Address of the administrator, with a dot in place of the at sign.
        mailbox: String,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Txt(Vec<String>),
    /// Contents that are not decoded, or that do not fit the record type.
    Other(Vec<u8>),
}

/// The contents as `dig` prints them.
impl fmt::Display for DnsAnswerData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::A(address) => address.fmt(f),
            Self::Aaaa(address) => address.fmt(f),
            Self::Name(name) => f.write_str(name),
            Self::Mx {
                preference,
                exchange,
            } => write!(f, "{preference} {exchange}"),
            Self::Soa {
                primary,
                mailbox,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => write!(
                f,
                "{primary} {mailbox} {serial} {refresh} {retry} {expire} {minimum}"
            ),
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => write!(f, "{priority} {weight} {port} {target}"),
            Self::Txt(texts) => {
                for (i, text) in texts.iter().enumerate() {
                    let space = if i == 0 { "" } else { " " };
                    let text = text.replace('\\', "\\\\").replace('"', "\\\"");
                    write!(f, "{space}\"{text}\"")?;
                }
                Ok(())
            }
            Self::Other(bytes) => write!(f, "{} bytes", bytes.len()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsLayer {
    pub transaction_id: u16,
    pub is_response: bool,
    pub opcode: u8,
    pub rcode: u8,
    pub question_count: u16,
    pub answer_count: u16,
    pub query_name: Option<String>,
    pub query_type: Option<u16>,
    pub answers: Vec<DnsAnswer>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TlsClientHelloLayer {
    /// `None` in QUIC, which carries the hello without a TLS record.
    pub record_version: Option<u16>,
    pub client_version: u16,
    pub cipher_suites: Vec<u16>,
    pub compression_methods: Vec<u8>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub supported_versions: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub key_share_groups: Vec<u16>,
    /// The client sent an Encrypted Client Hello, so `sni` can be a cover name.
    /// Browsers also send one filled with random bytes to hide which are real.
    pub encrypted_client_hello: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TlsServerHelloLayer {
    pub record_version: u16,
    pub server_version: u16,
    pub cipher_suite: u16,
    pub compression_method: u8,
    pub selected_version: Option<u16>,
    pub alpn: Option<String>,
    pub key_share_group: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpLayer {
    pub is_request: bool,
    pub method: Option<String>,
    pub uri: Option<String>,
    pub version: String,
    pub status_code: Option<u16>,
    pub reason: Option<String>,
    pub host: Option<String>,
    pub content_type: Option<String>,
    pub content_length: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicLayer {
    pub version: u32,
    pub packet_type: &'static str,
    pub source_id: String,
    pub destination_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layer {
    Quic(QuicLayer),
    Unknown,
    Ethernet(EthernetLayer),
    Wifi(WifiLayer),
    Sll(SllLayer),
    Arp(ArpLayer),
    Ipv4(Ipv4Layer),
    Ipv6(Ipv6Layer),
    Tcp(TcpLayer),
    Udp(UdpLayer),
    Icmp(IcmpLayer),
    Dns(DnsLayer),
    TlsClientHello(TlsClientHelloLayer),
    TlsServerHello(TlsServerHelloLayer),
    Http(HttpLayer),
}

/// Format a 6-byte MAC address as colon-separated hex.
pub fn format_mac(bytes: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

impl Layer {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Ethernet(_) => "Ethernet",
            Self::Wifi(_) => "802.11",
            Self::Sll(_) => "SLL",
            Self::Arp(_) => "ARP",
            Self::Ipv4(_) => "IPv4",
            Self::Ipv6(_) => "IPv6",
            Self::Tcp(_) => "TCP",
            Self::Udp(_) => "UDP",
            Self::Icmp(_) => "ICMP",
            Self::Dns(_) => "DNS",
            Self::Quic(_) => "QUIC",
            Self::TlsClientHello(_) => "TLS",
            Self::TlsServerHello(_) => "TLS",
            Self::Http(_) => "HTTP",
        }
    }
}
