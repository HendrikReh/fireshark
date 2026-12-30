//! The canonical filter vocabulary. IDs are permanent and independent of list order.
//! Field discovery and validation use the very same declarations as resolution.

use crate::ast::{CmpOp, Protocol};

/// Current version of field interpretation in saved queries. An unversioned
/// query predates the distinction between recorded and applicable TCP pointers.
pub const FIELD_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValueType {
    Integer,
    Boolean,
    Address,
    Mac,
    Text,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Multiplicity {
    Single,
    /// Equality accepts either endpoint. Inequality requires both to differ.
    PortPair,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Presence {
    Frame,
    Layer,
    TrackedStream,
    /// Absent if the decoder has no value, including truncated inputs.
    Optional,
    TcpUrg,
    ClientHello,
    ServerHello,
    TlsRecord,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Privacy {
    Metadata,
    Identifier,
    Address,
    Name,
    Content,
}

/// Coverage in the current offline index. Candidate tags need a residual
/// check, e.g. a normalized name tag may also come from a DNS answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndexCoverage {
    Decode,
    Frame,
    Stream,
    NameCandidate,
}

/// First tagged release exposing the spelling, or an unreleased addition.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Introduced {
    V0_5_1,
    V0_9_0,
    V1_0_0Rc2,
    V1_0_2,
    V1_0_3,
    Unreleased,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operator {
    /// Tests truth for booleans and presence otherwise.
    Bare,
    Compare(CmpOp),
    In,
    Mask,
}

impl Operator {
    /// Public query syntax. Bare means using a field without an operator.
    pub const fn spelling(self) -> &'static str {
        use CmpOp::*;
        match self {
            Self::Bare => "bare",
            Self::Compare(Eq) => "==",
            Self::Compare(Neq) => "!=",
            Self::Compare(Lt) => "<",
            Self::Compare(Lte) => "<=",
            Self::Compare(Gt) => ">",
            Self::Compare(Gte) => ">=",
            Self::Compare(Contains) => "contains",
            Self::Compare(Matches) => "matches",
            Self::In => "in",
            Self::Mask => "&",
        }
    }
}

impl ValueType {
    /// The current evaluator accepts contains and matches on formatted
    /// non-text values too. Set membership expands to equality comparisons.
    pub const fn operators(self) -> &'static [Operator] {
        use CmpOp::*;
        use Operator::*;
        match self {
            Self::Integer => &[
                Bare,
                Compare(Eq),
                Compare(Neq),
                In,
                Compare(Contains),
                Compare(Matches),
                Compare(Lt),
                Compare(Lte),
                Compare(Gt),
                Compare(Gte),
                Mask,
            ],
            _ => &[
                Bare,
                Compare(Eq),
                Compare(Neq),
                In,
                Compare(Contains),
                Compare(Matches),
            ],
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Field {
    pub id: FieldId,
    pub name: &'static str,
    /// Empty only for frame properties. Shared IP fields support both families.
    pub protocols: &'static [Protocol],
    pub value_type: ValueType,
    pub multiplicity: Multiplicity,
    pub presence: Presence,
    pub privacy: Privacy,
    pub introduced: Introduced,
    pub index: IndexCoverage,
    pub label: &'static str,
    pub help: &'static str,
}

macro_rules! catalog {
    (@maximum Integer($width:literal)) => { Some(u64::MAX >> (64 - $width)) };
    (@maximum Integer) => { compile_error!("declare the integer width") };
    (@maximum $other:ident) => { None };
    ($($id:ident = $number:literal, $name:literal, [$($protocol:ident),*],
        $kind:ident $(($width:literal))?, $count:ident, $presence:ident, $privacy:ident, $since:ident, $index:ident,
        $label:literal, $help:literal;)+) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
        #[repr(u16)]
        pub enum FieldId { $($id = $number,)+ }

        impl FieldId {
            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $($name => Some(Self::$id),)+
                    _ => None,
                }
            }

            /// Upper bound for an unsigned comparison constant or bit mask.
            pub const fn integer_max(self) -> Option<u64> {
                match self {
                    $(Self::$id => catalog!(@maximum $kind $(($width))?),)+
                }
            }

            pub const fn definition(self) -> &'static Field {
                match self {
                    $(Self::$id => &Field {
                        id: Self::$id, name: $name, protocols: &[$(Protocol::$protocol),*],
                        value_type: ValueType::$kind, multiplicity: Multiplicity::$count,
                        presence: Presence::$presence, privacy: Privacy::$privacy,
                        introduced: Introduced::$since, index: IndexCoverage::$index,
                        label: $label, help: $help,
                    },)+
                }
            }
        }

        pub const FIELDS: &[&Field] = &[$(FieldId::$id.definition(),)+];
    };
}

/// Shared diagnostic for strict filters and exact catalog lookups.
pub fn unknown_field(name: &str) -> String {
    format!("unknown field '{name}' (use 'fireshark fields' or 'list_fields' for valid names)")
}

impl FieldId {
    /// Resolve an unversioned case's spelling to its original meaning.
    /// Older readers silently treated unknown names as absent.
    pub(crate) fn historical(self, release: Introduced) -> Option<Self> {
        if self.definition().introduced > release {
            return None;
        }
        Some(match self {
            Self::TcpUrgentPointer => Self::TcpUrgentPointerRaw,
            _ => self,
        })
    }
}

catalog! {
    FrameLen = 1, "frame.len", [], Integer(64), Single, Frame, Metadata, V0_5_1, Frame,
        "Wire length", "Original length in bytes.";
    FrameCapLen = 2, "frame.cap_len", [], Integer(64), Single, Frame, Metadata, V0_5_1, Frame,
        "Captured length", "Recorded length in bytes.";
    TcpStream = 3, "tcp.stream", [Tcp], Integer(32), Single, TrackedStream, Identifier, V0_5_1, Stream,
        "TCP stream", "Conversation ID assigned by stream tracking.";
    UdpStream = 4, "udp.stream", [Udp], Integer(32), Single, TrackedStream, Identifier, V0_5_1, Stream,
        "UDP stream", "Conversation ID assigned by stream tracking.";
    IpSrc = 5, "ip.src", [Ipv4, Ipv6], Address, Single, Layer, Address, V0_5_1, Decode,
        "Source IP", "IPv4 or IPv6 source address. Try ip.src == 2001:db8::/32.";
    IpDst = 6, "ip.dst", [Ipv4, Ipv6], Address, Single, Layer, Address, V0_5_1, Decode,
        "Destination IP", "IPv4 or IPv6 destination address. Try ip.dst == fe80::/10.";
    IpTtl = 7, "ip.ttl", [Ipv4], Integer(8), Single, Layer, Metadata, V0_5_1, Decode,
        "Time to live", "Remaining IPv4 forwarding lifetime.";
    IpId = 8, "ip.id", [Ipv4], Integer(16), Single, Layer, Identifier, V0_5_1, Decode,
        "Identification", "IPv4 datagram identification.";
    IpProto = 9, "ip.proto", [Ipv4], Integer(8), Single, Layer, Metadata, V0_5_1, Decode,
        "Protocol", "Upper-layer protocol number.";
    IpDscp = 10, "ip.dscp", [Ipv4], Integer(6), Single, Layer, Metadata, V0_5_1, Decode,
        "DSCP", "Differentiated services code point.";
    IpEcn = 11, "ip.ecn", [Ipv4], Integer(2), Single, Layer, Metadata, V0_5_1, Decode,
        "ECN", "Explicit congestion notification bits.";
    IpChecksum = 12, "ip.checksum", [Ipv4], Integer(16), Single, Layer, Metadata, V0_5_1, Decode,
        "Header checksum", "Recorded IPv4 header checksum.";
    IpDf = 13, "ip.flags.df", [Ipv4], Boolean, Single, Layer, Metadata, V0_5_1, Decode,
        "Don't fragment", "Whether the DF bit is set.";
    IpMf = 14, "ip.flags.mf", [Ipv4], Boolean, Single, Layer, Metadata, V0_5_1, Decode,
        "More fragments", "Whether the MF bit is set.";
    IpFragOffset = 15, "ip.frag_offset", [Ipv4], Integer(13), Single, Layer, Metadata, V0_5_1, Decode,
        "Fragment offset", "Recorded fragment offset in eight-byte units.";
    Ipv6HopLimit = 16, "ipv6.hlim", [Ipv6], Integer(8), Single, Layer, Metadata, V0_5_1, Decode,
        "Hop limit", "Remaining IPv6 hop count.";
    Ipv6Flow = 17, "ipv6.flow", [Ipv6], Integer(20), Single, Layer, Identifier, V0_5_1, Decode,
        "Flow label", "IPv6 flow identifier.";
    Ipv6Class = 18, "ipv6.tc", [Ipv6], Integer(8), Single, Layer, Metadata, V0_5_1, Decode,
        "Traffic class", "IPv6 traffic class octet.";
    Ipv6Next = 19, "ipv6.nxt", [Ipv6], Integer(8), Single, Layer, Metadata, V0_5_1, Decode,
        "Next header", "IPv6 next header number.";
    TcpSrcPort = 20, "tcp.srcport", [Tcp], Integer(16), Single, Layer, Identifier, V0_5_1, Decode,
        "Source port", "TCP sender port.";
    TcpDstPort = 21, "tcp.dstport", [Tcp], Integer(16), Single, Layer, Identifier, V0_5_1, Decode,
        "Destination port", "TCP receiver port.";
    TcpPort = 22, "tcp.port", [Tcp], Integer(16), PortPair, Layer, Identifier, V0_5_1, Decode,
        "Port", "Either TCP endpoint port. For != both must differ.";
    TcpSeq = 23, "tcp.seq", [Tcp], Integer(32), Single, Layer, Identifier, V0_5_1, Decode,
        "Sequence number", "TCP sequence number.";
    TcpAck = 24, "tcp.ack", [Tcp], Integer(32), Single, Layer, Identifier, V0_5_1, Decode,
        "Acknowledgment number", "Recorded TCP acknowledgment number.";
    TcpWindow = 25, "tcp.window", [Tcp], Integer(16), Single, Layer, Metadata, V0_5_1, Decode,
        "Window", "Recorded TCP receive window before scaling.";
    TcpHeaderLength = 26, "tcp.hdr_len", [Tcp], Integer(8), Single, Layer, Metadata, V0_5_1, Decode,
        "Header length", "TCP header length in bytes.";
    TcpUrgentPointer = 27, "tcp.urgent_pointer", [Tcp], Integer(16), Single, TcpUrg, Metadata, V1_0_3, Decode,
        "Urgent pointer", "TCP urgent pointer only when URG is set.";
    TcpFlags = 28, "tcp.flags", [Tcp], Integer(12), Single, Layer, Metadata, V1_0_3, Decode,
        "Flags", "All twelve recorded TCP flag bits.";
    TcpSyn = 29, "tcp.flags.syn", [Tcp], Boolean, Single, Layer, Metadata, V0_5_1, Decode,
        "SYN", "Synchronize sequence numbers.";
    TcpAckFlag = 30, "tcp.flags.ack", [Tcp], Boolean, Single, Layer, Metadata, V0_5_1, Decode,
        "ACK", "Acknowledgment field is significant.";
    TcpFin = 31, "tcp.flags.fin", [Tcp], Boolean, Single, Layer, Metadata, V0_5_1, Decode,
        "FIN", "Sender has finished sending.";
    TcpRst = 32, "tcp.flags.rst", [Tcp], Boolean, Single, Layer, Metadata, V0_5_1, Decode,
        "RST", "Reset the connection.";
    TcpPsh = 33, "tcp.flags.psh", [Tcp], Boolean, Single, Layer, Metadata, V0_5_1, Decode,
        "PSH", "Push buffered data.";
    TcpUrg = 34, "tcp.flags.urg", [Tcp], Boolean, Single, Layer, Metadata, V0_5_1, Decode,
        "URG", "Urgent pointer is significant.";
    TcpEce = 35, "tcp.flags.ece", [Tcp], Boolean, Single, Layer, Metadata, V0_5_1, Decode,
        "ECE", "ECN echo bit.";
    TcpCwr = 36, "tcp.flags.cwr", [Tcp], Boolean, Single, Layer, Metadata, V0_5_1, Decode,
        "CWR", "Congestion window reduced bit.";
    UdpSrcPort = 37, "udp.srcport", [Udp], Integer(16), Single, Layer, Identifier, V0_5_1, Decode,
        "Source port", "UDP sender port.";
    UdpDstPort = 38, "udp.dstport", [Udp], Integer(16), Single, Layer, Identifier, V0_5_1, Decode,
        "Destination port", "UDP receiver port.";
    UdpPort = 39, "udp.port", [Udp], Integer(16), PortPair, Layer, Identifier, V0_5_1, Decode,
        "Port", "Either UDP endpoint port. For != both must differ.";
    UdpLength = 40, "udp.length", [Udp], Integer(16), Single, Layer, Metadata, V0_5_1, Decode,
        "Datagram length", "UDP length in bytes, including the header.";
    IcmpType = 41, "icmp.type", [Icmp], Integer(8), Single, Layer, Metadata, V0_5_1, Decode,
        "Type", "ICMP or ICMPv6 message type.";
    IcmpCode = 42, "icmp.code", [Icmp], Integer(8), Single, Layer, Metadata, V0_5_1, Decode,
        "Code", "ICMP or ICMPv6 message code.";
    ArpOpcode = 43, "arp.opcode", [Arp], Integer(16), Single, Layer, Metadata, V0_5_1, Decode,
        "Operation", "ARP operation number.";
    ArpSender = 44, "arp.spa", [Arp], Address, Single, Layer, Address, V0_5_1, Decode,
        "Sender IP", "Sender protocol address.";
    ArpTarget = 45, "arp.tpa", [Arp], Address, Single, Layer, Address, V0_5_1, Decode,
        "Target IP", "Target protocol address.";
    EthType = 46, "eth.type", [Ethernet], Integer(16), Single, Layer, Metadata, V0_5_1, Decode,
        "EtherType", "Recorded Ethernet type.";
    WifiType = 47, "wlan.fc.type", [Wifi], Integer(2), Single, Layer, Metadata, V1_0_0Rc2, Decode,
        "Frame type", "802.11 frame control type.";
    WifiSubtype = 48, "wlan.fc.subtype", [Wifi], Integer(4), Single, Layer, Metadata, V1_0_0Rc2, Decode,
        "Frame subtype", "802.11 frame control subtype.";
    WifiProtected = 49, "wlan.fc.protected", [Wifi], Boolean, Single, Layer, Metadata, V1_0_0Rc2, Decode,
        "Protected", "Whether the frame body is protected.";
    WifiRetry = 50, "wlan.fc.retry", [Wifi], Boolean, Single, Layer, Metadata, V1_0_0Rc2, Decode,
        "Retry", "Whether the frame is a retransmission.";
    WifiReceiver = 51, "wlan.ra", [Wifi], Mac, Single, Optional, Address, V1_0_0Rc2, Decode,
        "Receiver", "Receiving radio address when present.";
    WifiTransmitter = 52, "wlan.ta", [Wifi], Mac, Single, Optional, Address, V1_0_0Rc2, Decode,
        "Transmitter", "Transmitting radio address when present.";
    WifiDestination = 53, "wlan.da", [Wifi], Mac, Single, Optional, Address, V1_0_0Rc2, Decode,
        "Destination", "Final destination MAC address when present.";
    WifiSource = 54, "wlan.sa", [Wifi], Mac, Single, Optional, Address, V1_0_0Rc2, Decode,
        "Source", "Original source MAC address when present.";
    WifiBssid = 55, "wlan.bssid", [Wifi], Mac, Single, Optional, Address, V1_0_0Rc2, Decode,
        "BSSID", "Basic service set identifier when present.";
    SllPacketType = 56, "sll.pkttype", [Sll], Integer(16), Single, Layer, Metadata, V1_0_2, Decode,
        "Packet type", "Linux cooked packet type.";
    SllDeviceType = 57, "sll.hatype", [Sll], Integer(16), Single, Layer, Metadata, V1_0_2, Decode,
        "Device type", "Linux link-layer device type.";
    SllSource = 58, "sll.src.eth", [Sll], Mac, Single, Optional, Address, V1_0_2, Decode,
        "Source", "Sender MAC address when available.";
    SllType = 59, "sll.etype", [Sll], Integer(16), Single, Optional, Metadata, V1_0_2, Decode,
        "EtherType", "Ethernet type when the protocol field carries one.";
    SllInterface = 60, "sll.ifindex", [Sll], Integer(32), Single, Optional, Identifier, V1_0_2, Decode,
        "Interface index", "Interface number in Linux cooked version 2.";
    DnsName = 61, "dns.qname", [Dns], Text, Single, Optional, Name, V0_9_0, NameCandidate,
        "Question name", "First decoded DNS question name.";
    DnsId = 62, "dns.id", [Dns], Integer(16), Single, Layer, Identifier, V0_5_1, Decode,
        "Transaction ID", "Identifier used to pair DNS messages.";
    DnsResponse = 63, "dns.qr", [Dns], Boolean, Single, Layer, Metadata, V0_5_1, Decode,
        "Response", "True for a response, false for a query.";
    DnsOpcode = 64, "dns.opcode", [Dns], Integer(4), Single, Layer, Metadata, V0_5_1, Decode,
        "Operation", "DNS header operation code.";
    DnsRcode = 65, "dns.rcode", [Dns], Integer(4), Single, Layer, Metadata, V0_9_0, Decode,
        "Response code", "DNS header response code.";
    DnsQuestions = 66, "dns.qcount", [Dns], Integer(16), Single, Layer, Metadata, V0_5_1, Decode,
        "Question count", "Number of questions declared in the header.";
    DnsAnswers = 67, "dns.acount", [Dns], Integer(16), Single, Layer, Metadata, V0_5_1, Decode,
        "Answer count", "Number of answers declared in the header.";
    DnsQuestionType = 68, "dns.qtype", [Dns], Integer(16), Single, Optional, Metadata, V0_5_1, Decode,
        "Question type", "First decoded DNS question type number.";
    DnsAnswer = 69, "dns.answer", [Dns], Boolean, Single, Layer, Metadata, V0_5_1, Decode,
        "Decoded answers", "True when at least one answer was decoded.";
    TlsServerName = 70, "tls.sni", [Tls], Text, Single, Optional, Name, V0_9_0, NameCandidate,
        "Server name", "ClientHello server name, possibly an ECH cover name.";
    TlsHandshake = 71, "tls.handshake.type", [Tls], Integer(8), Single, Layer, Metadata, V0_5_1, Decode,
        "Handshake type", "One for a client hello, two for a server hello.";
    TlsRecordVersion = 72, "tls.record_version", [Tls], Integer(16), Single, TlsRecord, Metadata, V0_5_1, Decode,
        "Record version", "Version of the TLS record, absent in QUIC.";
    TlsClientVersion = 73, "tls.client_version", [Tls], Integer(16), Single, ClientHello, Metadata, V0_5_1, Decode,
        "Client version", "ClientHello legacy version.";
    TlsSelectedVersion = 74, "tls.selected_version", [Tls], Integer(16), Single, Optional, Metadata, V0_5_1, Decode,
        "Selected version", "Version in the server supported versions extension.";
    TlsCipherSuite = 75, "tls.cipher_suite", [Tls], Integer(16), Single, ServerHello, Metadata, V0_5_1, Decode,
        "Cipher suite", "Cipher suite selected by the server.";
    HttpMethod = 76, "http.method", [Http], Text, Single, Optional, Metadata, V0_9_0, Decode,
        "Method", "Request method when decoded.";
    HttpUri = 77, "http.uri", [Http], Text, Single, Optional, Content, V0_9_0, Decode,
        "Request URI", "Request target, which may contain private query values.";
    HttpHost = 78, "http.host", [Http], Text, Single, Optional, Name, V0_9_0, Decode,
        "Host", "HTTP Host header value.";
    HttpStatus = 79, "http.status_code", [Http], Integer(16), Single, Optional, Metadata, V0_9_0, Decode,
        "Status code", "HTTP response status.";
    HttpContentType = 80, "http.content_type", [Http], Text, Single, Optional, Metadata, V0_9_0, Decode,
        "Content type", "HTTP Content-Type header value.";
    TcpUrgentPointerRaw = 81, "tcp.urgent_pointer.raw", [Tcp], Integer(16), Single, Layer, Metadata, Unreleased, Decode,
        "Raw urgent pointer", "Recorded TCP pointer bits regardless of URG.";
}
