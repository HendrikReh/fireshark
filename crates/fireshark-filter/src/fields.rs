use std::net::IpAddr;

use fireshark_core::{DecodedFrame, Layer};

/// A resolved field value from a decoded frame.
#[derive(Debug, Clone)]
pub(crate) enum FieldValue<'a> {
    Integer(u64),
    Address(IpAddr),
    Mac([u8; 6]),
    Bool(bool),
    PortPair(u16, u16),
    Str(&'a str),
}

/// The exhaustive match makes every new catalog entry supply a resolver.
pub(crate) fn resolve_field<'a>(field: &str, decoded: &'a DecodedFrame) -> Option<FieldValue<'a>> {
    use crate::catalog::FieldId::{self, *};

    // Keep the first applicable layer's value, including absence. Searching
    // further after a missing optional value would change filter semantics.
    macro_rules! on {
        ($($layer:ident($binding:tt) => $value:expr),+ $(,)?) => {{
            for layer in decoded.packet().layers() {
                $(if let Layer::$layer($binding) = layer {
                    return $value;
                })+
            }
            None
        }};
    }

    match FieldId::from_name(field)? {
        FrameLen => Some(FieldValue::Integer(decoded.frame().original_len() as u64)),
        FrameCapLen => Some(FieldValue::Integer(decoded.frame().captured_len() as u64)),
        TcpStream => {
            on!(Tcp(_) => decoded.stream_id().map(|id| FieldValue::Integer(u64::from(id))))
        }
        UdpStream => {
            on!(Udp(_) => decoded.stream_id().map(|id| FieldValue::Integer(u64::from(id))))
        }

        IpSrc => on!(
            Ipv4(l) => Some(FieldValue::Address(IpAddr::V4(l.source))),
            Ipv6(l) => Some(FieldValue::Address(IpAddr::V6(l.source))),
        ),
        IpDst => on!(
            Ipv4(l) => Some(FieldValue::Address(IpAddr::V4(l.destination))),
            Ipv6(l) => Some(FieldValue::Address(IpAddr::V6(l.destination))),
        ),
        IpTtl => on!(Ipv4(l) => Some(FieldValue::Integer(u64::from(l.ttl)))),
        IpId => on!(Ipv4(l) => Some(FieldValue::Integer(u64::from(l.identification)))),
        IpProto => on!(Ipv4(l) => Some(FieldValue::Integer(u64::from(l.protocol)))),
        IpDscp => on!(Ipv4(l) => Some(FieldValue::Integer(u64::from(l.dscp)))),
        IpEcn => on!(Ipv4(l) => Some(FieldValue::Integer(u64::from(l.ecn)))),
        IpChecksum => on!(Ipv4(l) => Some(FieldValue::Integer(u64::from(l.header_checksum)))),
        IpDf => on!(Ipv4(l) => Some(FieldValue::Bool(l.dont_fragment))),
        IpMf => on!(Ipv4(l) => Some(FieldValue::Bool(l.more_fragments))),
        IpFragOffset => on!(Ipv4(l) => Some(FieldValue::Integer(u64::from(l.fragment_offset)))),

        Ipv6HopLimit => on!(Ipv6(l) => Some(FieldValue::Integer(u64::from(l.hop_limit)))),
        Ipv6Flow => on!(Ipv6(l) => Some(FieldValue::Integer(u64::from(l.flow_label)))),
        Ipv6Class => on!(Ipv6(l) => Some(FieldValue::Integer(u64::from(l.traffic_class)))),
        Ipv6Next => on!(Ipv6(l) => Some(FieldValue::Integer(u64::from(l.next_header)))),

        TcpSrcPort => on!(Tcp(l) => Some(FieldValue::Integer(u64::from(l.source_port)))),
        TcpDstPort => on!(Tcp(l) => Some(FieldValue::Integer(u64::from(l.destination_port)))),
        TcpPort => on!(Tcp(l) => Some(FieldValue::PortPair(l.source_port, l.destination_port))),
        TcpSeq => on!(Tcp(l) => Some(FieldValue::Integer(u64::from(l.seq)))),
        TcpAck => on!(Tcp(l) => Some(FieldValue::Integer(u64::from(l.ack)))),
        TcpWindow => on!(Tcp(l) => Some(FieldValue::Integer(u64::from(l.window)))),
        TcpHeaderLength => on!(Tcp(l) => Some(FieldValue::Integer(u64::from(l.data_offset) * 4))),
        TcpUrgentPointer => {
            on!(Tcp(l) => l.flags.urg.then_some(FieldValue::Integer(u64::from(l.urgent_pointer))))
        }
        TcpUrgentPointerRaw => {
            on!(Tcp(l) => Some(FieldValue::Integer(u64::from(l.urgent_pointer))))
        }
        TcpFlags => on!(Tcp(l) => Some(FieldValue::Integer(u64::from(l.flag_bits)))),
        TcpSyn => on!(Tcp(l) => Some(FieldValue::Bool(l.flags.syn))),
        TcpAckFlag => on!(Tcp(l) => Some(FieldValue::Bool(l.flags.ack))),
        TcpFin => on!(Tcp(l) => Some(FieldValue::Bool(l.flags.fin))),
        TcpRst => on!(Tcp(l) => Some(FieldValue::Bool(l.flags.rst))),
        TcpPsh => on!(Tcp(l) => Some(FieldValue::Bool(l.flags.psh))),
        TcpUrg => on!(Tcp(l) => Some(FieldValue::Bool(l.flags.urg))),
        TcpEce => on!(Tcp(l) => Some(FieldValue::Bool(l.flags.ece))),
        TcpCwr => on!(Tcp(l) => Some(FieldValue::Bool(l.flags.cwr))),

        UdpSrcPort => on!(Udp(l) => Some(FieldValue::Integer(u64::from(l.source_port)))),
        UdpDstPort => on!(Udp(l) => Some(FieldValue::Integer(u64::from(l.destination_port)))),
        UdpPort => on!(Udp(l) => Some(FieldValue::PortPair(l.source_port, l.destination_port))),
        UdpLength => on!(Udp(l) => Some(FieldValue::Integer(u64::from(l.length)))),

        IcmpType => on!(Icmp(l) => Some(FieldValue::Integer(u64::from(l.type_)))),
        IcmpCode => on!(Icmp(l) => Some(FieldValue::Integer(u64::from(l.code)))),

        ArpOpcode => on!(Arp(l) => Some(FieldValue::Integer(u64::from(l.operation)))),
        ArpSender => on!(Arp(l) => Some(FieldValue::Address(IpAddr::V4(l.sender_protocol_addr)))),
        ArpTarget => on!(Arp(l) => Some(FieldValue::Address(IpAddr::V4(l.target_protocol_addr)))),

        EthType => on!(Ethernet(l) => Some(FieldValue::Integer(u64::from(l.ether_type)))),

        WifiType => on!(Wifi(l) => Some(FieldValue::Integer(u64::from(l.frame_type)))),
        WifiSubtype => on!(Wifi(l) => Some(FieldValue::Integer(u64::from(l.subtype)))),
        WifiProtected => on!(Wifi(l) => Some(FieldValue::Bool(l.protected))),
        WifiRetry => on!(Wifi(l) => Some(FieldValue::Bool(l.retry))),
        WifiReceiver => on!(Wifi(l) => l.receiver.map(FieldValue::Mac)),
        WifiTransmitter => on!(Wifi(l) => l.transmitter.map(FieldValue::Mac)),
        WifiDestination => on!(Wifi(l) => l.destination.map(FieldValue::Mac)),
        WifiSource => on!(Wifi(l) => l.source.map(FieldValue::Mac)),
        WifiBssid => on!(Wifi(l) => l.bssid.map(FieldValue::Mac)),

        SllPacketType => on!(Sll(l) => Some(FieldValue::Integer(u64::from(l.packet_type)))),
        SllDeviceType => on!(Sll(l) => Some(FieldValue::Integer(u64::from(l.device_type)))),
        SllSource => on!(Sll(l) => l.source.map(FieldValue::Mac)),
        SllType => on!(Sll(l) => l.ether_type().map(|v| FieldValue::Integer(u64::from(v)))),
        SllInterface => on!(Sll(l) => l.interface_index.map(|v| FieldValue::Integer(u64::from(v)))),

        DnsName => on!(Dns(l) => l.query_name.as_deref().map(FieldValue::Str)),
        DnsId => on!(Dns(l) => Some(FieldValue::Integer(u64::from(l.transaction_id)))),
        DnsResponse => on!(Dns(l) => Some(FieldValue::Bool(l.is_response))),
        DnsOpcode => on!(Dns(l) => Some(FieldValue::Integer(u64::from(l.opcode)))),
        DnsRcode => on!(Dns(l) => Some(FieldValue::Integer(u64::from(l.rcode)))),
        DnsQuestions => on!(Dns(l) => Some(FieldValue::Integer(u64::from(l.question_count)))),
        DnsAnswers => on!(Dns(l) => Some(FieldValue::Integer(u64::from(l.answer_count)))),
        DnsQuestionType => on!(Dns(l) => l.query_type.map(|t| FieldValue::Integer(u64::from(t)))),
        DnsAnswer => on!(Dns(l) => Some(FieldValue::Bool(!l.answers.is_empty()))),

        TlsServerName => on!(TlsClientHello(l) => l.sni.as_deref().map(FieldValue::Str)),
        TlsHandshake => on!(
            TlsClientHello(_) => Some(FieldValue::Integer(1)),
            TlsServerHello(_) => Some(FieldValue::Integer(2)),
        ),
        TlsRecordVersion => on!(
            TlsClientHello(l) => l.record_version.map(|v| FieldValue::Integer(u64::from(v))),
            TlsServerHello(l) => Some(FieldValue::Integer(u64::from(l.record_version))),
        ),
        TlsClientVersion => {
            on!(TlsClientHello(l) => Some(FieldValue::Integer(u64::from(l.client_version))))
        }
        TlsSelectedVersion => {
            on!(TlsServerHello(l) => l.selected_version.map(|v| FieldValue::Integer(u64::from(v))))
        }
        TlsCipherSuite => {
            on!(TlsServerHello(l) => Some(FieldValue::Integer(u64::from(l.cipher_suite))))
        }

        HttpMethod => on!(Http(l) => l.method.as_deref().map(FieldValue::Str)),
        HttpUri => on!(Http(l) => l.uri.as_deref().map(FieldValue::Str)),
        HttpHost => on!(Http(l) => l.host.as_deref().map(FieldValue::Str)),
        HttpStatus => on!(Http(l) => l.status_code.map(|c| FieldValue::Integer(u64::from(c)))),
        HttpContentType => on!(Http(l) => l.content_type.as_deref().map(FieldValue::Str)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fireshark_core::{Frame, Layer};
    use fireshark_dissectors::decode_packet;

    fn decoded_from_bytes(bytes: &[u8]) -> DecodedFrame {
        let packet = decode_packet(bytes).unwrap();
        let frame = Frame::builder().data(bytes.to_vec()).build().unwrap();
        DecodedFrame::new(frame, packet)
    }

    #[test]
    fn http_host_field_borrows_underlying_packet_string() {
        let decoded = decoded_from_bytes(include_bytes!(
            "../../../fixtures/bytes/ethernet_ipv4_tcp_http_get.bin"
        ));

        let expected = decoded
            .packet()
            .layers()
            .iter()
            .find_map(|layer| match layer {
                Layer::Http(http) => http.host.as_deref(),
                _ => None,
            })
            .expect("http host should be present");

        let resolved = match resolve_field("http.host", &decoded) {
            Some(FieldValue::Str(value)) => value,
            other => panic!("unexpected resolved field: {other:?}"),
        };

        assert_eq!(resolved, expected);
        assert_eq!(resolved.as_ptr(), expected.as_ptr());
    }
}
