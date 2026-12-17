use fireshark_core::{DecodeIssueKind, Layer};
use fireshark_dissectors::decode_packet;

#[test]
fn recognizes_visible_v1_and_v2_handshake_headers() {
    for (bytes, version) in [
        (
            include_bytes!("../../../fixtures/bytes/ethernet_ipv4_udp_quic.bin"),
            1,
        ),
        (
            include_bytes!("../../../fixtures/bytes/ethernet_ipv4_udp_quic_v2.bin"),
            0x6b3343cf,
        ),
    ] {
        let packet = decode_packet(bytes).unwrap();
        let Some(Layer::Quic(header)) = packet.layers().last() else {
            panic!("missing QUIC")
        };
        assert_eq!(header.version, version);
        assert_eq!(header.packet_type, "handshake");
        assert_eq!(header.destination_id, "01020304");
        assert_eq!(header.source_id, "aabb");
        assert_eq!(packet.spans().last().unwrap().offset, 42);
    }
}

#[test]
fn bounded_header_parsing_does_not_infer_quic_from_a_port() {
    let unrelated = decode_packet(include_bytes!(
        "../../../fixtures/bytes/ethernet_ipv4_udp_not_quic.bin"
    ))
    .unwrap();
    assert!(matches!(unrelated.layers().last(), Some(Layer::Udp(_))));
    for (data, issue) in [
        (
            include_bytes!("../../../fixtures/bytes/ethernet_ipv4_udp_quic_short.bin").as_slice(),
            DecodeIssueKind::Truncated,
        ),
        (
            include_bytes!("../../../fixtures/bytes/ethernet_ipv4_udp_quic_bad.bin").as_slice(),
            DecodeIssueKind::Malformed,
        ),
    ] {
        let packet = decode_packet(data).unwrap();
        assert_eq!(packet.issues()[0].kind(), &issue);
        assert!(matches!(packet.layers().last(), Some(Layer::Udp(_))));
    }
}
