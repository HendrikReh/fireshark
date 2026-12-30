use fireshark_core::{DecodeIssueKind, DnsAnswerData, Layer, LayerSpan};
use fireshark_dissectors::{decode_legacy_ethernet, decode_packet};

const QUERY: &[u8] = include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp_dns.bin");
const RESPONSE: &[u8] =
    include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp_dns_response.bin");

#[test]
fn the_length_belongs_to_tcp_and_compression_is_relative_to_the_dns_header() {
    for (frame, response) in [(QUERY, false), (RESPONSE, true)] {
        let packet = decode_packet(frame).unwrap();
        assert!(packet.issues().is_empty());
        assert_eq!(
            packet.tcp_payload(),
            Some(LayerSpan {
                offset: 54,
                len: frame.len() - 54
            })
        );
        assert_eq!(
            packet.spans().last(),
            Some(&LayerSpan {
                offset: 56,
                len: frame.len() - 56
            })
        );
        let Some(Layer::Dns(dns)) = packet.layers().last() else {
            panic!("expected DNS");
        };
        assert_eq!(dns.transaction_id, 0x1234);
        assert_eq!(dns.is_response, response);
        assert_eq!(dns.query_name.as_deref(), Some("example.test"));
        assert_eq!(dns.query_type, Some(1));
        if response {
            assert_eq!(dns.answers[0].name, "example.test");
            assert_eq!(
                dns.answers[0].data,
                DnsAnswerData::A([192, 0, 2, 42].into())
            );
        }
        let legacy = decode_legacy_ethernet(frame).unwrap();
        assert!(matches!(legacy.layers().last(), Some(Layer::Tcp(_))));
    }
}

fn tcp_only(bytes: &[u8]) {
    let packet = decode_packet(bytes).unwrap();
    assert!(matches!(packet.layers().last(), Some(Layer::Tcp(_))));
    assert!(packet.issues().is_empty(), "{:?}", packet.issues());
}

#[test]
fn only_one_complete_record_inside_the_ip_bound_is_eligible() {
    // Change the IP payload boundary without removing the trailing padding.
    let mut frame = QUERY.to_vec();
    frame[24..26].fill(0);
    frame[50..52].fill(0);
    for end in 54..QUERY.len() {
        frame[16..18].copy_from_slice(&((end - 14) as u16).to_be_bytes());
        tcp_only(&frame);
    }
    let short = decode_packet(&QUERY[..QUERY.len() - 1]).unwrap();
    assert!(matches!(short.layers().last(), Some(Layer::Tcp(_))));
    assert_eq!(short.issues().len(), 1);
    assert_eq!(short.issues()[0].kind(), &DecodeIssueKind::Truncated);
    assert_eq!(short.issues()[0].offset(), QUERY.len() - 1);

    // Nonstandard port, first IP fragment, invalid framing, missing question
    // tail and an invalid compression loop supply no reliable DNS facts.
    for (at, value) in [
        (36, 8053u16),
        (20, 0x2000),
        (54, 0),
        (54, 11),
        (54, 29),
        (54, 31),
        (54, u16::MAX),
        (68, 0xc00c),
        (62, 1),
    ] {
        let mut frame = QUERY.to_vec();
        frame[24..26].fill(0);
        frame[50..52].fill(0);
        frame[at..at + 2].copy_from_slice(&value.to_be_bytes());
        tcp_only(&frame);
    }
}

#[test]
fn the_question_and_unexposed_records_must_fit_the_same_message() {
    // One OPT record with an empty body. Neither the OPT nor the length
    // prefix adds any answers or fields to the DNS observation.
    let mut frame = QUERY.to_vec();
    frame[24..26].fill(0);
    frame[50..52].fill(0);
    frame[66..68].copy_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    let size = frame.len();
    frame[16..18].copy_from_slice(&((size - 14) as u16).to_be_bytes());
    frame[54..56].copy_from_slice(&((size - 56) as u16).to_be_bytes());
    let packet = decode_packet(&frame).unwrap();
    assert!(matches!(packet.layers().last(), Some(Layer::Dns(dns)) if dns.answers.is_empty()));
    frame[size - 1] = 1;
    tcp_only(&frame); // missing OPT data
    frame[64..66].copy_from_slice(&u16::MAX.to_be_bytes());
    tcp_only(&frame); // aggregate count overflow

    // Even when the prefix exactly covers the available bytes, a partial
    // question type/class or a short resource record cannot supply DNS facts.
    for original in [QUERY, RESPONSE] {
        for end in 68..original.len() {
            let mut short = original[..end].to_vec();
            short[16..18].copy_from_slice(&((end - 14) as u16).to_be_bytes());
            short[24..26].fill(0);
            short[50..52].fill(0);
            short[54..56].copy_from_slice(&((end - 56) as u16).to_be_bytes());
            tcp_only(&short);
        }
    }
}
