//! Expected values were checked against tshark; see fixtures/smoke/PROVENANCE.md.

use fireshark_core::{DecodeIssueKind, FrameDecoder, HelloPart, Layer, Packet};
use fireshark_dissectors::{CaptureDecoder, decode_frame};
use fireshark_file::CaptureReader;

mod support;

fn decode() -> Vec<Packet> {
    let path = support::repo_root().join("fixtures/smoke/split-tls.pcapng");
    let mut decoder = CaptureDecoder::default();
    CaptureReader::open(path)
        .unwrap()
        .map(|frame| decoder.decode(&frame.unwrap()).unwrap())
        .collect()
}

fn name(packet: &Packet) -> Option<&str> {
    match packet.layers().last() {
        Some(Layer::TlsClientHello(hello)) => hello.sni.as_deref(),
        _ => None,
    }
}

fn numbers(packets: &[Packet], keep: impl Fn(&Packet) -> bool) -> Vec<usize> {
    (1..)
        .zip(packets)
        .filter(|(_, p)| keep(p))
        .map(|(i, _)| i)
        .collect()
}

#[test]
fn the_packet_that_completes_a_hello_has_the_server_name() {
    let packets = decode();
    let names: Vec<_> = (1..)
        .zip(&packets)
        .filter_map(|(i, p)| Some((i, name(p)?)))
        .collect();
    assert_eq!(
        names,
        [
            (3, "in-order.example"),
            (8, "reordered.example"),
            (14, "wrapped.example"),
        ]
    );
    let part = |part| numbers(&packets, |p| p.hello_part() == Some(part));
    assert_eq!(part(HelloPart::Start), [2, 4, 10, 12, 15, 19]);
    assert_eq!(part(HelloPart::End), [3, 5, 8, 14]);
}

#[test]
fn joined_hellos_have_every_field_and_the_span_of_their_last_segment() {
    let packets = decode();
    let Some(Layer::TlsClientHello(hello)) = packets[2].layers().last() else {
        panic!("expected a ClientHello");
    };
    assert_eq!(hello.key_share_groups, [0x11EC, 0x1D]);
    assert_eq!(hello.alpn, ["h2"]);
    assert_eq!(packets[2].layer_names(), ["Ethernet", "IPv4", "TCP", "TLS"]);
    let span = packets[2].spans()[3];
    assert_eq!((span.offset, span.len), (54, 163));

    let Some(Layer::TlsServerHello(hello)) = packets[4].layers().last() else {
        panic!("expected a ServerHello");
    };
    assert_eq!(hello.key_share_group, Some(0x11EC));
    assert_eq!(hello.selected_version, Some(0x0304));
}

#[test]
fn only_a_frame_cut_by_the_recording_is_truncated() {
    let packets = decode();
    let truncated = numbers(&packets, |p| {
        p.issues()
            .iter()
            .any(|issue| *issue.kind() == DecodeIssueKind::Truncated)
    });
    assert_eq!(truncated, [16]);
}

#[test]
fn hellos_stay_apart_across_connections_and_missing_data() {
    let packets = decode();
    // 17 follows a cut segment. 21 reuses the ports of a connection that was reset.
    for number in [17, 21] {
        let packet = &packets[number - 1];
        assert_eq!(packet.layer_names().last(), Some(&"TCP"), "packet {number}");
        assert_eq!(packet.hello_part(), None);
    }
}

#[test]
fn a_single_frame_still_reports_that_its_hello_is_incomplete() {
    let path = support::repo_root().join("fixtures/smoke/split-tls.pcapng");
    let frame = CaptureReader::open(path).unwrap().nth(1).unwrap().unwrap();
    let packet = decode_frame(&frame).unwrap();
    assert_eq!(packet.hello_part(), None);
    assert_eq!(packet.issues().len(), 1);
}
