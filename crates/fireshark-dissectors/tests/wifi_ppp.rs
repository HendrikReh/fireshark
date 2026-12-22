//! Expected values were checked against tshark; see fixtures/smoke/PROVENANCE.md.

use fireshark_core::{DecodeIssueKind, Frame, Layer, Packet, WifiLayer, format_mac};
use fireshark_dissectors::decode_frame;
use fireshark_file::CaptureReader;

mod support;

const AP: &str = "02:00:00:00:00:01";
const CLIENT: &str = "02:00:00:00:00:02";
const SERVER: &str = "02:00:00:00:00:03";
const PEER: &str = "02:00:00:00:00:04";

fn frames() -> Vec<Frame> {
    CaptureReader::open(support::repo_root().join("fixtures/smoke/wifi-ppp.pcapng"))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// Decode a frame by its number in the capture.
fn decode(number: usize) -> Packet {
    decode_frame(&frames()[number - 1]).unwrap()
}

fn with_data(frame: &Frame, data: Vec<u8>, original_len: usize) -> Frame {
    Frame::builder()
        .origin(frame.origin().unwrap().clone())
        .original_len(original_len)
        .data(data)
        .build()
        .unwrap()
}

fn wifi(packet: &Packet) -> &WifiLayer {
    match &packet.layers()[0] {
        Layer::Wifi(layer) => layer,
        other => panic!("expected 802.11, got {}", other.name()),
    }
}

/// Destination, source, BSSID, receiver and transmitter.
fn addresses(layer: &WifiLayer) -> [String; 5] {
    [
        layer.destination,
        layer.source,
        layer.bssid,
        layer.receiver,
        layer.transmitter,
    ]
    .map(|mac| mac.map(format_mac).unwrap_or_default())
}

#[test]
fn beacon_reports_type_and_addresses() {
    let packet = decode(1);
    let layer = wifi(&packet);
    assert_eq!((layer.frame_type, layer.subtype), (0, 8));
    let all = "ff:ff:ff:ff:ff:ff";
    assert_eq!(addresses(layer), [all, AP, AP, all, AP]);
    assert_eq!(packet.layer_names(), ["802.11"]);
    assert!(packet.issues().is_empty());
}

#[test]
fn padded_qos_frame_reaches_tcp_with_exact_spans() {
    let packet = decode(2);
    assert_eq!(packet.layer_names(), ["802.11", "IPv4", "TCP"]);
    assert_eq!(addresses(wifi(&packet)), [SERVER, CLIENT, AP, AP, CLIENT]);
    let spans: Vec<_> = packet.spans().iter().map(|s| (s.offset, s.len)).collect();
    // 25 bytes of Radiotap, a 26-byte header, 2 of padding and 8 of LLC
    assert_eq!(spans, [(25, 36), (61, 20), (81, 20)]);
    assert!(packet.issues().is_empty());
}

#[test]
fn frame_from_access_point_uses_the_third_address_as_source() {
    let packet = decode(3);
    assert_eq!(packet.layer_names(), ["802.11", "IPv6", "ICMP"]);
    assert_eq!(addresses(wifi(&packet)), [CLIENT, SERVER, AP, CLIENT, AP]);
    assert!(wifi(&packet).retry);
}

#[test]
fn unreadable_bodies_stop_at_the_header() {
    let encrypted = decode(4);
    assert!(wifi(&encrypted).protected);
    let fragment = decode(7);
    assert!(wifi(&fragment).fragmented);
    for packet in [&encrypted, &fragment] {
        assert_eq!(packet.layer_names(), ["802.11"]);
        assert_eq!(wifi(packet).ether_type, None);
        assert!(packet.issues().is_empty());
    }
}

#[test]
fn acknowledgment_names_only_its_receiver() {
    let packet = decode(5);
    assert_eq!(addresses(wifi(&packet)), [CLIENT, "", "", CLIENT, ""]);
}

#[test]
fn damaged_frame_is_flagged_and_its_body_is_not_trusted() {
    let packet = decode(6);
    assert_eq!(packet.layer_names(), ["802.11"]);
    assert_eq!(packet.issues().len(), 1);
    assert_eq!(
        packet.issues()[0].kind(),
        &DecodeIssueKind::ChecksumMismatch
    );
}

#[test]
fn truncated_radiotap_header_is_an_error() {
    let error = decode_frame(&frames()[7]).unwrap_err().to_string();
    assert_eq!(error, "truncated Radiotap header at byte offset 12");
}

#[test]
fn aggregate_follows_only_its_first_subframe() {
    let packet = decode(9);
    assert_eq!(packet.layer_names(), ["802.11", "IPv4", "UDP", "DNS"]);
    assert!(wifi(&packet).aggregated);
    // The header repeats the BSSID here. The endpoints are in the subframe.
    assert_eq!(addresses(wifi(&packet)), [SERVER, CLIENT, AP, AP, CLIENT]);
}

#[test]
fn four_address_frame_separates_radios_from_endpoints() {
    let packet = decode(10);
    assert_eq!(packet.layer_names(), ["802.11", "ARP"]);
    assert_eq!(addresses(wifi(&packet)), [SERVER, CLIENT, "", AP, PEER]);
}

#[test]
fn ppp_accepts_full_and_compressed_headers() {
    for (number, names, offset) in [
        (11, vec!["IPv4", "TCP"], 4),
        (12, vec!["IPv6", "ICMP"], 1),
        (14, vec!["IPv4", "UDP", "DNS"], 4),
    ] {
        let packet = decode(number);
        assert_eq!(packet.layer_names(), names);
        assert_eq!(packet.spans()[0].offset, offset);
    }
    // Link control frames are kept, without a decoded layer.
    assert!(decode(13).layers().is_empty());
}

#[test]
fn snapshot_length_removes_the_checksum_before_the_payload() {
    let frames = frames();
    let full = frames[1].data();
    // Without its four checksum bytes the packet is still complete.
    for lost in 0..=4 {
        let cut = with_data(&frames[1], full[..full.len() - lost].to_vec(), full.len());
        assert!(decode_frame(&cut).unwrap().issues().is_empty(), "{lost}");
    }
    let cut = with_data(&frames[1], full[..full.len() - 5].to_vec(), full.len());
    assert!(!decode_frame(&cut).unwrap().issues().is_empty());
}

#[test]
fn llc_without_an_ethertype_is_complete_but_a_cut_header_is_not() {
    let frames = frames();
    let decode = |data: Vec<u8>| {
        let len = data.len();
        decode_frame(&with_data(&frames[9], data, len)).unwrap()
    };
    let header = &frames[9].data()[..30];
    // Access points announce new clients with a short LLC XID frame.
    let xid = decode([header, &[0x00, 0x01, 0xaf, 0x81, 0x01, 0x00]].concat());
    assert!(xid.issues().is_empty());
    let cut = decode([header, &[0xaa, 0xaa, 0x03, 0x00]].concat());
    assert_eq!(cut.issues()[0].kind(), &DecodeIssueKind::Truncated);
    assert_eq!(cut.issues()[0].offset(), 34);
}

/// Radio captures contain noise. No input may panic or report bytes outside
/// the record.
#[test]
fn every_truncation_and_single_byte_change_is_handled() {
    let check = |frame: &Frame| {
        if let Ok(packet) = decode_frame(frame) {
            assert_eq!(packet.layers().len(), packet.spans().len());
            for span in packet.spans() {
                assert!(span.offset + span.len <= frame.captured_len());
            }
        }
    };
    for frame in frames() {
        for len in 0..frame.data().len() {
            let data = frame.data()[..len].to_vec();
            check(&with_data(&frame, data.clone(), len));
            check(&with_data(&frame, data, frame.original_len()));
        }
        // Later bytes belong to dissectors with their own tests.
        for offset in 0..frame.data().len().min(80) {
            for value in 0..=u8::MAX {
                let mut data = frame.data().to_vec();
                data[offset] = value;
                check(&with_data(&frame, data, frame.original_len()));
            }
        }
    }
}
