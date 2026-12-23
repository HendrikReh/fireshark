//! Expected values were checked against tshark; see fixtures/smoke/PROVENANCE.md.

use fireshark_core::{Frame, Layer, Packet, SllLayer, format_mac};
use fireshark_dissectors::{CaptureDecodeError, DecodeError, decode_frame};
use fireshark_file::CaptureReader;

mod support;

fn frames(file: &str) -> Vec<Frame> {
    CaptureReader::open(support::repo_root().join("fixtures/smoke").join(file))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// Decode a frame by its number in the capture.
fn decode(number: usize) -> Packet {
    decode_frame(&frames("linux-cooked.pcapng")[number - 1]).unwrap()
}

fn cooked(packet: &Packet) -> &SllLayer {
    match &packet.layers()[0] {
        Layer::Sll(layer) => layer,
        other => panic!("expected SLL, got {}", other.name()),
    }
}

#[test]
fn both_versions_lead_to_the_network_layers() {
    // Layers, packet type, device type, end of the source address, interface
    type Expected<'a> = (&'a [&'a str], u16, u16, &'a str, Option<u32>);
    let expected: [Expected; 10] = [
        (&["SLL", "IPv4", "TCP"], 4, 1, "02", None),
        (&["SLL", "IPv6", "ICMP"], 0, 1, "03", None),
        (&["SLL", "ARP"], 1, 1, "02", None),
        (&["SLL", "IPv4", "UDP", "DNS"], 0, 772, "00", None),
        (&["SLL"], 2, 1, "01", None),
        (&["SLL", "IPv4", "TCP"], 4, 65534, "", None),
        (&["SLL", "IPv4", "TCP"], 0, 1, "02", Some(7)),
        (&["SLL", "IPv4", "TCP"], 4, 1, "02", Some(2)),
        (&["SLL", "ARP"], 1, 1, "02", Some(2)),
        (&["SLL", "IPv6", "ICMP"], 2, 1, "03", Some(2)),
    ];
    for (i, (names, packet_type, device_type, source, interface_index)) in
        expected.into_iter().enumerate()
    {
        let packet = decode(i + 1);
        let layer = cooked(&packet);
        assert_eq!(packet.layer_names(), names, "frame {}", i + 1);
        assert_eq!(
            (layer.packet_type, layer.device_type, layer.interface_index),
            (packet_type, device_type, interface_index),
            "frame {}",
            i + 1
        );
        let mac = layer.source.map(format_mac).unwrap_or_default();
        assert!(mac.ends_with(source) && mac.is_empty() == source.is_empty());
        let len = if interface_index.is_some() { 20 } else { 16 };
        assert_eq!((packet.spans()[0].offset, packet.spans()[0].len), (0, len));
        if let Some(span) = packet.spans().get(1) {
            assert_eq!(span.offset, len);
        }
    }
}

#[test]
fn classic_pcap_files_carry_version_2() {
    let all = frames("linux-sll2.pcap");
    assert_eq!(all.len(), 4);
    let packet = decode_frame(&all[0]).unwrap();
    assert_eq!(packet.layer_names(), ["SLL", "IPv4", "TCP"]);
    assert_eq!(cooked(&packet).interface_index, Some(7));
}

#[test]
fn every_short_header_is_truncated() {
    let all = frames("linux-cooked.pcapng");
    for (index, len) in [(0, 16), (6, 20)] {
        let frame = &all[index];
        for end in 0..len {
            let cut = Frame::builder()
                .origin(frame.origin().unwrap().clone())
                .original_len(frame.original_len())
                .data(frame.data()[..end].to_vec())
                .build()
                .unwrap();
            assert!(matches!(
                decode_frame(&cut),
                Err(CaptureDecodeError::Decode(DecodeError::Truncated { offset, .. })) if offset == end
            ));
        }
    }
}

/// These devices reuse the protocol field, so 0x0800 does not mean IPv4.
#[test]
fn special_devices_do_not_reach_the_network_layers() {
    let frame = &frames("linux-cooked.pcapng")[0];
    for device in [770_u16, 803, 824] {
        let mut data = frame.data().to_vec();
        data[2..4].copy_from_slice(&device.to_be_bytes());
        let changed = Frame::builder()
            .origin(frame.origin().unwrap().clone())
            .data(data)
            .build()
            .unwrap();
        let packet = decode_frame(&changed).unwrap();
        assert_eq!(packet.layer_names(), ["SLL"]);
        assert!(packet.issues().is_empty());
    }
}
