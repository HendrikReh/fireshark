use std::borrow::Cow;
use std::fs::File;
use std::time::Duration;

use fireshark_file::{CaptureError, CaptureReader};
use pcap_file::DataLink;
use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionBlock;
use pcap_file::pcapng::blocks::section_header::SectionHeaderBlock;
use pcap_file::pcapng::{PcapNgBlock, PcapNgWriter};
use tempfile::NamedTempFile;

fn assert_rejects_raw(write_capture: fn(&File)) {
    let file = NamedTempFile::new().unwrap();
    write_capture(file.as_file());
    assert!(matches!(
        CaptureReader::open(file.path()),
        Err(CaptureError::UnsupportedLinkType {
            datalink: DataLink::RAW
        })
    ));
}

#[test]
fn rejects_non_ethernet_pcap() {
    assert_rejects_raw(write_raw_pcap);
}

#[test]
fn rejects_non_ethernet_pcapng() {
    assert_rejects_raw(write_raw_pcapng);
}

#[test]
fn rejects_pcapng_with_non_ethernet_in_later_section() {
    assert_rejects_raw(write_multi_section_pcapng);
}

fn write_raw_pcap(file: &File) {
    let header = PcapHeader {
        datalink: DataLink::RAW,
        ..PcapHeader::default()
    };
    let mut writer = PcapWriter::with_header(file, header).unwrap();
    let packet = PcapPacket::new(Duration::ZERO, 20, &[0_u8; 20]);
    writer.write_packet(&packet).unwrap();
    writer.flush().unwrap();
}

fn write_raw_pcapng(file: &File) {
    let mut writer = PcapNgWriter::new(file).unwrap();
    let interface = InterfaceDescriptionBlock::new(DataLink::RAW, 0xffff);
    writer.write_pcapng_block(interface).unwrap();

    let mut packet = EnhancedPacketBlock::default();
    packet.interface_id = 0;
    packet.timestamp = Duration::ZERO;
    packet.original_len = 20;
    packet.data = Cow::Borrowed(&[0_u8; 20]);
    writer.write_pcapng_block(packet).unwrap();
}

/// Write a multi-section pcapng where section 1 has Ethernet (valid) and
/// section 2 has RAW (invalid). Validation must scan past the first packet
/// to catch the second section's non-Ethernet interface.
fn write_multi_section_pcapng(file: &File) {
    let mut writer = PcapNgWriter::new(file).unwrap();

    // Section 1: Ethernet interface + one packet
    let iface_eth = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 0xffff);
    writer.write_pcapng_block(iface_eth).unwrap();

    let mut packet = EnhancedPacketBlock::default();
    packet.interface_id = 0;
    packet.timestamp = Duration::ZERO;
    packet.original_len = 20;
    packet.data = Cow::Borrowed(&[0_u8; 20]);
    writer.write_pcapng_block(packet).unwrap();

    // Section 2: new SHB resets interfaces, then RAW interface + packet
    let shb = SectionHeaderBlock::default();
    writer.write_block(&shb.into_block()).unwrap();

    let iface_raw = InterfaceDescriptionBlock::new(DataLink::RAW, 0xffff);
    writer.write_pcapng_block(iface_raw).unwrap();

    let mut packet2 = EnhancedPacketBlock::default();
    packet2.interface_id = 0;
    packet2.timestamp = Duration::ZERO;
    packet2.original_len = 20;
    packet2.data = Cow::Borrowed(&[0_u8; 20]);
    writer.write_pcapng_block(packet2).unwrap();
}

#[test]
fn simple_packets_exclude_word_padding_with_or_without_snaplen() {
    use pcap_file::pcapng::blocks::simple_packet::SimplePacketBlock;
    for (snaplen, original_len) in [(0, 14), (14, 64)] {
        let file = NamedTempFile::new().unwrap();
        let mut writer = PcapNgWriter::new(file.as_file()).unwrap();
        writer
            .write_pcapng_block(InterfaceDescriptionBlock::new(DataLink::ETHERNET, snaplen))
            .unwrap();
        writer
            .write_pcapng_block(SimplePacketBlock {
                original_len,
                data: Cow::Borrowed(&[1; 14]),
            })
            .unwrap();
        drop(writer);
        let frame = CaptureReader::open(file.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(frame.data(), &[1; 14]);
        assert_eq!(frame.original_len(), original_len as usize);
    }
}
