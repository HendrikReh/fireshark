//! Generate small recordings with tied clocks, out-of-order frames and decode gaps.
//! The expected coordinates come from the writer, independently of both readers.

use fireshark_backend::{
    AnalyzedCapture, FrameReference,
    index::{Hit, Index, IndexQuery},
};
use pcap_file::pcap::{PcapPacket, PcapWriter};
use std::{fs::File, path::Path, time::Duration};

const SEEDS: [u32; 4] = [1, 42, 0x5eed, 0x1234_abcd];
const DNS: &[u8] = include_bytes!("../../../fixtures/bytes/ethernet_ipv4_udp_dns.bin");
const TCP: &[u8] = include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp.bin");
const SHORT: &[u8] = include_bytes!("../../../fixtures/bytes/ethernet_truncated.bin");

#[derive(Debug, PartialEq, Eq)]
struct Record {
    seconds: u64,
    segment: u32,
    number: u64,
    offset: u64,
    packet: Option<usize>,
    dns: bool,
}

fn generate(path: &Path, segment: u32, mut seed: u32) -> Vec<Record> {
    let mut writer = PcapWriter::new(File::create(path).unwrap()).unwrap();
    let mut offset = 24;
    let mut decoded = 0;
    let mut records = Vec::new();
    for number in 1..=12 + u64::from(seed % 9) {
        // Every segment starts with a gap and a DNS query. Vary subsequent
        // traffic and use just three timestamps to force ties across pages.
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let bytes = match number {
            1 => SHORT,
            2 => DNS,
            _ => [DNS, TCP, SHORT][(seed >> 16) as usize % 3],
        };
        let seconds = u64::from(seed % 3);
        let packet = (bytes != SHORT).then_some(decoded);
        decoded += usize::from(packet.is_some());
        records.push(Record {
            seconds,
            segment,
            number,
            offset,
            packet,
            dns: bytes == DNS,
        });
        let packet = PcapPacket::new(Duration::from_secs(seconds), bytes.len() as u32, bytes);
        writer.write_packet(&packet).unwrap();
        offset += 16 + bytes.len() as u64;
    }
    records
}

#[test]
fn filtering_and_serialization_preserve_original_frame_identity() {
    let dir = tempfile::tempdir().unwrap();
    let filter = fireshark_filter::compile_known("dns").unwrap();
    for seed in SEEDS {
        let path = dir.path().join(format!("{seed}.pcap"));
        let records = generate(&path, 0, seed);
        let capture = AnalyzedCapture::open(path).unwrap();
        let mut indexes = Vec::new();
        for (index, packet) in capture.packets().iter().enumerate() {
            if fireshark_filter::matches(&filter, packet) {
                indexes.push(index);
            }
        }
        let expected: Vec<_> = records.iter().filter(|r| r.dns).collect();
        let numbers: Vec<_> = expected.iter().map(|r| r.number).collect();
        assert_eq!(capture.frame_numbers(&indexes), numbers, "seed {seed}");
        for (index, record) in indexes.into_iter().zip(expected) {
            assert_eq!(Some(index), record.packet, "seed {seed}");
            let frame = FrameReference::from_frame(capture.packets()[index].frame()).unwrap();
            assert_eq!(frame.record_offset, record.offset, "seed {seed}");
            let json = serde_json::to_vec(&frame).unwrap();
            assert_eq!(
                serde_json::from_slice::<FrameReference>(&json).unwrap(),
                frame
            );
        }
    }
}

fn read_pages(index: &Index, name: Option<&str>, limits: &[usize], expected: usize) -> Vec<Hit> {
    let mut query = IndexQuery {
        name: name.map(str::to_owned),
        ..Default::default()
    };
    let mut hits = Vec::new();
    for &limit in limits.iter().cycle().take(expected + 1) {
        query.limit = Some(limit);
        let page = index.query(&query).unwrap();
        assert!(page.unavailable.is_empty());
        assert_eq!(page.hits.len(), limit.min(expected - hits.len()));
        hits.extend(page.hits);
        assert_eq!(page.next_cursor.is_some(), hits.len() < expected);
        if page.next_cursor.is_none() {
            return hits;
        }
        query.after = page.next_cursor;
    }
    panic!("cursor did not terminate for {name:?} with limits {limits:?}");
}

#[test]
fn cursors_visit_every_record_once_across_tied_clocks_and_decode_gaps() {
    let dir = tempfile::tempdir().unwrap();
    let mut files = Vec::new();
    let mut expected = Vec::new();
    for (segment, seed) in SEEDS.into_iter().enumerate() {
        let path = dir.path().join(format!("{seed}.pcap"));
        expected.extend(generate(&path, segment as u32, seed));
        files.push(path);
    }
    expected.sort_by_key(|r| (r.seconds, r.segment, r.number));
    let index = Index::build(&dir.path().join("index"), &files, false).unwrap();
    for limits in [&[1][..], &[2, 7, 1, 3], &[13], &[1000]] {
        let hits = read_pages(&index, None, limits, expected.len());
        for (hit, record) in hits.iter().zip(&expected) {
            assert_eq!(hit.segment, record.segment);
            assert_eq!(hit.frame.frame_number, record.number);
            assert_eq!(hit.frame.record_offset, record.offset);
            assert_eq!(hit.packet_index, record.packet);
            assert_eq!(hit.decode_error.is_some(), record.packet.is_none());
            assert_eq!(
                hit.time_ns,
                Some(Duration::from_secs(record.seconds).as_nanos().to_string())
            );
        }
    }

    // Compare every serialized hit, including connection metadata, against
    // the same rows selected from the unfiltered single-page result.
    let hits = read_pages(&index, None, &[1000], expected.len());
    let dns: Vec<_> = hits
        .iter()
        .zip(&expected)
        .filter(|(_, r)| r.dns)
        .map(|(h, _)| h)
        .collect();
    assert!(!dns.is_empty());
    for name in ["example.com", "EXAMPLE.COM.", "eXaMpLe.CoM"] {
        let paged = read_pages(&index, Some(name), &[3, 1, 2], dns.len());
        assert_eq!(
            serde_json::to_value(paged).unwrap(),
            serde_json::to_value(&dns).unwrap(),
            "{name}"
        );
    }
}
