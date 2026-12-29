use fireshark_file::CaptureReader;
use std::io::Write;
use tempfile::NamedTempFile;

fn block(out: &mut Vec<u8>, kind: u32, body: &[u32]) {
    let len = 12 + body.len() as u32 * 4;
    for word in [kind, len].iter().chain(body).chain([&len]) {
        out.extend_from_slice(&word.to_le_bytes());
    }
}

fn section(out: &mut Vec<u8>, interfaces: usize) {
    block(out, 0x0a0d0d0a, &[0x1a2b3c4d, 1, u32::MAX, u32::MAX]);
    for _ in 0..interfaces {
        block(out, 1, &[1, 0]);
    }
}

/// An empty packet that reports how many were lost before it.
fn packet(out: &mut Vec<u8>, interface: u32, lost: u32) {
    block(out, 6, &[interface, 0, 1, 0, 0, 0x0008_0004, lost, 0, 0]);
}

/// Interface statistics with the totals of the interface and the system.
fn totals(out: &mut Vec<u8>, interface: u32, dropped: u32, by_system: u32) {
    let options = [0x0008_0005, dropped, 0, 0x0008_0007, by_system, 0, 0];
    block(out, 5, &[&[interface, 0, 1], &options[..]].concat());
}

/// Read a file to its end with both ways to open it.
fn lost(bytes: &[u8]) -> [Option<u64>; 2] {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(bytes).unwrap();
    let mut light = CaptureReader::open_counting_losses(file.path()).unwrap();
    assert!(light.by_ref().all(|frame| frame.is_ok()));
    let mut full = CaptureReader::open_for_analysis(file.path()).unwrap();
    assert!(full.by_ref().all(|frame| frame.is_ok()));
    [light.lost_packets(), full.lost_packets()]
}

#[test]
fn overlapping_counters_of_an_interface_are_not_added() {
    let mut bytes = Vec::new();
    section(&mut bytes, 2);
    packet(&mut bytes, 0, 3);
    packet(&mut bytes, 0, 4);
    packet(&mut bytes, 1, 1);
    // Statistics are cumulative, so the later block replaces the earlier one.
    totals(&mut bytes, 0, 2, 0);
    totals(&mut bytes, 0, 5, 1);
    totals(&mut bytes, 1, 0, 9);
    assert_eq!(lost(&bytes), [Some(7 + 9); 2]);

    // Interface 0 of another section is another interface.
    section(&mut bytes, 1);
    totals(&mut bytes, 0, 10, 0);
    assert_eq!(lost(&bytes), [Some(7 + 9 + 10); 2]);
}

#[test]
fn a_file_without_counters_is_not_a_file_without_losses() {
    let mut bytes = Vec::new();
    section(&mut bytes, 1);
    assert_eq!(lost(&bytes), [None; 2]);
    packet(&mut bytes, 0, 0);
    assert_eq!(lost(&bytes), [Some(0); 2]);
}

#[test]
fn counting_losses_has_no_limit_on_the_number_of_packets() {
    let mut bytes = Vec::new();
    section(&mut bytes, 1);
    for _ in 0..1_000_001 {
        packet(&mut bytes, 0, 1);
    }
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(&bytes).unwrap();
    let mut reader = CaptureReader::open_counting_losses(file.path()).unwrap();
    assert_eq!(reader.by_ref().filter(Result::is_ok).count(), 1_000_001);
    assert_eq!(reader.lost_packets(), Some(1_000_001));
}
