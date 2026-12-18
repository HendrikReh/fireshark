use fireshark_file::CaptureReader;
use std::io::Write;
use std::time::Duration;

#[test]
fn pcapng_offsets_cover_options_sections_interfaces_and_padded_simple_packets() {
    // All lengths include both length words. The first section contains a comment.
    let mut bytes = Vec::new();
    let mut block = |kind: u32, body: &[u32]| {
        let length = 12 + body.len() as u32 * 4;
        for word in [kind, length].iter().chain(body).chain([&length]) {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
    };
    let section = [0x1a2b3c4d, 1, u32::MAX, u32::MAX];
    block(
        0x0a0d0d0a,
        &[0x1a2b3c4d, 1, u32::MAX, u32::MAX, 0x00010001, 65, 0],
    );
    block(1, &[1, 0]);
    // 2^-10 s, offset -1 s
    block(
        1,
        &[1, 0, 0x00010009, 138, 0x0008000e, u32::MAX, u32::MAX, 0],
    );
    block(6, &[1, 0, 1536, 4, 50, 0]);
    block(0x0a0d0d0a, &section);
    block(1, &[1, 3]);
    block(3, &[5, 0xaa030201]);
    block(6, &[0, 0, 1234567, 3, 3, 0]);
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(&bytes).unwrap();
    let frames = CaptureReader::open(file.path())
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let refs = frames
        .iter()
        .map(|f| f.origin().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        refs.iter()
            .map(|p| (
                p.frame_number,
                p.section_id,
                p.interface_id,
                p.record_offset
            ))
            .collect::<Vec<_>>(),
        [(1, 0, 1, 104), (2, 1, 0, 188), (3, 1, 0, 208)]
    );
    assert_eq!(refs[0].clock.unwrap().resolution, 138);
    assert_eq!(frames[0].timestamp(), Some(Duration::from_millis(500)));
    assert_eq!(frames[0].original_len(), 50);
    assert_eq!(frames[1].data(), &[1, 2, 3]);
    assert!(refs[1].clock.is_none());
    assert_eq!(frames[2].timestamp(), Some(Duration::from_micros(1234567)));
}

#[test]
fn nanosecond_pcap_keeps_large_integral_ticks() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    for word in [
        0xa1b23c4du32,
        0x00040002,
        0,
        0,
        65535,
        1,
        1_700_000_000,
        123_456_789,
        1,
        60,
    ] {
        file.write_all(&word.to_le_bytes()).unwrap();
    }
    file.write_all(&[0]).unwrap();
    let frame = CaptureReader::open(file.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let origin = frame.origin().unwrap();
    assert_eq!(origin.record_offset, 24);
    let clock = origin.clock.unwrap();
    assert_eq!(clock.resolution, 9);
    assert_eq!(clock.ticks, 1_700_000_000_123_456_789);
}
