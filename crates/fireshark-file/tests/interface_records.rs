use fireshark_file::CaptureReader;
use std::io::Write;
use tempfile::NamedTempFile;

#[test]
fn accepts_mixed_sections_and_retains_unsupported_records() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/smoke/mixed-interfaces.pcapng");
    let frames = CaptureReader::open(path)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let coordinates = frames
        .iter()
        .map(|frame| {
            let o = frame.origin().unwrap();
            (o.section_id, o.interface_id, o.interface.link_type)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        coordinates,
        [(0, 0, 1), (0, 1, 0), (0, 3, 258), (0, 2, 101), (1, 0, 108)]
    );
}

#[test]
fn reads_first_record_before_validating_a_broken_tail() {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(include_bytes!("../../../fixtures/smoke/minimal.pcapng"))
        .unwrap();
    file.write_all(&[1, 2, 3]).unwrap();
    let mut reader = CaptureReader::open(file.path()).unwrap();
    assert!(reader.next().unwrap().is_ok());
    assert!(reader.next().unwrap().is_err());
    assert!(reader.next().is_none());
}

#[test]
fn classic_pcap_preserves_declared_link_type_and_full_record() {
    for link in [0u32, 1, 101, 108, 228, 229, 258, 999] {
        let mut bytes = include_bytes!("../../../fixtures/smoke/minimal.pcap").to_vec();
        bytes[20..24].copy_from_slice(&link.to_le_bytes());
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&bytes).unwrap();
        let frame = CaptureReader::open(file.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(frame.origin().unwrap().interface.link_type, link);
        assert_eq!(frame.data(), &bytes[40..]);
    }
}
