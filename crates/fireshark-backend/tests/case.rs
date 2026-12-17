use fireshark_backend::{
    AnalyzedCapture,
    case::{CaseError, CaseManifest, CaseQuery},
};
use std::io::Write;

fn trace() -> Vec<u8> {
    let mut bytes = vec![];
    let mut block = |kind: u32, body: &[u32]| {
        let len = 12 + body.len() as u32 * 4;
        for word in [kind, len].iter().chain(body).chain([&len]) {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
    };
    block(0x0a0d0d0a, &[0x1a2b3c4d, 1, u32::MAX, u32::MAX]);
    // Text if_filter (type 0), one truncated packet and an explicit packet drop count.
    block(1, &[1, 0, 0x0004000b, 0x70637400, 0]);
    block(6, &[0, 0, 1, 4, 50, 0, 0x00080004, 3, 0, 0]);
    // The final interface statistics block reports 4 interface and 0 OS drops.
    block(5, &[0, 0, 2, 0x00080005, 4, 0, 0x00080007, 0, 0, 0]);
    bytes
}

#[test]
fn coverage_retains_filter_and_distinct_packet_interface_and_os_reports() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    let mut bytes = trace();
    file.write_all(&bytes).unwrap();
    let capture = AnalyzedCapture::open(file.path()).unwrap();
    let case = CaseManifest::export(
        &capture,
        CaseQuery {
            profile: None,
            filter: None,
        },
    )
    .unwrap();
    assert_eq!(case.source_bytes, bytes.len() as u64);
    assert_eq!(case.capture_filters[0].bytes, b"\0tcp");
    let reports = case.drop_reports.as_ref().unwrap();
    assert_eq!(
        reports
            .iter()
            .map(|r| (r.kind.as_str(), r.count.as_str(), r.record_offset))
            .collect::<Vec<_>>(),
        [
            ("packet", "3", 60),
            ("interface", "4", 112),
            ("os", "0", 112)
        ]
    );
    assert!(case.frames[0].decode_error.is_some());
    assert_eq!(case.verify(&capture).unwrap().frame_count, 1);
    // Change only a statistic *after* the final frame.
    bytes[140] ^= 1;
    std::fs::write(file.path(), bytes).unwrap();
    assert!(matches!(
        case.verify(&AnalyzedCapture::open(file.path()).unwrap()),
        Err(CaseError::SourceChanged)
    ));
}

#[test]
fn replay_checks_frame_coordinates_versions_and_rule_selection() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(&trace()).unwrap();
    let capture = AnalyzedCapture::open(file.path()).unwrap();
    let mut case = CaseManifest::export(
        &capture,
        CaseQuery {
            profile: Some("dns".into()),
            filter: None,
        },
    )
    .unwrap();
    assert_eq!(case.rules, ["dns-tunneling", "nxdomain-storm"]);
    case.frames[0].frame.record_offset += 4;
    assert!(matches!(case.verify(&capture), Err(CaseError::Replay)));
    case.frames[0].frame.record_offset -= 4;
    case.rules.clear();
    assert!(matches!(case.verify(&capture), Err(CaseError::Replay)));
    case.schema_version += 1;
    assert!(matches!(case.verify(&capture), Err(CaseError::Version)));
}
