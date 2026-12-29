use fireshark_backend::{
    AnalyzedCapture,
    index::{Index, IndexError},
};
use std::{fs, io::Write, path::PathBuf};

#[test]
fn disk_audit_has_identical_rule_order_counts_and_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let paths: Vec<_> = fs::read_dir(fixtures())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            matches!(
                p.extension().and_then(|s| s.to_str()),
                Some("pcap" | "pcapng")
            )
        })
        .collect();
    let db = Index::build(&dir.path().join("index"), &paths, false).unwrap();
    for (i, p) in paths.iter().enumerate() {
        let direct = AnalyzedCapture::open(p).unwrap();
        for profile in [None, Some("security"), Some("quality"), Some("dns")] {
            let mut indexed = vec![];
            db.visit_findings(i as u32, profile, |finding| {
                for e in &finding.evidence {
                    assert_eq!(
                        db.frame_numbers(i as u32, &e.packet_indexes)?,
                        direct.frame_numbers(&e.packet_indexes)
                    );
                }
                indexed.push(finding);
                Ok(true)
            })
            .unwrap();
            assert_eq!(
                indexed,
                fireshark_backend::AuditEngine::audit_with_profile(&direct, profile),
                "{}",
                p.display()
            );
        }
    }
}

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/smoke")
}

#[test]
fn indexed_offsets_reproduce_decoded_frames_and_skip_failures() {
    let dir = tempfile::tempdir().unwrap();
    let paths: Vec<_> = fs::read_dir(fixtures())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            matches!(
                p.extension().and_then(|s| s.to_str()),
                Some("pcap" | "pcapng")
            )
        })
        .collect();
    let db = Index::build(&dir.path().join("index"), &paths, false).unwrap();
    db.verify().unwrap();
    for (i, p) in paths.iter().enumerate() {
        let direct = AnalyzedCapture::open(p).unwrap();
        let seg = i as u32;
        let s = &db.segments()[i];
        assert_eq!(s.decoded as usize, direct.packet_count());
        assert_eq!(s.streams as usize, direct.streams().len());
        assert_eq!((s.frames - s.decoded) as usize, direct.skipped_frames());
        for (j, expected) in direct.packets().iter().enumerate() {
            let n = expected.frame().origin().unwrap().frame_number;
            let (idx, actual) = db.decode(seg, n, p).unwrap();
            assert_eq!(idx, j);
            assert_eq!(&actual, expected, "{} frame {}", p.display(), n);
        }
    }
}

#[test]
fn stale_input_and_failed_rebuild_never_return_wrong_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("index");
    let source = dir.path().join("copy.pcap");
    let original = fixtures().join("minimal.pcap");
    fs::copy(&original, &source).unwrap();
    let files = std::slice::from_ref(&source);
    let db = Index::build(&path, files, false).unwrap();
    assert!(db.decode(0, 1, &original).is_err());
    let saved = fs::read(&path).unwrap();
    assert!(Index::build(&path, files, false).is_err());
    assert!(Index::build(&source, files, true).is_err());
    fs::write(&source, b"bad").unwrap();
    assert!(Index::build(&path, files, true).is_err());
    assert_eq!(fs::read(&path).unwrap(), saved);
    assert!(matches!(db.verify(), Err(IndexError::Stale(0))));
    fs::copy(&original, &source).unwrap();
    let mut bytes = fs::read(&source).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&source, bytes).unwrap();
    assert!(matches!(
        db.decode(0, 1, &source),
        Err(IndexError::Stale(0))
    ));
    let rebuilt = Index::build(&path, files, true).unwrap();
    assert_ne!(rebuilt.segments()[0].sha256, db.segments()[0].sha256);
    rebuilt.verify().unwrap();
}

#[test]
fn flow_eviction_preserves_retransmissions_and_connection_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("many.pcap");
    let input = fs::read(fixtures().join("reused-tcp.pcap")).unwrap();
    let mut file = fs::File::create(&path).unwrap();
    file.write_all(&input[..24]).unwrap();
    let len = u32::from_le_bytes(input[32..36].try_into().unwrap()) as usize + 16;
    for port in 0..8300u16 {
        let mut row = input[24..24 + len].to_vec();
        if port != 0 {
            row[50..52].copy_from_slice(&port.to_be_bytes());
        }
        file.write_all(&row).unwrap();
    }
    file.write_all(&input[24..]).unwrap();
    drop(file);
    let db = Index::build(
        &dir.path().join("index"),
        std::slice::from_ref(&path),
        false,
    )
    .unwrap();
    let direct = AnalyzedCapture::open(&path).unwrap();
    assert_eq!(db.segments()[0].streams as usize, direct.streams().len());
    for idx in 8300..8303 {
        assert_eq!(
            db.decode(0, idx + 1, &path).unwrap().1.stream_id(),
            direct.packets()[idx as usize].stream_id()
        );
    }
}

/// Single-frame reads see less of the capture than the import did.
#[test]
fn reading_one_frame_matches_the_full_analysis() {
    let dir = tempfile::tempdir().unwrap();
    for (i, name) in [
        "split-tls.pcapng",
        "apple-history.pcapng",
        "wifi-ppp.pcapng",
        "quic.pcapng",
    ]
    .iter()
    .enumerate()
    {
        let path = fixtures().join(name);
        let direct = AnalyzedCapture::open(&path).unwrap();
        let db = Index::build(
            &dir.path().join(i.to_string()),
            std::slice::from_ref(&path),
            false,
        )
        .unwrap();
        for (index, expected) in direct.packets().iter().enumerate() {
            let number = expected.frame().origin().unwrap().frame_number;
            let (position, decoded) = db.decode(0, number, &path).unwrap();
            assert_eq!(position, index);
            assert_eq!(&decoded, expected, "{name} frame {number}");
        }
    }
}
