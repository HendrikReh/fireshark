use fireshark_backend::{
    AnalyzedCapture,
    browse::{BrowseError, Browser},
    index::{FilterGrant, Index, IndexError},
};
use fireshark_core::{DecodedFrame, HelloPart, Layer};
use pcap_file::pcap::{PcapPacket, PcapWriter};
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
        "split-tls-acks.pcapng",
        "dns-tcp.pcap",
        "apple-history.pcapng",
        "wifi-ppp.pcapng",
        "quic.pcapng",
    ]
    .iter()
    .enumerate()
    {
        let path = fixtures().join(name);
        let direct = AnalyzedCapture::open(&path).unwrap();
        let browser = Browser::open(&path, |_| Ok(())).unwrap();
        let db = Index::build(
            &dir.path().join(i.to_string()),
            std::slice::from_ref(&path),
            false,
        )
        .unwrap();
        // Select the end before the start. Detail must not depend on which
        // other packets the user already inspected.
        for (index, expected) in direct.packets().iter().enumerate().rev() {
            let number = expected.frame().origin().unwrap().frame_number;
            match (*name, number) {
                ("split-tls-acks.pcapng", 100) => {
                    let stream = expected.stream_id().unwrap();
                    assert!(direct.packets()[2..98].iter().all(|p| {
                        p.stream_id() == Some(stream) && p.packet().tcp_payload().is_none()
                    }));
                    assert_ne!(direct.packets()[98].stream_id(), Some(stream));
                    assert_client_hello(expected, "in-order.example");
                }
                ("split-tls.pcapng", 8) => assert_client_hello(expected, "reordered.example"),
                ("quic.pcapng", 12) => assert_client_hello(expected, "split.example"),
                ("quic.pcapng", 32) => {
                    // This retransmission cannot count as a second hello.
                    assert!(matches!(
                        expected.packet().layers().last(),
                        Some(Layer::Quic(_))
                    ));
                }
                _ => {}
            }
            let selected = browser.decode(number.try_into().unwrap()).unwrap();
            assert_eq!(&selected, expected, "viewer {name} frame {number}");
            let (position, decoded) = db.decode(0, number, &path).unwrap();
            assert_eq!(position, index);
            assert_eq!(&decoded, expected, "index {name} frame {number}");
        }
    }
}

fn assert_client_hello(frame: &DecodedFrame, name: &str) {
    let packet = frame.packet();
    assert_eq!(packet.hello_part(), Some(HelloPart::End));
    let Some(Layer::TlsClientHello(hello)) = packet.layers().last() else {
        panic!("missing joined ClientHello for {name}");
    };
    assert_eq!(hello.sni.as_deref(), Some(name));
}

#[test]
fn local_facts_recover_a_hello_beyond_the_legacy_window() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("busy.pcap");
    let sample = AnalyzedCapture::open(fixtures().join("split-tls.pcapng")).unwrap();
    let mut writer = PcapWriter::new(fs::File::create(&path).unwrap()).unwrap();
    // The opposite direction sends data. Its retransmissions consume the
    // bounded replay window without completing the client hello.
    for (tick, n) in [0, 1].into_iter().chain([3; 65]).chain([2]).enumerate() {
        let data = sample.packets()[n].frame().data();
        let time = std::time::Duration::from_micros(tick as u64);
        writer
            .write_packet(&PcapPacket::new(time, data.len() as u32, data))
            .unwrap();
    }
    drop(writer);
    let direct = AnalyzedCapture::open(&path).unwrap();
    assert_client_hello(&direct.packets()[67], "in-order.example");
    let browser = Browser::open(&path, |_| Ok(())).unwrap();
    assert_eq!(browser.decode(68).unwrap(), direct.packets()[67]);
    let index = dir.path().join("idx");
    let files = std::slice::from_ref(&path);
    drop(Index::build(&index, files, false).unwrap());
    let db = Index::open(&index).unwrap();
    assert_eq!(db.decode(0, 68, &path).unwrap().1, direct.packets()[67]);
    let grant = FilterGrant::new(&index, files).unwrap();
    let hits = grant
        .query(
            &index,
            &Default::default(),
            r#"tls.sni == "in-order.example""#,
        )
        .unwrap()
        .hits;
    assert!(hits.iter().any(|h| h.frame.frame_number == 68));
    drop(db);

    // Reproduce schema 2 to exercise the old replay path and its safe failure.
    let old = rusqlite::Connection::open(&index).unwrap();
    old.execute_batch(
        "ALTER TABLE frames DROP COLUMN hello;
        CREATE INDEX replay_frames ON frames(seg,stream,number) WHERE replay != 0;
        PRAGMA user_version=2;",
    )
    .unwrap();
    drop(old);
    let db = Index::open(&index).unwrap();
    assert_eq!(db.decode(0, 2, &path).unwrap().1, direct.packets()[1]);
    let grant = FilterGrant::new(&index, files).unwrap();
    // An impossible indexed condition can exclude the incomplete frame,
    // but no such inference is safe under negation or disjunction.
    assert!(
        grant
            .query(
                &index,
                &Default::default(),
                "frame.cap_len == 0 and not tls.sni"
            )
            .unwrap()
            .hits
            .is_empty()
    );
    assert!(matches!(
        grant.query(
            &index,
            &Default::default(),
            "frame.cap_len == 0 or not tls.sni"
        ),
        Err(IndexError::IncompleteContext)
    ));
    assert!(matches!(
        grant.query(&index, &Default::default(), "not tls.sni"),
        Err(IndexError::IncompleteContext)
    ));
    assert!(matches!(
        db.decode(0, 68, &path),
        Err(IndexError::IncompleteContext)
    ));
}

#[test]
fn legacy_index_reads_short_history_and_requests_a_rebuild_for_ambiguous_detail() {
    let dir = tempfile::tempdir().unwrap();
    let index = dir.path().join("idx");
    let paths = [
        fixtures().join("split-tls.pcapng"),
        fixtures().join("split-tls-acks.pcapng"),
    ];
    drop(Index::build(&index, &paths, false).unwrap());
    // Reproduce the released schema, including the absence of replay markers.
    let db = rusqlite::Connection::open(&index).unwrap();
    db.execute_batch(
        "ALTER TABLE frames DROP COLUMN hello; ALTER TABLE frames DROP COLUMN replay; PRAGMA user_version=1;",
    )
    .unwrap();
    drop(db);
    let old = Index::open(&index).unwrap();
    assert_client_hello(&old.decode(0, 3, &paths[0]).unwrap().1, "in-order.example");
    let error = old.decode(1, 100, &paths[1]).unwrap_err().to_string();
    assert!(error.contains("incomplete context") && error.contains("--rebuild"));
    drop(old);
    let rebuilt = Index::build(&index, &paths, true).unwrap();
    assert_client_hello(
        &rebuilt.decode(1, 100, &paths[1]).unwrap().1,
        "in-order.example",
    );
}

#[test]
fn quic_detail_survives_skips_and_a_long_gap_after_reopening() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gap.pcap");
    let index = dir.path().join("idx");
    let sample = AnalyzedCapture::open(fixtures().join("quic.pcapng")).unwrap();
    let first = sample.packets()[10].frame().data();
    let last = sample.packets()[11].frame().data();
    // Same stream, but encrypted data damaged in transit. These packets
    // displace the initial fragment in a 64-packet replay window.
    let mut damaged = first.to_vec();
    damaged[600] ^= 1;
    let mut writer = PcapWriter::new(fs::File::create(&path).unwrap()).unwrap();
    for (tick, data) in [first, b"bad"]
        .into_iter()
        .chain([damaged.as_slice(); 65])
        .chain([last])
        .enumerate()
    {
        let time = std::time::Duration::from_micros(tick as u64);
        writer
            .write_packet(&PcapPacket::new(time, data.len() as u32, data))
            .unwrap();
    }
    drop(writer);
    let scan = AnalyzedCapture::open(&path).unwrap();
    assert_eq!(scan.skipped_frames(), 1);
    let expected = &scan.packets()[66];
    assert_client_hello(expected, "split.example");
    let files = std::slice::from_ref(&path);
    drop(Index::build(&index, files, false).unwrap());
    let db = Index::open(&index).unwrap();
    let browser = Browser::open(&path, |_| Ok(())).unwrap();
    assert_eq!(db.decode(0, 68, &path).unwrap(), (66, expected.clone()));
    assert_eq!(&browser.decode(68).unwrap(), expected);
    assert!(db.decode(0, 2, &path).is_err());
    let hits = FilterGrant::new(&index, files)
        .unwrap()
        .query(&index, &Default::default(), r#"tls.sni == "split.example""#)
        .unwrap()
        .hits;
    assert_eq!(hits.len(), 1);
    assert_eq!(
        (hits[0].frame.frame_number, hits[0].packet_index),
        (68, Some(66))
    );
    // Change only the first packet. The selected frame still has the same
    // checksum but its joined hello is no longer verifiable.
    let mut changed = fs::read(&path).unwrap();
    changed[24 + 16 + 600] ^= 1;
    fs::write(&path, changed).unwrap();
    assert!(matches!(browser.decode(68), Err(BrowseError::Changed)));
    assert!(matches!(db.decode(0, 68, &path), Err(IndexError::Stale(0))));
    // No bytes from either encrypted payload belong in the persisted facts.
    let bytes = fs::read(&index).unwrap();
    for packet in [first, last] {
        assert!(!bytes.windows(64).any(|w| w == &packet[100..164]));
    }
}

#[test]
fn invalid_hello_facts_fail_closed_for_detail_and_filters() {
    let dir = tempfile::tempdir().unwrap();
    let index = dir.path().join("idx");
    let path = fixtures().join("split-tls.pcapng");
    let files = std::slice::from_ref(&path);
    drop(Index::build(&index, files, false).unwrap());
    let writer = rusqlite::Connection::open(&index).unwrap();
    let original: Vec<u8> = writer
        .query_row("SELECT hello FROM frames WHERE number=3", [], |row| {
            row.get(0)
        })
        .unwrap();
    for mutation in [
        "hello=NULL",
        "hello=X'FF'",
        "hello=zeroblob(1048576)",
        "hello=(SELECT hello FROM frames WHERE number=8)",
        "replay=4",
        "replay=1",
        "replay=99",
    ] {
        writer
            .execute(&format!("UPDATE frames SET {mutation} WHERE number=3"), [])
            .unwrap();
        let db = Index::open(&index).unwrap();
        assert!(
            matches!(db.detail(0, 3, &path), Err(IndexError::IncompleteContext)),
            "{mutation}"
        );
        let grant = FilterGrant::new(&index, files).unwrap();
        assert!(
            matches!(
                grant.query(&index, &Default::default(), "not tls.sni"),
                Err(IndexError::IncompleteContext)
            ),
            "{mutation}"
        );
        writer
            .execute(
                "UPDATE frames SET hello=?, replay=3 WHERE number=3",
                [&original],
            )
            .unwrap();
    }
    // A copy has the same frame bytes and coordinates but a different source identity.
    let copy = dir.path().join("copy.pcapng");
    fs::copy(&path, &copy).unwrap();
    let second = dir.path().join("second");
    drop(Index::build(&second, std::slice::from_ref(&copy), false).unwrap());
    let other = rusqlite::Connection::open(&second).unwrap();
    other
        .execute("UPDATE frames SET hello=? WHERE number=3", [&original])
        .unwrap();
    let db = Index::open(&second).unwrap();
    assert!(matches!(
        db.detail(0, 3, &copy),
        Err(IndexError::IncompleteContext)
    ));
    // Damage to an unrelated earlier row cannot affect a bounded read.
    writer
        .execute("UPDATE frames SET record=-1 WHERE number=2", [])
        .unwrap();
    let db = Index::open(&index).unwrap();
    assert_client_hello(&db.decode(0, 3, &path).unwrap().1, "in-order.example");
}
