#[path = "support/index.rs"]
mod db;
use db::editable;
use fireshark_backend::{
    AnalyzedCapture, FrameReference,
    index::{FilterGrant, Index, IndexError, IndexQuery},
};
use std::{fs, path::PathBuf};

fn fixtures() -> Vec<PathBuf> {
    [
        "apple-history.pcapng",
        "mixed-interfaces.pcapng",
        "dns-records.pcap",
        "split-tls-acks.pcapng",
        "quic.pcapng",
        "icmp-details.pcap",
        "dns-tcp.pcap",
    ]
    .map(|name| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/smoke")
            .join(name)
    })
    .to_vec()
}

#[test]
fn filtered_pages_match_the_direct_scan_in_timeline_order() {
    let dir = tempfile::tempdir().unwrap();
    let index = dir.path().join("db");
    let paths = fixtures();
    Index::build(&index, &paths, false).unwrap();
    let grant = FilterGrant::new(&index, &paths).unwrap();
    let direct = paths
        .iter()
        .map(|p| AnalyzedCapture::open(p).unwrap())
        .collect::<Vec<_>>();
    for text in [
        "not tcp.flags.syn",
        "not (dns.qname == \"example.com\")",
        "dns.answer and dns.acount > 1",
        "frame[12:2] == 86:dd",
        "frame[65534:2] != 00:01",
        "tls.sni",
        "tls.sni == \"in-order.example\"",
        "tls.sni == \"split.example\"",
        "tcp.stream == 0",
        "udp.stream != 5",
        "frame.len >= 54 and dns",
        "frame.cap_len < 60 or tcp",
        "not (frame.len < 54)",
        "frame.len < 18446744073709551615",
        "host 2001:db8::/32",
        "dns.qname matches \"^example\"",
    ] {
        let filter = fireshark_filter::compile_known(text).unwrap();
        let mut expected = Vec::new();
        for (segment, capture) in direct.iter().enumerate() {
            for (i, p) in capture.packets().iter().enumerate() {
                if fireshark_filter::matches(&filter, p) {
                    expected.push((
                        p.frame().timestamp().map(|t| t.as_nanos()),
                        segment as u32,
                        Some(i),
                        p.stream_id(),
                        FrameReference::from_frame(p.frame()).unwrap(),
                    ));
                }
            }
        }
        expected.sort_by_key(|r| (r.0, r.1, r.2));
        assert!(!expected.is_empty(), "{text}");
        let mut q = IndexQuery {
            limit: Some(7),
            ..Default::default()
        };
        let mut rows = Vec::new();
        loop {
            let page = grant.query(&index, &q, text).unwrap();
            assert!(!page.hits.is_empty(), "{text}");
            if page.next_cursor.is_some() {
                assert_eq!(page.hits.len(), 7);
            }
            rows.extend(page.hits.into_iter().map(|h| {
                (
                    h.time_ns.map(|t| t.parse::<u128>().unwrap()),
                    h.segment,
                    h.packet_index,
                    h.stream_id,
                    h.frame,
                )
            }));
            assert!(rows.len() <= expected.len());
            q.after = page.next_cursor;
            if q.after.is_none() {
                break;
            }
        }
        assert_eq!(rows, expected, "{text}");
    }
}

#[test]
fn filtered_cursor_requires_the_same_predicate_and_index() {
    let dir = tempfile::tempdir().unwrap();
    let index = dir.path().join("db");
    let paths = fixtures();
    let db = Index::build(&index, &paths, false).unwrap();
    let grant = FilterGrant::new(&index, &paths).unwrap();
    let mut q = IndexQuery {
        name: Some("example.com".into()),
        segment: Some(2),
        limit: Some(1),
        ..Default::default()
    };
    let filter = "dns.answer and dns.acount >= 2";
    let first = grant.query(&index, &q, filter).unwrap();
    assert_eq!(first.hits[0].frame.frame_number, 1);
    q.after = Some(first.next_cursor.unwrap());
    assert!(db.query(&q).is_err());
    assert!(grant.query(&index, &q, "dns").is_err());
    q.start_ns = Some("0".into());
    assert!(grant.query(&index, &q, filter).is_err());
    q.start_ns = None;
    q.limit = Some(25);
    let next = grant.query(&index, &q, filter).unwrap();
    assert!(next.next_cursor.is_none());
    assert_eq!(next.hits[0].frame.frame_number, 2);
    drop(db);
    Index::build(&index, &paths, true).unwrap();
    assert!(grant.query(&index, &q, filter).is_err());
    assert!(
        FilterGrant::new(&index, &paths)
            .unwrap()
            .query(&index, &q, filter)
            .is_err()
    );
}

#[test]
fn authorization_and_stale_evidence_precede_even_empty_selections() {
    let dir = tempfile::tempdir().unwrap();
    let index = dir.path().join("db");
    let mut paths = fixtures();
    let copy = dir.path().join("selected.pcapng");
    fs::copy(&paths[0], &copy).unwrap();
    paths[0] = copy.clone();
    Index::build(&index, &paths, false).unwrap();
    let q = IndexQuery {
        segment: Some(1),
        ..Default::default()
    };
    let filter = "frame.len == 0";
    let grant = FilterGrant::new(&index, &paths).unwrap();
    assert!(grant.query(&index, &q, filter).unwrap().hits.is_empty());
    assert!(
        grant
            .query(&dir.path().join("unselected"), &q, filter)
            .is_err()
    );
    assert!(FilterGrant::new(&index, &paths[1..]).is_err());
    paths.swap(0, 1);
    assert!(FilterGrant::new(&index, &paths).is_err());
    fs::write(&copy, b"changed").unwrap();
    assert!(matches!(
        grant.query(&index, &q, "bogus"),
        Err(IndexError::Stale(0))
    ));
    assert!(matches!(
        grant.query(&index, &q, filter),
        Err(IndexError::Stale(0))
    ));
}

#[test]
fn an_index_cannot_redirect_a_filter_to_another_source() {
    let dir = tempfile::tempdir().unwrap();
    let index = dir.path().join("db");
    let paths = fixtures();
    Index::build(&index, &paths, false).unwrap();
    let sql = editable(&index).unwrap();
    sql.execute(
        "UPDATE segments SET path = ? WHERE segment=0",
        ["/unselected/does-not-exist.pcap"],
    )
    .unwrap();
    drop(sql);
    assert!(matches!(
        FilterGrant::new(&index, &paths),
        Err(IndexError::Invalid(
            "filter sources do not match index in build order"
        ))
    ));
}
