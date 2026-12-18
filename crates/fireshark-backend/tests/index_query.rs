use fireshark_backend::{
    AnalyzedCapture, FrameReference,
    history::{HistoryQuery, history},
    index::{Index, IndexQuery},
};
use std::{fs, path::PathBuf};

fn files() -> Vec<PathBuf> {
    ["apple-processes", "apple-history", "mixed-interfaces"]
        .into_iter()
        .map(|name| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join(format!("../../fixtures/smoke/{name}.pcapng"))
        })
        .collect()
}

#[test]
fn one_row_pages_match_direct_scans_with_tied_clocks_and_skips() {
    let dir = tempfile::tempdir().unwrap();
    let files = files();
    let db = Index::build(&dir.path().join("index"), &files, false).unwrap();
    let mut expected = Vec::new();
    let mut apps = Vec::new();
    for (seg, path) in files.iter().enumerate() {
        let capture = AnalyzedCapture::open(path).unwrap();
        for row in history(
            &capture,
            &HistoryQuery {
                app: Some("Trace".into()),
                ..Default::default()
            },
        )
        .unwrap()
        .connections
        {
            apps.extend(row.frame_numbers.into_iter().map(|n| (seg as u32, n)));
        }
        for (i, p) in capture.packets().iter().enumerate() {
            expected.push((
                p.frame().timestamp().unwrap().as_nanos(),
                seg as u32,
                i,
                p.stream_id(),
                FrameReference::from_frame(p.frame()).unwrap(),
            ));
        }
    }
    expected.sort_by_key(|r| (r.0, r.1, r.2));
    let mut actual = vec![];
    let mut skipped = vec![];
    let mut q = IndexQuery {
        limit: Some(1),
        ..Default::default()
    };
    loop {
        let mut page = db.query(&q).unwrap();
        assert_eq!(page.hits.len(), 1);
        let hit = page.hits.pop().unwrap();
        if let Some(i) = hit.packet_index {
            actual.push((
                hit.time_ns.unwrap().parse::<u128>().unwrap(),
                hit.segment,
                i,
                hit.stream_id,
                hit.frame,
            ));
        } else {
            assert!(hit.decode_error.is_some());
            skipped.push((hit.segment, hit.frame.frame_number));
        }
        assert!(actual.len() + skipped.len() <= 18);
        if page.next_cursor.is_none() {
            break;
        }
        q.after = page.next_cursor;
    }
    assert_eq!(skipped, [(2, 3)]);
    assert_eq!(actual, expected);
    let mut q = IndexQuery {
        app: Some("Trace".into()),
        limit: Some(2),
        ..Default::default()
    };
    let mut from_index = vec![];
    for _ in 0..3 {
        let page = db.query(&q).unwrap();
        from_index.extend(page.hits.iter().map(|h| (h.segment, h.frame.frame_number)));
        q.after = page.next_cursor;
    }
    assert!(q.after.is_none());
    assert_eq!(from_index, apps);
}

#[test]
fn selectors_respect_identity_roles_names_time_bounds_and_stream_scope() {
    let dir = tempfile::tempdir().unwrap();
    let db = Index::build(&dir.path().join("index"), &files(), false).unwrap();
    let hits = |q: IndexQuery| {
        db.query(&q)
            .unwrap()
            .hits
            .into_iter()
            .map(|h| (h.segment, h.frame.frame_number))
            .collect::<Vec<_>>()
    };
    let mut q = IndexQuery {
        name: Some("EXAMPLE.com.".into()),
        ..Default::default()
    };
    assert_eq!(hits(q.clone()), [(1, 1), (1, 5)]);
    q.app = Some("Trace".into());
    q.pid = Some(41);
    assert_eq!(hits(q.clone()), [(1, 5)]);
    q.process = Some("TraceHelper".into());
    assert!(hits(q).is_empty());
    let mut q = IndexQuery {
        stream: Some(1),
        ..Default::default()
    };
    assert!(db.query(&q).is_err());
    q.segment = Some(1);
    assert_eq!(hits(q), [(1, 3), (1, 5), (1, 6)]);
    let q = IndexQuery {
        start_ns: Some("3000000000".into()),
        end_ns: Some("4000000000".into()),
        ..Default::default()
    };
    assert_eq!(hits(q), [(1, 3), (1, 4), (1, 5)]);
    assert!(
        db.query(&IndexQuery {
            limit: Some(1001),
            ..Default::default()
        })
        .is_err()
    );
}

#[test]
fn missing_and_changed_segments_invalidate_cursors_and_leave_visible_intervals() {
    let dir = tempfile::tempdir().unwrap();
    let mut sources = files();
    for (i, path) in sources.iter_mut().enumerate() {
        let new = dir.path().join(format!("{i}.pcapng"));
        fs::copy(&path, &new).unwrap();
        *path = new;
    }
    let db = Index::build(&dir.path().join("index"), &sources, false).unwrap();
    let q = IndexQuery {
        limit: Some(1),
        ..Default::default()
    };
    let first = db.query(&q).unwrap();
    assert_eq!(first.gaps.len(), 1);
    assert_eq!(first.gaps[0].after_ns, "5000");
    assert_eq!(first.gaps[0].before_ns, "1000000000");
    let mut next = IndexQuery {
        after: first.next_cursor,
        ..Default::default()
    };
    next.name = Some("example.com".into());
    assert!(db.query(&next).is_err());
    next.name = None;
    fs::rename(&sources[1], dir.path().join("moved")).unwrap();
    fs::write(&sources[2], b"replaced").unwrap();
    assert!(db.query(&next).is_err());
    let page = db.query(&IndexQuery::default()).unwrap();
    assert_eq!(page.unavailable[0].reason, "missing");
    assert_eq!(page.unavailable[1].reason, "changed");
    assert_eq!(page.hits.len(), 4);
    assert!(page.hits.iter().all(|h| h.segment == 0));
    assert!(db.audit_page(1, None, 0, 10).is_err());
}
