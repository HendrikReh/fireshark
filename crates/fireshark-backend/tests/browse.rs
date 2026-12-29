use std::path::{Path, PathBuf};

use fireshark_backend::FrameReference;
use fireshark_backend::browse::{BrowseError, Browser, Column, Query, Sort};
use fireshark_core::{DecodedFrame, PipelineError, TrackingPipeline, format_utc};
use fireshark_dissectors::CaptureDecoder;
use fireshark_file::CaptureReader;

fn smoke(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/smoke")
        .join(name)
}

fn open(path: &Path) -> Browser {
    Browser::open(path, |_| Ok(())).unwrap()
}

fn numbers(browser: &mut Browser, query: Query) -> Vec<u32> {
    let found = browser.find(&query);
    let rows: Vec<_> = browser
        .rows(0, usize::MAX)
        .iter()
        .map(|r| r.number)
        .collect();
    assert_eq!(found.total, rows.len());
    rows
}

fn text(text: &str) -> Query {
    Query {
        text: text.into(),
        ..Query::default()
    }
}

fn sorted(column: Column, descending: bool) -> Query {
    Query {
        sort: vec![Sort { column, descending }],
        ..Query::default()
    }
}

/// Every packet of the capture, decoded from the start of the file.
fn pipeline(path: &Path) -> (Vec<(u32, DecodedFrame)>, usize, Option<String>) {
    let (mut packets, mut skipped) = (Vec::new(), 0);
    let reader = CaptureReader::open(path).unwrap();
    for (i, decoded) in TrackingPipeline::new(reader, CaptureDecoder::default()).enumerate() {
        match decoded {
            Ok(decoded) => packets.push((i as u32 + 1, decoded)),
            Err(PipelineError::Decode(_)) => skipped += 1,
            Err(PipelineError::Frame(error)) => return (packets, skipped, Some(error.to_string())),
        }
    }
    (packets, skipped, None)
}

#[test]
fn rows_and_packets_equal_a_full_read_of_every_sample() {
    let mut compared = 0;
    for entry in smoke("").read_dir().unwrap() {
        let path = entry.unwrap().path();
        if CaptureReader::open(&path).is_err() {
            continue;
        }
        let (packets, skipped, damage) = pipeline(&path);
        let mut browser = open(&path);
        let overview = browser.overview();
        assert_eq!(overview.packets, packets.len(), "{path:?}");
        assert_eq!(overview.skipped, skipped, "{path:?}");
        assert_eq!(overview.damage.is_some(), damage.is_some(), "{path:?}");
        if let (Some(ours), Some(expected)) = (&overview.damage, damage) {
            assert!(ours.starts_with(&expected), "{path:?} {ours}");
        }
        let issues = packets
            .iter()
            .filter(|(_, p)| !p.packet().issues().is_empty());
        assert_eq!(overview.issues, issues.count(), "{path:?}");
        // Packets are not always stored in the order of their times.
        let times = packets.iter().filter_map(|(_, p)| p.summary().timestamp);
        assert_eq!(overview.first, times.clone().min().map(format_utc));
        assert_eq!(overview.last, times.max().map(format_utc));

        assert_eq!(browser.find(&Query::default()).total, packets.len());
        let rows = browser.rows(0, usize::MAX);
        for (row, (number, packet)) in rows.iter().zip(&packets) {
            assert_eq!(row.number, *number, "{path:?}");
            assert_eq!(row.summary, packet.summary(), "{path:?} {number}");
            assert_eq!(row.stream_id, packet.stream_id(), "{path:?} {number}");
            assert_eq!(row.has_issues, !packet.packet().issues().is_empty());
            assert_eq!(
                Some(&row.frame),
                FrameReference::from_frame(packet.frame()).as_ref()
            );
        }
        for (number, packet) in &packets {
            assert_eq!(
                &browser.decode(*number).unwrap(),
                packet,
                "{path:?} {number}"
            );
            compared += 1;
        }
    }
    assert!(compared > 1_000, "only {compared} packets compared");
}

#[test]
fn filters_combine() {
    let mut history = open(&smoke("apple-history.pcapng"));
    assert_eq!(
        numbers(&mut history, Query::default()),
        [1, 2, 3, 4, 5, 6, 7, 8, 9]
    );
    // Every word must match some column. Process names count, paths do not.
    assert_eq!(numbers(&mut history, text("TRACEhelper")), [3, 5, 6]);
    assert_eq!(numbers(&mut history, text("tracehelper  tls")), [5]);
    assert_eq!(numbers(&mut history, text("/applications")), [0; 0]);
    let mut query = text("tracehelper");
    query.protocol = Some("TCP".into());
    assert_eq!(numbers(&mut history, query.clone()), [3, 6]);
    query.issues_only = true;
    assert_eq!(numbers(&mut history, query), [0; 0]);

    // An address matches as a whole, with or without its port.
    let mut fuzz = open(&smoke("fuzz-2006-06-26-2594.pcap"));
    let address = |address: &str| Query {
        address: Some(address.into()),
        ..Query::default()
    };
    assert_eq!(numbers(&mut fuzz, text("192.168.1.1")).len(), 346);
    assert_eq!(numbers(&mut fuzz, address("192.168.1.1")).len(), 341);
    assert_eq!(
        numbers(&mut fuzz, address("192.168.1.2:2712")),
        [6, 7, 8, 9]
    );
}

#[test]
fn a_conversation_names_its_ends_and_keeps_the_selected_packet() {
    let mut browser = open(&smoke("apple-history.pcapng"));
    browser.find(&Query::default());
    let mut query = Query {
        conversation: browser.rows(2, 1)[0].stream_id,
        selected: Some(5),
        ..Query::default()
    };
    let found = browser.find(&query);
    assert_eq!((found.total, found.position), (3, Some(1)));
    let ends = ["192.0.2.10:49152", "198.51.100.20:443"].map(String::from);
    assert_eq!(found.conversation, Some(ends.clone()));
    // The order of the list does not turn the ends around.
    query.sort = sorted(Column::Number, true).sort;
    let found = browser.find(&query);
    assert_eq!((found.position, found.conversation), (Some(1), Some(ends)));
    query.selected = Some(1);
    assert_eq!(browser.find(&query).position, None, "hidden by the filter");
}

#[test]
fn columns_sort_naturally_and_ties_follow_the_next_column() {
    let mut browser = open(&smoke("fuzz-2006-06-26-2594.pcap"));
    browser.find(&sorted(Column::Source, false));
    let sources: Vec<_> = browser
        .rows(0, usize::MAX)
        .into_iter()
        .map(|r| r.summary.source)
        .collect();
    let first = |text: &str| sources.iter().position(|s| s.starts_with(text)).unwrap();
    // As plain text, 192.168.1.110 would come before 192.168.1.2.
    assert!(first("192.168.1.2:") < first("192.168.1.110"));

    let mut browser = open(&smoke("apple-history.pcapng"));
    let mut query = sorted(Column::Bytes, true);
    let bytes = |browser: &mut Browser, query: &Query| {
        browser.find(query);
        let rows = browser.rows(0, usize::MAX);
        rows.iter()
            .map(|r| (r.summary.length, r.number))
            .collect::<Vec<_>>()
    };
    let rows = bytes(&mut browser, &query);
    assert!(rows.is_sorted_by_key(|(length, number)| (std::cmp::Reverse(*length), *number)));
    query.sort.extend(sorted(Column::Number, true).sort);
    let rows = bytes(&mut browser, &query);
    assert!(rows.is_sorted_by_key(|row| std::cmp::Reverse(*row)));
    for column in [
        Column::Time,
        Column::Protocol,
        Column::Destination,
        Column::Process,
    ] {
        let up = numbers(&mut browser, sorted(column, false));
        let mut down = numbers(&mut browser, sorted(column, true));
        assert_ne!(up, down);
        down.sort_unstable();
        assert_eq!(down, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    }
}

#[test]
fn a_changed_file_is_never_shown_as_the_opened_one() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("copy.pcap");
    let mut bytes = std::fs::read(smoke("minimal.pcap")).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    let browser = open(&path);
    let packet = browser.decode(1).unwrap();
    assert!(matches!(browser.decode(0), Err(BrowseError::NoPacket(0))));
    assert!(matches!(browser.decode(2), Err(BrowseError::NoPacket(2))));

    // More packets at the end do not matter, as in a capture still being written.
    std::fs::write(&path, [&bytes[..], &bytes[24..]].concat()).unwrap();
    assert_eq!(browser.decode(1).unwrap(), packet);
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    assert!(matches!(browser.decode(1), Err(BrowseError::Changed)));
    std::fs::write(&path, &bytes[..40]).unwrap();
    assert!(matches!(browser.decode(1), Err(BrowseError::Changed)));
}

#[test]
fn damaged_and_very_long_captures_keep_their_first_packets() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cut.pcap");
    let bytes = std::fs::read(smoke("fuzz-2006-06-26-2594.pcap")).unwrap();
    std::fs::write(&path, &bytes[..bytes.len() / 2]).unwrap();
    let mut cut = open(&path);
    let packets = cut.overview().packets;
    assert!(packets > 100);
    let damage = cut.overview().damage.clone().unwrap();
    assert!(damage.ends_with("unexpected end of file"), "{damage}");
    assert_eq!(numbers(&mut cut, Query::default()).len(), packets);
    // Without a single packet there is nothing to show.
    std::fs::write(&path, &bytes[..30]).unwrap();
    assert!(Browser::open(&path, |_| Ok(())).is_err());

    let limited = Browser::open_with_limit(&smoke("apple-history.pcapng"), 3, |_| Ok(())).unwrap();
    assert!(limited.overview().truncated && limited.overview().packets == 3);
    let whole = Browser::open_with_limit(&smoke("apple-history.pcapng"), 9, |_| Ok(())).unwrap();
    assert!(!whole.overview().truncated && whole.overview().damage.is_none());
}

#[test]
fn the_overview_covers_the_whole_capture() {
    let browser = open(&smoke("apple-history.pcapng"));
    let overview = browser.overview();
    assert_eq!((overview.packets, overview.conversations), (9, 6));
    let protocols: Vec<_> = overview
        .protocols
        .iter()
        .map(|p| (p.name.as_str(), p.count))
        .collect();
    assert_eq!(protocols, [("TCP", 5), ("DNS", 2), ("QUIC", 1), ("TLS", 1)]);
    assert_eq!(overview.first.as_deref(), Some("1970-01-01T00:00:01.000Z"));
    assert_eq!(overview.last.as_deref(), Some("1970-01-01T00:05:05.000Z"));
    let browser = open(&smoke("mixed-interfaces.pcapng"));
    let overview = browser.overview();
    assert!(overview.skipped > 0 && overview.skipped == overview.warnings.len());
    assert!(overview.warnings.iter().all(|w| w.starts_with("packet ")));
}
