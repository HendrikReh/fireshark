use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use fireshark_backend::AnalyzedCapture;
use fireshark_backend::browse::services::{EntryRow, GroupRow, Options, Place, Scope, Summary};
use fireshark_backend::browse::{Browser, Query};
use fireshark_backend::services::{GroupBy, ServiceGroup, ServiceQuery, SortBy, services};
use serde_json::{Value, json};

fn smoke(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/smoke")
        .join(name)
}

/// The sample with every packet in the list.
fn open(name: &str) -> Browser {
    let mut browser = Browser::open(&smoke(name), |_| Ok(())).unwrap();
    browser.find(&Query::default());
    browser
}

fn arrange(browser: &mut Browser, options: Options) -> (Summary, Vec<GroupRow>) {
    let summary = browser.services(&options, &[]);
    let groups = browser.groups(0, usize::MAX);
    assert_eq!(groups.len(), summary.groups);
    (summary, groups)
}

fn names(groups: &[GroupRow]) -> Vec<&str> {
    groups.iter().map(|g| g.name.as_str()).collect()
}

fn position(groups: &[GroupRow], name: &str) -> usize {
    groups.iter().position(|g| g.name == name).unwrap()
}

fn first_packet(row: &EntryRow) -> u32 {
    row.entry.first_frame as u32
}

fn numbers(browser: &mut Browser, scope: Scope) -> Vec<u32> {
    browser.find(&Query {
        scope: Some(scope),
        ..Query::default()
    });
    let rows = browser.rows(0, usize::MAX);
    rows.iter().map(|row| row.number).collect()
}

/// Compare one group and all its entries with what `fireshark services` lists.
fn check_group(row: &GroupRow, entries: &[EntryRow], expected: &ServiceGroup) {
    let row_json = json!(row);
    let expected = json!(expected);
    for key in [
        "name",
        "kind",
        "inferred",
        "candidates",
        "connections",
        "lookups",
        "failed",
        "packets",
        "wire_bytes",
        "total_entries",
    ] {
        assert_eq!(row_json.get(key), expected.get(key), "{key}");
    }
    let close = match (row.duration_ms, expected["duration_ms"].as_f64()) {
        (Some(ours), Some(theirs)) => (ours - theirs).abs() < 0.001,
        (ours, theirs) => ours == theirs,
    };
    assert!(close, "{row:?}");
    let entries = entries.iter().map(|entry| {
        let mut entry = json!(entry);
        let fields = entry.as_object_mut().unwrap();
        assert!(fields.remove("start_ms").is_some());
        entry
    });
    assert_eq!(entries.collect::<Value>(), expected["entries"]);
}

fn check_times(summary: &Summary, row: &GroupRow, entries: &[EntryRow]) {
    let mut end = -1.0;
    for [first, last] in &row.bars {
        assert!(end < *first && first <= last && *last <= summary.span_ms + 1e-6);
        end = *last;
    }
    for entry in entries {
        let Some(start) = entry.start_ms else {
            continue;
        };
        let end = start + entry.entry.duration_ms.unwrap();
        // Durations are rounded to microseconds.
        let covers = |[first, last]: &[f64; 2]| *first <= start && end <= last + 0.001;
        assert!(row.bars.iter().any(covers), "{start} {end} {:?}", row.bars);
    }
}

#[test]
fn groups_equal_those_of_the_services_command() {
    let mut compared = 0;
    for file in smoke("").read_dir().unwrap() {
        let path = file.unwrap().path();
        let Ok(capture) = AnalyzedCapture::open(&path) else {
            continue;
        };
        let mut browser = open(path.to_str().unwrap());
        for by in [GroupBy::Service, GroupBy::App] {
            for sort in [SortBy::First, SortBy::Name, SortBy::Bytes, SortBy::Duration] {
                for failures in [false, true] {
                    let query = ServiceQuery {
                        by: Some(by),
                        sort: Some(sort),
                        failures: Some(failures),
                        limit: Some(1_000),
                        entry_limit: Some(1_000),
                        ..ServiceQuery::default()
                    };
                    let expected = services(&capture, &query, None);
                    let options = Options {
                        by,
                        sort,
                        failures,
                        reversed: false,
                    };
                    let (summary, groups) = arrange(&mut browser, options);
                    assert_eq!(
                        names(&groups),
                        expected.groups.iter().map(|g| &g.name).collect::<Vec<_>>(),
                        "{path:?} {options:?}"
                    );
                    assert_eq!(summary.has_apps, expected.has_apps, "{path:?}");
                    let sum =
                        |count: fn(&GroupRow) -> usize| groups.iter().map(count).sum::<usize>();
                    assert_eq!(summary.connections, sum(|g| g.connections));
                    assert_eq!(summary.lookups, sum(|g| g.lookups));
                    assert_eq!(summary.failed, sum(|g| g.failed));
                    for (at, row) in groups.iter().enumerate() {
                        let entries = browser.entries(at, 0, usize::MAX);
                        check_group(row, &entries, &expected.groups[at]);
                        check_times(&summary, row, &entries);
                        assert_eq!(row.first_frame, entries[0].entry.first_frame);
                        compared += 1;
                    }
                }
            }
        }
    }
    assert!(compared > 500, "{compared}");
}

#[test]
fn only_services_of_listed_packets_are_shown_with_their_full_numbers() {
    let mut browser = open("services.pcap");
    let (_, all) = arrange(&mut browser, Options::default());
    let found = browser.find(&Query {
        text: "53000 tls".into(),
        ..Query::default()
    });
    assert_eq!(found.total, 0);
    assert_eq!(browser.services(&Options::default(), &[]).groups, 0);
    assert!(browser.groups(0, 10).is_empty() && browser.entries(0, 0, 10).is_empty());

    // One packet of the connection is enough to list it.
    browser.find(&Query {
        protocol: Some("HTTP".into()),
        ..Query::default()
    });
    let (summary, groups) = arrange(&mut browser, Options::default());
    assert_eq!(names(&groups), ["www.example"]);
    assert_eq!(
        (summary.connections, summary.lookups, summary.failed),
        (1, 0, 1)
    );
    let before = &all[position(&all, "www.example")];
    assert_eq!(groups[0].packets, before.packets);
    assert_eq!(groups[0].id, before.id);
    // The bars start with the first service in the list.
    assert_eq!(groups[0].bars, [[0.0, summary.span_ms]]);
    assert!(before.bars[0][0] > 7_000.0);
}

#[test]
fn separate_times_have_separate_bars() {
    let mut browser = open("services.pcap");
    let (summary, groups) = arrange(&mut browser, Options::default());
    assert_eq!(summary.first.as_deref(), Some("2027-01-15T08:00:00.000Z"));
    let api = &groups[position(&groups, "api.example")];
    assert_eq!(api.bars.len(), 2, "{:?}", api.bars);
    assert_eq!(api.bars[0][0], 2.0);
    assert!(api.bars[0][1] < 60.0 && api.bars[1][0] > 7_000.0);
}

#[test]
fn the_order_can_be_reversed_and_pages_follow_it() {
    let mut browser = open("services.pcap");
    let options = Options {
        sort: SortBy::Bytes,
        ..Options::default()
    };
    let (_, groups) = arrange(&mut browser, options);
    let reversed = Options {
        reversed: true,
        ..options
    };
    let (_, turned) = arrange(&mut browser, reversed);
    let mut expected = names(&groups);
    expected.reverse();
    assert_eq!(names(&turned), expected);
    assert_eq!(names(&browser.groups(2, 3)), expected[2..5]);
    let api = position(&turned, "api.example");
    let entries = browser.entries(api, 0, 100);
    let packets = |rows: &[EntryRow]| rows.iter().map(first_packet).collect::<Vec<_>>();
    assert_eq!(
        packets(&browser.entries(api, 1, 2)),
        packets(&entries)[1..3]
    );
    let places = browser.services(&reversed, &packets(&entries)).places;
    for (at, place) in places.into_iter().enumerate() {
        let expected = Place {
            group: api,
            entries: 6,
            entry: Some(at),
        };
        assert_eq!(place, Some(expected));
    }
}

#[test]
fn groups_keep_their_id_when_a_filter_hides_their_first_entry() {
    let mut browser = open("services.pcap");
    let (_, groups) = arrange(&mut browser, Options::default());
    let api = position(&groups, "api.example");
    let id = groups[api].id as u32;
    let entries = browser.entries(api, 0, 100);
    let last = first_packet(&entries[5]);
    let arp = groups[position(&groups, "Other traffic")].id as u32;
    browser.find(&Query {
        address: Some("192.0.2.11:50011".into()),
        ..Query::default()
    });
    let summary = browser.services(&Options::default(), &[id, last, arp, 9_999]);
    let place = |entry| {
        Some(Place {
            group: 0,
            entries: 1,
            entry,
        })
    };
    assert_eq!(summary.places, [place(None), place(Some(0)), None, None]);
    let group = &browser.groups(0, 1)[0];
    assert_eq!((group.id, group.first_frame), (id.into(), last.into()));
}

#[test]
fn packets_can_be_limited_to_entries_or_a_whole_group() {
    let mut browser = open("services.pcap");
    for by in [GroupBy::Service, GroupBy::App] {
        let options = Options {
            by,
            ..Options::default()
        };
        browser.find(&Query::default());
        let (_, groups) = arrange(&mut browser, options);
        let mut all = BTreeSet::new();
        let entries: Vec<_> = (0..groups.len())
            .map(|at| browser.entries(at, 0, usize::MAX))
            .collect();
        for (row, entries) in groups.iter().zip(entries) {
            let mut expected = Vec::new();
            let first: Vec<_> = entries.iter().map(first_packet).collect();
            for (entry, &packet) in entries.iter().zip(&first) {
                let scope = Scope {
                    packets: vec![packet],
                    by: None,
                };
                let packets = numbers(&mut browser, scope);
                assert_eq!(packets.len(), entry.entry.packets);
                assert_eq!(u64::from(packets[0]), entry.entry.first_frame);
                expected.extend(packets);
            }
            expected.sort_unstable();
            // Any of its packets stands for the group.
            for packet in expected.iter().copied().chain([row.id as u32]) {
                let scope = Scope {
                    packets: vec![packet],
                    by: Some(by),
                };
                assert_eq!(numbers(&mut browser, scope), expected);
            }
            let scope = Scope {
                packets: first,
                by: None,
            };
            assert_eq!(numbers(&mut browser, scope), expected);
            all.extend(expected);
        }
        assert_eq!(all.len(), 79);
    }
    let unknown = Scope {
        packets: vec![0, 9_999],
        by: Some(GroupBy::Service),
    };
    assert!(numbers(&mut browser, unknown).is_empty());
}
