use std::path::{Path, PathBuf};

use fireshark_backend::AnalyzedCapture;
use fireshark_backend::changes::{
    AppFacts, Change, ChangeKind, ChangeList, ChangeSide, ChangesQuery, Recording, changes,
};
use fireshark_backend::services::{EntryKind, FailureKind};
use fireshark_core::{DecodedFrame, Frame, Layer, ProcessReference};

fn smoke(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/smoke")
        .join(name)
}

fn read(name: &str) -> Recording {
    Recording::read(smoke(name), |_, _| {}).unwrap()
}

fn compare(before: &str, after: &str, query: &ChangesQuery) -> ChangeList {
    changes(&read(before), &read(after), query)
}

fn days() -> ChangeList {
    compare(
        "changes-before.pcapng",
        "changes-after.pcapng",
        &ChangesQuery::default(),
    )
}

fn summaries(list: &ChangeList) -> Vec<&str> {
    list.changes.iter().map(|c| c.summary.as_str()).collect()
}

fn find<'a>(list: &'a ChangeList, summary: &str) -> &'a Change {
    let mut changes = list.changes.iter();
    changes.find(|c| c.summary.starts_with(summary)).unwrap()
}

fn frames(side: &ChangeSide) -> Vec<u64> {
    side.evidence.iter().map(|e| e.first_frame).collect()
}

/// The decoded packets that a test selects, as a recording of their own.
fn part(name: &str, keep: impl Fn(&DecodedFrame) -> bool) -> Recording {
    let capture = AnalyzedCapture::open(smoke(name)).unwrap();
    let packets = capture.packets().iter().filter(|p| keep(p)).cloned();
    Recording::from_capture(&AnalyzedCapture::from_packets(packets.collect()))
}

fn without_apps(name: &str) -> Recording {
    let capture = AnalyzedCapture::open(smoke(name)).unwrap();
    let packets = capture.packets().iter().map(|packet| {
        let mut origin = packet.frame().origin().unwrap().clone();
        origin.metadata.process = ProcessReference::Missing;
        origin.metadata.effective_process = ProcessReference::Missing;
        let frame = Frame::builder()
            .origin(origin)
            .timestamp(packet.frame().timestamp().unwrap())
            .original_len(packet.frame().original_len())
            .data(packet.frame().data().to_vec())
            .build()
            .unwrap();
        DecodedFrame::new(frame, packet.packet().clone()).with_stream_id(packet.stream_id())
    });
    Recording::from_capture(&AnalyzedCapture::from_packets(packets.collect()))
}

#[test]
fn finds_each_kind_of_change_by_app() {
    let list = days();
    assert!(list.by_app);
    assert_eq!(
        summaries(&list),
        [
            "Chatter contacts a new server: embedded.example",
            "Chatter contacts a new server: metrics.co.uk",
            "Chatter contacts a new server without a known name: 203.0.113.6",
            "log.chatter.example no longer works for Chatter: connection refused",
            "Chatter now sends unencrypted web requests to ping.chatter.example",
            "sync.notes.example no longer works for Notes Sync: DNS: NXDOMAIN",
            "Photo Sync sends 90 times as much per hour: 32 MB, before 360 kB",
            "weather.example no longer works for Weather: HTTP 503",
            "macOS contacts a new server: vendor.example",
            "time.local.example no longer works for macOS: DNS: Server Failure",
        ]
    );
    let only = |apps: &[AppFacts]| -> Vec<String> { apps.iter().map(|a| a.app.clone()).collect() };
    assert_eq!(only(&list.apps_only_before), ["Notes Sync", "Old Tool"]);
    assert_eq!(only(&list.apps_only_after), ["Local Server", "Newcomer"]);
    assert_eq!(list.updated_apps, ["Chatter"]);
}

#[test]
fn a_new_server_has_its_names_and_packets() {
    let list = days();
    let change = find(&list, "Chatter contacts a new server: metrics.co.uk");
    assert_eq!(change.kind, ChangeKind::NewServer);
    assert_eq!(change.app.as_deref(), Some("Chatter"));
    assert!(change.app_updated);
    assert_eq!(change.server.as_deref(), Some("metrics.co.uk"));
    let names = ["in50004.metrics.co.uk", "in50005.metrics.co.uk"];
    assert_eq!(change.names, names);
    assert!(!change.inferred);
    assert_eq!(
        (change.before.connections, change.after.connections),
        (0, 2)
    );
    assert_eq!(frames(&change.after), [39, 49]);
    let change = find(&list, "macOS contacts");
    assert_eq!(change.processes, ["nsurlsessiond"]);
    assert!(!change.app_updated);
}

#[test]
fn a_failing_server_shows_when_it_worked_and_how_it_fails() {
    let list = days();
    let change = find(&list, "log.chatter.example no longer works");
    assert_eq!(change.kind, ChangeKind::ServerFails);
    assert_eq!(change.port, Some(443));
    assert_eq!((change.before.connections, change.before.failed), (1, 0));
    assert_eq!((change.after.connections, change.after.failed), (3, 3));
    assert_eq!(change.after.failures[0].kind, FailureKind::Refused);
    let worked = &change.before.evidence[0];
    assert_eq!(worked.name.as_deref(), Some("log.chatter.example"));
    // The refused connections only have the address.
    assert_eq!(change.after.evidence.len(), 3);
    assert_eq!(change.after.evidence[0].name, None);

    // Without an address, the app itself sends nothing.
    let change = find(&list, "sync.notes.example no longer works");
    assert_eq!((change.after.connections, change.after.lookups), (0, 2));
    assert_eq!(change.after.evidence[0].kind, EntryKind::Lookup);
    assert_eq!(change.before.evidence[0].kind, EntryKind::Connection);
}

#[test]
fn uploads_count_what_was_sent_and_not_what_was_recorded() {
    let list = days();
    let change = find(&list, "Photo Sync sends");
    assert_eq!(change.kind, ChangeKind::SendsMore);
    // The TLS hello has 84 bytes.
    assert_eq!(change.before.uploaded_bytes, 60_000 + 84);
    assert_eq!(change.after.uploaded_bytes, 90 * 60_000 + 84);
    assert_eq!(change.after.uploaded_bytes_per_hour, Some(32_400_504));
    assert_eq!(change.names, ["photos.example"]);
}

#[test]
fn a_recording_does_not_differ_from_itself() {
    let mut compared = 0;
    for file in smoke("").read_dir().unwrap() {
        let path = file.unwrap().path();
        let Ok(recording) = Recording::read(&path, |_, _| {}) else {
            continue;
        };
        let list = changes(&recording, &recording, &ChangesQuery::default());
        assert_eq!(summaries(&list), [""; 0], "{path:?}");
        assert!(list.updated_apps.is_empty(), "{path:?}");
        assert!(list.apps_only_before.is_empty() && list.apps_only_after.is_empty());
        compared += 1;
    }
    assert!(compared > 20, "{compared}");
}

#[test]
fn an_open_capture_gives_the_same_answer_as_its_file() {
    let [before, after] = ["changes-before.pcapng", "changes-after.pcapng"].map(|name| {
        let capture = AnalyzedCapture::open(smoke(name)).unwrap();
        Recording::from_capture(&capture)
    });
    let list = changes(&before, &after, &ChangesQuery::default());
    let json = |list| serde_json::to_value(list).unwrap();
    assert_eq!(json(&list), json(&days()));
}

#[test]
fn without_processes_all_traffic_is_compared_together() {
    let before = without_apps("changes-before.pcapng");
    let list = changes(
        &before,
        &read("changes-after.pcapng"),
        &ChangesQuery::default(),
    );
    assert!(!list.by_app);
    assert_eq!(
        list.limits[0],
        "The first recording does not name apps, so all traffic is compared together, including visited websites."
    );
    let expected = [
        "There is a new server: embedded.example",
        "There is a new server: metrics.co.uk",
        "There is a new server: newcomer.example",
        // Without processes, nothing says that a browser visited it.
        "There is a new server: shop.example",
        "There is a new server: vendor.example",
        "There is a new server without a known name: 203.0.113.6",
        "log.chatter.example no longer works: connection refused",
        "weather.example no longer works: HTTP 503",
        "sync.notes.example no longer works: DNS: NXDOMAIN",
        "time.local.example no longer works: DNS: Server Failure",
        "This Mac sends 87 times as much per hour: 32 MB, before 371 kB",
    ];
    for summary in expected {
        assert!(summaries(&list).contains(&summary), "{summary}\n{list:#?}");
    }
    // The other connections sent too little to be a cause.
    assert_eq!(find(&list, "This Mac sends").names, ["photos.example"]);
    assert!(list.changes.iter().all(|c| c.app.is_none()));
    assert!(list.apps_only_before.is_empty() && list.apps_only_after.is_empty());
}

#[test]
fn mixed_attempts_show_the_refusal_before_unresolved_connections() {
    let before = read("changes-before.pcapng");
    let compare = |after: &Recording| changes(&before, after, &ChangesQuery::default());
    let list = compare(&read("changes-mixed.pcapng"));
    // The other server succeeded after a refusal.
    assert_eq!(list.changes.len(), 1, "{:?}", summaries(&list));
    let change = &list.changes[0];
    assert_eq!(change.kind, ChangeKind::ServerFails);
    assert_eq!(change.server.as_deref(), Some("log.chatter.example"));
    assert!(
        change.summary.contains("3 remain unresolved"),
        "{}",
        change.summary
    );
    assert!(!change.summary.contains("no longer works"));
    assert_eq!((change.after.connections, change.after.failed), (4, 1));
    assert_eq!(change.after.unresolved, 3);
    assert_eq!(frames(&change.after), [4, 1, 2]);
    assert_eq!(change.after.failures.len(), 1);
    assert_eq!(change.after.failures[0].kind, FailureKind::Refused);

    let subset = |range: std::ops::RangeInclusive<u64>| {
        part("changes-mixed.pcapng", |packet| {
            range.contains(&packet.frame().origin().unwrap().frame_number)
        })
    };
    assert!(compare(&subset(1..=3)).changes.is_empty());
    let failed = compare(&subset(4..=5));
    assert_eq!(failed.changes[0].after.unresolved, 0);
    assert_eq!(
        summaries(&failed),
        ["log.chatter.example no longer works for Chatter: connection refused"]
    );
    assert!(compare(&subset(6..=17)).changes.is_empty());
}

#[test]
fn mixed_dns_lookups_without_app_names_show_the_dns_error_first() {
    let before = without_apps("changes-before.pcapng");
    // Drop the reply to the first query, retaining the second query and NXDOMAIN.
    let after = part("changes-after.pcapng", |packet| {
        matches!(packet.frame().origin().unwrap().frame_number, 3 | 5 | 6)
    });
    let list = changes(&before, &after, &ChangesQuery::default());
    assert_eq!(
        summaries(&list),
        [
            "Of 2 DNS lookups for sync.notes.example, 1 failed (DNS: NXDOMAIN) and 1 remains unresolved"
        ]
    );
    let side = &list.changes[0].after;
    assert_eq!((side.lookups, side.failed, side.unresolved), (2, 1, 1));
    assert_eq!(frames(side), [5, 3]);
}

#[test]
fn a_mac_without_a_network_does_not_make_every_server_fail() {
    let before = read("changes-before.pcapng");
    let client: std::net::IpAddr = [192, 0, 2, 10].into();
    let offline = part("changes-after.pcapng", |frame| {
        let ends = frame.packet().transport_endpoints();
        ends.is_some_and(|(source, _, _)| source.ip() == client)
            && frame.packet().layers().iter().all(|layer| match layer {
                Layer::Tcp(tcp) => tcp.flags.syn,
                _ => true,
            })
    });
    let list = changes(&before, &offline, &ChangesQuery::default());
    let fails = |list: &ChangeList| {
        let changes = list.changes.iter();
        changes
            .filter(|c| c.kind == ChangeKind::ServerFails)
            .count()
    };
    assert_eq!(fails(&list), 0, "{:#?}", summaries(&list));
    let limit = "Nothing gets a reply in the second recording";
    assert!(list.limits.iter().any(|l| l.starts_with(limit)));
}

#[test]
fn says_what_makes_the_result_less_certain() {
    let list = days();
    assert_eq!(
        list.limits,
        [
            "The first recording has only a part of 1 packet, so server names can be missing.",
            "The second recording has only a part of 90 packets, so server names can be missing.",
            "Not compared: 1 connection inside this Mac.",
        ]
    );
    let back = compare(
        "changes-after.pcapng",
        "changes-before.pcapng",
        &ChangesQuery::default(),
    );
    let order = "The second recording starts before the first. Check the order of the files.";
    assert!(back.limits.iter().any(|l| l == order));

    let start = part("changes-before.pcapng", |frame| {
        frame.frame().origin().unwrap().frame_number < 60
    });
    let list = changes(
        &start,
        &read("changes-before.pcapng"),
        &ChangesQuery::default(),
    );
    let short = "A recording is shorter than a minute, so uploads are not compared.";
    assert!(list.limits.iter().any(|l| l == short));
    let longer = |l: &String| l.ends_with("so it had more time to show new servers.");
    assert!(list.limits.iter().any(longer), "{:?}", list.limits);

    let conflicts = read("apple-history.pcapng");
    let list = changes(&conflicts, &conflicts, &ChangesQuery::default());
    let unnamed = "without a server name. A server that is reported as new can be one of them.";
    assert!(list.limits.iter().any(|l| l.ends_with(unnamed)));
}

#[test]
fn a_query_selects_changes() {
    let query = ChangesQuery {
        app: Some("chatter".into()),
        ignore_new_servers: Some(vec!["CHATTER".into()]),
        ..ChangesQuery::default()
    };
    let list = compare("changes-before.pcapng", "changes-after.pcapng", &query);
    assert_eq!(
        summaries(&list),
        [
            "log.chatter.example no longer works for Chatter: connection refused",
            "Chatter now sends unencrypted web requests to ping.chatter.example",
        ]
    );
    let query = ChangesQuery {
        offset: Some(8),
        limit: Some(1),
        ..ChangesQuery::default()
    };
    let list = compare("changes-before.pcapng", "changes-after.pcapng", &query);
    assert_eq!(list.total_changes, 10);
    assert_eq!(
        summaries(&list),
        ["macOS contacts a new server: vendor.example"]
    );
}

#[test]
fn an_app_that_cannot_be_compared_is_not_an_app_without_changes() {
    let ask = |app: &str| ChangesQuery {
        app: Some(app.into()),
        ..ChangesQuery::default()
    };
    let says = |list: &ChangeList, text: &str| list.limits.iter().any(|limit| limit == text);

    let list = compare(
        "changes-before.pcapng",
        "changes-after.pcapng",
        &ask("Chater"),
    );
    assert_eq!(list.total_changes, 0);
    assert!(says(&list, "Neither recording has an app named Chater."));
    let list = compare(
        "changes-before.pcapng",
        "changes-after.pcapng",
        &ask("CHATTER"),
    );
    assert!(list.total_changes > 0);
    assert!(!list.limits.iter().any(|limit| limit.contains("CHATTER")));

    let [before, after] = ["changes-before.pcapng", "changes-after.pcapng"].map(without_apps);
    let list = changes(&before, &after, &ask("Chatter"));
    assert_eq!(list.total_changes, 0);
    assert!(says(
        &list,
        "Without app names, there are no changes of a single app."
    ));
}
