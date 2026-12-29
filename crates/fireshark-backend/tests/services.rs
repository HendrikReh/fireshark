use std::path::{Path, PathBuf};

use fireshark_backend::AnalyzedCapture;
use fireshark_backend::services::{
    EntryKind, FailureKind, GroupBy, GroupKind, HttpExchange, NameSource, ServiceEntry,
    ServiceGroup, ServiceList, ServiceQuery, Services, SortBy, services,
};

fn smoke(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/smoke")
        .join(name)
}

fn list(name: &str, query: ServiceQuery, filter: Option<&str>) -> ServiceList {
    let capture = AnalyzedCapture::open(smoke(name)).unwrap();
    let filter = filter.map(|f| fireshark_filter::compile_known(f).unwrap());
    services(&capture, &query, filter.as_ref())
}

fn all() -> ServiceQuery {
    ServiceQuery {
        limit: Some(1_000),
        entry_limit: Some(1_000),
        ..ServiceQuery::default()
    }
}

/// The group with that name in services.pcap.
fn group(name: &str) -> ServiceGroup {
    let query = ServiceQuery {
        name: Some(name.into()),
        ..all()
    };
    let mut found = list("services.pcap", query, None);
    assert_eq!(found.total_groups, 1, "{name}");
    found.groups.remove(0)
}

fn first_frames(group: &ServiceGroup) -> Vec<u64> {
    group.entries.iter().map(|e| e.first_frame).collect()
}

fn names(list: &ServiceList) -> Vec<&str> {
    list.groups.iter().map(|g| g.name.as_str()).collect()
}

fn failures(entry: &ServiceEntry) -> Vec<(FailureKind, Option<&str>)> {
    let failures = entry.failures.iter();
    failures.map(|f| (f.kind, f.detail.as_deref())).collect()
}

#[test]
fn every_packet_of_every_sample_is_in_one_group() {
    let mut checked = 0;
    for file in smoke("").read_dir().unwrap() {
        let path = file.unwrap().path();
        let Ok(capture) = AnalyzedCapture::open(&path) else {
            continue;
        };
        for by in [GroupBy::Service, GroupBy::App] {
            let query = ServiceQuery {
                by: Some(by),
                ..all()
            };
            let list = services(&capture, &query, None);
            assert_eq!(list.packets, capture.packet_count(), "{path:?}");
            assert_eq!(list.total_groups, list.groups.len(), "{path:?}");
            let packets: usize = list.groups.iter().map(|g| g.packets).sum();
            assert_eq!(packets, capture.packet_count(), "{path:?} {by:?}");
            let bytes: u64 = list.groups.iter().map(|g| g.wire_bytes).sum();
            let expected = capture.packets().iter().map(|p| p.frame().original_len());
            assert_eq!(bytes, expected.sum::<usize>() as u64, "{path:?}");
            for group in &list.groups {
                assert_eq!(group.total_entries, group.entries.len(), "{path:?}");
                let packets: usize = group.entries.iter().map(|e| e.packets).sum();
                assert_eq!(packets, group.packets, "{path:?} {}", group.name);
            }
            // Each connection is one stream, except for those that are lookups.
            let mut streams: Vec<_> = list
                .groups
                .iter()
                .flat_map(|g| &g.entries)
                .filter_map(|e| e.stream_id)
                .collect();
            let connections = streams.len();
            streams.sort_unstable();
            streams.dedup();
            assert_eq!(streams.len(), connections, "{path:?}");
        }
        checked += 1;
    }
    assert!(checked > 30);
}

#[test]
fn services_are_listed_by_their_first_packet() {
    let list = list("services.pcap", all(), None);
    assert_eq!(
        names(&list),
        [
            "Other traffic",
            "api.example",
            "quic.example",
            "198.51.100.40",
            "DNS lookups without a connection",
            "198.51.100.50",
            "198.51.100.60",
            "198.51.100.70",
            "198.51.100.80",
            "198.51.100.90",
            "www.example",
            "198.51.100.110",
        ]
    );
    assert!(!list.has_apps);
}

#[test]
fn a_name_joins_addresses_ports_clients_and_all_its_lookups() {
    let api = group("API.EXAMPLE");
    assert_eq!(api.kind, GroupKind::Service);
    assert!(!api.inferred);
    assert_eq!((api.connections, api.lookups, api.failed), (3, 3, 0));
    // The answer for IPv6 was not used, and one lookup came later.
    assert_eq!(first_frames(&api), [3, 5, 7, 17, 23, 72]);
    let servers: Vec<_> = api.entries.iter().map(|e| e.server.as_deref()).collect();
    assert_eq!(servers[2], Some("198.51.100.20:443"));
    assert_eq!(servers[3], Some("198.51.100.21:8443"));
    assert_eq!(api.entries[5].client.as_deref(), Some("192.0.2.11:50011"));
    for entry in &api.entries {
        assert_eq!(entry.name.as_deref(), Some("api.example"));
        let read = (entry.kind == EntryKind::Connection).then_some(NameSource::Tls);
        assert_eq!(entry.name_source, read);
    }
    let first = &api.entries[2];
    assert_eq!(first.protocol, "TLS 1.3");
    // Its ICMP message only asks for smaller packets.
    assert_eq!(first.packets, 10);
    assert!(!first.reset);
    // A reset after the reply is no failure.
    assert!(api.entries[3].reset);

    let lookup = api.entries[0].lookup.as_ref().unwrap();
    assert_eq!(lookup.record_type.as_deref(), Some("A"));
    assert_eq!(lookup.answers, ["edge.example.net", "198.51.100.20"]);
    assert_eq!(lookup.response_ms, Some(10.0));
}

#[test]
fn a_name_from_dns_is_inferred_and_only_used_if_it_is_the_only_one() {
    let quic = group("quic.example");
    assert!(quic.inferred);
    assert_eq!(first_frames(&quic), [25, 27]);
    assert_eq!(quic.entries[1].protocol, "QUIC");
    assert_eq!(quic.entries[1].name_source, Some(NameSource::Dns));

    let shared = group("198.51.100.40");
    assert_eq!(shared.kind, GroupKind::Address);
    assert!(!shared.inferred);
    assert_eq!(shared.candidates, ["one.example", "two.example"]);
    assert_eq!(first_frames(&shared), [28, 30, 32]);
    assert_eq!(shared.entries[2].name, None);
}

#[test]
fn an_expired_answer_does_not_name_a_connection() {
    let late = group("198.51.100.50");
    assert_eq!(first_frames(&late), [39]);
    assert!(late.candidates.is_empty());
}

#[test]
fn lookups_without_a_connection_of_their_client_stay_together() {
    let lookups = group("DNS lookups without a connection");
    assert_eq!(lookups.kind, GroupKind::Lookups);
    let found: Vec<_> = lookups
        .entries
        .iter()
        .map(|e| (e.name.as_deref().unwrap(), e.packets, failures(e)))
        .collect();
    assert_eq!(
        found,
        [
            ("old.example", 2, vec![]),
            (
                "missing.example",
                2,
                vec![(FailureKind::DnsError, Some("NXDOMAIN"))]
            ),
            // Sent twice, but one lookup
            ("lost.example", 2, vec![(FailureKind::NoReply, None)]),
            // The client rejected a late response. That is not the server's failure.
            ("late.example", 3, vec![]),
            // Another client connects to this service.
            ("quic.example", 2, vec![]),
        ]
    );
}

#[test]
fn failures_are_what_was_observed() {
    let refused = group("198.51.100.60");
    assert_eq!(first_frames(&refused), [42, 44]);
    for entry in &refused.entries {
        assert_eq!(failures(entry), [(FailureKind::Refused, None)]);
        assert!(!entry.reset);
    }
    let silent = &group("198.51.100.70").entries[0];
    assert_eq!(silent.packets, 3);
    assert_eq!(failures(silent), [(FailureKind::NoReply, None)]);
    for (server, protocol) in [("198.51.100.80", "UDP"), ("198.51.100.90", "TCP")] {
        let entry = &group(server).entries[0];
        assert_eq!((entry.packets, entry.protocol.as_str()), (2, protocol));
        assert_eq!(failures(entry), [(FailureKind::Unreachable, None)]);
    }
}

#[test]
fn a_client_that_goes_on_after_the_syn_got_a_reply() {
    // Both captures miss what the server sent before.
    for (capture, stream, reset) in [
        ("apple-history.pcapng", 1, true),
        ("split-tls.pcapng", 1, false),
    ] {
        let list = list(capture, all(), None);
        let mut entries = list.groups.iter().flat_map(|g| &g.entries);
        let entry = entries.find(|e| e.stream_id == Some(stream)).unwrap();
        assert!(entry.failures.is_empty(), "{capture} {:?}", entry.failures);
        assert_eq!(entry.reset, reset, "{capture}");
    }
}

#[test]
fn http_requests_are_paired_with_their_responses() {
    let web = &group("www.example").entries[0];
    assert_eq!(web.protocol, "HTTP");
    assert_eq!(web.name_source, Some(NameSource::Http));
    let exchange = |uri: &str, host: &str, status, response_ms| HttpExchange {
        method: Some("GET".into()),
        host: Some(host.into()),
        uri: Some(uri.into()),
        status,
        response_ms,
    };
    assert_eq!(
        web.requests,
        [
            exchange("/", "WWW.example:80", Some(200), Some(1.0)),
            // Recorded twice, but one request
            exchange("/missing", "www.example", Some(404), Some(2.0)),
            // After an interim response
            exchange("/broken", "www.example", Some(503), Some(2.0)),
            exchange("/unanswered", "www.example", None, None),
        ]
    );
    assert_eq!(web.total_requests, 4);
    assert_eq!(failures(web), [(FailureKind::HttpError, Some("404, 503"))]);
}

#[test]
fn names_in_quic_are_read_from_the_connection() {
    let list = list("quic.pcapng", all(), None);
    let entries = list.groups.iter().flat_map(|g| &g.entries);
    let found: Vec<_> = entries
        .filter(|e| e.name_source.is_some())
        .map(|e| {
            assert_eq!(e.protocol, "QUIC");
            assert_eq!(e.name_source, Some(NameSource::Tls));
            e.name.as_deref().unwrap()
        })
        .collect();
    // The port of left.example also has a connection to another name.
    assert_eq!(
        found,
        [
            "example.com",
            "one.example",
            "two.example",
            "split.example",
            "reordered.example",
            "retry.example",
            "moved.example",
            "early.example",
            "together.example",
            "left.example",
            "new.example",
            "again.example",
            "cover.example",
        ]
    );
    // Damaged, cut, only the first half, and without a name.
    let unknown = list.groups.iter().find(|g| g.name == "198.51.100.30");
    assert_eq!(first_frames(unknown.unwrap()), [33, 34, 35, 37]);
}

#[test]
fn the_server_is_found_without_the_start_of_a_connection() {
    let entry = &group("198.51.100.110").entries[0];
    assert_eq!(entry.client.as_deref(), Some("192.0.2.10:50012"));
    assert_eq!(entry.server.as_deref(), Some("198.51.100.110:443"));
    assert!(entry.failures.is_empty());
    // Commands of another protocol that start like HTTP are not requests.
    let list = list("http-server-first.pcap", all(), None);
    let entries: Vec<_> = list.groups.iter().flat_map(|g| &g.entries).collect();
    let http = entries.iter().filter(|e| e.protocol == "HTTP").count();
    assert_eq!((http, entries.len()), (7, 10));
}

#[test]
fn filters_select_entries_but_keep_their_numbers() {
    let handshake = list("services.pcap", all(), Some("tls.handshake.type == 1"));
    assert_eq!(
        names(&handshake),
        ["api.example", "198.51.100.40"],
        "only connections with a client hello"
    );
    let api = &handshake.groups[0];
    assert_eq!((api.connections, api.lookups), (3, 0));
    assert_eq!(api.entries[0].packets, 10);
    assert_eq!(handshake.packets, 79);

    let nothing = list("services.pcap", all(), Some("tcp.port == 1"));
    assert_eq!((nothing.total_groups, nothing.packets), (0, 79));

    let failed = ServiceQuery {
        failures: Some(true),
        ..all()
    };
    let failed = list("services.pcap", failed, None);
    assert_eq!(failed.total_groups, 6);
    for group in &failed.groups {
        assert_eq!(group.failed, group.total_entries);
        assert!(group.entries.iter().all(|e| !e.failures.is_empty()));
    }
}

#[test]
fn groups_and_entries_have_pages() {
    let page = |offset, limit, entry_offset, entry_limit| {
        let query = ServiceQuery {
            offset: Some(offset),
            limit: Some(limit),
            entry_offset: Some(entry_offset),
            entry_limit: Some(entry_limit),
            ..ServiceQuery::default()
        };
        list("services.pcap", query, None)
    };
    let second = page(1, 2, 2, 3);
    assert_eq!(second.total_groups, 12);
    assert_eq!(names(&second), ["api.example", "quic.example"]);
    assert_eq!(second.groups[0].total_entries, 6);
    assert_eq!(first_frames(&second.groups[0]), [7, 17, 23]);
    // The sums cover all pages.
    assert_eq!(second.groups[0].connections, 3);
    assert!(second.groups[1].entries.is_empty());
    assert!(page(12, 1, 0, 1).groups.is_empty());
}

#[test]
fn arranged_groups_lead_to_their_packets_and_descriptions() {
    let capture = AnalyzedCapture::open(smoke("services.pcap")).unwrap();
    let mut services = Services::default();
    let rows: Vec<usize> = capture
        .packets()
        .iter()
        .map(|packet| services.observe(packet))
        .collect();
    let list = services.list(&all(), None);
    let arranged = services.arrange(&ServiceQuery::default(), None);
    // The default page has 10 entries, but the arrangement has all.
    assert_eq!(arranged.len(), list.total_groups);
    for (group, listed) in arranged.iter().zip(&list.groups) {
        assert_eq!(group.name, listed.name);
        assert_eq!(group.failed, listed.failed);
        let elapsed = group.last.unwrap() - group.first.unwrap();
        assert_eq!(
            elapsed.as_micros(),
            (listed.duration_ms.unwrap() * 1e3) as u128
        );
        let packets = rows.iter().filter(|at| group.entries.contains(at)).count();
        assert_eq!(packets, group.packets);
        assert_eq!(group.entries.len(), listed.total_entries);
        for (&position, listed) in group.entries.iter().zip(&listed.entries) {
            let entry = services.describe(position).unwrap();
            assert_eq!(entry.position, position);
            assert_eq!(rows[entry.first_packet_index], position);
            assert_eq!(entry.first_frame, listed.first_frame);
            assert_eq!(entry.stream_id, listed.stream_id);
            assert!(group.first <= entry.first && entry.last <= group.last);
        }
    }
    assert!(services.describe(rows.len()).is_none());
}

#[test]
fn groups_can_be_sorted() {
    let sorted = |sort| {
        let query = ServiceQuery {
            sort: Some(sort),
            ..all()
        };
        list("services.pcap", query, None)
    };
    // Numbers in addresses count by value.
    let by_name = sorted(SortBy::Name);
    assert_eq!(
        names(&by_name)[..3],
        ["198.51.100.40", "198.51.100.50", "198.51.100.60"]
    );
    assert_eq!(names(&by_name)[6], "198.51.100.110");
    let by_bytes = sorted(SortBy::Bytes);
    assert_eq!(by_bytes.groups[0].name, "api.example");
    assert!(
        by_bytes
            .groups
            .is_sorted_by_key(|g| std::cmp::Reverse(g.wire_bytes))
    );
    let by_duration = sorted(SortBy::Duration);
    let durations: Vec<_> = by_duration.groups.iter().map(|g| g.duration_ms).collect();
    assert!(durations.is_sorted_by(|a, b| a >= b));
}

#[test]
fn traffic_can_be_grouped_by_the_app_that_caused_it() {
    let by_app = ServiceQuery {
        by: Some(GroupBy::App),
        ..all()
    };
    let list = list("apple-history.pcapng", by_app, None);
    assert!(list.has_apps);
    let found: Vec<_> = list
        .groups
        .iter()
        .map(|g| (g.name.as_str(), g.kind, g.packets))
        .collect();
    assert_eq!(
        found,
        [
            ("Resolver", GroupKind::App, 2),
            // The helper worked for this app.
            ("Trace", GroupKind::App, 4),
            ("Unknown app", GroupKind::UnknownApp, 2),
            ("NewProcess", GroupKind::App, 1),
        ]
    );
}
