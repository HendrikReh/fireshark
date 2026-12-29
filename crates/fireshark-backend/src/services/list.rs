//! Arranges the entries in groups, for the CLI, the MCP server and the Mac app.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use fireshark_core::{dns_qtype_name, dns_rcode_name, format_utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::Services;
use super::entry::{Connection, Entry, Kind, Lookup};
use crate::browse::natural;
use crate::resolutions::MAX_CANDIDATES;

const DEFAULT_GROUPS: usize = 50;
const DEFAULT_ENTRIES: usize = 10;
const MAX_LIMIT: usize = 1_000;
/// HTTP requests listed for one connection.
const MAX_REQUESTS: usize = 20;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupBy {
    #[default]
    Service,
    App,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SortBy {
    /// Earliest packet first.
    #[default]
    First,
    Name,
    /// Most bytes first.
    Bytes,
    /// Longest first.
    Duration,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ServiceQuery {
    /// Group by service (default) or by app. Apps need a capture with process data.
    pub by: Option<GroupBy>,
    /// Order of the groups: first packet (default), name, bytes or duration.
    pub sort: Option<SortBy>,
    /// Keep only entries that failed.
    pub failures: Option<bool>,
    /// Keep only the group with this name, ignoring case.
    pub name: Option<String>,
    /// Groups to skip.
    pub offset: Option<usize>,
    /// Maximum groups, default 50 and maximum 1000.
    pub limit: Option<usize>,
    /// Entries to skip in each group.
    pub entry_offset: Option<usize>,
    /// Maximum entries in each group, default 10 and maximum 1000.
    pub entry_limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ServiceList {
    /// Decoded packets in the capture. Without a filter, the groups add up to it.
    pub packets: usize,
    /// Frames that could not be decoded and belong to no group.
    pub skipped_frames: usize,
    /// The capture names processes, so grouping by app is useful.
    pub has_apps: bool,
    /// Groups on all pages.
    pub total_groups: usize,
    pub groups: Vec<ServiceGroup>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    /// A server name, with all its addresses and ports.
    Service,
    /// A server whose name is unknown or ambiguous.
    Address,
    /// DNS lookups that no connection of the same client belongs to.
    Lookups,
    /// Packets without connections, such as ARP.
    Other,
    App,
    /// Traffic without a recorded process.
    UnknownApp,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ServiceGroup {
    pub name: String,
    pub kind: GroupKind,
    /// The name rests only on DNS answers. No connection sent it.
    pub inferred: bool,
    /// Names that DNS gave for the address, if there are several.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<String>,
    /// There are more than the 32 names listed.
    #[serde(default, skip_serializing_if = "is_false")]
    pub candidates_truncated: bool,
    pub connections: usize,
    pub lookups: usize,
    /// Entries with a failure.
    pub failed: usize,
    pub packets: usize,
    pub wire_bytes: u64,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub duration_ms: Option<f64>,
    /// Entries on all pages.
    pub total_entries: usize,
    /// By first packet.
    pub entries: Vec<ServiceEntry>,
}

/// A group without the descriptions of its entries, so that a caller can keep
/// all groups and describe only what it shows.
#[derive(Debug, Clone)]
pub struct ArrangedGroup {
    pub name: String,
    pub kind: GroupKind,
    /// See [`ServiceGroup::inferred`].
    pub inferred: bool,
    /// See [`ServiceGroup::candidates`].
    pub candidates: Vec<String>,
    pub candidates_truncated: bool,
    pub connections: usize,
    pub lookups: usize,
    pub failed: usize,
    pub packets: usize,
    pub wire_bytes: u64,
    /// Since 1970.
    pub first: Option<Duration>,
    pub last: Option<Duration>,
    /// For [`Services::describe`], by first packet.
    pub entries: Vec<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Connection,
    Lookup,
    Other,
}

/// Where the name of a server comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NameSource {
    /// The client sent it in its TLS hello, also in QUIC.
    Tls,
    /// The client sent it in an HTTP request.
    Http,
    /// Inferred: an earlier DNS answer gave the client this address for it.
    Dns,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// The first TCP packet was answered with a reset.
    Refused,
    /// No answer was recorded to a TCP connection attempt or a DNS query. The
    /// capture can have gaps.
    NoReply,
    DnsError,
    /// HTTP status 4xx or 5xx.
    HttpError,
    /// An ICMP message said that the server cannot be reached.
    Unreachable,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
pub struct Failure {
    pub kind: FailureKind,
    /// The DNS error or the HTTP status codes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ServiceEntry {
    /// What [`Services::observe`] returned for the packets of this entry.
    #[serde(skip)]
    pub position: usize,
    /// Times of the first and last packet since 1970.
    #[serde(skip)]
    pub first: Option<Duration>,
    #[serde(skip)]
    pub last: Option<Duration>,
    pub kind: EntryKind,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_id: Option<u32>,
    /// Server name of a connection, or the name that a lookup asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_source: Option<NameSource>,
    /// The app that a helper worked for if recorded, otherwise the process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    pub packets: usize,
    pub wire_bytes: u64,
    /// Number of the first packet in the file, starting at 1.
    pub first_frame: u64,
    /// Position of the first packet among the decoded ones, starting at 0.
    pub first_packet_index: usize,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub duration_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookup: Option<LookupResult>,
    /// The first 20 plaintext HTTP requests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requests: Vec<HttpExchange>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub total_requests: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<Failure>,
    /// A reset after a reply. Many programs close connections this way.
    #[serde(default, skip_serializing_if = "is_false")]
    pub reset: bool,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct LookupResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_type: Option<String>,
    pub answers: Vec<String>,
    /// From the first query to the first response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_ms: Option<f64>,
}

/// A request and its response. Either can be missing in the capture.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct HttpExchange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_ms: Option<f64>,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let detail = self.detail.as_deref().unwrap_or("error");
        match self.kind {
            FailureKind::Refused => f.write_str("connection refused"),
            FailureKind::NoReply => f.write_str("no reply recorded"),
            FailureKind::Unreachable => f.write_str("unreachable"),
            FailureKind::DnsError => write!(f, "DNS: {detail}"),
            FailureKind::HttpError => write!(f, "HTTP {detail}"),
        }
    }
}

fn is_zero(number: &usize) -> bool {
    *number == 0
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Key<'a> {
    Service(&'a str),
    Address(IpAddr),
    Lookups,
    Other,
    App(&'a str),
    UnknownApp,
}

impl Key<'_> {
    fn of_connection(connection: &Connection) -> Key<'_> {
        match connection.title() {
            Some((name, _)) => Key::Service(name),
            None => Key::Address(connection.roles().1.ip()),
        }
    }

    fn kind(self) -> GroupKind {
        match self {
            Key::Service(_) => GroupKind::Service,
            Key::Address(_) => GroupKind::Address,
            Key::Lookups => GroupKind::Lookups,
            Key::Other => GroupKind::Other,
            Key::App(_) => GroupKind::App,
            Key::UnknownApp => GroupKind::UnknownApp,
        }
    }

    fn name(self) -> String {
        match self {
            Key::Service(name) | Key::App(name) => name.into(),
            Key::Address(address) => address.to_string(),
            Key::Lookups => "DNS lookups without a connection".into(),
            Key::Other => "Other traffic".into(),
            Key::UnknownApp => "Unknown app".into(),
        }
    }
}

/// The entries of one group and their sums.
struct Group<'a> {
    key: Key<'a>,
    entries: Vec<(usize, &'a Entry)>,
    packets: usize,
    wire_bytes: u64,
    first: Option<Duration>,
    last: Option<Duration>,
}

impl Services {
    /// Arrange the entries in groups. `selected` tells which entries a filter
    /// keeps, by the position that [`Services::observe`] returned. The pages in
    /// the query apply only to [`Services::list`].
    pub fn arrange(&self, query: &ServiceQuery, selected: Option<&[bool]>) -> Vec<ArrangedGroup> {
        let groups = self.groups(query, selected).into_iter();
        groups.map(Group::arranged).collect()
    }

    /// Describe the entry at a position that [`Services::observe`] returned.
    pub fn describe(&self, position: usize) -> Option<ServiceEntry> {
        self.entries
            .get(position)
            .map(|entry| view(position, entry))
    }

    /// Whether the capture names processes, so that grouping by app is useful.
    pub fn has_apps(&self) -> bool {
        self.entries.iter().any(|entry| entry.app.is_some())
    }

    /// One page of groups, each with one page of entries.
    pub fn list(&self, query: &ServiceQuery, selected: Option<&[bool]>) -> ServiceList {
        let groups = self.groups(query, selected);
        ServiceList {
            packets: self.packets,
            skipped_frames: self.skipped_frames,
            has_apps: self.has_apps(),
            total_groups: groups.len(),
            groups: groups
                .into_iter()
                .skip(query.offset.unwrap_or_default())
                .take(query.limit.unwrap_or(DEFAULT_GROUPS).clamp(1, MAX_LIMIT))
                .map(|group| self.page(group.arranged(), query))
                .collect(),
        }
    }

    fn page(&self, group: ArrangedGroup, query: &ServiceQuery) -> ServiceGroup {
        let limit = query.entry_limit.unwrap_or(DEFAULT_ENTRIES);
        ServiceGroup {
            name: group.name,
            kind: group.kind,
            inferred: group.inferred,
            candidates: group.candidates,
            candidates_truncated: group.candidates_truncated,
            connections: group.connections,
            lookups: group.lookups,
            failed: group.failed,
            packets: group.packets,
            wire_bytes: group.wire_bytes,
            first_seen: group.first.map(format_utc),
            last_seen: group.last.map(format_utc),
            duration_ms: elapsed_ms(group.first, group.last),
            total_entries: group.entries.len(),
            entries: group
                .entries
                .iter()
                .skip(query.entry_offset.unwrap_or_default())
                .take(limit.clamp(1, MAX_LIMIT))
                .filter_map(|&position| self.describe(position))
                .collect(),
        }
    }

    fn groups(&self, query: &ServiceQuery, selected: Option<&[bool]>) -> Vec<Group<'_>> {
        let by = query.by.unwrap_or_default();
        let homes = match by {
            GroupBy::Service => Homes::new(&self.entries),
            GroupBy::App => Homes::default(),
        };
        let mut groups: Vec<Group> = Vec::new();
        let mut positions = HashMap::new();
        for (at, entry) in self.entries.iter().enumerate() {
            if selected.is_some_and(|s| !s.get(at).copied().unwrap_or_default())
                || (query.failures == Some(true) && failures(entry).is_empty())
            {
                continue;
            }
            let key = match (by, &entry.kind) {
                (GroupBy::App, _) => entry
                    .app
                    .as_ref()
                    .map_or(Key::UnknownApp, |app| Key::App(&app.name)),
                (GroupBy::Service, Kind::Connection(c)) => Key::of_connection(c),
                (GroupBy::Service, Kind::Lookup(l)) => homes
                    .find(l, entry)
                    .map_or(Key::Lookups, Key::of_connection),
                (GroupBy::Service, Kind::Other(_)) => Key::Other,
            };
            let position = *positions.entry(key).or_insert_with(|| {
                groups.push(Group::new(key));
                groups.len() - 1
            });
            groups[position].add(at, entry);
        }
        if let Some(name) = &query.name {
            groups.retain(|group| group.key.name().eq_ignore_ascii_case(name));
        }
        // The sort is stable, so equal groups stay in the order of the file.
        groups.sort_by_key(|group| (group.first.is_none(), group.first));
        match query.sort.unwrap_or_default() {
            SortBy::First => {}
            SortBy::Name => groups.sort_by(|a, b| natural(&a.key.name(), &b.key.name())),
            SortBy::Bytes => groups.sort_by_key(|group| Reverse(group.wire_bytes)),
            SortBy::Duration => groups.sort_by_key(|group| Reverse(group.duration())),
        }
        groups
    }
}

impl<'a> Group<'a> {
    fn new(key: Key<'a>) -> Self {
        Self {
            key,
            entries: Vec::new(),
            packets: 0,
            wire_bytes: 0,
            first: None,
            last: None,
        }
    }

    fn add(&mut self, position: usize, entry: &'a Entry) {
        self.entries.push((position, entry));
        self.packets += entry.packets;
        self.wire_bytes += entry.wire_bytes;
        // `None` is less than any time, which suits only the end.
        self.first = self.first.into_iter().chain(entry.first).min();
        self.last = self.last.max(entry.last);
    }

    fn duration(&self) -> Option<Duration> {
        Some(self.last?.saturating_sub(self.first?))
    }

    fn connections(&self) -> impl Iterator<Item = &Connection> {
        self.entries
            .iter()
            .filter_map(|(_, entry)| match &entry.kind {
                Kind::Connection(connection) => Some(connection.as_ref()),
                _ => None,
            })
    }

    fn arranged(mut self) -> ArrangedGroup {
        self.entries
            .sort_by_key(|(_, entry)| (entry.first.is_none(), entry.first));
        let kind = self.key.kind();
        let candidates: BTreeSet<&String> = match kind {
            GroupKind::Address => self.connections().flat_map(|c| c.candidates()).collect(),
            _ => BTreeSet::new(),
        };
        let read = |c: &Connection| {
            c.title()
                .is_some_and(|(_, source)| source != NameSource::Dns)
        };
        let count = |test: fn(&Entry) -> bool| {
            let entries = self.entries.iter();
            entries.filter(|(_, entry)| test(entry)).count()
        };
        ArrangedGroup {
            name: self.key.name(),
            kind,
            inferred: kind == GroupKind::Service && !self.connections().any(read),
            candidates_truncated: candidates.len() > MAX_CANDIDATES,
            candidates: candidates
                .into_iter()
                .take(MAX_CANDIDATES)
                .cloned()
                .collect(),
            connections: self.connections().count(),
            lookups: count(|entry| matches!(entry.kind, Kind::Lookup(_))),
            failed: count(|entry| !failures(entry).is_empty()),
            packets: self.packets,
            wire_bytes: self.wire_bytes,
            first: self.first,
            last: self.last,
            entries: self.entries.iter().map(|(position, _)| *position).collect(),
        }
    }
}

/// Finds the connection that a lookup belongs to.
#[derive(Default)]
struct Homes<'a> {
    /// Connections of a client to a service, by its name.
    named: HashMap<(IpAddr, &'a str), &'a Connection>,
    /// Connections to an address that DNS gave the client for a name, by that
    /// name and in the order of the file.
    possible: HashMap<(IpAddr, &'a str), Vec<(usize, &'a Connection)>>,
}

impl<'a> Homes<'a> {
    fn new(entries: &'a [Entry]) -> Self {
        let mut homes = Self::default();
        for entry in entries {
            let Kind::Connection(connection) = &entry.kind else {
                continue;
            };
            let client = connection.roles().0.ip();
            if let Some((name, _)) = connection.title() {
                homes.named.entry((client, name)).or_insert(connection);
            }
            for name in connection.candidates() {
                homes
                    .possible
                    .entry((client, name))
                    .or_default()
                    .push((entry.first_index, connection));
            }
        }
        homes
    }

    /// Prefer a service with the name that the lookup asked for. It also gets
    /// lookups whose addresses the client did not use, such as those for IPv6.
    /// Otherwise take the next connection to one of the addresses.
    fn find(&self, lookup: &'a Lookup, entry: &Entry) -> Option<&'a Connection> {
        let key = (lookup.client.ip(), lookup.name.as_deref()?);
        self.named.get(&key).copied().or_else(|| {
            let connections = self.possible.get(&key)?;
            let next = connections.partition_point(|(first, _)| *first < entry.first_index);
            connections.get(next).map(|(_, connection)| *connection)
        })
    }
}

pub(super) fn failures(entry: &Entry) -> Vec<Failure> {
    let mut failures = Vec::new();
    let mut add = |kind, detail| failures.push(Failure { kind, detail });
    match &entry.kind {
        Kind::Connection(c) => {
            if c.refused {
                add(FailureKind::Refused, None);
            }
            if c.no_reply() {
                add(FailureKind::NoReply, None);
            }
            if c.unreachable() {
                add(FailureKind::Unreachable, None);
            }
            let codes: BTreeSet<u16> = c
                .requests
                .iter()
                .filter_map(|r| r.status)
                .filter(|status| (400..600).contains(status))
                .collect();
            if !codes.is_empty() {
                let codes: Vec<_> = codes.iter().map(u16::to_string).collect();
                add(FailureKind::HttpError, Some(codes.join(", ")));
            }
        }
        Kind::Lookup(l) => {
            if l.no_reply() {
                add(FailureKind::NoReply, None);
            }
            if l.unreachable {
                add(FailureKind::Unreachable, None);
            }
            if let Some(code @ 1..) = l.rcode {
                let name = match dns_rcode_name(code) {
                    "Unknown" => format!("Error {code}"),
                    name => name.into(),
                };
                add(FailureKind::DnsError, Some(name));
            }
        }
        Kind::Other(_) => {}
    }
    failures
}

fn view(position: usize, entry: &Entry) -> ServiceEntry {
    let mut view = ServiceEntry {
        position,
        first: entry.first,
        last: entry.last,
        kind: EntryKind::Other,
        protocol: String::new(),
        client: None,
        server: None,
        stream_id: None,
        name: None,
        name_source: None,
        app: entry.app.as_ref().map(|app| app.name.clone()),
        packets: entry.packets,
        wire_bytes: entry.wire_bytes,
        first_frame: entry.first_frame,
        first_packet_index: entry.first_index,
        first_seen: entry.first.map(format_utc),
        last_seen: entry.last.map(format_utc),
        duration_ms: elapsed_ms(entry.first, entry.last),
        lookup: None,
        requests: Vec::new(),
        total_requests: 0,
        failures: failures(entry),
        reset: false,
    };
    match &entry.kind {
        Kind::Connection(c) => {
            let (client, server) = c.roles();
            view.kind = EntryKind::Connection;
            view.protocol = c.label().into();
            view.client = Some(client.to_string());
            view.server = Some(server.to_string());
            view.stream_id = Some(c.stream);
            if let Some((name, source)) = c.title() {
                view.name = Some(name.into());
                view.name_source = Some(source);
            }
            view.requests = c.requests.iter().take(MAX_REQUESTS).cloned().collect();
            view.total_requests = c.requests.len();
            view.reset = c.reset && !c.no_reply();
        }
        Kind::Lookup(l) => {
            view.kind = EntryKind::Lookup;
            view.protocol = "DNS".into();
            view.client = Some(l.client.to_string());
            view.server = Some(l.server.to_string());
            view.name = l.name.clone();
            view.lookup = Some(LookupResult {
                record_type: l.record_type.map(|number| match dns_qtype_name(number) {
                    "Unknown" => format!("TYPE{number}"),
                    name => name.into(),
                }),
                answers: l.answers.clone(),
                response_ms: elapsed_ms(l.asked_at, l.answered_at),
            });
        }
        Kind::Other(protocol) => view.protocol = (*protocol).into(),
    }
    view
}

pub(super) fn elapsed_ms(from: Option<Duration>, to: Option<Duration>) -> Option<f64> {
    Some(milliseconds(to?.checked_sub(from?)?))
}

/// Rounded to microseconds.
fn milliseconds(duration: Duration) -> f64 {
    (duration.as_nanos() + 500).div_euclid(1_000) as f64 / 1_000.0
}
