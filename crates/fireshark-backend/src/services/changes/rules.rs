//! The four rules.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use super::super::entry::{Connection, Entry, Kind};
use super::super::list::{Failure, NameSource, failures};
use super::app::AppId;
use super::{Apps, Change, ChangeKind, ChangeSide, ChangesQuery, MIN_DURATION, Recording, Traffic};

/// An app sends much more from this factor on.
const MORE: f64 = 3.0;
/// Less than this is not worth a report.
const MIN_UPLOAD: u64 = 5_000_000;
/// An attempt this close to the end of a recording can still get its reply.
const REPLY_TIME: Duration = Duration::from_secs(5);
const MAX_EVIDENCE: usize = 3;
const MAX_NAMES: usize = 20;

type Entries<'a> = Vec<(usize, &'a Entry)>;
type Lookups<'a> = BTreeMap<&'a str, Entries<'a>>;

#[derive(Clone, Copy, PartialEq)]
enum Outcome {
    Worked,
    Failed,
    Unknown,
}

pub(super) struct Rules<'a> {
    before: &'a Recording,
    after: &'a Recording,
    old: &'a Apps<'a>,
    new: &'a Apps<'a>,
    updated: &'a BTreeSet<&'a AppId>,
    query: &'a ChangesQuery,
    /// Nothing in the second recording gets a reply, so a failure says nothing
    /// about the server.
    offline: bool,
    /// Names that a connection of any app had in the first recording, and names
    /// that a connection of any app reached in the second.
    contacted: HashSet<&'a str>,
    reached: HashSet<&'a str>,
    /// The DNS lookups of each app in the second recording.
    asked: BTreeMap<&'a AppId, Lookups<'a>>,
}

/// How a new server is told from a known one.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Server {
    Domain(String),
    /// The name is unknown.
    Address(IpAddr),
}

impl Server {
    fn new(connection: &Connection) -> Self {
        if let Some((name, _)) = connection.title() {
            return Self::Domain(main_domain(name).into());
        }
        // Several names are possible, but often they share their main domain.
        let mut domains = connection.candidates().iter().map(|name| main_domain(name));
        match domains.next() {
            Some(first) if domains.all(|domain| domain == first) => Self::Domain(first.into()),
            _ => Self::Address(connection.roles().1.ip()),
        }
    }
}

/// The part of a name that its owner registered, such as example.co.uk. Names
/// without such a part, such as those of local devices, stay as they are.
fn main_domain(name: &str) -> &str {
    psl::domain_str(name).unwrap_or(name)
}

/// The servers that an app contacted.
#[derive(Default)]
struct Known<'a> {
    domains: HashSet<&'a str>,
    addresses: HashSet<IpAddr>,
    /// Addresses of connections without a name.
    unnamed: HashSet<IpAddr>,
}

impl<'a> Known<'a> {
    fn add(&mut self, connection: &'a Connection) {
        let address = connection.roles().1.ip();
        self.addresses.insert(address);
        match connection.title() {
            Some((name, _)) => drop(self.domains.insert(main_domain(name))),
            None => {
                self.unnamed.insert(address);
                let candidates = connection.candidates().iter();
                self.domains
                    .extend(candidates.map(|name| main_domain(name)));
            }
        }
    }

    fn contains(&self, connection: &Connection) -> bool {
        let address = connection.roles().1.ip();
        match connection.title() {
            // An address can serve many names, so it only counts if its name was
            // unknown.
            Some((name, _)) => {
                self.domains.contains(main_domain(name)) || self.unnamed.contains(&address)
            }
            None => {
                let mut candidates = connection.candidates().iter();
                self.addresses.contains(&address)
                    || candidates.any(|name| self.domains.contains(main_domain(name)))
            }
        }
    }
}

fn contacts<'a>(entries: &[(usize, &'a Entry)]) -> Vec<(usize, &'a Entry, &'a Connection)> {
    let contact = |&(position, entry): &(usize, &'a Entry)| match &entry.kind {
        Kind::Connection(c) if c.to_server() => Some((position, entry, c.as_ref())),
        _ => None,
    };
    entries.iter().filter_map(contact).collect()
}

fn outcome(entry: &Entry, end: Option<Duration>) -> Outcome {
    let waited = entry
        .first
        .zip(end)
        .is_none_or(|(first, end)| end.saturating_sub(first) >= REPLY_TIME);
    let (worked, failed) = match &entry.kind {
        Kind::Connection(c) => {
            let mut statuses = c.requests.iter().filter_map(|request| request.status);
            match statuses.next() {
                Some(first) => {
                    let error = |status| (400..600).contains(&status);
                    let failed = error(first) && statuses.all(error);
                    (!failed, failed)
                }
                None => (
                    c.answered(),
                    c.refused || c.unreachable() || (c.no_reply() && waited),
                ),
            }
        }
        Kind::Lookup(l) => (
            l.rcode == Some(0),
            l.answered() || l.unreachable || (l.no_reply() && waited),
        ),
        Kind::Other(_) => (false, false),
    };
    match (worked, failed) {
        (true, _) => Outcome::Worked,
        (_, true) => Outcome::Failed,
        _ => Outcome::Unknown,
    }
}

/// Something came back, even if it was an error.
fn replied(entry: &Entry) -> bool {
    match &entry.kind {
        Kind::Connection(connection) => connection.answered() || connection.refused,
        Kind::Lookup(lookup) => lookup.answered(),
        Kind::Other(_) => false,
    }
}

impl<'a> Rules<'a> {
    pub fn new(
        before: &'a Recording,
        after: &'a Recording,
        old: &'a Apps<'a>,
        new: &'a Apps<'a>,
        updated: &'a BTreeSet<&'a AppId>,
        query: &'a ChangesQuery,
    ) -> Self {
        let [first, second]: [Entries; 2] = [before, after].map(|r| r.entries().collect());
        let [contacted, tried] = [&first, &second].map(|entries| contacts(entries));
        let name = |connection: &'a Connection| connection.title().map(|(name, _)| name);
        let works = |entry| outcome(entry, after.last) == Outcome::Worked;
        let worked = tried.iter().filter(|(_, entry, _)| works(entry));
        let is_lookup = |(_, entry): &&(usize, &Entry)| matches!(entry.kind, Kind::Lookup(_));
        let mut attempts: Entries = second.iter().filter(is_lookup).copied().collect();
        attempts.extend(tried.iter().map(|(position, entry, _)| (*position, *entry)));
        let failed = |entry| outcome(entry, after.last) == Outcome::Failed;
        Self {
            before,
            after,
            old,
            new,
            updated,
            query,
            offline: attempts.iter().any(|(_, entry)| failed(entry))
                && !attempts.iter().any(|(_, entry)| replied(entry)),
            contacted: contacted.iter().filter_map(|(_, _, c)| name(c)).collect(),
            reached: worked.filter_map(|(_, _, c)| name(c)).collect(),
            asked: new
                .iter()
                .map(|(id, traffic)| (id, lookups(&traffic.entries)))
                .collect(),
        }
    }

    pub fn limit(&self) -> Option<String> {
        self.offline.then(|| {
            "Nothing gets a reply in the second recording, so failing servers are not listed. The Mac was probably offline.".into()
        })
    }

    /// By app, and then by kind.
    pub fn changes(&self) -> Vec<Change> {
        let mut changes = Vec::new();
        let ids: BTreeSet<&AppId> = self.old.keys().chain(self.new.keys()).collect();
        for id in ids {
            let (old, new) = (self.old.get(id), self.new.get(id));
            if let Some(new) = new {
                self.new_servers(id, new, &mut changes);
            }
            if let Some(old) = old.filter(|_| !self.offline) {
                self.failing_servers(id, old, new, &mut changes);
            }
            if let (Some(old), Some(new)) = (old, new) {
                changes.extend(self.sends_more(id, old, new));
            }
            if let Some(new) = new {
                changes.extend(self.unencrypted(id, new));
            }
        }
        changes
    }

    /// The first recording's traffic that an app is compared with. Traffic
    /// without a process can belong to any app. `None` if there is none.
    fn baseline(&self, id: &AppId) -> Option<Entries<'a>> {
        if *id == AppId::Unknown {
            return Some(self.before.entries().collect());
        }
        let mut entries = self.old.get(id)?.entries.clone();
        if let Some(unknown) = self.old.get(&AppId::Unknown) {
            entries.extend(&unknown.entries);
        }
        Some(entries)
    }

    fn new_servers(&self, id: &AppId, new: &Traffic<'a>, changes: &mut Vec<Change>) {
        let ignored = self.query.ignore_new_servers.as_deref().unwrap_or_default();
        if id.is_browser() || ignored.iter().any(|name| same(&new.name, name)) {
            return;
        }
        let Some(baseline) = self.baseline(id) else {
            return;
        };
        let mut known = Known::default();
        for (_, _, connection) in contacts(&baseline) {
            known.add(connection);
        }
        let mut found: BTreeMap<Server, Entries> = BTreeMap::new();
        for (position, entry, connection) in contacts(&new.entries) {
            if !known.contains(connection) {
                let server = Server::new(connection);
                found.entry(server).or_default().push((position, entry));
            }
        }
        for (server, entries) in found {
            let (server, what) = match server {
                Server::Domain(domain) => (domain, "a new server"),
                Server::Address(ip) => (ip.to_string(), "a new server without a known name"),
            };
            let summary = match subject(id, new) {
                Some(app) => format!("{app} contacts {what}: {server}"),
                None => format!("There is {what}: {server}"),
            };
            let after = side(self.after, &entries, &entries);
            changes.push(Change {
                server: Some(server),
                after,
                ..self.change(ChangeKind::NewServer, id, new, &entries, summary)
            });
        }
    }

    fn failing_servers(
        &self,
        id: &AppId,
        old: &Traffic<'a>,
        new: Option<&Traffic<'a>>,
        changes: &mut Vec<Change>,
    ) {
        // A refused connection sends no name, so use the one that the address had
        // before.
        let old_contacts = contacts(&old.entries);
        let mut names_at: HashMap<SocketAddr, BTreeSet<&str>> = HashMap::new();
        for (_, _, connection) in &old_contacts {
            let names = names_at.entry(connection.roles().1).or_default();
            names.extend(connection.title().map(|(name, _)| name));
        }
        let key = |connection: &Connection| {
            let (_, server) = connection.roles();
            let earlier = names_at.get(&server).filter(|names| names.len() == 1);
            let name = match connection.title() {
                Some((name, _)) => Some(name),
                None => earlier.and_then(|names| names.first().copied()),
            };
            let name = name.map_or_else(|| server.ip().to_string(), str::to_owned);
            (name, server.port())
        };

        let mut worked: BTreeMap<(String, u16), Entries> = BTreeMap::new();
        for (position, entry, connection) in old_contacts {
            if outcome(entry, self.before.last) != Outcome::Worked {
                continue;
            }
            let (_, server) = connection.roles();
            let mut keys = BTreeSet::from([key(connection)]);
            // Nothing tells which of several names a refused connection is for.
            if names_at.get(&server).is_some_and(|names| names.len() > 1) {
                keys.insert((server.ip().to_string(), server.port()));
            }
            for key in keys {
                worked.entry(key).or_default().push((position, entry));
            }
        }
        let mut tried: BTreeMap<(String, u16), Entries> = BTreeMap::new();
        let entries = new.map(|new| new.entries.as_slice()).unwrap_or_default();
        for (position, entry, connection) in contacts(entries) {
            let attempts = tried.entry(key(connection)).or_default();
            attempts.push((position, entry));
        }

        let tried_names: HashSet<&str> = tried.keys().map(|(name, _)| name.as_str()).collect();
        let mut not_found = BTreeSet::new();
        for ((name, port), old_entries) in &worked {
            if let Some(attempts) = tried.get(&(name.clone(), *port)) {
                let failing = (name.as_str(), Some(*port));
                changes.extend(self.failing(id, old, failing, old_entries, attempts));
            } else if !tried_names.contains(name.as_str()) && not_found.insert(name) {
                // Without an address there is no connection. macOS looks names up
                // for the apps.
                let attempts: Entries = [id, &AppId::MacOs, &AppId::Unknown]
                    .into_iter()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .filter_map(|id| self.asked.get(id)?.get(name.as_str()))
                    .flatten()
                    .copied()
                    .collect();
                changes.extend(self.failing(id, old, (name, None), old_entries, &attempts));
            }
        }

        // Names that were looked up, but that no connection used.
        for (name, mut before) in lookups(&old.entries) {
            if self.contacted.contains(name) || name.ends_with(".arpa") {
                continue;
            }
            before.retain(|(_, entry)| outcome(entry, self.before.last) == Outcome::Worked);
            let attempts = self.asked.get(id).and_then(|asked| asked.get(name));
            if let Some(attempts) = attempts.filter(|_| !before.is_empty()) {
                changes.extend(self.failing(id, old, (name, None), &before, attempts));
            }
        }
    }

    /// Report failures only when no attempt succeeded. A late reply may be
    /// outside the capture, so distinguish unresolved attempts in the summary.
    fn failing(
        &self,
        id: &AppId,
        old: &Traffic<'a>,
        (name, port): (&str, Option<u16>),
        worked: &Entries<'a>,
        attempts: &Entries<'a>,
    ) -> Option<Change> {
        // Another app that reaches the server shows that its name is still there.
        if port.is_none() && self.reached.contains(name) {
            return None;
        }
        // Keep only enough examples to fill the display, in order within each
        // outcome. A success anywhere, even after the sample, rules this out.
        let mut examples = Vec::new();
        let mut pending = Vec::new();
        for &attempt in attempts {
            match outcome(attempt.1, self.after.last) {
                Outcome::Worked => return None,
                Outcome::Failed if examples.len() < MAX_EVIDENCE => examples.push(attempt),
                Outcome::Unknown if pending.len() < MAX_EVIDENCE => pending.push(attempt),
                _ => {}
            }
        }
        if examples.is_empty() {
            return None;
        }
        examples.extend(pending.into_iter().take(MAX_EVIDENCE - examples.len()));
        let after = side(self.after, attempts, &examples);
        let server = match (port, name.parse()) {
            (None | Some(80 | 443), _) => name.to_owned(),
            (Some(port), Ok(ip)) => SocketAddr::new(ip, port).to_string(),
            (Some(port), Err(_)) => format!("{name}:{port}"),
        };
        let reasons: Vec<_> = after.failures.iter().map(Failure::to_string).collect();
        let reasons = reasons.join(", ");
        let summary = match (after.unresolved, subject(id, old)) {
            (0, Some(app)) => format!("{server} no longer works for {app}: {reasons}"),
            (0, None) => format!("{server} no longer works: {reasons}"),
            (unresolved, app) => {
                let by = app.map(|name| format!(" by {name}")).unwrap_or_default();
                let what = if port.is_some() {
                    format!("attempts{by} to reach")
                } else {
                    format!("DNS lookups{by} for")
                };
                let verb = if unresolved == 1 { "remains" } else { "remain" };
                format!(
                    "Of {} {what} {server}, {} failed ({reasons}) and {unresolved} {verb} unresolved",
                    attempts.len(),
                    after.failed
                )
            }
        };
        let latest = &worked[worked.len().saturating_sub(MAX_EVIDENCE)..];
        Some(Change {
            server: Some(name.to_owned()),
            port,
            before: side(self.before, worked, latest),
            after,
            ..self.change(ChangeKind::ServerFails, id, old, worked, summary)
        })
    }

    fn sends_more(&self, id: &AppId, old: &Traffic<'a>, new: &Traffic<'a>) -> Option<Change> {
        // How many packets have no process can differ for many reasons.
        if *id == AppId::Unknown {
            return None;
        }
        let per_hour = |recording: &Recording, traffic: &Traffic| {
            let duration = recording.duration().filter(|d| *d >= MIN_DURATION)?;
            Some(traffic.uploaded() as f64 * 3_600.0 / duration.as_secs_f64())
        };
        let before = per_hour(self.before, old)?;
        let after = per_hour(self.after, new)?;
        if new.uploaded() < MIN_UPLOAD || after < before * MORE {
            return None;
        }
        let [was, is] = [before, after].map(size);
        let amount = match before {
            1.0.. => format!(
                "{:.0} times as much per hour: {is}, before {was}",
                after / before
            ),
            _ => format!("{is} per hour, before nothing"),
        };
        let summary = match subject(id, new) {
            Some(app) => format!("{app} sends {amount}"),
            None => format!("This Mac sends {amount}"),
        };
        let largest = |traffic: &Traffic<'a>| {
            let mut entries = traffic.entries.clone();
            entries.retain(|(_, entry)| super::uploaded(entry) > 0);
            entries.sort_by_key(|(_, entry)| Reverse(super::uploaded(entry)));
            entries
        };
        let (old, new_entries) = (largest(old), largest(new));
        let sent = new.uploaded();
        let cause = |(_, entry): &&(usize, &Entry)| super::uploaded(entry) >= sent / 10;
        let main = new_entries.iter().take(MAX_EVIDENCE).filter(cause);
        let main = main.copied().collect();
        Some(Change {
            before: ChangeSide {
                uploaded_bytes_per_hour: Some(before as u64),
                ..side(self.before, &old, &old)
            },
            after: ChangeSide {
                uploaded_bytes_per_hour: Some(after as u64),
                ..side(self.after, &new_entries, &new_entries)
            },
            ..self.change(ChangeKind::SendsMore, id, new, &main, summary)
        })
    }

    fn unencrypted(&self, id: &AppId, new: &Traffic<'a>) -> Option<Change> {
        let requests = |entries: &Entries<'a>| -> Entries<'a> {
            let sends = |c: &Connection| c.requests.iter().any(|r| r.method.is_some());
            let contacts = contacts(entries).into_iter();
            contacts
                .filter(|(_, _, connection)| sends(connection))
                .map(|(position, entry, _)| (position, entry))
                .collect()
        };
        let found = requests(&new.entries);
        if found.is_empty() || !requests(&self.baseline(id)?).is_empty() {
            return None;
        }
        let servers: BTreeSet<String> = contacts(&found)
            .iter()
            .map(|(_, _, c)| match c.title() {
                Some((name, _)) => name.to_owned(),
                None => c.roles().1.ip().to_string(),
            })
            .collect();
        let first = servers.first()?.clone();
        let more = match servers.len() - 1 {
            0 => String::new(),
            1 => " and 1 more server".into(),
            more => format!(" and {more} more servers"),
        };
        let summary = match subject(id, new) {
            Some(app) => format!("{app} now sends unencrypted web requests to {first}{more}"),
            None => format!("There are unencrypted web requests to {first}{more}"),
        };
        Some(Change {
            server: (servers.len() == 1).then_some(first),
            after: side(self.after, &found, &found),
            ..self.change(ChangeKind::Unencrypted, id, new, &found, summary)
        })
    }

    /// The parts that all kinds share. `entries` give the names and processes.
    fn change(
        &self,
        kind: ChangeKind,
        id: &AppId,
        app: &Traffic<'a>,
        entries: &Entries<'a>,
        summary: String,
    ) -> Change {
        let mut names = BTreeSet::new();
        let mut read = false;
        for (_, entry) in entries {
            match &entry.kind {
                Kind::Connection(connection) => {
                    if let Some((name, source)) = connection.title() {
                        names.insert(name);
                        read |= source != NameSource::Dns;
                    }
                }
                Kind::Lookup(lookup) => {
                    names.extend(lookup.name.as_deref());
                    read = true;
                }
                Kind::Other(_) => {}
            }
        }
        let processes: BTreeSet<&str> = entries
            .iter()
            .filter_map(|(_, entry)| entry.app.as_ref()?.process.name.as_deref())
            .filter(|name| subject(id, app).is_some_and(|app| app != *name))
            .collect();
        Change {
            kind,
            app: subject(id, app).map(str::to_owned),
            processes: processes.into_iter().map(str::to_owned).collect(),
            app_updated: self.updated.contains(id),
            summary,
            server: None,
            port: None,
            inferred: !names.is_empty() && !read,
            names: names
                .into_iter()
                .take(MAX_NAMES)
                .map(str::to_owned)
                .collect(),
            before: ChangeSide::default(),
            after: ChangeSide::default(),
        }
    }
}

fn same(name: &str, other: &str) -> bool {
    name.eq_ignore_ascii_case(other)
}

fn subject<'t>(id: &AppId, app: &'t Traffic) -> Option<&'t str> {
    (*id != AppId::Everything).then_some(app.name.as_str())
}

/// DNS lookups by name.
fn lookups<'a>(entries: &[(usize, &'a Entry)]) -> Lookups<'a> {
    let mut lookups = Lookups::new();
    for &(position, entry) in entries {
        if let Kind::Lookup(lookup) = &entry.kind
            && let Some(name) = lookup.name.as_deref()
        {
            lookups.entry(name).or_default().push((position, entry));
        }
    }
    lookups
}

/// Sums of all entries, and descriptions of the first ones in `evidence`.
fn side(from: &Recording, entries: &Entries, evidence: &[(usize, &Entry)]) -> ChangeSide {
    let mut failed = 0;
    let mut unresolved = 0;
    let mut reasons = BTreeSet::new();
    for (_, entry) in entries {
        match outcome(entry, from.last) {
            Outcome::Failed => {
                failed += 1;
                reasons.extend(failures(entry));
            }
            Outcome::Unknown => unresolved += 1,
            Outcome::Worked => {}
        }
    }
    let count = |test: fn(&Kind) -> bool| entries.iter().filter(|(_, e)| test(&e.kind)).count();
    ChangeSide {
        connections: count(|kind| matches!(kind, Kind::Connection(_))),
        lookups: count(|kind| matches!(kind, Kind::Lookup(_))),
        failed,
        unresolved,
        uploaded_bytes: entries.iter().map(|(_, e)| super::uploaded(e)).sum(),
        uploaded_bytes_per_hour: None,
        failures: reasons.into_iter().collect(),
        evidence: evidence
            .iter()
            .take(MAX_EVIDENCE)
            .filter_map(|(position, _)| from.services.describe(*position))
            .collect(),
    }
}

/// With two digits, such as 4.2 MB and 120 kB.
fn size(bytes: f64) -> String {
    let (mut value, mut unit) = (bytes, "bytes");
    for next in ["kB", "MB", "GB", "TB"] {
        if value < 999.5 {
            break;
        }
        (value, unit) = (value / 1_000.0, next);
    }
    let digits = usize::from(value < 9.95 && unit != "bytes");
    format!("{value:.digits$} {unit}")
}
