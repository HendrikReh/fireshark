//! What each app does differently in the second of two recordings.
//!
//! Fixed rules find four kinds of change: a new server, a server that worked and
//! now fails, much more data sent, and a first unencrypted web request. The same
//! two files always give the same answer.

mod app;
mod recording;
mod rules;
mod search;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use fireshark_core::format_utc;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::entry::{Entry, Kind};
use super::list::{Failure, ServiceEntry, elapsed_ms};
use app::AppId;
pub use recording::Recording;
pub use search::{ChangePage, ChangeSearch};

const DEFAULT_CHANGES: usize = 100;
const MAX_CHANGES: usize = 1_000;
/// Recordings shorter than this are not enough to compare how much an app sends.
const MIN_DURATION: Duration = Duration::from_secs(60);
/// How much longer the second recording can be before the result says so.
const LONGER: f64 = 2.0;

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ChangesQuery {
    /// Keep only the changes of this app, ignoring case.
    pub app: Option<String>,
    /// Apps whose new servers are not changes, ignoring case. Browsers always
    /// belong to them.
    pub ignore_new_servers: Option<Vec<String>>,
    /// Every whitespace-separated word must occur in the change, ignoring case.
    pub text: Option<String>,
    /// Changes to skip.
    pub offset: Option<usize>,
    /// Maximum changes, default 100 and maximum 1000.
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ChangeList {
    pub before: RecordingFacts,
    pub after: RecordingFacts,
    /// Both recordings name processes. Otherwise all traffic is compared
    /// together.
    pub by_app: bool,
    /// What makes the result less certain.
    pub limits: Vec<String>,
    /// Apps with a different build in the second recording.
    pub updated_apps: Vec<String>,
    /// Apps that have traffic in only one of the recordings, so that there is
    /// nothing to compare. Servers that fail now are still listed as changes.
    pub apps_only_before: Vec<AppFacts>,
    pub apps_only_after: Vec<AppFacts>,
    /// Matching changes on all pages, before offset and limit.
    pub total_changes: usize,
    pub changes: Vec<Change>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct RecordingFacts {
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub duration_ms: Option<f64>,
    pub packets: usize,
    /// Frames that could not be decoded.
    pub skipped_frames: usize,
    /// Packets that were recorded only in part.
    pub cut_packets: usize,
    /// Packets that the recorder lost, at least. Missing if the file does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost_packets: Option<u64>,
    /// The recording names processes.
    pub has_apps: bool,
    pub connections: usize,
    /// Connections to a server whose name is unknown.
    pub unnamed_connections: usize,
    /// Connections inside this Mac, which are not compared.
    pub local_connections: usize,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct AppFacts {
    pub app: String,
    pub connections: usize,
    pub uploaded_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// The app contacts a server whose main domain is new for it.
    NewServer,
    /// A previously successful server has failures and no observed success.
    /// Some attempts may still be unresolved.
    ServerFails,
    /// The app sends at least 3 times as much per hour and at least 5 MB.
    SendsMore,
    /// The app sends web requests that everyone on the way can read, and did not
    /// before.
    Unencrypted,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Change {
    pub kind: ChangeKind,
    /// Missing if the recordings do not both name processes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    /// The processes behind it, such as the services of macOS.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<String>,
    /// The app has a different build in the second recording.
    pub app_updated: bool,
    /// One plain sentence.
    pub summary: String,
    /// For a new server its main domain, for a failing one its exact name. An
    /// address if the name is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Exact names, at most 20.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// The names rest only on DNS answers.
    pub inferred: bool,
    pub before: ChangeSide,
    pub after: ChangeSide,
}

/// The connections and DNS lookups in one of the recordings that a change is
/// about.
#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
pub struct ChangeSide {
    pub connections: usize,
    pub lookups: usize,
    pub failed: usize,
    /// Attempts without enough evidence to classify as successful or failed.
    pub unresolved: usize,
    /// Payload that this Mac sent in the connections.
    pub uploaded_bytes: u64,
    /// For [`ChangeKind::SendsMore`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uploaded_bytes_per_hour: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<Failure>,
    /// At most 3 entries that show it, with their packets in that recording.
    pub evidence: Vec<ServiceEntry>,
}

/// The traffic of one app in one recording.
#[derive(Default)]
struct Traffic<'a> {
    name: String,
    /// By the position in [`super::Services`].
    entries: Vec<(usize, &'a Entry)>,
}

type Apps<'a> = BTreeMap<AppId, Traffic<'a>>;

impl Traffic<'_> {
    fn uploaded(&self) -> u64 {
        self.entries.iter().map(|(_, entry)| uploaded(entry)).sum()
    }

    fn facts(&self) -> AppFacts {
        let connection = |(_, entry): &&(usize, &Entry)| matches!(entry.kind, Kind::Connection(_));
        AppFacts {
            app: self.name.clone(),
            connections: self.entries.iter().filter(connection).count(),
            uploaded_bytes: self.uploaded(),
        }
    }

    /// The identity that the compiler gave each program.
    fn builds(&self) -> BTreeMap<&str, BTreeSet<[u8; 16]>> {
        let mut builds: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        for app in self
            .entries
            .iter()
            .filter_map(|(_, entry)| entry.app.as_ref())
        {
            if let (Some(name), Some(uuid)) = (&app.process.name, app.process.uuid) {
                builds.entry(name.as_str()).or_default().insert(uuid);
            }
        }
        builds
    }

    fn updated(&self, after: &Traffic) -> bool {
        let new = after.builds();
        self.builds()
            .iter()
            .any(|(name, old)| new.get(name).is_some_and(|new| new.is_disjoint(old)))
    }
}

fn uploaded(entry: &Entry) -> u64 {
    match &entry.kind {
        Kind::Connection(connection) if !connection.stays_here() => connection.uploaded(),
        _ => 0,
    }
}

fn apps(recording: &Recording, by_app: bool) -> Apps<'_> {
    let mut apps = Apps::new();
    for (position, entry) in recording.entries() {
        let (id, name) = match by_app {
            true => AppId::new(entry.app.as_ref()),
            false => (AppId::Everything, String::new()),
        };
        let traffic = apps.entry(id).or_insert_with(|| Traffic {
            name,
            ..Traffic::default()
        });
        traffic.entries.push((position, entry));
    }
    apps
}

/// Compare two recordings.
pub fn changes(before: &Recording, after: &Recording, query: &ChangesQuery) -> ChangeList {
    let mut list = compare(before, after, query);
    let words = search::words(query.text.as_deref().unwrap_or_default());
    if !words.is_empty() {
        list.changes.retain(|change| change.matches(&words));
        list.total_changes = list.changes.len();
    }
    let offset = query.offset.unwrap_or_default();
    let limit = query.limit.unwrap_or(DEFAULT_CHANGES).clamp(1, MAX_CHANGES);
    list.changes = list.changes.into_iter().skip(offset).take(limit).collect();
    list
}

fn compare(before: &Recording, after: &Recording, query: &ChangesQuery) -> ChangeList {
    let by_app = before.services.has_apps() && after.services.has_apps();
    let [old, new] = [before, after].map(|recording| apps(recording, by_app));
    let only = |these: &Apps, others: &Apps| {
        let named = these.iter().filter(|(id, _)| **id != AppId::Unknown);
        named
            .filter(|(id, _)| !others.contains_key(id))
            .map(|(_, traffic)| traffic.facts())
            .collect()
    };
    let updated: BTreeSet<&AppId> = old
        .iter()
        .filter(|(id, traffic)| new.get(id).is_some_and(|new| traffic.updated(new)))
        .map(|(id, _)| id)
        .collect();
    let rules = rules::Rules::new(before, after, &old, &new, &updated, query);
    let mut limits = limits(before, after, by_app);
    limits.extend(rules.limit());
    let mut changes = rules.changes();
    if let Some(name) = &query.app {
        // Without this, "no changes" would look like an answer about the app.
        let is_it = |app: &Traffic| app.name.eq_ignore_ascii_case(name);
        if !by_app {
            limits.push("Without app names, there are no changes of a single app.".into());
        } else if !old.values().chain(new.values()).any(is_it) {
            limits.push(format!("Neither recording has an app named {name}."));
        }
        changes.retain(|change| {
            let app = change.app.as_deref();
            app.is_some_and(|app| app.eq_ignore_ascii_case(name))
        });
    }
    ChangeList {
        before: facts(before),
        after: facts(after),
        by_app,
        limits,
        updated_apps: updated.iter().map(|id| new[id].name.clone()).collect(),
        apps_only_before: only(&old, &new),
        apps_only_after: only(&new, &old),
        total_changes: changes.len(),
        changes,
    }
}

fn facts(recording: &Recording) -> RecordingFacts {
    let count = |test: fn(&super::entry::Connection) -> bool| {
        recording.connections().filter(|c| test(c)).count()
    };
    RecordingFacts {
        first_seen: recording.first.map(format_utc),
        last_seen: recording.last.map(format_utc),
        duration_ms: elapsed_ms(recording.first, recording.last),
        packets: recording.services.packets,
        skipped_frames: recording.services.skipped_frames,
        cut_packets: recording.cut_packets,
        lost_packets: recording.lost_packets,
        has_apps: recording.services.has_apps(),
        connections: count(|_| true),
        unnamed_connections: count(|c| c.title().is_none() && c.to_server()),
        local_connections: count(|c| c.stays_here()),
    }
}

/// What a reader must know before trusting the changes, in full sentences.
fn limits(before: &Recording, after: &Recording, by_app: bool) -> Vec<String> {
    let mut limits = Vec::new();
    let mut add = |text: String| limits.push(text);
    if !by_app {
        let which = match (before.services.has_apps(), after.services.has_apps()) {
            (false, false) => "The recordings do not name apps",
            (true, false) => "The second recording does not name apps",
            _ => "The first recording does not name apps",
        };
        add(format!(
            "{which}, so all traffic is compared together, including visited websites."
        ));
    }
    if let (Some(old), Some(new)) = (before.duration(), after.duration()) {
        if old.min(new) < MIN_DURATION {
            add("A recording is shorter than a minute, so uploads are not compared.".into());
        }
        let ratio = new.as_secs_f64() / old.as_secs_f64();
        if ratio.is_finite() && ratio >= LONGER {
            add(format!(
                "The second recording is {ratio:.0} times as long, so it had more time to show new servers."
            ));
        }
    }
    if before
        .first
        .zip(after.first)
        .is_some_and(|(old, new)| new < old)
    {
        add("The second recording starts before the first. Check the order of the files.".into());
    }
    for (recording, which) in [(before, "first"), (after, "second")] {
        let facts = facts(recording);
        if let Some(lost @ 1..) = facts.lost_packets {
            let packets = counted(lost, "packet");
            add(format!("The {which} recording lost at least {packets}."));
        }
        if facts.skipped_frames > 0 {
            let frames = counted(facts.skipped_frames as u64, "frame");
            add(format!(
                "Fireshark could not decode {frames} of the {which} recording."
            ));
        }
        if facts.cut_packets > 0 {
            let packets = counted(facts.cut_packets as u64, "packet");
            add(format!(
                "The {which} recording has only a part of {packets}, so server names can be missing."
            ));
        }
    }
    let unnamed = facts(before).unnamed_connections as u64;
    if unnamed > 0 {
        let connections = counted(unnamed, "connection");
        add(format!(
            "The first recording has {connections} without a server name. A server that is reported as new can be one of them."
        ));
    }
    let local = facts(before).local_connections + facts(after).local_connections;
    if local > 0 {
        let connections = counted(local as u64, "connection");
        add(format!("Not compared: {connections} inside this Mac."));
    }
    limits
}

fn counted(count: u64, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}
