//! The services behind the packets of the current list.
//!
//! Groups and their entries are read in pages, because a capture can have a
//! million connections.

use std::collections::HashMap;
use std::time::Duration;

use fireshark_core::format_utc;
use serde::{Deserialize, Serialize};

use super::Browser;
use crate::services::{ArrangedGroup, GroupBy, GroupKind, ServiceEntry, ServiceQuery, SortBy};

/// Bars closer than this part of the whole time are joined. That is below a
/// pixel or two in a wide column.
const TIME_STEPS: u32 = 500;

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    pub by: GroupBy,
    pub sort: SortBy,
    pub reversed: bool,
    /// Keep only entries that failed.
    pub failures: bool,
}

/// The entries that some packets belong to, or their whole groups if `by` is set.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// Numbers of packets, one for each entry.
    pub packets: Vec<u32>,
    pub by: Option<GroupBy>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub groups: usize,
    pub connections: usize,
    pub lookups: usize,
    /// Entries with a failure.
    pub failed: usize,
    /// The capture names processes, so grouping by app is useful.
    pub has_apps: bool,
    /// The time that the bars cover.
    pub first: Option<String>,
    pub last: Option<String>,
    pub span_ms: f64,
    /// Where the entries of the packets that the caller asked for are.
    pub places: Vec<Option<Place>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Place {
    pub group: usize,
    /// How many entries that group has.
    pub entries: usize,
    /// Position in the group, unless a filter hides the entry.
    pub entry: Option<usize>,
}

/// A group as `fireshark services` describes it, with its place in time.
#[derive(Debug, Clone, Serialize)]
pub struct GroupRow {
    /// Number of its first packet in the file, whatever the filter. It stands
    /// for the group in later lists.
    pub id: u64,
    pub name: String,
    pub kind: GroupKind,
    pub inferred: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<String>,
    pub candidates_truncated: bool,
    pub connections: usize,
    pub lookups: usize,
    pub failed: usize,
    pub packets: usize,
    pub wire_bytes: u64,
    /// Number of the first packet of its first entry.
    pub first_frame: u64,
    pub duration_ms: Option<f64>,
    pub total_entries: usize,
    /// Start and end of its busy times, in milliseconds from the first bar.
    pub bars: Vec<[f64; 2]>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntryRow {
    /// Milliseconds from the first bar.
    pub start_ms: Option<f64>,
    #[serde(flatten)]
    pub entry: ServiceEntry,
}

/// What [`Browser::services`] made of the last packet list.
#[derive(Default)]
pub(super) struct Grouped {
    by: GroupBy,
    groups: Vec<ArrangedGroup>,
    time: Option<(Duration, Duration)>,
}

impl Browser {
    /// Group what the packets of the current list belong to. [`Self::groups`]
    /// and [`Self::entries`] read from it until the next call. `locate` has the
    /// numbers of packets whose entries to find in it.
    pub fn services(&mut self, options: &Options, locate: &[u32]) -> Summary {
        let selected = (self.list.len() < self.rows.len()).then(|| {
            let mut selected = vec![false; self.entries.len()];
            for &at in &self.list {
                selected[self.rows[at as usize].entry as usize] = true;
            }
            selected
        });
        let query = ServiceQuery {
            by: Some(options.by),
            sort: Some(options.sort),
            failures: Some(options.failures),
            ..ServiceQuery::default()
        };
        let mut groups = self.entries.arrange(&query, selected.as_deref());
        if options.reversed {
            groups.reverse();
        }
        let first = groups.iter().filter_map(|group| group.first).min();
        let time = first.zip(groups.iter().filter_map(|group| group.last).max());
        let sum = |count: fn(&ArrangedGroup) -> usize| groups.iter().map(count).sum();
        let summary = Summary {
            groups: groups.len(),
            connections: sum(|group| group.connections),
            lookups: sum(|group| group.lookups),
            failed: sum(|group| group.failed),
            has_apps: self.entries.has_apps(),
            first: time.map(|(first, _)| format_utc(first)),
            last: time.map(|(_, last)| format_utc(last)),
            span_ms: time.map_or(0.0, |(first, last)| since(first, last)),
            places: self.places(&groups, options.by, locate),
        };
        self.grouped = Grouped {
            by: options.by,
            groups,
            time,
        };
        summary
    }

    pub fn groups(&self, offset: usize, limit: usize) -> Vec<GroupRow> {
        let homes = self.homes(self.grouped.by);
        let groups = self.grouped.groups.iter().skip(offset).take(limit);
        groups
            .filter_map(|group| {
                let first = *group.entries.first()?;
                Some(GroupRow {
                    id: self.entries.describe(homes[first] as usize)?.first_frame,
                    name: group.name.clone(),
                    kind: group.kind,
                    inferred: group.inferred,
                    candidates: group.candidates.clone(),
                    candidates_truncated: group.candidates_truncated,
                    connections: group.connections,
                    lookups: group.lookups,
                    failed: group.failed,
                    packets: group.packets,
                    wire_bytes: group.wire_bytes,
                    first_frame: self.entries.describe(first)?.first_frame,
                    duration_ms: group.first.zip(group.last).map(|(a, b)| since(a, b)),
                    total_entries: group.entries.len(),
                    bars: self.bars(&group.entries),
                })
            })
            .collect()
    }

    pub fn entries(&self, group: usize, offset: usize, limit: usize) -> Vec<EntryRow> {
        let Some(group) = self.grouped.groups.get(group) else {
            return Vec::new();
        };
        let entries = group.entries.iter().skip(offset).take(limit);
        entries
            .filter_map(|&id| {
                let entry = self.entries.describe(id)?;
                let start = self.grouped.time.zip(entry.first);
                Some(EntryRow {
                    start_ms: start.map(|((zero, _), first)| since(zero, first)),
                    entry,
                })
            })
            .collect()
    }

    /// The first entry in the group of each entry. Filters do not change it.
    pub(super) fn homes(&self, by: GroupBy) -> &[u32] {
        let homes = match by {
            GroupBy::Service => &self.homes[0],
            GroupBy::App => &self.homes[1],
        };
        homes.get_or_init(|| {
            let query = ServiceQuery {
                by: Some(by),
                ..ServiceQuery::default()
            };
            let mut homes = vec![0; self.entries.len()];
            for group in self.entries.arrange(&query, None) {
                let first = group.entries.iter().min().map_or(0, |&at| at as u32);
                for entry in group.entries {
                    homes[entry] = first;
                }
            }
            homes
        })
    }

    fn places(&self, groups: &[ArrangedGroup], by: GroupBy, packets: &[u32]) -> Vec<Option<Place>> {
        if packets.is_empty() {
            return Vec::new();
        }
        let homes = self.homes(by);
        let listed: HashMap<u32, usize> = groups
            .iter()
            .enumerate()
            .filter_map(|(at, group)| Some((homes[*group.entries.first()?], at)))
            .collect();
        let place = |&number: &u32| {
            let entry = self.rows[self.at(number)?].entry;
            let group = *listed.get(&homes[entry as usize])?;
            let all = &groups[group].entries;
            Some(Place {
                group,
                entries: all.len(),
                entry: all.iter().position(|&at| at == entry as usize),
            })
        };
        packets.iter().map(place).collect()
    }

    /// Join the times of the entries, which are sorted by their start.
    fn bars(&self, entries: &[usize]) -> Vec<[f64; 2]> {
        let Some((zero, end)) = self.grouped.time else {
            return Vec::new();
        };
        let gap = end.saturating_sub(zero) / TIME_STEPS;
        let mut bars: Vec<(Duration, Duration)> = Vec::new();
        for &entry in entries {
            let Some((first, last)) = self.entries.time(entry) else {
                continue;
            };
            match bars.last_mut() {
                Some(bar) if first <= bar.1 + gap => bar.1 = bar.1.max(last),
                _ => bars.push((first, last)),
            }
        }
        bars.into_iter()
            .map(|(first, last)| [since(zero, first), since(zero, last)])
            .collect()
    }
}

fn since(zero: Duration, at: Duration) -> f64 {
    at.saturating_sub(zero).as_nanos() as f64 / 1e6
}
