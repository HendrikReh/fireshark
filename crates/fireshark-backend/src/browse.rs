//! One open capture for interactive browsing.
//!
//! [`Browser`] reads a capture once and keeps a small row for each packet.
//! Filters and sorting work on these rows. The bytes stay in the file, and
//! [`Browser::decode`] reads a packet again when it is selected.

pub mod services;

use std::cell::OnceCell;
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::hash::{DefaultHasher, Hasher};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fireshark_core::{
    CaptureTimestamp, DecodedFrame, Frame, FrameDecoder, FrameOrigin, PacketSummary,
    ProcessReference, StreamTracker, format_utc,
};
use fireshark_dissectors::CaptureDecoder;
use fireshark_file::{CaptureError, CaptureReader};
use serde::{Deserialize, Serialize};

use crate::budget::{self, AnalysisBudget, BudgetError, Reservation};
use crate::reference::stamp;
use crate::reread::{HelloFact, Replay, RereadError, restore};
use crate::services::Services;
use crate::{FrameReference, TextSearch, describe};

/// Packets kept at most, for about 1.3 GB of rows.
pub const MAX_PACKETS: usize = 20_000_000;
const MAX_WARNINGS: usize = 100;
const NONE: u32 = u32::MAX;

#[derive(Debug, thiserror::Error)]
pub enum BrowseError {
    #[error(transparent)]
    Budget(#[from] BudgetError),
    #[error(transparent)]
    Capture(#[from] CaptureError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("packet {0} is not in this capture")]
    NoPacket(u32),
    #[error("the capture file has changed since it was opened")]
    Changed,
    #[error("packet detail unavailable: incomplete context for the TLS hello")]
    IncompleteContext,
}

/// How far opening has come.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Progress {
    pub packets: usize,
    pub bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Overview {
    pub packets: usize,
    pub conversations: usize,
    pub first: Option<String>,
    pub last: Option<String>,
    /// Most frequent first.
    pub protocols: Vec<ProtocolCount>,
    /// Packets with decode issues.
    pub issues: usize,
    /// Frames that cannot be decoded. They have a number but no row.
    pub skipped: usize,
    /// Why, for the first of them.
    pub warnings: Vec<String>,
    /// The capture holds more packets than rows are kept.
    pub truncated: bool,
    /// Why the file cannot be read to its end.
    pub damage: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtocolCount {
    pub name: String,
    pub count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Column {
    Number,
    Time,
    Protocol,
    Source,
    Destination,
    Bytes,
    Process,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sort {
    pub column: Column,
    #[serde(default)]
    pub descending: bool,
}

/// Which packets to list. All conditions must hold.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Query {
    pub protocol: Option<String>,
    pub issues_only: bool,
    /// One end of the packet, with or without its port. Compared as a whole.
    pub address: Option<String>,
    /// A stream ID.
    pub conversation: Option<u32>,
    /// Connections and DNS lookups, or a whole service.
    pub scope: Option<services::Scope>,
    /// Every word must be part of the protocol, an end or the process name.
    pub text: String,
    /// Later columns order packets that are equal in the earlier ones.
    pub sort: Vec<Sort>,
    /// A packet number to look up in the new list.
    pub selected: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Found {
    pub total: usize,
    /// Row of the selected packet, if the list still has it.
    pub position: Option<usize>,
    /// Source and destination of the conversation's first packet.
    pub conversation: Option<[String; 2]>,
}

/// What a packet list shows for one packet.
#[derive(Debug, Clone)]
pub struct PacketRow {
    /// Position in the file, starting at 1 and counting skipped frames.
    pub number: u32,
    pub frame: FrameReference,
    pub summary: PacketSummary,
    pub stream_id: Option<u32>,
    pub has_issues: bool,
}

/// Texts and capture metadata repeat, so rows hold their positions in a list.
struct Row {
    record: u64,
    ticks: u64,
    number: u32,
    captured: u32,
    original: u32,
    /// Detects bytes that changed since the capture was opened.
    check: u32,
    context: u32,
    protocol: u32,
    source: u32,
    destination: u32,
    stream: u32,
    /// Position of its connection, lookup or other entry in the services.
    entry: u32,
    header: u8,
    issues: bool,
    replay: Replay,
}

pub struct Browser {
    _charge: Reservation,
    file: File,
    opened: String,
    overview: Overview,
    rows: Vec<Row>,
    /// Only frames modified by the capture decoder, in frame-number order.
    hellos: Vec<(u32, HelloFact)>,
    /// Origins without the parts that differ in every packet.
    contexts: Vec<FrameOrigin>,
    /// Observed process name for each context.
    processes: Vec<Option<u32>>,
    texts: Vec<Arc<str>>,
    ranks: OnceCell<Vec<u32>>,
    /// Rows of the current list, in order.
    list: Vec<u32>,
    entries: Services,
    /// The group of each entry, by service and by app.
    homes: [OnceCell<Vec<u32>>; 2],
    grouped: services::Grouped,
}

impl Browser {
    /// Read the whole capture. `progress` is called about ten times a second
    /// and stops the work by returning an error.
    pub fn open(
        path: &Path,
        progress: impl FnMut(Progress) -> io::Result<()>,
    ) -> Result<Self, BrowseError> {
        Self::open_with_limit(path, MAX_PACKETS, progress)
    }

    pub fn open_with_limit(
        path: &Path,
        limit: usize,
        progress: impl FnMut(Progress) -> io::Result<()>,
    ) -> Result<Self, BrowseError> {
        Self::open_budgeted(path, limit, AnalysisBudget::shared(), progress)
    }

    pub fn open_budgeted(
        path: &Path,
        limit: usize,
        budget: &AnalysisBudget,
        mut progress: impl FnMut(Progress) -> io::Result<()>,
    ) -> Result<Self, BrowseError> {
        let _job = budget.reserve(budget::IMPORT_BYTES)?;
        let mut charge = budget.reserve(64 << 10)?;
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        let opened = stamp(&metadata);
        let total_bytes = metadata.len();
        let mut reader = CaptureReader::open(path)?;
        let mut decoder = CaptureDecoder::default();
        let mut tracker = StreamTracker::new();
        let mut entries = Services::default();
        let mut texts = Texts::default();
        let mut contexts = Contexts::default();
        let mut rows = Vec::new();
        let mut hellos = Vec::new();
        let mut overview = Overview::default();
        let mut protocols = BTreeMap::<u32, usize>::new();
        let mut time: Option<(Duration, Duration)> = None;
        let mut reported = Instant::now();

        while let Some(frame) = reader.next() {
            let frame = match frame {
                Ok(frame) => frame,
                // Everything before the damage is still good.
                Err(error) if !rows.is_empty() || overview.skipped > 0 => {
                    overview.damage = Some(describe(&error));
                    break;
                }
                Err(error) => return Err(error.into()),
            };
            let Some(origin) = frame.origin() else {
                continue;
            };
            let record = origin.record_offset;
            if origin.frame_number.is_multiple_of(4096)
                && reported.elapsed() >= Duration::from_millis(100)
            {
                reported = Instant::now();
                progress(Progress {
                    packets: rows.len(),
                    bytes: record,
                    total_bytes,
                })?;
            }
            let packet = match decoder.decode(&frame) {
                Ok(packet) => packet,
                Err(error) => {
                    overview.skipped += 1;
                    if overview.warnings.len() < MAX_WARNINGS {
                        let number = origin.frame_number;
                        overview
                            .warnings
                            .push(format!("packet {number}: decode error: {error}"));
                    }
                    continue;
                }
            };
            let number = match u32::try_from(origin.frame_number) {
                Ok(number) if rows.len() < limit => number,
                _ => {
                    overview.truncated = true;
                    break;
                }
            };
            // Reserve vector growth, list/sort scratch and cached group positions.
            charge.grow(2 * size_of::<Row>() + 32)?;
            let previous_contexts = contexts.all.len();
            let previous_texts = texts.all.len();
            let previous_entries = entries.len();
            let previous_flows = tracker.stream_count();
            let context = contexts.id(origin, &mut texts);
            if contexts.all.len() != previous_contexts {
                charge.grow(4 * size_of::<FrameOrigin>() + budget::metadata_bytes(origin))?;
            }
            let ticks = origin.clock.map_or(0, |clock| clock.ticks);
            let header = (reader.data_offset() - record) as u8;
            let decoded = DecodedFrame::new(frame, packet);
            let stream = tracker.assign(&decoded);
            let decoded = decoded.with_stream_id(stream);
            let summary = decoded.summary();
            let row = Row {
                record,
                ticks,
                number,
                // Both file formats store lengths in 32 bits.
                captured: summary.length as u32,
                original: decoded.frame().original_len() as u32,
                check: check(decoded.frame().data()),
                context,
                protocol: texts.id(&summary.protocol),
                source: texts.id(&summary.source),
                destination: texts.id(&summary.destination),
                stream: stream.unwrap_or(NONE),
                entry: entries.observe(&decoded) as u32,
                header,
                issues: !decoded.packet().issues().is_empty(),
                replay: Replay::of(decoded.packet()),
            };
            if tracker.stream_count() != previous_flows {
                charge.grow(budget::FLOW_BYTES)?;
            }
            if entries.len() != previous_entries {
                // Service entries, lookup tables, grouped projections and sort keys.
                charge.grow(2048)?;
            }
            for text in &texts.all[previous_texts..] {
                charge.grow(text.len() + 192)?;
            }
            if decoded.packet().layers().iter().any(|l| {
                matches!(
                    l,
                    fireshark_core::Layer::Dns(_) | fireshark_core::Layer::Http(_)
                )
            }) {
                charge.grow(decoded.packet().buffer_bytes())?;
            }
            if let Some(fact) = HelloFact::capture(decoded.packet(), row.replay) {
                charge.grow(decoded.packet().buffer_bytes() + 2 * size_of::<(u32, HelloFact)>())?;
                hellos.push((number, fact));
            }
            *protocols.entry(row.protocol).or_default() += 1;
            overview.issues += usize::from(row.issues);
            if let Some(at) = summary.timestamp {
                let (first, last) = time.unwrap_or((at, at));
                time = Some((first.min(at), last.max(at)));
            }
            rows.push(row);
        }

        // The sequential reader and the seekable file were opened separately.
        // Never attach observations from a replaced source to the other handle.
        if stamp(&file.metadata()?) != opened || stamp(&path.metadata()?) != opened {
            return Err(BrowseError::Changed);
        }
        entries.finish();
        overview.packets = rows.len();
        overview.conversations = tracker.stream_count();
        overview.first = time.map(|(first, _)| format_utc(first));
        overview.last = time.map(|(_, last)| format_utc(last));
        overview.protocols = protocols
            .into_iter()
            .map(|(id, count)| ProtocolCount {
                name: texts.all[id as usize].to_string(),
                count,
            })
            .collect();
        overview
            .protocols
            .sort_by(|a, b| (b.count, &a.name).cmp(&(a.count, &b.name)));
        Ok(Self {
            _charge: charge,
            file,
            opened,
            overview,
            rows,
            hellos,
            contexts: contexts.all,
            processes: contexts.processes,
            texts: texts.all,
            ranks: OnceCell::new(),
            list: Vec::new(),
            entries,
            homes: Default::default(),
            grouped: services::Grouped::default(),
        })
    }

    pub fn overview(&self) -> &Overview {
        &self.overview
    }

    /// Make the list of matching packets that [`Self::rows`] reads from.
    pub fn find(&mut self, query: &Query) -> Found {
        // A capture has far fewer different texts than packets.
        let hits = |test: &dyn Fn(&str) -> bool| -> Vec<bool> {
            self.texts.iter().map(|text| test(text)).collect()
        };
        let address = query.address.as_deref().map(|address| {
            // IPv6 addresses are in brackets, so a colon starts a port.
            hits(&|text| {
                text.strip_prefix(address)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
            })
        });
        let protocol = query.protocol.as_deref().map(|name| {
            let id = self.texts.iter().position(|text| **text == *name);
            id.map_or(NONE, |id| id as u32)
        });
        let scope = query.scope.as_ref().map(|scope| {
            let homes = scope.by.map(|by| self.homes(by));
            let home = move |entry: u32| homes.map_or(entry, |homes| homes[entry as usize]);
            let packets = scope.packets.iter();
            let entries = packets.filter_map(|&number| Some(self.rows[self.at(number)?].entry));
            let chosen: Vec<u32> = entries.map(home).collect();
            move |entry| chosen.contains(&home(entry))
        });

        let matches = |row: &Row| {
            let ends = [row.source, row.destination];
            protocol.is_none_or(|id| row.protocol == id)
                && (!query.issues_only || row.issues)
                && query.conversation.is_none_or(|id| row.stream == id)
                && scope.as_ref().is_none_or(|has| has(row.entry))
                && address
                    .as_ref()
                    .is_none_or(|hits| ends.iter().any(|&id| hits[id as usize]))
        };
        let mut list: Vec<u32> = (0..)
            .zip(&self.rows)
            .filter(|(_, row)| matches(row))
            .map(|(at, _)| at)
            .collect();
        // Intersect in place so the scratch space is one bitmap even for
        // many search terms and millions of distinct addresses.
        for word in query.text.split_whitespace().map(TextSearch::new) {
            if list.is_empty() {
                break;
            }
            let matches = hits(&|text| word.contained_in(text));
            list.retain(|&at| {
                let row = &self.rows[at as usize];
                [
                    Some(row.protocol),
                    Some(row.source),
                    Some(row.destination),
                    self.processes[row.context as usize],
                ]
                .into_iter()
                .flatten()
                .any(|id| matches[id as usize])
            });
        }
        for sort in query.sort.iter().rev() {
            self.sort(&mut list, *sort);
        }
        let position = query.selected.and_then(|number| {
            let at = self.at(number)? as u32;
            list.iter().position(|&row| row == at)
        });
        let conversation = query.conversation.and_then(|id| {
            let row = self.rows.iter().find(|row| row.stream == id)?;
            Some([row.source, row.destination].map(|id| self.texts[id as usize].to_string()))
        });
        self.list = list;
        Found {
            total: self.list.len(),
            position,
            conversation,
        }
    }

    /// Part of the list made by the last [`Self::find`].
    pub fn rows(&self, offset: usize, limit: usize) -> Vec<PacketRow> {
        self.list
            .iter()
            .skip(offset)
            .take(limit)
            .map(|&at| {
                let row = &self.rows[at as usize];
                let text = |id: u32| self.texts[id as usize].to_string();
                let origin = self.origin(row);
                PacketRow {
                    number: row.number,
                    summary: PacketSummary {
                        protocol: text(row.protocol),
                        length: row.captured as usize,
                        source: text(row.source),
                        destination: text(row.destination),
                        timestamp: origin.clock.and_then(CaptureTimestamp::duration),
                    },
                    frame: FrameReference::from_origin(
                        &origin,
                        row.captured as usize,
                        row.original as usize,
                    ),
                    stream_id: (row.stream != NONE).then_some(row.stream),
                    has_issues: row.issues,
                }
            })
            .collect()
    }

    /// Read a packet again and decode all of it.
    pub fn decode(&self, number: u32) -> Result<DecodedFrame, BrowseError> {
        let at = self.at(number).ok_or(BrowseError::NoPacket(number))?;
        let row = &self.rows[at];
        let frame = self.read(row)?;
        let fact = if row.replay.needs_fact() {
            // The selected frame's own checksum cannot detect a change
            // to another frame that contributed to this hello.
            if stamp(&self.file.metadata()?) != self.opened {
                return Err(BrowseError::Changed);
            }
            let i = self
                .hellos
                .binary_search_by_key(&number, |(n, _)| *n)
                .map_err(|_| BrowseError::IncompleteContext)?;
            Some(&self.hellos[i].1)
        } else {
            None
        };
        let packet = restore(&frame, row.replay, fact).map_err(|error| match error {
            RereadError::Decode => BrowseError::Changed,
            RereadError::Incomplete => BrowseError::IncompleteContext,
        })?;
        let stream = (row.stream != NONE).then_some(row.stream);
        Ok(DecodedFrame::new(frame, packet).with_stream_id(stream))
    }

    fn at(&self, number: u32) -> Option<usize> {
        self.rows.binary_search_by_key(&number, |r| r.number).ok()
    }

    fn origin(&self, row: &Row) -> FrameOrigin {
        let mut origin = self.contexts[row.context as usize].clone();
        origin.frame_number = row.number.into();
        origin.record_offset = row.record;
        if let Some(clock) = &mut origin.clock {
            clock.ticks = row.ticks;
        }
        origin
    }

    fn read(&self, row: &Row) -> Result<Frame, BrowseError> {
        let mut data = vec![0; row.captured as usize];
        let mut file = &self.file;
        file.seek(SeekFrom::Start(row.record + u64::from(row.header)))?;
        file.read_exact(&mut data).map_err(|e| match e.kind() {
            ErrorKind::UnexpectedEof => BrowseError::Changed,
            _ => e.into(),
        })?;
        if check(&data) != row.check {
            return Err(BrowseError::Changed);
        }
        let origin = self.origin(row);
        let mut frame = Frame::builder()
            .data(data)
            .original_len(row.original as usize);
        if let Some(at) = origin.clock.and_then(CaptureTimestamp::duration) {
            frame = frame.timestamp(at);
        }
        frame
            .origin(origin)
            .build()
            .map_err(|_| BrowseError::Changed)
    }

    fn sort(&self, list: &mut [u32], sort: Sort) {
        let ranks = || self.ranks.get_or_init(|| ranks(&self.texts));
        let key = |row: &Row| -> u64 {
            let rank = |id: u32| u64::from(ranks()[id as usize]);
            match sort.column {
                Column::Number => row.number.into(),
                Column::Bytes => row.captured.into(),
                Column::Protocol => rank(row.protocol),
                Column::Source => rank(row.source),
                Column::Destination => rank(row.destination),
                // Packets without a process or a time come first.
                Column::Process => {
                    self.processes[row.context as usize].map_or(0, |name| rank(name) + 1)
                }
                Column::Time => {
                    let clock = self.contexts[row.context as usize].clock;
                    clock
                        .and_then(|clock| {
                            let ticks = row.ticks;
                            CaptureTimestamp { ticks, ..clock }.duration()
                        })
                        .map_or(0, |at| {
                            u64::try_from(at.as_nanos()).map_or(u64::MAX, |n| n.saturating_add(1))
                        })
                }
            }
        };
        let mut keys: Vec<(u64, u32)> = list
            .iter()
            .map(|&at| (key(&self.rows[at as usize]), at))
            .collect();
        // Stable, so equal packets keep the order of the next column.
        if sort.descending {
            keys.sort_by_key(|&(key, _)| Reverse(key));
        } else {
            keys.sort_by_key(|&(key, _)| key);
        }
        for (at, (_, row)) in list.iter_mut().zip(keys) {
            *at = row;
        }
    }
}

#[derive(Default)]
struct Texts {
    ids: HashMap<Arc<str>, u32>,
    all: Vec<Arc<str>>,
}

impl Texts {
    fn id(&mut self, text: &str) -> u32 {
        if let Some(id) = self.ids.get(text) {
            return *id;
        }
        let (id, text) = (self.all.len() as u32, Arc::<str>::from(text));
        self.all.push(text.clone());
        self.ids.insert(text, id);
        id
    }
}

#[derive(Default)]
struct Contexts {
    ids: HashMap<FrameOrigin, u32>,
    all: Vec<FrameOrigin>,
    processes: Vec<Option<u32>>,
}

impl Contexts {
    fn id(&mut self, origin: &FrameOrigin, texts: &mut Texts) -> u32 {
        let mut context = origin.clone();
        context.frame_number = 0;
        context.record_offset = 0;
        if let Some(clock) = &mut context.clock {
            clock.ticks = 0;
        }
        if let Some(id) = self.ids.get(&context) {
            return *id;
        }
        let id = self.all.len() as u32;
        // The recorded process of the packet itself, as in `TextSearch`.
        self.processes.push(match &origin.metadata.process {
            ProcessReference::Observed { info, .. } => info.name.as_deref().map(|n| texts.id(n)),
            _ => None,
        });
        self.all.push(context.clone());
        self.ids.insert(context, id);
        id
    }
}

fn check(data: &[u8]) -> u32 {
    let mut hasher = DefaultHasher::new();
    hasher.write(data);
    hasher.finish() as u32
}

/// The place of each text in natural order. Equal texts share a place.
fn ranks(texts: &[Arc<str>]) -> Vec<u32> {
    let mut order: Vec<usize> = (0..texts.len()).collect();
    order.sort_by(|&a, &b| natural(&texts[a], &texts[b]));
    let mut ranks = vec![0; texts.len()];
    for pair in order.windows(2) {
        let differs = natural(&texts[pair[0]], &texts[pair[1]]).is_ne();
        ranks[pair[1]] = ranks[pair[0]] + u32::from(differs);
    }
    ranks
}

/// Compare like the Finder: numbers by value and letters without case, so that
/// 10.0.0.9 comes before 10.0.0.10.
pub(crate) fn natural(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a, b);
    loop {
        let (x, y) = (digits(a), digits(b));
        if x > 0 && y > 0 {
            let (m, n) = (
                a[..x].trim_start_matches('0'),
                b[..y].trim_start_matches('0'),
            );
            let order = m.len().cmp(&n.len()).then_with(|| m.cmp(n));
            if order.is_ne() {
                return order;
            }
            (a, b) = (&a[x..], &b[y..]);
            continue;
        }
        let (mut left, mut right) = (a.chars(), b.chars());
        match (left.next(), right.next()) {
            (Some(x), Some(y)) => {
                let order = x.to_lowercase().cmp(y.to_lowercase());
                if order.is_ne() {
                    return order;
                }
                (a, b) = (left.as_str(), right.as_str());
            }
            (x, y) => return x.is_some().cmp(&y.is_some()),
        }
    }
}

fn digits(text: &str) -> usize {
    text.bytes().take_while(u8::is_ascii_digit).count()
}
