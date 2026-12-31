//! Fixed-duration observations keyed by both capture coordinates and process roles.
use super::*;
use crate::store::{Record, Store};
use fireshark_backend::ProcessIdentity;
use fireshark_core::{Layer, Packet, PacketDirection, ProcessReference, StreamKey};
use std::collections::HashMap;
use std::net::SocketAddr;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowPolicy {
    pub max_bytes: u64,
    #[serde(default = "month")]
    pub max_age_secs: u64,
    pub reports: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub section: u32,
    pub interface: u32,
    pub protocol: u8,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub start_ns: u64,
    pub end_ns: u64,
    pub process_pid: u32,
    pub app_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
enum Match {
    None,
    Single(usize),
    Ambiguous,
}

#[derive(Hash, PartialEq, Eq)]
struct Key<P> {
    section: u32,
    interface: u32,
    stream: StreamKey,
    flow_id: Option<u32>,
    process: P,
    effective: P,
    matched: Match,
}

// A replay can spend more time hashing flow keys than reading short
// frames. Pack unattributed IPv4 tuples without changing their identity.
#[derive(Hash, PartialEq, Eq)]
enum PendingKey {
    Full(Key<ProcessReference>),
    Ipv4 {
        capture: u64,
        addresses: u64,
        ports_and_protocol: u64,
    },
}

impl Key<&ProcessReference> {
    fn pending(self, compact: bool) -> PendingKey {
        use std::net::IpAddr;
        let s = &self.stream;
        if compact
            && let (IpAddr::V4(lo), IpAddr::V4(hi)) = (s.addr_lo, s.addr_hi)
            && self.flow_id.is_none()
            && matches!(self.process, ProcessReference::Missing)
            && matches!(self.effective, ProcessReference::Missing)
            && self.matched == Match::None
        {
            return PendingKey::Ipv4 {
                capture: (u64::from(self.section) << 32) | u64::from(self.interface),
                addresses: (u64::from(lo.to_bits()) << 32) | u64::from(hi.to_bits()),
                ports_and_protocol: (u64::from(s.port_lo) << 24)
                    | (u64::from(s.port_hi) << 8)
                    | u64::from(s.protocol),
            };
        }
        PendingKey::Full(Key {
            section: self.section,
            interface: self.interface,
            stream: self.stream,
            flow_id: self.flow_id,
            process: self.process.clone(),
            effective: self.effective.clone(),
            matched: self.matched,
        })
    }
}

#[derive(Default, Serialize, Deserialize, JsonSchema)]
pub struct Counts {
    pub frames: u64,
    pub wire_bytes: u64,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct Flow {
    pub run: String,
    pub section: u32,
    pub interface: u32,
    pub interface_name: Option<String>,
    pub flow_id: Option<u32>,
    pub first_frame: u64,
    pub last_frame: u64,
    pub first_ns: Option<u64>,
    pub last_ns: Option<u64>,
    pub first_source: SocketAddr,
    pub first_destination: SocketAddr,
    pub protocol: u8,
    pub process: ProcessIdentity,
    pub effective_process: ProcessIdentity,
    pub comparison: String,
    pub report: Option<Report>,
    pub outbound: Counts,
    pub inbound: Counts,
    pub unknown: Counts,
    pub saw_syn: bool,
    pub saw_fin: bool,
    pub saw_reset: bool,
}

#[derive(Serialize, JsonSchema)]
pub struct History {
    pub rows: Vec<Flow>,
    pub next_before: Option<u64>,
}

#[derive(Default, Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FlowStats {
    pub frames: u64,
    pub rows: u64,
    pub expired_rows: u64,
    pub direct: u64,
    pub effective: u64,
    pub no_observed_role: u64,
    pub report_matches: u64,
    pub report_conflicts: u64,
    pub ambiguous_reports: u64,
    pub clock_gaps: u64,
}

const MAX_PENDING: usize = 256;
const CLOCK_GAP_NS: u64 = 60_000_000_000;

fn timestamp_ns(frame: &Frame) -> Option<u64> {
    frame.timestamp().and_then(|d| d.as_nanos().try_into().ok())
}

pub(crate) enum Lookup {
    Full,
    Compact,
    ByBatch,
}

pub(crate) struct Flows {
    store: Arc<std::sync::Mutex<Store>>,
    lookup: Lookup,
    compact: bool,
    pending: HashMap<PendingKey, Flow>,
    reports: Vec<Report>,
    since: u64,
    previous: Option<u64>,
    interval: u64,
}

fn month() -> u64 {
    30 * 24 * 3600
}

impl FlowPolicy {
    fn open(&self, dir: &Path, create: bool) -> Result<Store> {
        Store::open(
            dir,
            "flows.sqlite",
            self.max_bytes,
            self.max_age_secs,
            create,
        )
    }

    fn load_reports(&self) -> Result<Vec<Report>> {
        let Some(path) = &self.reports else {
            return Ok(vec![]);
        };
        if !path.is_absolute() || !path.is_file() || path.metadata()?.len() > 1_048_576 {
            return Err(Error::Invalid(
                "expected an absolute report path up to 1 MiB",
            ));
        }
        let reports: Vec<Report> = serde_json::from_reader(File::open(path)?.take(1_048_577))?;
        if reports.len() > 1024
            || reports.iter().any(|r| {
                r.start_ns > r.end_ns
                    || r.end_ns - r.start_ns > 60_000_000_000
                    || !matches!(r.protocol, 6 | 17)
                    || r.app_id.as_ref().is_some_and(|s| s.len() > 256)
            })
        {
            return Err(Error::Invalid("invalid or oversized flow reports"));
        }
        Ok(reports)
    }
}

impl Grant {
    pub fn maintain_flows(&self, action: fireshark_backend::storage::Maintenance) -> Result<()> {
        let policy = self
            .flows
            .as_ref()
            .ok_or(Error::Invalid("flow history disabled"))?;
        Store::maintain_flows(&self.directory, policy, action)
    }

    pub fn flows(&self, limit: u32, before: Option<u64>) -> Result<History> {
        if !(1..=100).contains(&limit) {
            return Err(Error::Invalid("limit must be 1–100"));
        }
        let policy = self
            .flows
            .as_ref()
            .ok_or(Error::Invalid("flow history disabled"))?;
        let store = policy.open(&self.directory, false)?;
        store.expire(now_ms())?;
        let mut stmt = store
            .db
            .prepare("SELECT id,data FROM records WHERE id<? ORDER BY id DESC LIMIT ?")?;
        let mut cursor = stmt.query(rusqlite::params![
            before.unwrap_or(i64::MAX as u64),
            limit + 1
        ])?;
        let mut rows = Vec::new();
        let mut last = None;
        while let Some(row) = cursor.next()? {
            if rows.len() == limit as usize {
                return Ok(History {
                    rows,
                    next_before: last,
                });
            }
            last = Some(row.get(0)?);
            rows.push(serde_json::from_slice(
                row.get_ref(1)?
                    .as_blob()
                    .map_err(|_| Error::Invalid("invalid flow record"))?,
            )?);
        }
        Ok(History {
            rows,
            next_before: None,
        })
    }
}

impl Flows {
    pub fn new(policy: &FlowPolicy, dir: &Path, lookup: Lookup) -> Result<Self> {
        let reports = policy.load_reports()?;
        let store = policy.open(dir, true)?;
        Ok(Self {
            store: Arc::new(std::sync::Mutex::new(store)),
            lookup,
            compact: false,
            pending: HashMap::new(),
            reports,
            since: now_ms(),
            previous: None,
            interval: (policy.max_age_secs * 1000).min(5000),
        })
    }

    fn compare(&self, key: &Key<&ProcessReference>, time: Option<u64>) -> Match {
        let Some(t) = time else { return Match::None };
        let mut matched = Match::None;
        for (i, r) in self.reports.iter().enumerate() {
            if r.section == key.section
                && r.interface == key.interface
                && (r.start_ns..=r.end_ns).contains(&t)
                && key.stream == stream(r.source, r.destination, r.protocol)
            {
                if matched != Match::None {
                    return Match::Ambiguous;
                }
                matched = Match::Single(i);
            }
        }
        matched
    }

    // The reader must never trigger synchronous SQLite I/O. Bound the
    // worst case (every packet starts a new flow). Check the entire time
    // span because non-transport frames can be skipped during observation.
    pub(super) fn can_buffer(&self, block: &[super::input::Sample]) -> bool {
        if self.pending.len() + block.len() > MAX_PENDING {
            return false;
        }
        let mut first = self.previous;
        let mut last = self.previous;
        for (frame, _) in block {
            if let Some(t) = timestamp_ns(frame) {
                if last.is_some_and(|prev| t < prev) || t - *first.get_or_insert(t) > CLOCK_GAP_NS {
                    return false;
                }
                last = Some(t);
            }
        }
        true
    }

    pub fn observe(
        &mut self,
        frame: &Frame,
        packet: &Packet,
        run: &str,
        stats: &mut FlowStats,
    ) -> Result<()> {
        let (Some(o), Some((src, dst, proto))) = (frame.origin(), packet.transport_endpoints())
        else {
            return Ok(());
        };
        let t = timestamp_ns(frame);
        let gap = matches!((self.previous,t),(Some(prev),Some(next)) if next<prev || next-prev>CLOCK_GAP_NS);
        self.previous = t;
        if gap {
            stats.clock_gaps += 1;
        }
        if gap || self.pending.len() >= MAX_PENDING {
            self.flush(now_ms(), stats)?
        }
        let m = &o.metadata;
        let mut key = Key {
            section: o.section_id,
            interface: o.interface_id,
            stream: stream(src, dst, proto),
            flow_id: m.flow_id,
            process: &m.process,
            effective: &m.effective_process,
            matched: Match::None,
        };
        key.matched = self.compare(&key, t);
        let direct = matches!(m.process, ProcessReference::Observed { .. });
        let effective = matches!(m.effective_process, ProcessReference::Observed { .. });
        stats.frames += 1;
        stats.direct += u64::from(direct);
        stats.effective += u64::from(effective);
        stats.no_observed_role += u64::from(!direct && !effective);
        let (comparison, report) = match key.matched {
            Match::None => ("unavailable", None),
            Match::Ambiguous => {
                stats.ambiguous_reports += 1;
                ("ambiguous", None)
            }
            Match::Single(i) => {
                let r = &self.reports[i];
                stats.report_matches += 1;
                let label = match &m.process {
                    ProcessReference::Observed { info, .. } if info.pid == r.process_pid => {
                        "same_pid"
                    }
                    ProcessReference::Observed { .. } => {
                        stats.report_conflicts += 1;
                        "different_pid"
                    }
                    _ => "report_only",
                };
                (label, Some(r))
            }
        };
        // Choose once per interval. Switching representations mid-map
        // would split one flow when successive packets differ in size.
        // On unpaced recordings keep the full key for byte-limited batches
        // where faster handoff can overwhelm the packet writer.
        if self.pending.is_empty() {
            self.compact = match self.lookup {
                Lookup::Full => false,
                Lookup::Compact => true,
                Lookup::ByBatch => frame.data().len() <= writer::FULL_BATCH_PAYLOAD,
            };
        }
        let key = key.pending(self.compact);
        let row = self.pending.entry(key).or_insert_with(|| Flow {
            run: run.to_owned(),
            section: o.section_id,
            interface: o.interface_id,
            interface_name: o.interface.name.as_deref().map(str::to_owned),
            flow_id: m.flow_id,
            first_frame: o.frame_number,
            last_frame: o.frame_number,
            first_ns: t,
            last_ns: t,
            first_source: src,
            first_destination: dst,
            protocol: proto,
            process: (&m.process).into(),
            effective_process: (&m.effective_process).into(),
            comparison: comparison.to_string(),
            report: report.cloned(),
            outbound: Counts::default(),
            inbound: Counts::default(),
            unknown: Counts::default(),
            saw_syn: false,
            saw_fin: false,
            saw_reset: false,
        });
        row.last_frame = o.frame_number;
        row.last_ns = t;
        let totals = match m.direction {
            PacketDirection::Outbound => &mut row.outbound,
            PacketDirection::Inbound => &mut row.inbound,
            PacketDirection::Unknown => &mut row.unknown,
        };
        totals.frames += 1;
        totals.wire_bytes += frame.original_len() as u64;
        if proto == 6
            && let Some(flags) = packet.layers().iter().rev().find_map(|l| match l {
                Layer::Tcp(t) => Some(t.flags),
                _ => None,
            })
        {
            row.saw_syn |= flags.syn;
            row.saw_fin |= flags.fin;
            row.saw_reset |= flags.rst;
        }
        Ok(())
    }

    pub(super) fn take_due(&mut self, now: u64) -> Option<FlowBatch> {
        (now.saturating_sub(self.since) >= self.interval || now < self.since)
            .then(|| self.take_batch(now))
    }

    fn take_batch(&mut self, now: u64) -> FlowBatch {
        FlowBatch {
            batch: self.pending.drain().map(|(_, row)| row).collect(),
            store: self.store.clone(),
            since: std::mem::replace(&mut self.since, now),
            now,
        }
    }

    pub fn flush(&mut self, now: u64, stats: &mut FlowStats) -> Result<()> {
        self.take_batch(now).write(stats)
    }
}

// One bounded interval may be committing while the reader fills the next.
// The store lock is never taken for a buffered observation.
pub(super) struct FlowBatch {
    store: Arc<std::sync::Mutex<Store>>,
    batch: Vec<Flow>,
    since: u64,
    now: u64,
}

impl FlowBatch {
    pub(super) fn write(self, stats: &mut FlowStats) -> Result<()> {
        let Self {
            store,
            mut batch,
            since,
            now,
        } = self;
        batch.sort_unstable_by_key(|row| row.first_frame);
        let bytes = batch
            .iter()
            .map(serde_json::to_vec)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let rows: Vec<_> = batch
            .iter()
            .zip(&bytes)
            .map(|(row, data)| Record {
                run: &row.run,
                first: since,
                last: now,
                frames: row.inbound.frames + row.outbound.frames + row.unknown.frames,
                data,
            })
            .collect();
        let mut store = store
            .lock()
            .map_err(|_| Error::Invalid("flow store unavailable"))?;
        store.append(&rows, &mut stats.expired_rows)?;
        stats.rows += rows.len() as u64;
        stats.expired_rows += store.expire(now)?;
        Ok(())
    }
}

fn stream(a: SocketAddr, b: SocketAddr, p: u8) -> StreamKey {
    StreamKey::new(a.ip(), a.port(), b.ip(), b.port(), p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reversed_endpoints_share_a_flow_within_one_attribution_context() {
        let a = "192.0.2.1:65535".parse().unwrap();
        let b = "192.0.2.2:53".parse().unwrap();
        let key = |src, dst| Key {
            section: 1,
            interface: 2,
            stream: stream(src, dst, 17),
            flow_id: None,
            process: &ProcessReference::Missing,
            effective: &ProcessReference::Missing,
            matched: Match::None,
        };
        assert!(matches!(key(a, b).pending(false), PendingKey::Full(_)));
        assert!(matches!(key(a, b).pending(true), PendingKey::Ipv4 { .. }));
        let a6 = "[2001:db8::1]:65535".parse().unwrap();
        let b6 = "[2001:db8::2]:53".parse().unwrap();
        assert!(matches!(key(a6, b6).pending(true), PendingKey::Full(_)));
        let extra = [
            Key {
                process: &ProcessReference::Unresolved(7),
                ..key(a, b)
            },
            Key {
                effective: &ProcessReference::Unresolved(7),
                ..key(a, b)
            },
            Key {
                matched: Match::Single(0),
                ..key(a, b)
            },
            Key {
                flow_id: Some(0),
                ..key(a, b)
            },
        ];
        for k in extra {
            let (process, effective, matched, flow_id) =
                (k.process, k.effective, k.matched, k.flow_id);
            let PendingKey::Full(owned) = k.pending(true) else {
                panic!("attributed flow lost its context");
            };
            assert_eq!((&owned.process, &owned.effective), (process, effective));
            assert_eq!((owned.matched, owned.flow_id), (matched, flow_id));
        }
        let keys = [
            key(a, b),
            Key {
                interface: 3,
                ..key(a, b)
            },
            Key {
                section: 2,
                ..key(a, b)
            },
            Key {
                stream: stream(a, b, 6),
                ..key(a, b)
            },
            key(a, "192.0.2.2:54".parse().unwrap()),
        ];
        let distinct = std::collections::HashSet::from(keys.map(|k| k.pending(true)));
        assert_eq!(distinct.len(), 5);
        assert!(distinct.contains(&key(b, a).pending(true)));
    }

    #[test]
    fn short_and_large_frames_share_one_flow_in_either_order() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("monitor");
        private_dir(&dir, true).unwrap();
        let policy = FlowPolicy {
            max_bytes: 131072,
            max_age_secs: 60,
            reports: None,
        };
        let mut flows = Flows::new(&policy, &dir, Lookup::ByBatch).unwrap();
        let mut stats = FlowStats::default();
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/smoke/apple-history.pcapng");
        let seed = fireshark_file::CaptureReader::open(path)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let packet = fireshark_dissectors::decode_frame(&seed).unwrap();
        let mut origin = seed.origin().unwrap().clone();
        origin.metadata = Default::default();
        for (first, second) in [(64, 1500), (1500, 64)] {
            for len in [first, second] {
                let frame = Frame::builder()
                    .origin(origin.clone())
                    .data(vec![0; len])
                    .build()
                    .unwrap();
                flows.observe(&frame, &packet, "run", &mut stats).unwrap();
            }
            assert_eq!(flows.compact, first == 64);
            assert_eq!(flows.pending.len(), 1);
            flows.flush(now_ms(), &mut stats).unwrap();
        }
        assert_eq!((stats.frames, stats.rows), (4, 2));
    }

    #[test]
    fn buffered_observations_stay_in_the_next_interval_during_a_checkpoint() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("monitor");
        private_dir(&dir, true).unwrap();
        let policy = FlowPolicy {
            max_bytes: 131072,
            max_age_secs: 60,
            reports: None,
        };
        let mut flows = Flows::new(&policy, &dir, Lookup::Compact).unwrap();
        let mut stats = FlowStats::default();
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/smoke/apple-history.pcapng");
        let frame = fireshark_file::CaptureReader::open(path)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let packet = fireshark_dissectors::decode_frame(&frame).unwrap();
        let t = flows.since;
        flows.observe(&frame, &packet, "run", &mut stats).unwrap();
        assert!(flows.take_due(t + 4999).is_none());
        let first = flows.take_due(t + 5000).unwrap();
        assert!(flows.can_buffer(&[(frame.clone(), None)]));
        flows.observe(&frame, &packet, "run", &mut stats).unwrap();
        assert_eq!((stats.frames, stats.rows), (2, 0));
        #[cfg(feature = "replay-profile")]
        crate::profile::CheckpointProfile::take();
        first.write(&mut stats).unwrap();
        assert_eq!((stats.frames, stats.rows, flows.pending.len()), (2, 1, 1));
        flows.flush(t + 5001, &mut stats).unwrap();
        assert_eq!((stats.rows, stats.expired_rows), (2, 0));
        let store = flows.store.lock().unwrap();
        let rows = store
            .db
            .prepare("SELECT first,last,frames FROM records ORDER BY id")
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, u64>(2)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(rows, [(t, t + 5000, 1), (t + 5000, t + 5001, 1)]);
        #[cfg(all(feature = "replay-profile", unix))]
        {
            let profile = crate::profile::CheckpointProfile::take();
            assert!(profile.flow_journal_sync.samples >= 4);
            assert!(profile.flow_database_sync.samples >= 2);
        }
    }

    #[test]
    fn inline_groups_cannot_require_a_flow_flush() {
        let dir = tempfile::tempdir().unwrap();
        let policy = FlowPolicy {
            max_bytes: 131072,
            max_age_secs: 3600,
            reports: None,
        };
        let path = dir.path().join("monitor");
        private_dir(&path, true).unwrap();
        let mut flows = Flows::new(&policy, &path, Lookup::Compact).unwrap();
        flows.previous = Some(2_000_000_000);
        let sample = |s| {
            (
                Frame::builder()
                    .data(vec![0; 64])
                    .timestamp(Duration::from_secs(s))
                    .build()
                    .unwrap(),
                None,
            )
        };
        assert!(flows.can_buffer(&[sample(2), sample(62)]));
        assert!(!flows.can_buffer(&[sample(1)]));
        assert!(!flows.can_buffer(&[sample(4), sample(3)]));
        // The middle frame could be skipped by transport dissection.
        assert!(!flows.can_buffer(&[sample(2), sample(4), sample(63)]));
        assert!(!flows.can_buffer(&vec![sample(3); MAX_PENDING + 1]));
    }
}
