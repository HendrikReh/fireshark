use super::*;
use crate::audit::{
    DNS_TUNNEL_LONG_LABEL_LEN, NXDOMAIN_RCODE, RuleSet, destination_host, source_host,
};
use crate::reread::Replay;
use fireshark_core::{
    ActiveStream, FrameDecoder, Layer, StreamKey, StreamMetadata, StreamObservation,
};
use fireshark_dissectors::CaptureDecoder;
use fireshark_file::CaptureReader;
use rusqlite::{OptionalExtension, params};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Counters collected while importing a single source. The persistent index
/// intentionally does not store a second copy of the decoded protocol list.
#[derive(Debug, Default)]
pub struct ImportSummary {
    pub protocols: BTreeMap<String, usize>,
    pub issues: usize,
    pub unsupported: BTreeMap<u32, usize>,
}

const BUILD_BYTES: usize = budget::IMPORT_BYTES + FLOW_LIMIT * budget::FLOW_BYTES;

// Without this index SQLite can prefer a reverse scan of every stream
// in the segment to satisfy ORDER BY. A cache miss must seek by tuple.
const LATEST: &str = "SELECT state,summary FROM flows INDEXED BY latest
    WHERE seg=? AND tuple=? ORDER BY stream DESC LIMIT 1";

const BATCH: u64 = 8192;
const FLOW_LIMIT: usize = 4096;
const CONTEXT_LIMIT: usize = 256;

struct Flow {
    state: ActiveStream,
    meta: StreamMetadata,
}
type Tuple = (u32, u32, StreamKey);
#[derive(Default)]
struct Flows {
    active: HashMap<Tuple, Flow>,
    next: u32,
}

impl Flows {
    fn save(db: &Connection, seg: u32, key: &Tuple, flow: &Flow) -> Result<()> {
        db.prepare_cached("INSERT OR REPLACE INTO flows VALUES (?,?,?,?,?)")?
            .execute(params![
                seg,
                flow.meta.id,
                serde_json::to_string(key)?,
                serde_json::to_string(&flow.state)?,
                serde_json::to_string(&flow.meta)?
            ])?;
        Ok(())
    }
    fn flush(&mut self, db: &Connection, seg: u32) -> Result<()> {
        for (key, flow) in self.active.drain() {
            Self::save(db, seg, &key, &flow)?;
        }
        Ok(())
    }
    fn assign(
        &mut self,
        db: &Connection,
        seg: u32,
        decoded: &DecodedFrame,
        origin: &FrameOrigin,
    ) -> Result<Option<u32>> {
        let Some(obs) = StreamObservation::from_frame(decoded) else {
            return Ok(None);
        };
        let key = (origin.section_id, origin.interface_id, obs.key.clone());
        if self.active.len() >= FLOW_LIMIT && !self.active.contains_key(&key) {
            self.flush(db, seg)?;
        }
        let mut previous = self.active.remove(&key);
        if previous.is_none() {
            let stored = db
                .prepare_cached(LATEST)?
                .query_row(params![seg, serde_json::to_string(&key)?], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .optional()?;
            if let Some((state, summary)) = stored {
                previous = Some(Flow {
                    state: serde_json::from_str(&state)?,
                    meta: serde_json::from_str(&summary)?,
                });
            }
        }
        let mut flow = match previous {
            Some(flow) if !obs.starts_connection(&flow.state) => flow,
            old => {
                if let Some(flow) = old {
                    Self::save(db, seg, &key, &flow)?;
                }
                let id = self.next;
                self.next = self
                    .next
                    .checked_add(1)
                    .ok_or(IndexError::Invalid("too many streams"))?;
                Flow {
                    state: ActiveStream::default(),
                    meta: StreamMetadata::new(id, obs.key.clone()),
                }
            }
        };
        obs.observe(&mut flow.state);
        flow.meta.observe(decoded, &obs);
        let id = flow.meta.id;
        self.active.insert(key, flow);
        Ok(Some(id))
    }
}

fn context_id(
    db: &Connection,
    cache: &mut HashMap<FrameOrigin, i64>,
    origin: &FrameOrigin,
) -> Result<i64> {
    let mut key = origin.clone();
    key.frame_number = 0;
    key.record_offset = 0;
    if let Some(clock) = &mut key.clock {
        clock.ticks = 0;
    }
    if let Some(id) = cache.get(&key) {
        return Ok(*id);
    }
    let encoded = serde_json::to_string(&key)?;
    db.prepare_cached("INSERT OR IGNORE INTO contexts(origin) VALUES(?)")?
        .execute([&encoded])?;
    let id = db
        .prepare_cached("SELECT id FROM contexts WHERE origin=?")?
        .query_row([encoded], |r| r.get(0))?;
    if cache.len() >= CONTEXT_LIMIT {
        cache.clear();
    }
    cache.insert(key, id);
    Ok(id)
}

impl Index {
    /// An ordinary audit needs no durable key or published generation.
    pub fn temporary_audit(source: &Path, limit: usize) -> Result<Self> {
        Self::temporary(
            &source.canonicalize()?,
            limit,
            u64::MAX,
            AnalysisBudget::shared(),
            || Ok(()),
        )
        .map(|(index, _)| index)
    }

    /// The caller must authorize temporary storage separately from reading
    /// the capture. SQLite owns the unnamed database for this connection only.
    /// No path, rebuild or durable publication is possible through this API.
    pub fn temporary(
        source: &Path,
        max_packets: usize,
        max_bytes: u64,
        pool: &AnalysisBudget,
        authorize: impl Fn() -> Result<()>,
    ) -> Result<(Self, ImportSummary)> {
        authorize()?;
        let charge = pool.reserve(budget::INDEX_BYTES)?;
        let _job = pool.reserve(BUILD_BYTES)?;
        let meta = source.metadata()?;
        if !meta.is_file() || source.canonicalize()? != source {
            return Err(IndexError::Invalid(
                "expected an authorized canonical capture",
            ));
        }
        let fingerprint = stamp(&meta);
        let create = || -> Result<_> {
            // Empty filename invokes SQLite's private delete-on-close VFS mode.
            let db = crate::storage::ephemeral(Path::new(""))?;
            db.execute_batch(CACHE)?;
            db.execute_batch("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;")?;
            // SQLite returns an integer, SQLCipher returns decimal text.
            let page = db
                .query_row("PRAGMA page_size", [], |row| {
                    Ok(match row.get_ref(0)? {
                        rusqlite::types::ValueRef::Integer(n) => u64::try_from(n).ok(),
                        value => value.as_str().ok().and_then(|s| s.parse().ok()),
                    })
                })?
                .filter(|&n| n > 0)
                .ok_or(IndexError::Invalid("invalid index page size"))?;
            let pages = max_bytes / page;
            if pages == 0 {
                return Err(IndexError::TemporaryFull);
            }
            db.pragma_update(None, "max_page_count", pages.min(u64::from(u32::MAX - 1)))?;
            db.execute_batch(include_str!("schema.sql"))?;
            let mut summary = ImportSummary::default();
            import(
                &db,
                0,
                source,
                &fingerprint,
                Some(max_packets),
                &mut Observations::Summary(&mut summary),
                &authorize,
            )?;
            Generation::write(&db)?;
            db.execute_batch("PRAGMA query_only=ON")?;
            authorize()?;
            if !source
                .metadata()
                .is_ok_and(|current| stamp(&current) == fingerprint)
            {
                return Err(IndexError::Stale(0));
            }
            Ok((Self::from_connection(db, charge)?, summary))
        };
        create().map_err(|e| match e {
            IndexError::Sql(ref err)
                if err.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) =>
            {
                IndexError::TemporaryFull
            }
            other => other,
        })
    }

    /// Import into a private sibling file. A failed parse or cancelled build
    /// leaves the previous complete generation in place.
    pub fn build(path: &Path, sources: &[PathBuf], rebuild: bool) -> Result<Self> {
        Self::build_with(path, sources, rebuild, None, |_, _| {})
    }

    /// Create a new index with cancellation checks before work, during import
    /// and immediately before atomic publication. Never replace a file.
    /// Each source must be a canonical path approved by the caller.
    pub fn build_authorized(
        path: &Path,
        sources: &[PathBuf],
        authorize: impl Fn() -> Result<()>,
    ) -> Result<Self> {
        Self::build_checked(path, sources, false, None, |_, _| {}, Some(&authorize))
    }

    pub fn build_with(
        path: &Path,
        sources: &[PathBuf],
        rebuild: bool,
        max: Option<usize>,
        provisional: impl FnMut(u32, &DecodedFrame),
    ) -> Result<Self> {
        Self::build_checked(path, sources, rebuild, max, provisional, None)
    }

    fn build_checked(
        path: &Path,
        sources: &[PathBuf],
        rebuild: bool,
        max: Option<usize>,
        mut provisional: impl FnMut(u32, &DecodedFrame),
        guard: Option<&dyn Fn() -> Result<()>>,
    ) -> Result<Self> {
        let authorize = || guard.map_or(Ok(()), |check| check());
        authorize()?;
        if sources.is_empty() || sources.len() > MAX_SEGMENTS {
            return Err(IndexError::Invalid("expected 1 to 1024 capture segments"));
        }
        let replacing = if path.try_exists()? {
            if !rebuild {
                return Err(IndexError::Invalid(
                    "index exists; use --rebuild for a Fireshark index",
                ));
            }
            let original = path.symlink_metadata()?;
            if !original.is_file() {
                return Err(IndexError::Invalid(
                    "refusing to replace a non-regular file",
                ));
            }
            Some(stamp(&original))
        } else {
            None
        };
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut build_charge =
            AnalysisBudget::shared().reserve(budget::INDEX_BYTES + BUILD_BYTES)?;
        let _previous = replacing
            .as_ref()
            .map(|_| crate::storage::lease(path, false))
            .transpose()?;
        let key = crate::storage::Key::operator(replacing.is_none() || generation::legacy(path)?)?;
        let stage = staging::Stage::new(parent, path)?;
        let tmp = stage.file;
        let db = generation::database(tmp.path(), rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        key.unlock(&db)?;
        db.execute_batch(CACHE)?;
        db.execute_batch(
            "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA locking_mode=EXCLUSIVE;",
        )?;
        db.pragma_update(None, "application_id", MAGIC)?;
        db.pragma_update(None, "user_version", VERSION)?;
        db.execute_batch(include_str!("schema.sql"))?;
        if replacing.is_some() && !matches!(generation::replaceable(path, &db), Ok(true)) {
            return Err(IndexError::Invalid(
                "refusing to replace a non-index or modified index file. Build at a new path",
            ));
        }
        let mut seen = HashSet::new();
        let mut identities = Vec::new();
        for (i, selected) in sources.iter().enumerate() {
            authorize()?;
            let p = selected.canonicalize()?;
            if guard.is_some() && p != *selected {
                return Err(IndexError::Invalid("authorized source path changed"));
            }
            let meta = p.metadata()?;
            let fingerprint = stamp(&meta);
            if !meta.is_file() || !seen.insert(fingerprint.clone()) {
                return Err(IndexError::Invalid("duplicate or non-file segment"));
            }
            if replacing.is_some() && path.canonicalize()? == p {
                return Err(IndexError::Invalid("index cannot replace a source"));
            }
            let seg = i as u32;
            import(
                &db,
                seg,
                &p,
                &fingerprint,
                max,
                &mut Observations::First(&mut provisional),
                &authorize,
            )?;
            identities.push((p, fingerprint));
        }
        Generation::write(&db)?;
        db.close().map_err(|(_, err)| err)?;
        build_charge.shrink_to(budget::INDEX_BYTES);
        tmp.as_file().sync_all()?;
        // Never discover an invalid directory only after replacing a prior generation.
        // Carry the cache reservation through publication. A racing open
        // cannot consume it and make us report failure after the rename.
        let charge = Self::open_reserved(tmp.path(), build_charge)?._charge;
        authorize()?;
        for (i, (p, expected)) in identities.iter().enumerate() {
            if !p.metadata().is_ok_and(|meta| stamp(&meta) == *expected) {
                return Err(IndexError::Stale(i as u32));
            }
        }
        authorize()?;
        if let Some(original) = replacing {
            if !path
                .symlink_metadata()
                .is_ok_and(|meta| meta.is_file() && stamp(&meta) == original)
            {
                return Err(IndexError::Invalid(
                    "index changed during rebuild. Retry with the current index",
                ));
            }
            tmp.persist(path)
        } else {
            tmp.persist_noclobber(path)
        }
        .map_err(|e| e.error)?;
        Self::open_reserved(path, charge)
    }
}

enum Observations<'a> {
    First(&'a mut dyn FnMut(u32, &DecodedFrame)),
    Summary(&'a mut ImportSummary),
}

fn import(
    db: &Connection,
    seg: u32,
    path: &Path,
    fingerprint: &str,
    max: Option<usize>,
    observations: &mut Observations<'_>,
    authorize: &impl Fn() -> Result<()>,
) -> Result<()> {
    let mut reader = CaptureReader::open_for_analysis(path)?;
    let mut flows = Flows::default();
    let mut decoder = CaptureDecoder::default();
    let mut contexts = HashMap::new();
    let (mut frames, mut decoded) = (0u64, 0u64);
    let (mut first, mut last) = (None::<i64>, None::<i64>);
    let mut insert =
        db.prepare("INSERT INTO frames VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
    db.execute_batch("BEGIN")?;
    while let Some(frame) = reader.next() {
        if frames % 4096 == 0 {
            authorize()?;
        }
        if let Some(limit) = max
            && frames >= limit as u64
        {
            return Err(IndexError::Limit(limit));
        }
        let frame = frame?;
        frames += 1;
        if frame.captured_len() > MAX_FRAME {
            return Err(IndexError::Invalid("frame exceeds 16 MiB index limit"));
        }
        let origin = frame
            .origin()
            .ok_or(IndexError::Invalid("missing frame location"))?
            .clone();
        let context = context_id(db, &mut contexts, &origin)?;
        let ticks = origin.clock.map(|c| c.ticks as i64);
        let ts = frame
            .timestamp()
            .map(|t| {
                i64::try_from(t.as_nanos())
                    .map_err(|_| IndexError::Invalid("timestamp outside signed nanoseconds"))
            })
            .transpose()?;
        if let Some(t) = ts {
            first = Some(first.map_or(t, |v| v.min(t)));
            last = Some(last.map_or(t, |v| v.max(t)));
        }
        let head = reader.data_offset() - origin.record_offset;
        let (cap, wire) = (frame.captured_len(), frame.original_len());
        let mut packet = None;
        let mut stream = None;
        let mut replay = Replay::Ignore;
        let mut hello = None;
        let mut error = None;
        let mut src = None;
        let mut dst = None;
        let mut port = None;
        let mut issue = false;
        let mut unknown = false;
        let mut clear = None;
        let mut dns = None;
        let mut long_label = None;
        let mut txt = false;
        let mut nx = false;
        match decoder.decode(&frame) {
            Ok(p) => {
                let d = DecodedFrame::new(frame, p);
                stream = flows.assign(db, seg, &d, &origin)?;
                let d = d.with_stream_id(stream);
                match observations {
                    Observations::First(emit) if decoded == 0 => emit(seg, &d),
                    Observations::Summary(summary) => {
                        *summary.protocols.entry(d.summary().protocol).or_default() += 1;
                        summary.issues += d.packet().issues().len();
                    }
                    _ => {}
                }
                packet = Some(decoded);
                decoded += 1;
                super::query::record_tags(db, seg, &d, &origin, ts)?;
                let p = d.packet();
                replay = Replay::of(p);
                hello = facts::encode(seg, fingerprint, &d, replay)?;
                src = source_host(p.layers());
                dst = destination_host(p.layers());
                port = p.transport_ports().map(|(_, port)| port);
                issue = RuleSet::Current.has_issue(&d);
                unknown = d.summary().protocol.eq_ignore_ascii_case("unknown");
                clear = p
                    .cleartext()
                    .map(|c| serde_json::to_string(&c))
                    .transpose()?;
                if let Some(Layer::Dns(q)) = p.layers().last() {
                    if !q.is_response {
                        dns = q.query_name.clone();
                        long_label = Some(dns.as_ref().is_some_and(|s| {
                            s.split('.').any(|p| p.len() > DNS_TUNNEL_LONG_LABEL_LEN)
                        }));
                        txt = q.query_type == Some(16);
                    }
                    nx = q.is_response && q.rcode == NXDOMAIN_RCODE;
                }
            }
            Err(e) => {
                if let Observations::Summary(summary) = observations
                    && let fireshark_dissectors::CaptureDecodeError::UnsupportedLinkType(link) = &e
                {
                    *summary.unsupported.entry(*link).or_default() += 1;
                }
                error = Some(e.to_string());
            }
        }
        insert.execute(params![
            seg,
            frames,
            packet,
            stream,
            ts,
            origin.record_offset,
            head,
            cap,
            wire,
            context,
            ticks,
            error,
            src,
            dst,
            port,
            issue,
            unknown,
            clear,
            dns,
            long_label,
            txt,
            nx,
            replay as u8,
            hello
        ])?;
        if frames.is_multiple_of(BATCH) {
            db.execute_batch("COMMIT; BEGIN")?;
        }
    }
    flows.flush(db, seg)?;
    let source = reader
        .into_evidence()
        .ok_or(IndexError::Invalid("incomplete source"))?;
    db.execute(
        "INSERT INTO segments VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        params![
            seg,
            path.to_str()
                .ok_or(IndexError::Invalid("source path must be UTF-8"))?,
            fingerprint,
            source.sha256,
            source.bytes,
            frames,
            decoded,
            flows.next,
            source.reports.drops.len(),
            first,
            last
        ],
    )?;
    db.execute_batch("COMMIT")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn flow_lookup_seeks_the_tuple_even_for_an_empty_index() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let plan: String = db
            .query_row(
                &format!("EXPLAIN QUERY PLAN {LATEST}"),
                params![0, "absent"],
                |r| r.get(3),
            )
            .unwrap();
        assert!(
            plan.contains("latest") && plan.contains("tuple=?"),
            "{plan}"
        );
    }
}
