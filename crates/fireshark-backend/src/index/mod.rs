//! Derived SQLite indexes for immutable, user-selected capture segments.
//! Only the builder writes. Completed indexes are published atomically.
mod build;
mod facts;
mod filtered;
mod generation;
mod query;
mod staging;
pub use build::ImportSummary;
pub use filtered::FilterGrant;
pub use generation::Generation;
pub use query::{ConnectionSummary, Gap, Hit, IndexQuery, SearchPage, Unavailable};

use crate::budget::{self, AnalysisBudget, BudgetError, Reservation};
use crate::reference::stamp;
use crate::reread::{RereadError, restore};
use fireshark_core::{DecodedFrame, Frame, FrameOrigin};
use rusqlite::Connection;
use schemars::JsonSchema;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use thiserror::Error;

const VERSION: i64 = 4;
const MAGIC: i64 = 0x4653484b;
const CACHE: &str = "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-16384; PRAGMA mmap_size=0;";
const MAX_SEGMENTS: usize = 1024;
const MAX_FRAME: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum IndexError {
    #[error(transparent)]
    Budget(#[from] BudgetError),
    #[error(
        "temporary index full. Check free disk space and the workspace temporary index byte limit"
    )]
    TemporaryFull,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Filter(#[from] fireshark_filter::FilterError),
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error(transparent)]
    Capture(#[from] fireshark_file::CaptureError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("segment {0} changed or is unavailable; rebuild from the original captures")]
    Stale(u32),
    #[error(
        "incompatible or incomplete index generation. Run index build --rebuild with the original captures in order"
    )]
    Rebuild,
    #[error("{0}")]
    Invalid(&'static str),
    #[error("capture exceeds maximum packet count ({0})")]
    Limit(usize),
    #[error("packet detail unavailable: incomplete context for the TLS hello")]
    IncompleteContext,
}
pub type Result<T> = std::result::Result<T, IndexError>;

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Segment {
    pub generation: Generation,
    pub segment: u32,
    pub source: String,
    pub sha256: String,
    pub bytes: u64,
    pub frames: u64,
    pub decoded: u64,
    pub streams: u32,
    pub drop_reports: usize,
    pub first_ns: Option<String>,
    pub last_ns: Option<String>,
    #[serde(skip)]
    path: PathBuf,
    #[serde(skip)]
    stamp: String,
}
impl Segment {
    pub(super) fn check(&self) -> Result<()> {
        if std::fs::metadata(&self.path).is_ok_and(|m| stamp(&m) == self.stamp) {
            Ok(())
        } else {
            Err(IndexError::Stale(self.segment))
        }
    }
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct AuditPage {
    pub segment: u32,
    pub sha256: String,
    pub findings: Vec<IndexedFinding>,
    pub next_offset: Option<usize>,
}
#[derive(Debug, Serialize, JsonSchema)]
pub struct IndexedFinding {
    #[serde(flatten)]
    pub finding: crate::Finding,
    pub frame_numbers: Vec<u64>,
}

impl Index {
    pub fn audit_page(
        &self,
        segment: u32,
        profile: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<AuditPage> {
        if !(1..=1000).contains(&limit) {
            return Err(IndexError::Invalid("limit must be 1 to 1000"));
        }
        let s = self.checked_segment(segment)?;
        let mut page = AuditPage {
            segment,
            sha256: s.sha256.clone(),
            findings: Vec::new(),
            next_offset: None,
        };
        let mut skip = offset;
        self.visit_findings(segment, profile, |finding| {
            if skip > 0 {
                skip -= 1;
                return Ok(true);
            }
            if page.findings.len() == limit {
                page.next_offset = Some(offset + limit);
                return Ok(false);
            }
            let mut frame_numbers = Vec::new();
            for e in &finding.evidence {
                frame_numbers.extend(self.frame_numbers(segment, &e.packet_indexes)?);
            }
            page.findings.push(IndexedFinding {
                finding,
                frame_numbers,
            });
            Ok(true)
        })?;
        Ok(page)
    }
}

pub struct Index {
    pub(crate) db: Connection,
    segments: Vec<Segment>,
    _charge: Reservation,
    _lease: Option<crate::storage::Lease>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct PacketDetail {
    pub segment: u32,
    pub sha256: String,
    pub packet_index: usize,
    pub stream_id: Option<u32>,
    pub frame: crate::FrameReference,
    pub protocol: String,
    pub source: String,
    pub destination: String,
    pub layers: Vec<String>,
    pub issues: Vec<crate::case::CaseIssue>,
}

impl Index {
    pub fn open(path: &Path) -> Result<Self> {
        let charge = AnalysisBudget::shared().reserve(budget::INDEX_BYTES)?;
        Self::open_reserved(path, charge)
    }

    fn open_reserved(path: &Path, charge: Reservation) -> Result<Self> {
        let lease = crate::storage::lease(path, false)?;
        let (db, version) = generation::open(path, false)?;
        if version != VERSION {
            return Err(IndexError::Rebuild);
        }
        let mut index = Self::from_connection(db, charge)?;
        index._lease = Some(lease);
        Ok(index)
    }

    pub fn maintain(path: &Path, operation: crate::storage::Maintenance) -> Result<()> {
        let file = crate::storage::lease(path, true)?;
        let schema = Connection::open_in_memory()?;
        schema.execute_batch(include_str!("schema.sql"))?;
        if !generation::replaceable(path, &schema)? {
            return Err(IndexError::Invalid("refusing to alter a modified index"));
        }
        let db = generation::database(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        crate::storage::Key::operator(false)?.unlock(&db)?;
        operation.run(db, &file, path)?;
        Ok(())
    }

    fn from_connection(db: Connection, charge: Reservation) -> Result<Self> {
        let generation = Generation::read(&db)?;
        let mut directory = db.prepare(
            "SELECT segment,path,stamp,sha,bytes,frames,decoded,streams,drops,first_ns,last_ns
             FROM segments ORDER BY segment LIMIT ?",
        )?;
        let segments = directory
            .query_map([MAX_SEGMENTS + 1], |r| {
                let path = PathBuf::from(r.get::<_, String>(1)?);
                let source = path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                let first_ns = r.get::<_, Option<i64>>(9)?.map(|t| t.to_string());
                let last_ns = r.get::<_, Option<i64>>(10)?.map(|t| t.to_string());
                Ok(Segment {
                    generation: generation.clone(),
                    segment: r.get(0)?,
                    source,
                    path,
                    stamp: r.get(2)?,
                    sha256: r.get(3)?,
                    bytes: r.get(4)?,
                    frames: r.get(5)?,
                    decoded: r.get(6)?,
                    streams: r.get(7)?,
                    drop_reports: r.get(8)?,
                    first_ns,
                    last_ns,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(directory);
        if segments.is_empty()
            || segments.len() > MAX_SEGMENTS
            || segments
                .iter()
                .enumerate()
                .any(|(i, s)| s.segment as usize != i)
        {
            return Err(IndexError::Invalid("invalid segment directory"));
        }
        Ok(Self {
            db,
            segments,
            _charge: charge,
            _lease: None,
        })
    }

    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// Untrusted paths recorded by the builder. Compare these with the operator's
    /// selections before any operation that could consult the source files.
    pub fn source_paths(&self) -> impl Iterator<Item = &Path> {
        self.segments.iter().map(|s| s.path.as_path())
    }

    pub(crate) fn checked_segment(&self, id: u32) -> Result<&Segment> {
        let s = self
            .segments
            .get(id as usize)
            .ok_or(IndexError::Invalid("unknown segment"))?;
        s.check()?;
        Ok(s)
    }

    /// Expensive explicit verification, independent of the fast file identity check.
    pub fn verify(&self) -> Result<()> {
        let status: String = self
            .db
            .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
        if status != "ok" {
            return Err(IndexError::Invalid("invalid SQLite index"));
        }
        for s in &self.segments {
            s.check()?;
            let mut f = File::open(&s.path)?;
            let mut hash = Sha256::new();
            if io::copy(&mut f, &mut hash)? != s.bytes
                || format!("{:x}", hash.finalize()) != s.sha256
            {
                return Err(IndexError::Stale(s.segment));
            }
            s.check()?;
        }
        // An earlier source can change while a later source is being hashed.
        self.segments.iter().try_for_each(Segment::check)
    }

    /// Reopen only an explicitly selected source. Never follow a packet read
    /// request to a different file solely because a database names that file.
    pub fn decode(
        &self,
        segment: u32,
        number: u64,
        source: &Path,
    ) -> Result<(usize, DecodedFrame)> {
        let s = self.checked_segment(segment)?;
        if source.canonicalize()? != s.path {
            return Err(IndexError::Invalid(
                "source does not match the selected segment",
            ));
        }
        let mut file = File::open(source)?;
        if stamp(&file.metadata()?) != s.stamp {
            return Err(IndexError::Stale(segment));
        }
        let result = self.decode_file(s, number, &mut file)?;
        s.check()?;
        Ok(result)
    }

    fn decode_file(
        &self,
        s: &Segment,
        number: u64,
        file: &mut File,
    ) -> Result<(usize, DecodedFrame)> {
        let (packet, stream, frame) = self.read_frame(s, number, file)?;
        let (role, fact) = self.hello_fact(s, number, &frame)?;
        let decoded = restore(&frame, role, fact.as_ref()).map_err(|error| match error {
            RereadError::Decode => IndexError::Invalid("frame no longer decodes"),
            RereadError::Incomplete => IndexError::IncompleteContext,
        })?;
        Ok((
            packet,
            DecodedFrame::new(frame, decoded).with_stream_id(stream),
        ))
    }

    fn read_frame(
        &self,
        s: &Segment,
        number: u64,
        file: &mut File,
    ) -> Result<(usize, Option<u32>, Frame)> {
        let mut statement = self.db.prepare_cached(
            "SELECT f.packet,f.stream,f.record,f.head,f.cap,f.wire,f.ticks,c.origin
             FROM frames f JOIN contexts c ON f.context=c.id WHERE f.seg=?1 AND f.number=?2",
        )?;
        let row = statement.query_row([u64::from(s.segment), number], |r| {
            Ok((
                r.get::<_, Option<usize>>(0)?,
                r.get::<_, Option<u32>>(1)?,
                r.get::<_, u64>(2)?,
                r.get::<_, u64>(3)?,
                r.get::<_, usize>(4)?,
                r.get::<_, usize>(5)?,
                r.get::<_, Option<i64>>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;
        let (packet, stream, record, head, cap, wire, ticks, context) = row;
        let packet = packet.ok_or(IndexError::Invalid("frame was skipped during decoding"))?;
        let offset = record
            .checked_add(head)
            .ok_or(IndexError::Invalid("invalid offset"))?;
        if !matches!(head, 12 | 16 | 28)
            || cap > MAX_FRAME
            || offset > s.bytes
            || cap as u64 > s.bytes - offset
        {
            return Err(IndexError::Invalid("invalid frame extent"));
        }
        file.seek(SeekFrom::Start(offset))?;
        let mut data = vec![0; cap];
        file.read_exact(&mut data)?;
        let mut origin: FrameOrigin = serde_json::from_str(&context)?;
        origin.frame_number = number;
        origin.record_offset = record;
        if let Some(clock) = &mut origin.clock {
            clock.ticks = ticks.ok_or(IndexError::Invalid("missing ticks"))? as u64;
        }
        let mut builder = Frame::builder().data(data).original_len(wire);
        if let Some(ts) = origin.clock.and_then(|c| c.duration()) {
            builder = builder.timestamp(ts);
        }
        let frame = builder
            .origin(origin)
            .build()
            .map_err(|_| IndexError::Invalid("invalid frame lengths"))?;
        Ok((packet, stream, frame))
    }

    pub fn detail(&self, segment: u32, number: u64, source: &Path) -> Result<PacketDetail> {
        let (packet_index, p) = self.decode(segment, number, source)?;
        let summary = p.summary();
        Ok(PacketDetail {
            segment,
            sha256: self.segments[segment as usize].sha256.clone(),
            packet_index,
            stream_id: p.stream_id(),
            frame: crate::FrameReference::from_frame(p.frame())
                .ok_or(IndexError::Invalid("missing frame location"))?,
            protocol: summary.protocol,
            source: summary.source,
            destination: summary.destination,
            layers: p
                .packet()
                .layer_names()
                .into_iter()
                .map(String::from)
                .collect(),
            issues: p
                .packet()
                .issues()
                .iter()
                .map(|i| crate::case::CaseIssue {
                    kind: i.kind().to_string(),
                    offset: i.offset(),
                })
                .collect(),
        })
    }
}
