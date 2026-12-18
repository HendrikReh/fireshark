//! Rotate encrypted, independently readable pcapng sections on the monitor clock.
pub(crate) mod gaps;
mod seal;
use super::*;
use crate::{
    crypto::Key,
    store::{Record, Store},
};
use fireshark_core::{CaptureInterface, FrameOrigin};
use pcap_file::{
    Endianness,
    pcapng::{
        PcapNgWriter,
        blocks::interface_description::{InterfaceDescriptionBlock, InterfaceDescriptionOption},
    },
};
use rusqlite::params;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketPolicy {
    pub key_file: PathBuf,
    pub max_bytes: u64,
    pub max_age_secs: u64,
    pub segment_bytes: u64,
    pub rotate_secs: u64,
    pub export_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct PacketStats {
    #[cfg(feature = "replay-profile")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_profile: Option<Box<crate::profile::WriterProfile>>,
    pub segments: u64,
    pub stored_frames: u64,
    pub expired_segments: u64,
    pub storage_loss: u64,
    #[serde(default)]
    pub writer_queue_loss: u64,
    #[serde(default)]
    pub writer_batches: u64,
    #[serde(default)]
    pub largest_batch_frames: usize,
    #[serde(default)]
    pub largest_batch_bytes: usize,
    pub gaps: Vec<Gap>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Gap {
    pub start_ms: u64,
    pub end_ms: u64,
    pub reason: String,
    pub count: Option<u64>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct Segment {
    pub id: u64,
    pub run: String,
    pub first_ms: u64,
    pub last_ms: u64,
    pub frames: u64,
    pub pinned: bool,
    pub sha256: String,
}
#[derive(Serialize, JsonSchema)]
pub struct Window {
    /// Time sleeping in the packet SQLite busy handler for this query.
    #[cfg(feature = "replay-profile")]
    pub lock_wait_ns: u64,
    pub first_ms: Option<u64>,
    pub last_ms: Option<u64>,
    pub segments: Vec<Segment>,
    pub next_after: Option<u64>,
    pub recent_gaps: Vec<Gap>,
}
#[derive(Clone, Copy, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Interval {
    pub start_ms: u64,
    pub end_ms: u64,
}
impl Interval {
    fn check(&self) -> Result<()> {
        if self.start_ms > self.end_ms || self.end_ms > i64::MAX as u64 {
            return Err(Error::Invalid("invalid incident interval"));
        }
        Ok(())
    }
}
#[derive(Debug, Serialize, JsonSchema)]
pub struct Incident {
    pub start_ms: u64,
    pub end_ms: u64,
    pub segments: u64,
    pub frames: u64,
    pub sha256: Option<String>,
}

impl PacketPolicy {
    pub(crate) fn validate(&self, snap: u32) -> Result<()> {
        store::validate(self.max_bytes, self.max_age_secs)?;
        if self.rotate_secs == 0
            || self.rotate_secs > self.max_age_secs.min(3600)
            || !(u64::from(snap) + 512..=self.max_bytes.saturating_div(4).min(4_194_304))
                .contains(&self.segment_bytes)
            || !self.key_file.is_absolute()
            || self.export_path.as_ref().is_some_and(|p| !p.is_absolute())
        {
            return Err(Error::Invalid(
                "packet segments require absolute paths, snaplen + 512 through min(4 MiB, budget/4) bytes and 1–min(3600, age) seconds",
            ));
        }
        Ok(())
    }

    fn open(&self, dir: &Path, create: bool) -> Result<(Store, Key)> {
        let key = Key::load(&self.key_file, dir)?;
        let store = Store::open(
            dir,
            "packets.sqlite",
            self.max_bytes,
            self.max_age_secs,
            create,
        )?;
        if create {
            store.db.execute_batch("CREATE TABLE IF NOT EXISTS key_id(id INTEGER PRIMARY KEY CHECK(id=1), digest BLOB)")?;
            store
                .db
                .execute("INSERT OR IGNORE INTO key_id VALUES(1,?)", [key.id])?;
        }
        if !store
            .db
            .query_row("SELECT digest=? FROM key_id WHERE id=1", [key.id], |r| {
                r.get::<_, bool>(0)
            })?
        {
            return Err(Error::Invalid("wrong packet key"));
        }
        Ok((store, key))
    }
}

/// Only fields used by the pcapng writer cross the recording queue.
/// Producer metadata and the frame's owned buffers stay on the decode side.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Origin {
    section_id: u32,
    interface_id: u32,
    interface: CaptureInterface,
}

impl From<&FrameOrigin> for Origin {
    fn from(o: &FrameOrigin) -> Self {
        Self {
            section_id: o.section_id,
            interface_id: o.interface_id,
            interface: o.interface.clone(),
        }
    }
}

impl Origin {
    pub fn matches(&self, o: &FrameOrigin) -> bool {
        self.section_id == o.section_id
            && self.interface_id == o.interface_id
            && self.interface == o.interface
    }
}

pub(crate) struct Snapshot {
    ticks: u64,
    has_time: bool,
    original_len: u32,
    // The monitor grant limits captured bytes to 65,535. The original
    // wire length is independent and can be larger.
    pub len: u16,
    pub received: u64,
}

impl Snapshot {
    #[inline]
    pub fn from_frame(f: &Frame, received: u64) -> Result<(&FrameOrigin, Self)> {
        let o = f
            .origin()
            .ok_or(Error::Invalid("missing frame coordinates"))?;
        let ticks = f.timestamp().and_then(|t| u64::try_from(t.as_nanos()).ok());
        Ok((
            o,
            Self {
                ticks: ticks.unwrap_or_default(),
                has_time: ticks.is_some(),
                original_len: f
                    .original_len()
                    .try_into()
                    .map_err(|_| Error::Invalid("wire length overflow"))?,
                len: f
                    .data()
                    .len()
                    .try_into()
                    .map_err(|_| Error::Invalid("capture length overflow"))?,
                received,
            },
        ))
    }
}

struct Batch {
    writer: PcapNgWriter<Vec<u8>>,
    origin: Origin,
    first: u64,
    last: u64,
    frames: u64,
}

impl Batch {
    fn start(origin: &Origin, now: u64, snap: u32, mut buffer: Vec<u8>) -> Result<Self> {
        let interface = &origin.interface;
        let order = if interface.little_endian {
            Endianness::Little
        } else {
            Endianness::Big
        };
        buffer.clear();
        buffer.resize(crypto::PREFIX, 0);
        let mut writer = PcapNgWriter::with_endianness(buffer, order)?;
        let mut options = vec![InterfaceDescriptionOption::IfTsResol(9)];
        if let Some(name) = interface.name.as_deref().filter(|n| n.len() <= 255) {
            options.push(InterfaceDescriptionOption::IfName(name.into()));
        }
        writer.write_pcapng_block(InterfaceDescriptionBlock {
            linktype: interface.link_type.into(),
            snaplen: snap,
            options,
        })?;
        Ok(Self {
            writer,
            origin: origin.clone(),
            first: now,
            last: now,
            frames: 0,
        })
    }
    fn push(&mut self, meta: &Snapshot, data: &[u8]) -> Result<()> {
        // Each section has exactly one interface at nanosecond resolution
        // and no per-packet options. Append the enhanced packet block in
        // one pass, including the repeated size and zero alignment bytes.
        let cap =
            u32::try_from(data.len()).map_err(|_| Error::Invalid("capture length overflow"))?;
        let size = cap
            .checked_add(35)
            .ok_or(Error::Invalid("packet block too large"))?
            & !3;
        let words = [
            6,
            size,
            0,
            (meta.ticks >> 32) as u32,
            meta.ticks as u32,
            cap,
            meta.original_len,
        ];
        let header = if self.origin.interface.little_endian {
            words.map(u32::to_le_bytes)
        } else {
            words.map(u32::to_be_bytes)
        };
        let buffer = self.writer.get_mut();
        buffer.extend_from_slice(header.as_flattened());
        buffer.extend_from_slice(data);
        buffer.extend_from_slice(&[0; 3][..(size - 32 - cap) as usize]);
        buffer.extend_from_slice(&header[1]);
        self.frames += 1;
        self.last = meta.received;
        Ok(())
    }
}

pub(crate) struct Recorder {
    policy: PacketPolicy,
    gaps: gaps::Log,
    run: String,
    snap: u32,
    store: Store,
    key: Arc<Key>,
    sealer: Option<seal::Sealer>,
    batch: Option<Batch>,
    // The writer returns this same allocation after each flush.
    buffer: Vec<u8>,
    last_tick: u64,
    last_expiry: u64,
    queue: u64,
    kernel: Option<u64>,
}

impl Recorder {
    pub fn new(
        policy: &PacketPolicy,
        dir: &Path,
        run: &str,
        snap: u32,
        stats: &mut PacketStats,
    ) -> Result<Self> {
        let (store, key) = policy.open(dir, true)?;
        let now = now_ms();
        stats.expired_segments += store.expire(now)?;
        Ok(Self {
            policy: policy.clone(),
            gaps: gaps::Log::open(dir)?,
            run: run.into(),
            snap,
            store,
            key: Arc::new(key),
            sealer: None,
            batch: None,
            buffer: Vec::with_capacity(policy.segment_bytes as usize + crypto::OVERHEAD),
            last_tick: now,
            last_expiry: now,
            queue: 0,
            kernel: None,
        })
    }

    pub(crate) fn writer_loss(
        &mut self,
        stats: &mut PacketStats,
        first: u64,
        last: u64,
        n: u64,
    ) -> Result<()> {
        // Keep a single loss synchronous. Subsequent writer gaps can
        // overlap preparation even before the first database eviction.
        let overlap = stats.writer_queue_loss != 0;
        stats.writer_queue_loss += n;
        stats.storage_loss += n;
        self.gaps.record(
            stats,
            Gap {
                start_ms: first,
                end_ms: last,
                reason: "writer_queue_loss".into(),
                count: Some(n),
            },
            overlap,
        )
    }

    fn gap(
        &mut self,
        stats: &mut PacketStats,
        start_ms: u64,
        end_ms: u64,
        reason: &str,
        count: Option<u64>,
    ) -> Result<()> {
        let gap = Gap {
            start_ms,
            end_ms,
            reason: reason.into(),
            count,
        };
        self.gaps.record(stats, gap, false)
    }

    #[cfg(test)]
    pub fn push(&mut self, f: &Frame, now: u64, stats: &mut PacketStats) -> Result<()> {
        let (origin, meta) = Snapshot::from_frame(f, now)?;
        self.record(&origin.into(), &meta, f.data(), stats)
    }

    pub fn record(
        &mut self,
        origin: &Origin,
        o: &Snapshot,
        data: &[u8],
        stats: &mut PacketStats,
    ) -> Result<()> {
        let now = o.received;
        if let Some(b) = &self.batch
            && (&b.origin != origin
                || now < b.last
                || now.saturating_sub(b.first) >= self.policy.rotate_secs * 1000
                || (b.writer.get_ref().len() - crypto::PREFIX + data.len() + 36) as u64
                    > self.policy.segment_bytes)
        {
            writer_span!(rotation, self.flush(stats))?;
        }
        if self.batch.is_none() {
            self.batch = Some(Batch::start(
                origin,
                now,
                self.snap,
                std::mem::take(&mut self.buffer),
            )?);
        }
        if let Some(b) = &mut self.batch {
            if !o.has_time {
                stats.storage_loss += 1;
                return self.gap(stats, now, now, "missing_packet_time", Some(1));
            }
            b.push(o, data)?;
        }
        Ok(())
    }

    pub fn tick(
        &mut self,
        now: u64,
        queue: u64,
        kernel: Option<&source::Kernel>,
        stats: &mut PacketStats,
    ) -> Result<()> {
        if let Some(b) = &self.batch
            && now.saturating_sub(b.first) >= self.policy.rotate_secs * 1000
        {
            self.flush(stats)?;
        }
        self.gaps.wait()?;
        if now.saturating_sub(self.last_expiry) >= 1000 {
            stats.expired_segments += self.store.expire(now)?;
            self.last_expiry = now;
        }
        if now.saturating_sub(self.last_tick) > 2000 || now < self.last_tick {
            self.gap(
                stats,
                self.last_tick.min(now),
                self.last_tick.max(now),
                "clock_or_worker_gap",
                None,
            )?;
        }
        if queue > self.queue {
            self.gap(
                stats,
                self.last_tick,
                now,
                "queue_loss",
                Some(queue - self.queue),
            )?;
        }
        self.queue = queue;
        if let Some(k) = kernel {
            let previous = self.kernel.unwrap_or(0);
            if k.dropped > previous {
                self.gap(
                    stats,
                    self.last_tick,
                    now,
                    "kernel_loss",
                    Some(k.dropped - previous),
                )?;
            }
            self.kernel = Some(k.dropped);
        }
        self.last_tick = now;
        Ok(())
    }

    pub fn flush(&mut self, stats: &mut PacketStats) -> Result<()> {
        let Some(batch) = self.batch.take() else {
            return self.gaps.wait();
        };
        self.buffer = batch.writer.into_inner();
        if batch.frames == 0 {
            return self.gaps.wait();
        }
        let mut row = Record {
            run: &self.run,
            first: batch.first,
            last: batch.last,
            frames: batch.frames,
            data: &[],
        };
        // Keep initial fill serial. Starting another thread for a short
        // burst can delay both the decoder and the first few commits.
        let large_rotation = self.buffer.len() >= 512 * 1024 && stats.expired_segments > 0;
        if large_rotation && self.sealer.is_none() {
            self.sealer = seal::Sealer::spawn(self.key.clone(), self.run.clone()).ok();
        }
        let result = if large_rotation && let Some(sealer) = &self.sealer {
            sealer.replace(
                &mut self.store,
                row,
                &mut self.buffer,
                &mut stats.expired_segments,
                &mut self.gaps,
            )
        } else {
            writer_span!(seal, self.key.seal(&row, &mut self.buffer))?;
            #[cfg(test)]
            profile::sealed();
            self.gaps.wait()?;
            row.data = &self.buffer;
            writer_span!(
                store,
                self.store.append(&[row], &mut stats.expired_segments)
            )
        };
        match result {
            Ok(()) => {
                stats.stored_frames += batch.frames;
                stats.segments += 1;
            }
            Err(Error::Database(e))
                if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) =>
            {
                stats.storage_loss += batch.frames;
                self.gap(
                    stats,
                    batch.first,
                    batch.last,
                    "storage_pressure",
                    Some(batch.frames),
                )?;
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }
}

fn digest_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(64);
    for &byte in digest {
        text.push(HEX[usize::from(byte >> 4)] as char);
        text.push(HEX[usize::from(byte & 15)] as char);
    }
    text
}

impl Grant {
    fn recordings(&self) -> Result<(Store, Key)> {
        let p = self
            .packets
            .as_ref()
            .ok_or(Error::Invalid("packet history disabled"))?;
        p.validate(self.snaplen)?;
        let (store, key) = p.open(&self.directory, false)?;
        store.expire(now_ms())?;
        Ok((store, key))
    }

    pub fn window(&self, after: u64) -> Result<Window> {
        #[cfg(feature = "replay-profile")]
        let previous = crate::profile::lock_wait_ns();
        let (mut store, _) = self.recordings()?;
        let tx = store.db.transaction()?;
        let (first_ms, last_ms) =
            tx.query_row("SELECT min(first),max(last) FROM records", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        // SQL substr(data, ...) can materialize each encrypted section
        // while holding the read lock. Reuse a read-only blob handle to
        // fetch only the digest in this same metadata snapshot.
        let mut stmt = tx.prepare(
            "SELECT id,run,first,last,frames,NOT EXISTS (SELECT 1 FROM evictable e WHERE e.id=records.id)
             FROM records WHERE id>? ORDER BY id LIMIT 101",
        )?;
        let mut blob: Option<rusqlite::blob::Blob<'_>> = None;
        let mut rows = stmt.query([after])?;
        let mut segments = Vec::new();
        let mut next_after = None;
        while let Some(r) = rows.next()? {
            if segments.len() == 100 {
                next_after = segments.last().map(|s: &Segment| s.id);
                break;
            }
            let id: i64 = r.get(0)?;
            let data = match &mut blob {
                Some(handle) => {
                    handle.reopen(id)?;
                    handle
                }
                None => blob.insert(tx.blob_open("main", "records", "data", id, true)?),
            };
            let mut digest = [0; 32];
            data.read_at_exact(&mut digest, 0)?;
            segments.push(Segment {
                id: r.get(0)?,
                run: r.get(1)?,
                first_ms: r.get(2)?,
                last_ms: r.get(3)?,
                frames: r.get(4)?,
                pinned: r.get(5)?,
                sha256: digest_hex(&digest),
            });
        }
        // Gap publication is independent of SQLite. Release the snapshot
        // before opening or parsing that file.
        drop(rows);
        drop(blob);
        drop(stmt);
        tx.commit()?;
        Ok(Window {
            #[cfg(feature = "replay-profile")]
            lock_wait_ns: crate::profile::lock_wait_ns() - previous,
            first_ms,
            last_ms,
            segments,
            next_after,
            recent_gaps: gaps::recent(&self.directory)?,
        })
    }

    pub fn pin(&self, range: Interval) -> Result<Incident> {
        range.check()?;
        let (mut store, _) = self.recordings()?;
        let tx = store.db.transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO pins VALUES(?,?)",
            params![range.start_ms, range.end_ms],
        )?;
        let (segments, frames) = tx.query_row(
            "SELECT count(*),coalesce(sum(frames),0) FROM records WHERE last>=? AND first<=?",
            params![range.start_ms, range.end_ms],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        tx.commit()?;
        Ok(Incident {
            start_ms: range.start_ms,
            end_ms: range.end_ms,
            segments,
            frames,
            sha256: None,
        })
    }

    pub fn export(&self, range: Interval) -> Result<Incident> {
        range.check()?;
        let path = self
            .packets
            .as_ref()
            .and_then(|p| p.export_path.as_ref())
            .ok_or(Error::Invalid("missing export_path"))?;
        let parent = path.parent().ok_or(Error::Invalid("invalid export path"))?;
        if parent
            .canonicalize()?
            .starts_with(self.directory.canonicalize()?)
            || path.try_exists()?
        {
            return Err(Error::Invalid(
                "select a new export outside the recording directory",
            ));
        }
        let (store, key) = self.recordings()?;
        // Never hold a SQLite read lock during a large export. Pinned records
        // are immutable. Freeze the high-water mark to exclude later writes.
        let (last_id, expected): (u64, u64) = store.db.query_row(
            "SELECT coalesce(max(id),0),count(*) FROM records WHERE last>=? AND first<=?",
            params![range.start_ms, range.end_ms],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if expected == 0 {
            return Err(Error::Invalid("no retained segments in interval"));
        }
        let mut stmt=store.db.prepare("SELECT id,run,first,last,frames,data FROM records WHERE id>? AND id<=?
            AND last>=? AND first<=? AND NOT EXISTS (SELECT 1 FROM evictable e WHERE e.id=records.id) ORDER BY id LIMIT 1")?;
        let mut output = tempfile::NamedTempFile::new_in(parent)?;
        let mut hash = Sha256::new();
        let mut cursor = 0;
        let mut frames = 0;
        for _ in 0..expected {
            let (id, run, first, last, n, body): (u64, String, u64, u64, u64, Vec<u8>) = stmt
                .query_row(
                    params![cursor, last_id, range.start_ms, range.end_ms],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        Error::Invalid("pin the entire interval before export")
                    }
                    e => e.into(),
                })?;
            let row = Record {
                run: &run,
                first,
                last,
                frames: n,
                data: &[],
            };
            let mut body = Zeroizing::new(body);
            let section = key.decrypt(&row, &mut body)?;
            hash.update(section);
            output.write_all(section)?;
            cursor = id;
            frames += n;
        }
        output.as_file().sync_all()?;
        output.persist_noclobber(path).map_err(|e| e.error)?;
        Ok(Incident {
            start_ms: range.start_ms,
            end_ms: range.end_ms,
            segments: expected,
            frames,
            sha256: Some(format!("{:x}", hash.finalize())),
        })
    }
}

#[cfg(test)]
pub(crate) mod profile;

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn setup() -> (tempfile::TempDir, Grant) {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("data");
        private_dir(&d, true).unwrap();
        let key = t.path().join("key");
        keygen(&key).unwrap();
        let g=serde_json::from_value(serde_json::json!({"directory":d,"source":{"kind":"replay","path":"/unused"},"duration_secs":2,"snaplen":4096,
            "packets":{"max_bytes":65536,"max_age_secs":60,"segment_bytes":8192,"rotate_secs":1,"key_file":key,"export_path":t.path().join("out")}})).unwrap();
        (t, g)
    }
    pub(super) fn sample() -> Frame {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/smoke/apple-history.pcapng");
        let f = fireshark_file::CaptureReader::open(path)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        Frame::builder()
            .origin(f.origin().unwrap().clone())
            .timestamp(f.timestamp().unwrap())
            .data(vec![42; 3000])
            .original_len(3000)
            .build()
            .unwrap()
    }

    #[test]
    fn compact_snapshots_keep_clock_limits_and_full_wire_lengths() {
        let seed = sample();
        let make = |time| {
            let frame = Frame::builder()
                .origin(seed.origin().unwrap().clone())
                .data(vec![0; 65535])
                .original_len(u32::MAX as usize);
            match time {
                Some(t) => frame.timestamp(t),
                None => frame,
            }
            .build()
            .unwrap()
        };
        for ticks in [0, u64::MAX] {
            let (_, meta) =
                Snapshot::from_frame(&make(Some(Duration::from_nanos(ticks))), 1).unwrap();
            assert!(meta.has_time);
            assert_eq!(
                (meta.ticks, meta.len, meta.original_len),
                (ticks, u16::MAX, u32::MAX)
            );
        }
        let (_tmp, mut grant) = setup();
        let policy = grant.packets.as_mut().unwrap();
        policy.max_bytes = 1 << 20;
        policy.segment_bytes = 1 << 17;
        let mut stats = PacketStats::default();
        let mut recorder =
            Recorder::new(policy, &grant.directory, "clock", 65535, &mut stats).unwrap();
        for t in [
            None,
            Some(Duration::from_nanos(u64::MAX) + Duration::from_nanos(1)),
        ] {
            recorder.push(&make(t), 1, &mut stats).unwrap();
        }
        recorder.flush(&mut stats).unwrap();
        assert_eq!((stats.storage_loss, stats.stored_frames), (2, 0));
        assert_eq!(stats.gaps.len(), 2);
        assert!(
            stats
                .gaps
                .iter()
                .all(|gap| gap.reason == "missing_packet_time")
        );
    }

    #[test]
    fn packet_blocks_match_the_reference_writer_in_both_byte_orders() {
        use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
        let frame = sample();
        let (source, mut meta) = Snapshot::from_frame(&frame, 42).unwrap();
        let mut origin = Origin::from(source);
        for little in [false, true] {
            origin.interface.little_endian = little;
            let mut actual = Batch::start(&origin, 42, 65535, Vec::new()).unwrap();
            let mut reference = Batch::start(&origin, 42, 65535, Vec::new()).unwrap();
            for (cap, ticks) in [
                (0, 0),
                (1, 1),
                (2, 1 << 32),
                (3, u64::MAX),
                (64, 1_700_000_000_000_000_001),
                (65535, 99),
            ] {
                let bytes = vec![0xa5; cap];
                meta.original_len = 65535;
                meta.len = cap as u16;
                meta.ticks = ticks;
                actual.push(&meta, &bytes).unwrap();
                let mut epb = EnhancedPacketBlock::default();
                epb.timestamp = Duration::from_nanos(ticks);
                epb.original_len = meta.original_len;
                epb.data = bytes.as_slice().into();
                reference.writer.write_pcapng_block(epb).unwrap();
                assert_eq!(actual.writer.get_ref(), reference.writer.get_ref());
            }
        }
    }

    #[test]
    fn section_reuse_seals_only_the_current_frames_with_a_fresh_nonce() {
        let (_t, g) = setup();
        let mut stats = PacketStats::default();
        let policy = g.packets.as_ref().unwrap();
        let mut r = Recorder::new(policy, &g.directory, "reuse", g.snaplen, &mut stats).unwrap();
        let ptr = r.buffer.as_ptr();
        let f = sample();
        let now = now_ms();
        let mut previous_nonce = Vec::new();
        for frames in [2, 1] {
            for _ in 0..frames {
                r.push(&f, now, &mut stats).unwrap();
            }
            let raw = r.batch.as_ref().unwrap().writer.get_ref();
            let section = raw[crypto::PREFIX..].to_vec();
            assert!(section.len() <= policy.segment_bytes as usize);
            r.flush(&mut stats).unwrap();
            assert_eq!(r.buffer.as_ptr(), ptr);
            assert_eq!(r.buffer.len(), section.len() + crypto::OVERHEAD);
            let mut sealed = r.buffer.clone();
            assert_ne!(previous_nonce, sealed[32..crypto::PREFIX]);
            previous_nonce = sealed[32..crypto::PREFIX].to_vec();
            let row = Record {
                run: "reuse",
                first: now,
                last: now,
                frames,
                data: &[],
            };
            assert_eq!(r.key.decrypt(&row, &mut sealed).unwrap(), section);
        }
        assert_eq!((stats.segments, stats.stored_frames), (2, 3));
    }

    #[test]
    fn large_rotations_reuse_one_buffer_and_preserve_pinned_ciphertext() {
        let (_tmp, mut grant) = setup();
        let policy = grant.packets.as_mut().unwrap();
        policy.max_bytes = 4 << 20;
        policy.segment_bytes = 1 << 20;
        let mut stats = PacketStats::default();
        let mut r = Recorder::new(policy, &grant.directory, "rotation", 4096, &mut stats).unwrap();
        let frame = sample();
        let initial = r.buffer.as_ptr();
        let mut pinned = vec![];
        #[cfg(feature = "replay-profile")]
        crate::profile::WriterProfile::take();
        for t in 1..=12 {
            for _ in 0..240 {
                r.push(&frame, t, &mut stats).unwrap();
            }
            let clear = r.batch.as_ref().unwrap().writer.get_ref()[crypto::PREFIX..].to_vec();
            r.flush(&mut stats).unwrap();
            assert_eq!(r.buffer.as_ptr(), initial);
            let mut stored: Vec<u8> = r
                .store
                .db
                .query_row(
                    "SELECT data FROM records WHERE first=? AND last=?",
                    [t, t],
                    |row| row.get(0),
                )
                .unwrap();
            if t == 1 {
                r.store
                    .db
                    .execute("INSERT INTO pins VALUES (1,1)", [])
                    .unwrap();
                pinned = stored.clone();
            }
            let row = Record {
                run: "rotation",
                first: t,
                last: t,
                frames: 240,
                data: &[],
            };
            assert_eq!(r.key.decrypt(&row, &mut stored).unwrap(), clear);
        }
        assert!(r.sealer.is_some());
        assert_eq!(
            (stats.segments, stats.stored_frames, stats.storage_loss),
            (12, 2880, 0)
        );
        assert!(stats.expired_segments > 1);
        let retained: Vec<u8> = r
            .store
            .db
            .query_row("SELECT data FROM records WHERE first=1", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(pinned, retained);
        #[cfg(feature = "replay-profile")]
        {
            let p = crate::profile::WriterProfile::take();
            assert!(p.seal_wait.samples > 1);
            assert_eq!(p.reserve.samples, 12);
            assert_eq!(
                (p.seal.samples, p.encrypt.samples, p.digest.samples),
                (12, 12, 12)
            );
        }
    }

    #[test]
    fn pin_survives_age_rotation_and_all_pinned_pressure() {
        let (_t, g) = setup();
        let mut stats = PacketStats::default();
        let mut r = Recorder::new(
            g.packets.as_ref().unwrap(),
            &g.directory,
            "one",
            g.snaplen,
            &mut stats,
        )
        .unwrap();
        let f = sample();
        let n = now_ms();
        r.push(&f, n, &mut stats).unwrap();
        r.tick(n + 1000, 0, None, &mut stats).unwrap();
        assert_eq!(stats.segments, 1);
        g.pin(Interval {
            start_ms: n,
            end_ms: n,
        })
        .unwrap();
        for i in 1..=24 {
            r.push(&f, n + i * 1000, &mut stats).unwrap();
            r.flush(&mut stats).unwrap();
        }
        let window = g.window(0).unwrap();
        assert_eq!(window.first_ms, Some(n));
        assert!(stats.expired_segments > 0);
        r.tick(n + 90000, 2, None, &mut stats).unwrap();
        assert_eq!(g.window(0).unwrap().segments.len(), 1);
        g.pin(Interval {
            start_ms: n,
            end_ms: n + 300000,
        })
        .unwrap();
        for i in 91..=110 {
            r.push(&f, n + i * 1000, &mut stats).unwrap();
            r.flush(&mut stats).unwrap();
        }
        assert!(stats.storage_loss > 0);
        let page = g.window(0).unwrap();
        assert_eq!(page.segments[0].sha256, window.segments[0].sha256);
        for why in ["clock_or_worker_gap", "storage_pressure", "queue_loss"] {
            assert!(page.recent_gaps.iter().any(|g| g.reason == why));
        }
    }

    #[test]
    fn window_needs_no_write_reservation_or_commit_on_an_unexpired_store() {
        let (_tmp, grant) = setup();
        let policy = grant.packets.as_ref().unwrap();
        let (mut store, _) = policy.open(&grant.directory, true).unwrap();
        let now = now_ms();
        store
            .db
            .execute(
                "INSERT INTO records VALUES (1,'old',?1,?1,1,zeroblob(32))",
                [now],
            )
            .unwrap();
        let version = |db: &rusqlite::Connection| {
            db.query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
                .unwrap()
        };
        let before = version(&store.db);
        assert_eq!(grant.window(0).unwrap().segments.len(), 1);
        assert_eq!(version(&store.db), before);
        let tx = store
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        tx.execute("DELETE FROM records", []).unwrap();
        assert_eq!(grant.window(0).unwrap().segments[0].run, "old");
        tx.commit().unwrap();
        assert!(grant.window(0).unwrap().segments.is_empty());
    }

    #[test]
    fn window_reads_digest_prefixes_across_pages_and_rejects_truncation() {
        let (_tmp, mut grant) = setup();
        let policy = grant.packets.as_mut().unwrap();
        policy.max_bytes = 4 << 20;
        policy.segment_bytes = 1 << 20;
        let (mut store, _) = policy.open(&grant.directory, true).unwrap();
        let now = now_ms();
        let tx = store.db.transaction().unwrap();
        let mut expected = Vec::new();
        for i in 0..101u8 {
            let mut data = vec![0; if i == 0 { 1 << 20 } else { 4096 }];
            for (j, b) in data[..32].iter_mut().enumerate() {
                *b = i.wrapping_mul(3).wrapping_add(j as u8);
            }
            expected.push(
                data[..32]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
            );
            tx.execute(
                "INSERT INTO records(run,first,last,frames,data) VALUES ('test',?1,?1,1,?2)",
                params![now, data],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        let page = grant.window(0).unwrap();
        assert_eq!(page.next_after, Some(100));
        assert_eq!(page.segments.len(), 100);
        for (i, segment) in page.segments.iter().enumerate() {
            assert_eq!(segment.id, i as u64 + 1);
            assert_eq!(segment.sha256, expected[i]);
        }
        let last = grant.window(100).unwrap();
        assert_eq!(last.next_after, None);
        assert_eq!(last.segments.len(), 1);
        assert_eq!(last.segments[0].sha256, expected[100]);
        assert!(grant.window(101).unwrap().segments.is_empty());

        store
            .db
            .execute("UPDATE records SET data=zeroblob(31) WHERE id=101", [])
            .unwrap();
        assert!(
            grant.window(0).is_ok(),
            "lookahead must not read the next payload"
        );
        assert!(grant.window(100).is_err());
    }

    #[test]
    fn changed_time_or_ciphertext_never_publishes_an_export() {
        let (t, g) = setup();
        let mut stats = PacketStats::default();
        let mut r = Recorder::new(
            g.packets.as_ref().unwrap(),
            &g.directory,
            "one",
            g.snaplen,
            &mut stats,
        )
        .unwrap();
        let range = Interval {
            start_ms: 0,
            end_ms: now_ms() + 100000,
        };
        r.push(&sample(), now_ms(), &mut stats).unwrap();
        r.flush(&mut stats).unwrap();
        g.pin(range).unwrap();
        r.store
            .db
            .execute("UPDATE records SET first=first-1", [])
            .unwrap();
        assert!(
            g.export(range)
                .unwrap_err()
                .to_string()
                .contains("authentication")
        );
        r.store
            .db
            .execute(
                "UPDATE records SET first=first+1,data=zeroblob(length(data))",
                [],
            )
            .unwrap();
        assert!(g.export(range).unwrap_err().to_string().contains("SHA-256"));
        assert!(!t.path().join("out").exists());
    }
}
