//! Private per-mode databases. Bound allocated pages as well as record age.
use super::*;
use fireshark_backend::storage;
use rusqlite::{Connection, ErrorCode, OpenFlags, params};

#[cfg(unix)]
mod journal;

const FLOW_ID: i64 = 0x46534846;

pub(crate) struct Store {
    pub db: Connection,
    lease: Option<storage::Lease>,
    packets: bool,
    age_ms: u64,
    max_bytes: u64,
}

pub(crate) fn validate(bytes: u64, seconds: u64) -> Result<()> {
    if !(65536..=1 << 40).contains(&bytes) || !(1..=31_536_000).contains(&seconds) {
        return Err(Error::Invalid(
            "retention needs 64 KiB–1 TiB and 1–31536000 seconds",
        ));
    }
    Ok(())
}

pub(crate) struct Record<'a> {
    pub run: &'a str,
    pub first: u64,
    pub last: u64,
    pub frames: u64,
    pub data: &'a [u8],
}

// A pending SQLite writer excludes new readers. Catch the short gaps
// between commits without spinning or making a released lock cost another
// 100 ms. Keep the same two-second sleep budget for prolonged contention.
fn packet_retry(attempt: i32) -> Option<Duration> {
    match attempt {
        0..16 => Some(Duration::from_micros(250)),
        16..64 => Some(Duration::from_millis(2)),
        64..254 => Some(Duration::from_millis(10)),
        _ => None,
    }
}

// Window clients have to catch several brief openings between rotations
// (connection setup, policy, key, expiry and snapshot). A 10 ms retry
// can miss many of them. Keep short sleeps for the first 100 ms.
fn client_retry(attempt: i32) -> Option<Duration> {
    match attempt {
        0..400 => Some(Duration::from_micros(250)),
        400..780 => Some(Duration::from_millis(5)),
        _ => None,
    }
}

fn wait_for_packet_lock(delay: Option<Duration>) -> bool {
    if let Some(delay) = delay {
        writer_span!(lock_wait, std::thread::sleep(delay));
        true
    } else {
        false
    }
}

impl Store {
    pub fn open(dir: &Path, file: &str, bytes: u64, seconds: u64, create: bool) -> Result<Self> {
        Self::open_inner(dir, file, bytes, seconds, create, false)
    }

    pub(crate) fn maintain_flows(
        dir: &Path,
        policy: &flows::FlowPolicy,
        action: storage::Maintenance,
    ) -> Result<()> {
        let store = Self::open_inner(
            dir,
            "flows.sqlite",
            policy.max_bytes,
            policy.max_age_secs,
            false,
            true,
        )?;
        let lease = store
            .lease
            .ok_or(Error::Invalid("expected a flow database"))?;
        let path = dir.canonicalize()?.join("flows.sqlite");
        let unexpected: bool = store.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema
            WHERE name NOT IN ('policy','pins','records','age','evictable') AND name NOT GLOB 'sqlite_*')
            OR (SELECT COUNT(*) FROM pragma_table_xinfo('records')) != 6
            OR (SELECT COUNT(*) FROM pragma_table_xinfo('policy')) != 3
            OR (SELECT COUNT(*) FROM pragma_table_xinfo('pins')) != 2",
            [],
            |row| row.get(0),
        )?;
        if unexpected {
            return Err(Error::Invalid(
                "refusing to alter a modified history database",
            ));
        }
        if let storage::Maintenance::Rotate(key) = &action
            && key.canonicalize()?.starts_with(dir.canonicalize()?)
        {
            return Err(Error::Invalid(
                "keep the history key outside the recording directory",
            ));
        }
        action.run(store.db, &lease, &path)?;
        Ok(())
    }

    fn open_inner(
        dir: &Path,
        file: &str,
        bytes: u64,
        seconds: u64,
        create: bool,
        exclusive: bool,
    ) -> Result<Self> {
        validate(bytes, seconds)?;
        private_dir(dir, false)?;
        // On macOS /var redirects to /private/var. Resolve ancestors only,
        // keeping SQLite's no-follow protection on the database itself.
        let path = dir.canonicalize()?.join(file);
        let packets = file == "packets.sqlite";
        let new = create && !path.try_exists()?;
        let key = if packets {
            None
        } else {
            Some(storage::Key::history(&dir.canonicalize()?, new)?)
        };
        if new {
            let mut opts = OpenOptions::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.create_new(true).write(true).open(&path)?;
        }
        let m = path.symlink_metadata()?;
        if !m.is_file() || m.len() > bytes {
            return Err(Error::Invalid(
                "expected a regular database within its original budget",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if m.nlink() != 1 || m.mode() & 0o077 != 0 {
                return Err(Error::Invalid(
                    "database must be private with one hard link",
                ));
            }
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let lease = key
            .as_ref()
            .map(|_| storage::lease(&path, exclusive))
            .transpose()?;
        #[cfg(unix)]
        let buffered = if create && packets {
            journal::name()
        } else {
            #[cfg(feature = "replay-profile")]
            if create {
                journal::flow_name()
            } else {
                None
            }
            #[cfg(not(feature = "replay-profile"))]
            None
        };
        #[cfg(not(unix))]
        let buffered: Option<&str> = None;
        let db = match buffered {
            Some(name) => Connection::open_with_flags_and_vfs(path, flags, name)?,
            None => Connection::open_with_flags(path, flags)?,
        };
        if let Some(key) = key {
            key.unlock(&db)?;
            if create && m.len() == 0 {
                db.pragma_update(None, "application_id", FLOW_ID)?;
            } else if db.query_row("PRAGMA application_id", [], |row| row.get::<_, i64>(0))?
                != FLOW_ID
            {
                return Err(Error::Invalid("unrecognized history database"));
            }
        }
        if packets {
            db.busy_handler(Some(if create {
                |n| wait_for_packet_lock(packet_retry(n))
            } else {
                |n| wait_for_packet_lock(client_retry(n))
            }))?;
        } else {
            db.busy_timeout(Duration::from_secs(2))?;
        }
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;
            PRAGMA page_size=4096; PRAGMA secure_delete=ON;
            PRAGMA cache_size=-2048; PRAGMA journal_mode=DELETE;",
        )?;
        // FULL auto-vacuum is persistent. Reassigning it writes the
        // database header even if unchanged. During recording that makes
        // every window compete for the writer lock and sync its own commit.
        if create
            || !packets
            || db.query_row("PRAGMA auto_vacuum", [], |r| r.get::<_, i32>(0))? != 1
        {
            db.execute_batch("PRAGMA auto_vacuum=FULL;")?;
        }
        let pages = bytes / 4096;
        let actual: u64 =
            db.query_row(&format!("PRAGMA max_page_count={pages}"), [], |r| r.get(0))?;
        if actual != pages {
            return Err(Error::Invalid("database exceeds page limit"));
        }
        if create {
            db.execute_batch("CREATE TABLE IF NOT EXISTS policy(id INTEGER PRIMARY KEY CHECK(id=1), bytes INTEGER, seconds INTEGER);
                CREATE TABLE IF NOT EXISTS pins(lo INTEGER,hi INTEGER, PRIMARY KEY(lo,hi));
                CREATE TABLE IF NOT EXISTS records(id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run TEXT, first INTEGER, last INTEGER, frames INTEGER, data BLOB);
                CREATE INDEX IF NOT EXISTS age ON records(last);
                CREATE VIEW IF NOT EXISTS evictable AS SELECT id,last FROM records
                    WHERE NOT EXISTS (SELECT 1 FROM pins WHERE lo<=records.last AND hi>=records.first);")?;
            db.execute(
                "INSERT OR IGNORE INTO policy VALUES(1,?,?)",
                params![bytes, seconds],
            )?;
        }
        if !db.query_row(
            "SELECT bytes=? AND seconds=? FROM policy WHERE id=1",
            params![bytes, seconds],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::Invalid(
                "use original retention limits or a new directory",
            ));
        }
        Ok(Self {
            lease,
            db,
            packets,
            age_ms: seconds * 1000,
            max_bytes: bytes,
        })
    }

    pub fn expire(&self, now: u64) -> Result<u64> {
        let cutoff = now.saturating_sub(self.age_ms);
        let count: u64 = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM evictable WHERE last<=?)",
            [cutoff],
            |r| r.get(0),
        )?;
        if count > 0 {
            return Ok(self.db.execute(
                "DELETE FROM records WHERE id IN (SELECT id FROM evictable WHERE last<=?)",
                [cutoff],
            )? as u64);
        }
        Ok(0)
    }

    pub fn append(&mut self, rows: &[Record<'_>], expired: &mut u64) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        self.append_when_ready(rows, rows[0].data.len(), expired, || Ok(rows[0].data))
    }

    // Only the first row can have pending data. Resolve it once, even
    // when an SQLITE_FULL retry needs to reserve a different row.
    pub(super) fn append_when_ready<'a>(
        &mut self,
        rows: &[Record<'_>],
        len: usize,
        expired: &mut u64,
        ready: impl FnOnce() -> Result<&'a [u8]>,
    ) -> Result<()> {
        let Some(head) = rows.first() else {
            return Err(Error::Invalid("missing record to prepare"));
        };
        let single = rows.len() == 1;
        let bytes = len as u64;
        let mut ready = Some(ready);
        let mut first = &[][..];
        let mut retry = None;
        loop {
            let tx = self
                .db
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut removed = 0;
            // A large blob can use at most one existing leaf page before it
            // needs overflow pages. Reuse pages in this transaction instead
            // of compacting the database between the delete and the insert.
            let min_pages = (bytes / 4096).saturating_sub(1);
            let reuse = if single && min_pages > 0 {
                let unused = self.max_bytes / 4096 - pages(&tx, "PRAGMA page_count")?;
                min_pages.saturating_sub(unused)
            } else {
                0
            };
            let minimum = retry.as_ref().map_or(0, |(count, _)| *count);
            while removed < minimum || (reuse > 0 && pages(&tx, "PRAGMA freelist_count")? < reuse) {
                if writer_span!(eviction, evict_oldest(&tx))? == 0 {
                    if let Some((_, e)) = retry {
                        return Err(e);
                    }
                    break;
                }
                removed += 1;
            }
            // Allocate overflow pages while the sealing helper is busy.
            // Neither the placeholder nor the evictions can commit until
            // authenticated bytes have replaced every byte of the blob.
            let reserved = if self.packets && single && DIRECT.contains(&len) {
                writer_span!(reserve, reserve(&tx, head, len)).map(Some)
            } else {
                Ok(None)
            };
            if let Some(ready) = ready.take() {
                first = ready()?;
                if first.len() != len {
                    return Err(Error::Invalid("prepared record size changed"));
                }
            }
            // Drop the transaction before checking the size on a retry.
            let packets = self.packets;
            match reserved.and_then(move |id| insert(tx, rows, first, id, packets)) {
                Ok(()) => {
                    *expired += removed;
                    return Ok(());
                }
                Err(e) if e.sqlite_error_code() != Some(ErrorCode::DiskFull) => {
                    return Err(e.into());
                }
                Err(_) if !single => {
                    let (left, right) = rows.split_at(rows.len() / 2);
                    self.append(left, expired)?;
                    return self.append(right, expired);
                }
                Err(e) => {
                    let allocated = pages(&self.db, "PRAGMA page_count")? * 4096;
                    if bytes > self.max_bytes / 2 || allocated + bytes + 16384 < self.max_bytes {
                        return Err(e.into());
                    }
                    // Row headers and b-tree splits may require another page.
                    retry = Some((removed + 1, e.into()));
                }
            }
        }
    }
}

fn evict_oldest(db: &Connection) -> rusqlite::Result<usize> {
    db.prepare_cached(
        "DELETE FROM records WHERE id=(SELECT id FROM evictable ORDER BY id LIMIT 1)",
    )?
    .execute([])
}

fn pages(db: &Connection, pragma: &str) -> rusqlite::Result<u64> {
    db.prepare_cached(pragma)?.query_row([], |r| r.get(0))
}

// Larger placeholders may spill out of the 2 MiB page cache.
const DIRECT: std::ops::RangeInclusive<usize> = 65536..=(1 << 20) + crate::crypto::OVERHEAD;
const INSERT: &str = "INSERT INTO records(run,first,last,frames,data) VALUES(?,?,?,?,?)";

fn reserve(tx: &Connection, r: &Record<'_>, len: usize) -> rusqlite::Result<i64> {
    tx.prepare_cached(INSERT)?.insert(params![
        r.run,
        r.first,
        r.last,
        r.frames,
        rusqlite::blob::ZeroBlob(len as i32)
    ])
}

fn insert(
    tx: rusqlite::Transaction<'_>,
    rows: &[Record<'_>],
    first: &[u8],
    reserved: Option<i64>,
    packets: bool,
) -> rusqlite::Result<()> {
    if let Some(id) = reserved {
        let mut blob = tx.blob_open("main", "records", "data", id, false)?;
        blob.write_at(first, 0)?;
        blob.close()?;
    } else {
        let mut stmt = tx.prepare_cached(INSERT)?;
        for (i, r) in rows.iter().enumerate() {
            let data = if i == 0 { first } else { r.data };
            stmt.execute(params![r.run, r.first, r.last, r.frames, data])?;
        }
    }
    #[cfg(test)]
    crate::packets::profile::before_commit();
    #[cfg(unix)]
    if packets {
        return writer_span!(commit, journal::commit(tx));
    }
    tx.commit()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packet_retries_are_bounded_and_keep_the_original_sleep_budget() {
        for retry in [packet_retry, client_retry] {
            let waits: Vec<_> = (0..1000).map_while(retry).collect();
            assert_eq!(waits.iter().sum::<Duration>(), Duration::from_secs(2));
            assert!(
                waits
                    .iter()
                    .all(|d| !d.is_zero() && *d <= Duration::from_millis(10))
            );
            assert_eq!(retry(-1), None);
            assert_eq!(retry(i32::MAX), None);
        }
    }

    #[test]
    fn failed_preparation_rolls_back_an_eviction() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("monitor");
        private_dir(&dir, true).unwrap();
        let mut store = Store::open(&dir, "packets.sqlite", 1 << 20, 60, true).unwrap();
        store
            .db
            .execute(
                "INSERT INTO records VALUES (1,'old',1,2,1,zeroblob(700000))",
                [],
            )
            .unwrap();
        let before = store.db.total_changes();
        let mut expired = 0;
        let rows = [Record {
            run: "next",
            first: 3,
            last: 4,
            frames: 1,
            data: &[],
        }];
        let err = store
            .append_when_ready(&rows, 700000, &mut expired, || {
                Err(Error::Invalid("sealing failed"))
            })
            .unwrap_err();
        assert!(matches!(err, Error::Invalid("sealing failed")));
        let err = store
            .append_when_ready(&rows, 700000, &mut expired, || Ok(&[1]))
            .unwrap_err();
        assert!(matches!(
            err,
            Error::Invalid("prepared record size changed")
        ));
        // Each transaction deleted a row and allocated a placeholder.
        assert_eq!(store.db.total_changes() - before, 4);
        assert_eq!(expired, 0);
        let old: bool = store
            .db
            .query_row(
                "SELECT data=zeroblob(700000) FROM records WHERE id=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(old);
    }

    #[test]
    fn a_full_reservation_retries_with_the_same_sealed_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("monitor");
        private_dir(&dir, true).unwrap();
        let mut store = Store::open(&dir, "packets.sqlite", 1 << 20, 60, true).unwrap();
        store
            .db
            .execute(
                "INSERT INTO records VALUES (1,'old',1,2,1,zeroblob(70000))",
                [],
            )
            .unwrap();
        // Leave the estimated minimum of 15 pages free. The actual blob
        // needs 16 overflow pages, forcing a retry with one eviction.
        let limit = pages(&store.db, "PRAGMA page_count").unwrap() + 15;
        store
            .db
            .pragma_update(None, "max_page_count", limit)
            .unwrap();
        store.max_bytes = limit * 4096;
        let mut expired = 0;
        let data = vec![47; 65536];
        let row = Record {
            run: "new",
            first: 3,
            last: 4,
            frames: 1,
            data: &[],
        };
        #[cfg(feature = "replay-profile")]
        crate::profile::WriterProfile::take();
        store
            .append_when_ready(&[row], data.len(), &mut expired, || Ok(&data))
            .unwrap();
        assert_eq!(expired, 1);
        #[cfg(feature = "replay-profile")]
        assert_eq!(crate::profile::WriterProfile::take().reserve.samples, 2);
        let stored: Vec<u8> = store
            .db
            .query_row("SELECT data FROM records WHERE run='new'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, data);
    }

    #[test]
    fn oversized_replacement_keeps_the_last_unpinned_record() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("store");
        private_dir(&dir, true).unwrap();
        let mut store = Store::open(&dir, "packets.sqlite", 65536, 60, true).unwrap();
        let mut expired = 0;
        for i in 1..=40 {
            store
                .append(
                    &[Record {
                        run: "initial",
                        first: i,
                        last: i,
                        frames: 1,
                        data: &[1; 3000],
                    }],
                    &mut expired,
                )
                .unwrap();
        }
        assert!(expired > 0);
        store
            .db
            .execute("INSERT INTO pins VALUES (0,39)", [])
            .unwrap();
        let original = expired;
        let error = store
            .append(
                &[Record {
                    run: "too large",
                    first: 41,
                    last: 41,
                    frames: 1,
                    data: &[2; 16384],
                }],
                &mut expired,
            )
            .unwrap_err();
        assert!(
            matches!(error, Error::Database(e) if e.sqlite_error_code()==Some(ErrorCode::DiskFull))
        );
        assert_eq!(expired, original, "a failed append cannot evict evidence");
        drop(store);
        let mut reopened = Store::open(&dir, "packets.sqlite", 65536, 60, false).unwrap();
        let retained: Vec<u8> = reopened
            .db
            .query_row("SELECT data FROM records WHERE first=40", [], |r| r.get(0))
            .unwrap();
        assert_eq!(retained, vec![1; 3000]);
        reopened
            .append(
                &[Record {
                    run: "fits",
                    first: 42,
                    last: 42,
                    frames: 1,
                    data: &[3; 3000],
                }],
                &mut expired,
            )
            .unwrap();
        assert_eq!(expired, original + 1);
        assert!(dir.join("packets.sqlite").metadata().unwrap().len() <= 65536);
        let pinned: u64 = reopened
            .db
            .query_row("SELECT count(*) FROM records WHERE first<=39", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(pinned, 39 - original);
    }

    #[test]
    fn bounded_on_disk_and_expires_on_restart() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("store");
        let path = dir.as_path();
        private_dir(path, true).unwrap();
        let mut s = Store::open(path, "flows.sqlite", 65536, 1, true).unwrap();
        let mut expired = 0;
        for i in 1..=40 {
            s.append(
                &[Record {
                    run: "sample",
                    first: i,
                    last: i,
                    frames: 1,
                    data: &[0; 3000],
                }],
                &mut expired,
            )
            .unwrap();
        }
        assert!(expired > 0);
        assert!(path.join("flows.sqlite").metadata().unwrap().len() <= 65536);
        drop(s);
        let s = Store::open(path, "flows.sqlite", 65536, 1, false).unwrap();
        assert_eq!(s.expire(1040).unwrap() + expired, 40);
        assert!(Store::open(path, "flows.sqlite", 65536, 10, false).is_err());
    }
}
