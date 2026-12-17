//! Private per-mode databases. Bound allocated pages as well as record age.
use super::*;
use rusqlite::{Connection, ErrorCode, OpenFlags, params};

pub(crate) struct Store {
    pub db: Connection,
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

impl Store {
    pub fn open(dir: &Path, file: &str, bytes: u64, seconds: u64, create: bool) -> Result<Self> {
        validate(bytes, seconds)?;
        private_dir(dir, false)?;
        // On macOS /var redirects to /private/var. Resolve ancestors only,
        // keeping SQLite's no-follow protection on the database itself.
        let path = dir.canonicalize()?.join(file);
        if create && !path.try_exists()? {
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
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(Duration::from_secs(2))?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;
            PRAGMA page_size=4096; PRAGMA auto_vacuum=FULL; PRAGMA secure_delete=ON;
            PRAGMA cache_size=-2048; PRAGMA journal_mode=DELETE;",
        )?;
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
            db,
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
        let insert = |db: &mut Connection| -> rusqlite::Result<()> {
            let tx = db.transaction()?;
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO records(run,first,last,frames,data) VALUES(?,?,?,?,?)",
                )?;
                for r in rows {
                    stmt.execute(params![r.run, r.first, r.last, r.frames, r.data])?;
                }
            }
            tx.commit()
        };
        match insert(&mut self.db) {
            Ok(()) => Ok(()),
            Err(e) if e.sqlite_error_code() == Some(ErrorCode::DiskFull) && rows.len() > 1 => {
                let (left, right) = rows.split_at(rows.len() / 2);
                self.append(left, expired)?;
                self.append(right, expired)
            }
            Err(mut e) => loop {
                if e.sqlite_error_code() != Some(ErrorCode::DiskFull) {
                    return Err(e.into());
                }
                let pages: u64 = self.db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
                let needed = rows[0].data.len() as u64;
                // Don't drain history to address an unrelated volume failure.
                if needed > self.max_bytes / 2 || pages * 4096 + needed + 16384 < self.max_bytes {
                    return Err(e.into());
                }
                let removed = self.db.execute(
                    "DELETE FROM records WHERE id=(SELECT id FROM evictable ORDER BY id LIMIT 1)",
                    [],
                )?;
                if removed == 0 {
                    return Err(e.into());
                }
                *expired += removed as u64;
                match insert(&mut self.db) {
                    Ok(()) => return Ok(()),
                    Err(next) => e = next,
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
