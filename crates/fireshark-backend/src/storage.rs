//! Operator-owned keys for disposable and durable SQLCipher databases.
//! Key material never appears in SQL text, flags, grants or diagnostics.
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, ffi};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const KEY_FILE: &str = "FIRESHARK_STORAGE_KEY_FILE";
pub const KEYCHAIN: &str = "FIRESHARK_STORAGE_KEYCHAIN";
const UNAVAILABLE: &str =
    "storage key unavailable. Restore the original private 32-byte key or unlock its Keychain item";
const LOCKED: &str =
    "cannot unlock protected storage. Check the original storage key or restore a matching backup";

pub struct Key(Zeroizing<[u8; 32]>);

impl Key {
    fn random() -> io::Result<Self> {
        let mut bytes = Zeroizing::new([0; 32]);
        SystemRandom::new()
            .fill(&mut *bytes)
            .map_err(|_| io::Error::other("system random source unavailable"))?;
        Ok(Self(bytes))
    }

    /// The implicit per-user key is provisioned only on creation. A configured
    /// key is never generated, replaced, or silently substituted.
    pub fn operator(create: bool) -> io::Result<Self> {
        match (std::env::var_os(KEY_FILE), std::env::var_os(KEYCHAIN)) {
            (Some(_), Some(_)) => Err(io::Error::other("select one storage key provider")),
            (Some(path), None) => Self::read(Path::new(&path)),
            (None, Some(account)) => {
                #[cfg(target_os = "macos")]
                {
                    let secret = Zeroizing::new(
                        security_framework::passwords::get_generic_password(
                            "org.fireshark.storage",
                            account
                                .to_str()
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| io::Error::other(UNAVAILABLE))?,
                        )
                        .map_err(|_| io::Error::other(UNAVAILABLE))?,
                    );
                    let mut key = Zeroizing::new([0; 32]);
                    hex::decode_to_slice(secret.as_slice(), &mut *key)
                        .map_err(|_| io::Error::other(UNAVAILABLE))?;
                    Ok(Self(key))
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = account;
                    Err(io::Error::other("Keychain storage requires macOS"))
                }
            }
            (None, None) => Self::managed(&Self::managed_dir()?, create),
        }
    }

    fn managed_dir() -> io::Result<PathBuf> {
        Ok(std::env::home_dir()
            .ok_or_else(|| io::Error::other(UNAVAILABLE))?
            .join(".fireshark"))
    }

    /// Keep a file-backed history key outside the recorded data directory.
    pub fn history(directory: &Path, create: bool) -> io::Result<Self> {
        let file = match (std::env::var_os(KEY_FILE), std::env::var_os(KEYCHAIN)) {
            (Some(path), _) => Some(PathBuf::from(path)),
            (None, None) => Some(Self::managed_dir()?.join("metadata.key")),
            (None, Some(_)) => None,
        };
        if let Some(path) = file
            && let Some(parent) = path.parent()
            && (parent.starts_with(directory)
                || parent
                    .canonicalize()
                    .is_ok_and(|p| p.starts_with(directory)))
        {
            return Err(io::Error::other(
                "keep the history key outside the recording directory",
            ));
        }
        Self::operator(create)
    }

    fn managed(dir: &Path, create: bool) -> io::Result<Self> {
        if create {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            if let Err(e) = builder.create(dir)
                && e.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(e);
            }
        }
        let meta = dir
            .symlink_metadata()
            .map_err(|_| io::Error::other(UNAVAILABLE))?;
        if !dir.is_absolute() || !meta.is_dir() || !owner_only(&meta) {
            return Err(io::Error::other("expected private ~/.fireshark directory"));
        }
        let file = dir.join("metadata.key");
        if create && !file.try_exists()? {
            let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
            tmp.write_all(&*Self::random()?.0)?;
            tmp.as_file().sync_all()?;
            if let Err(e) = tmp.persist_noclobber(&file)
                && e.error.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(e.error);
            }
            #[cfg(unix)]
            File::open(dir)?.sync_all()?;
        }
        Self::read(&file)
    }

    pub fn read(path: &Path) -> io::Result<Self> {
        let mut file = private_file(path).map_err(|_| io::Error::other(UNAVAILABLE))?;
        if !path.is_absolute() || file.metadata()?.len() != 32 {
            return Err(io::Error::other(UNAVAILABLE));
        }
        let mut bytes = Zeroizing::new([0; 32]);
        file.read_exact(&mut *bytes)?;
        Ok(Self(bytes))
    }

    pub fn unlock(&self, db: &Connection) -> io::Result<()> {
        self.apply(db, false)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;")
            .map_err(|_| io::Error::other(LOCKED))?;
        // SQLCipher defers authentication until the first page read.
        db.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(()))
            .map_err(|_| io::Error::other(LOCKED))
    }

    fn apply(&self, db: &Connection, rotate: bool) -> io::Result<()> {
        // SQLCipher's raw key syntax accepts exactly 32 random bytes in hex.
        let mut raw = Zeroizing::new([0u8; 67]);
        raw[..2].copy_from_slice(b"x'");
        hex::encode_to_slice(self.0.as_slice(), &mut raw[2..66]).map_err(io::Error::other)?;
        raw[66] = b'\'';
        // SAFETY: the live, borrowed SQLite handle stays with
        // rusqlite. SQLCipher copies the length-delimited key during the call.
        let result = unsafe {
            let apply = if rotate {
                ffi::sqlite3_rekey
            } else {
                ffi::sqlite3_key
            };
            apply(db.handle(), raw.as_ptr().cast(), raw.len() as i32)
        };
        if result != ffi::SQLITE_OK {
            return Err(io::Error::other(
                "SQLCipher could not apply the storage key",
            ));
        }
        Ok(())
    }
}

/// A temporary database has no recoverable key after its last handle closes.
pub fn ephemeral(path: &Path) -> io::Result<Connection> {
    let db = Connection::open(path).map_err(io::Error::other)?;
    Key::random()?.unlock(&db)?;
    Ok(db)
}

pub(crate) fn owner_only(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions.
        meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

pub(crate) fn private_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.read(true).open(path)?;
    let meta = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(io::Error::other("multiple links to storage file"));
        }
    }
    if !meta.is_file() || !owner_only(&meta) {
        return Err(io::Error::other("expected an owner-only regular file"));
    }
    Ok(file)
}

pub struct Lease {
    exclusive: bool,
    _guard: File,
    file: File,
}

/// Keep a shared lock on the directory. macOS flock on the database itself
/// conflicts with SQLite's byte-range locks. Destructive maintenance
/// requires exclusive access and validates the specific store before mutating it.
pub fn lease(path: &Path, exclusive: bool) -> io::Result<Lease> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let guard = File::open(dir)?;
    let result = if exclusive {
        guard.try_lock()
    } else {
        guard.try_lock_shared()
    };
    result.map_err(|_| {
        io::Error::other("storage in use. Close readers and stop recording before maintenance")
    })?;
    Ok(Lease {
        exclusive,
        _guard: guard,
        file: private_file(path)?,
    })
}

pub enum Maintenance {
    Rotate(PathBuf),
    Delete,
}

impl Maintenance {
    /// Caller holds an exclusive lease and has checked the expected database
    /// identity, schema and ownership. Only the verified file may be removed.
    pub fn run(self, db: Connection, lease: &Lease, path: &Path) -> io::Result<()> {
        if !lease.exclusive {
            return Err(io::Error::other("exclusive storage lease required"));
        }
        let identity = crate::reference::stamp(&lease.file.metadata()?);
        if crate::reference::stamp(&path.symlink_metadata()?) != identity {
            return Err(io::Error::other("storage changed during maintenance"));
        }
        match self {
            Self::Rotate(next) => {
                let key = Key::read(&next)?;
                key.apply(&db, true)?;
                drop(db);
                let check =
                    Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                        .map_err(io::Error::other)?;
                key.unlock(&check)?;
                let valid = check
                    .query_row("PRAGMA integrity_check(1)", [], |r| r.get::<_, String>(0))
                    .map_err(io::Error::other)?;
                if valid != "ok" {
                    return Err(io::Error::other("integrity check failed after rotation"));
                }
            }
            Self::Delete => {
                db.close().map_err(|(_, e)| io::Error::other(e))?;
                if crate::reference::stamp(&path.symlink_metadata()?) != identity {
                    return Err(io::Error::other("storage changed during deletion"));
                }
                std::fs::remove_file(path)?;
            }
        }
        Ok(())
    }
}
