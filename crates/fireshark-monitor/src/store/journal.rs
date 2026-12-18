//! Combine adjacent writes to SQLite's rollback journal and packet pages.
//! The Unix VFS still owns the file, locking, syncs and deletion.
use rusqlite::ffi::{
    self, SQLITE_OK, sqlite3_file as File, sqlite3_io_methods as Methods, sqlite3_vfs as Vfs,
};
use std::ffi::{c_int, c_void};
use std::sync::OnceLock;

const NAME: &std::ffi::CStr = c"fireshark-journal";
// The bundled Unix seekAndWriteFd masks its length with 0x1ffff.
// Keep a whole number of 4 KiB pages below that boundary.
const LIMIT: usize = 31 * 4096;
const NATIVE_MAX: usize = 0x1ffff;
const _: () = assert!(LIMIT <= NATIVE_MAX);

#[cfg(test)]
mod tests;

pub(super) fn name() -> Option<&'static str> {
    static REGISTERED: OnceLock<bool> = OnceLock::new();
    register(&REGISTERED, NAME)
}

#[cfg(feature = "replay-profile")]
const FLOW_NAME: &std::ffi::CStr = c"fireshark-flow-timing";

#[cfg(feature = "replay-profile")]
pub(super) fn flow_name() -> Option<&'static str> {
    static REGISTERED: OnceLock<bool> = OnceLock::new();
    register(&REGISTERED, FLOW_NAME)
}

fn register(slot: &OnceLock<bool>, name: &'static std::ffi::CStr) -> Option<&'static str> {
    // SAFETY: the bundled Unix VFS lives for the process. Copy its immutable
    // callbacks and data, excluding SQLite's mutable registration link. Leave
    // any application-selected default VFS in charge.
    let registered = slot.get_or_init(|| unsafe {
        let unix = ffi::sqlite3_vfs_find(c"unix".as_ptr());
        if unix.is_null() || unix != ffi::sqlite3_vfs_find(std::ptr::null()) {
            return false;
        }
        let vfs = Vfs {
            pNext: std::ptr::null_mut(),
            zName: name.as_ptr(),
            xOpen: Some(open),
            ..*unix
        };
        // SQLite retains the address. Register once, never as the default.
        let ptr = Box::into_raw(Box::new(vfs));
        if ffi::sqlite3_vfs_register(ptr, 0) != SQLITE_OK {
            drop(Box::from_raw(ptr));
            return false;
        }
        true
    });
    if *registered {
        name.to_str().ok()
    } else {
        None
    }
}

// Only combine database pages during the packet writer's synchronous
// commit. Startup, cache spills and recovery use the normal Unix writes.
// The journal has its own buffer from xOpen through xClose.
thread_local! {
    static COMMITTING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn commit(tx: rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            COMMITTING.set(self.0);
        }
    }
    let _scope = Restore(COMMITTING.replace(true));
    tx.commit()
}

#[repr(C)]
struct BufferedFile {
    methods: Methods,
    native: *const Methods,
    database: bool,
    error: c_int,
    offset: i64,
    bytes: Vec<u8>,
}

unsafe extern "C" fn open(
    _vfs: *mut Vfs,
    path: ffi::sqlite3_filename,
    file: *mut File,
    flags: c_int,
    out: *mut c_int,
) -> c_int {
    // SAFETY: SQLite supplies a native-sized file and calls close once
    // after a successful open. Only MAIN_JOURNAL filenames may be passed
    // to sqlite3_database_file_object here.
    unsafe {
        let unix = ffi::sqlite3_vfs_find(c"unix".as_ptr());
        if unix.is_null() {
            return ffi::SQLITE_CANTOPEN;
        }
        let Some(open) = (*unix).xOpen else {
            return ffi::SQLITE_CANTOPEN;
        };
        let rc = open(unix, path, file, flags, out);
        let mask =
            ffi::SQLITE_OPEN_MAIN_JOURNAL | ffi::SQLITE_OPEN_CREATE | ffi::SQLITE_OPEN_READWRITE;
        let database =
            flags & ffi::SQLITE_OPEN_MAIN_DB != 0 && flags & ffi::SQLITE_OPEN_READWRITE != 0;
        if rc != SQLITE_OK || (!database && flags & mask != mask) {
            return rc;
        }
        // SQLite can omit journal syncs on a sequential device. We rely
        // on those barriers before database writes, so keep native I/O there.
        let db = if database {
            file
        } else {
            ffi::sqlite3_database_file_object(path)
        };
        let Some(capabilities) = (*(*db).pMethods).xDeviceCharacteristics else {
            return rc;
        };
        if capabilities(db) & (ffi::SQLITE_IOCAP_SEQUENTIAL | ffi::SQLITE_IOCAP_BATCH_ATOMIC) != 0 {
            return rc;
        }
        let native = (*file).pMethods;
        // Keep native locking and shared memory. Do not expose xFetch
        // (v3) because a mapped read could bypass the pending-write drain.
        let methods = Methods {
            iVersion: if database {
                (*native).iVersion.min(2)
            } else {
                1
            },
            xUnlock: if database {
                Some(unlock)
            } else {
                (*native).xUnlock
            },
            xWrite: Some(write),
            xRead: Some(read),
            xSync: Some(sync),
            xFileSize: Some(size),
            xTruncate: Some(truncate),
            xFileControl: Some(control),
            xClose: Some(close),
            ..*native
        };
        // For profiling flow history, forward all native methods except
        // sync and close. No packet write buffering or changes to locking.
        #[cfg(feature = "replay-profile")]
        let (methods, capacity) = if std::ffi::CStr::from_ptr((*_vfs).zName) == FLOW_NAME {
            (
                Methods {
                    xSync: Some(flow_sync),
                    xClose: Some(close),
                    ..*native
                },
                0,
            )
        } else {
            (methods, LIMIT)
        };
        #[cfg(not(feature = "replay-profile"))]
        let capacity = LIMIT;
        let buffered = Box::new(BufferedFile {
            methods,
            native,
            database,
            error: SQLITE_OK,
            offset: 0,
            bytes: Vec::with_capacity(capacity),
        });
        (*file).pMethods = Box::into_raw(buffered).cast();
        rc
    }
}

// SAFETY for the callbacks below: SQLite serializes access to each file.
// Its pMethods points to the first field of the live BufferedFile allocation.
// The original Unix methods operate on the unmodified native file layout.
unsafe fn drain(file: *mut File) -> c_int {
    unsafe {
        let j = (*file).pMethods.cast_mut().cast::<BufferedFile>();
        if (*j).error != SQLITE_OK {
            return (*j).error;
        }
        let bytes = &mut (*j).bytes;
        if bytes.is_empty() {
            return SQLITE_OK;
        }
        let Some(write) = (*(*j).native).xWrite else {
            return ffi::SQLITE_IOERR_WRITE;
        };
        #[cfg(test)]
        if tests::fail_write((*j).database) {
            (*j).error = ffi::SQLITE_IOERR_WRITE;
            return (*j).error;
        }
        #[cfg(test)]
        crate::packets::profile::write((*j).database, bytes.len());
        let rc = writer_span!(
            |p| if (*j).database {
                &mut p.database_write
            } else {
                &mut p.journal_write
            },
            write(
                file,
                bytes.as_ptr().cast(),
                bytes.len() as c_int,
                (*j).offset
            )
        );
        if rc == SQLITE_OK {
            bytes.clear();
        } else {
            // Never replay a possibly partial write during cleanup.
            (*j).error = rc;
        }
        rc
    }
}

fn valid_write(len: c_int, offset: i64) -> bool {
    len > 0 && len as usize <= NATIVE_MAX && offset >= 0
}

unsafe extern "C" fn write(file: *mut File, src: *const c_void, len: c_int, offset: i64) -> c_int {
    if !valid_write(len, offset) {
        return ffi::SQLITE_IOERR_WRITE;
    }
    unsafe {
        let j = (*file).pMethods.cast_mut().cast::<BufferedFile>();
        if (*j).error != SQLITE_OK {
            return (*j).error;
        }
        #[cfg(test)]
        crate::packets::profile::request((*j).database);
        let used = (*j).bytes.len();
        let direct = len as usize > LIMIT || ((*j).database && !COMMITTING.get());
        if direct
            || (*j).offset.checked_add(used as i64) != Some(offset)
            || len as usize > LIMIT - used
        {
            let rc = drain(file);
            if rc != SQLITE_OK {
                return rc;
            }
        }
        if direct {
            let Some(write) = (*(*j).native).xWrite else {
                return ffi::SQLITE_IOERR_WRITE;
            };
            #[cfg(test)]
            crate::packets::profile::write((*j).database, len as usize);
            return writer_span!(
                |p| if (*j).database {
                    &mut p.database_write
                } else {
                    &mut p.journal_write
                },
                write(file, src, len, offset)
            );
        }
        if (*j).bytes.is_empty() {
            (*j).offset = offset;
        }
        // SQLite guarantees len readable bytes for the duration of xWrite.
        (*j).bytes
            .extend_from_slice(std::slice::from_raw_parts(src.cast(), len as usize));
        SQLITE_OK
    }
}

// No read, size query, truncation, control or sync may pass pending writes.
macro_rules! forward {
    ($name:ident, $method:ident $(, $arg:ident: $ty:ty)*) => {
        unsafe extern "C" fn $name(file: *mut File, $($arg: $ty),*) -> c_int {
            unsafe {
                let rc = drain(file);
                if rc != SQLITE_OK { return rc }
                let j = (*file).pMethods.cast::<BufferedFile>();
                let Some(call) = (*(*j).native).$method else { return ffi::SQLITE_IOERR };
                #[cfg(test)]
                if stringify!($method) == "xSync" {
                    crate::packets::profile::sync((*j).database);
                    if (*j).database && tests::fail_sync() { return ffi::SQLITE_IOERR_FSYNC; }
                }
                #[cfg(feature = "replay-profile")]
                if stringify!($method) == "xSync" {
                    let start = crate::profile::Start::now();
                    let rc = call(file, $($arg),*);
                    start.sync((*j).database);
                    return rc;
                }
                call(file, $($arg),*)
            }
        }
    };
}

forward!(read, xRead, dst: *mut c_void, len: c_int, offset: i64);
forward!(size, xFileSize, result: *mut i64);
forward!(truncate, xTruncate, len: i64);
forward!(control, xFileControl, op: c_int, arg: *mut c_void);
forward!(sync, xSync, flags: c_int);

#[cfg(feature = "replay-profile")]
unsafe extern "C" fn flow_sync(file: *mut File, flags: c_int) -> c_int {
    unsafe {
        let j = (*file).pMethods.cast::<BufferedFile>();
        let Some(call) = (*(*j).native).xSync else {
            return ffi::SQLITE_IOERR_FSYNC;
        };
        if (*j).database {
            checkpoint_span!(flow_database_sync, call(file, flags))
        } else {
            checkpoint_span!(flow_journal_sync, call(file, flags))
        }
    }
}

unsafe extern "C" fn unlock(file: *mut File, level: c_int) -> c_int {
    unsafe {
        let rc = drain(file);
        let j = (*file).pMethods.cast_mut().cast::<BufferedFile>();
        let Some(unlock) = (*(*j).native).xUnlock else {
            return ffi::SQLITE_IOERR_UNLOCK;
        };
        // Never hold the lock on a failed drain or let a partial write
        // escape into the next transaction. SQLite can recover the journal.
        (*j).bytes.clear();
        (*j).error = SQLITE_OK;
        let unlocked = unlock(file, level);
        if rc == SQLITE_OK { unlocked } else { rc }
    }
}

unsafe extern "C" fn close(file: *mut File) -> c_int {
    unsafe {
        let rc = drain(file);
        let buffered = Box::from_raw((*file).pMethods.cast_mut().cast::<BufferedFile>());
        (*file).pMethods = buffered.native;
        let Some(close) = (*buffered.native).xClose else {
            return ffi::SQLITE_IOERR_CLOSE;
        };
        let closed = close(file);
        if rc == SQLITE_OK { closed } else { rc }
    }
}
