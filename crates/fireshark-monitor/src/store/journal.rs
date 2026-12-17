//! Combine adjacent writes to SQLite's rollback journal. The Unix VFS still
//! owns the file, locking, syncs and deletion. Never buffer the database.
use rusqlite::ffi::{
    self, SQLITE_OK, sqlite3_file as File, sqlite3_io_methods as Methods, sqlite3_vfs as Vfs,
};
use std::ffi::{c_int, c_void};
use std::sync::OnceLock;

const NAME: &std::ffi::CStr = c"fireshark-journal";
const LIMIT: usize = 64 * 1024;

#[cfg(test)]
mod tests;

pub(super) fn name() -> Option<&'static str> {
    static REGISTERED: OnceLock<bool> = OnceLock::new();
    // SAFETY: the bundled Unix VFS lives for the process. Copy its immutable
    // callbacks and data, excluding SQLite's mutable registration link. Leave
    // any application-selected default VFS in charge.
    let registered = REGISTERED.get_or_init(|| unsafe {
        let unix = ffi::sqlite3_vfs_find(c"unix".as_ptr());
        if unix.is_null() || unix != ffi::sqlite3_vfs_find(std::ptr::null()) {
            return false;
        }
        let vfs = Vfs {
            pNext: std::ptr::null_mut(),
            zName: NAME.as_ptr(),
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
        NAME.to_str().ok()
    } else {
        None
    }
}

#[repr(C)]
struct Journal {
    methods: Methods,
    native: *const Methods,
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
    // SAFETY: SQLite supplies a native-sized file
    // and calls close once after a successful open. Only replace pMethods
    // for writable rollback journals, leaving hot-journal recovery alone.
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
        if rc != SQLITE_OK || flags & mask != mask {
            return rc;
        }
        // SQLite can omit journal syncs on a sequential device. We rely
        // on those barriers before database writes, so keep native I/O there.
        let db = ffi::sqlite3_database_file_object(path);
        let Some(capabilities) = (*(*db).pMethods).xDeviceCharacteristics else {
            return rc;
        };
        if capabilities(db) & ffi::SQLITE_IOCAP_SEQUENTIAL != 0 {
            return rc;
        }
        let native = (*file).pMethods;
        let methods = Methods {
            iVersion: 1,
            xWrite: Some(write),
            xRead: Some(read),
            xSync: Some(sync),
            xFileSize: Some(size),
            xTruncate: Some(truncate),
            xFileControl: Some(control),
            xClose: Some(close),
            ..*native
        };
        let journal = Box::new(Journal {
            methods,
            native,
            error: SQLITE_OK,
            offset: 0,
            bytes: Vec::with_capacity(LIMIT),
        });
        (*file).pMethods = Box::into_raw(journal).cast();
        rc
    }
}

// SAFETY for the callbacks below: SQLite serializes access to a journal.
// Its pMethods points to the first field of the live Journal allocation.
// The original Unix methods operate on the unmodified native file layout.
unsafe fn drain(file: *mut File) -> c_int {
    unsafe {
        let j = (*file).pMethods.cast_mut().cast::<Journal>();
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
        if tests::fail_write() {
            (*j).error = ffi::SQLITE_IOERR_WRITE;
            return (*j).error;
        }
        #[cfg(test)]
        crate::packets::profile::journal_write(bytes.len());
        let rc = write(
            file,
            bytes.as_ptr().cast(),
            bytes.len() as c_int,
            (*j).offset,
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

unsafe extern "C" fn write(file: *mut File, src: *const c_void, len: c_int, offset: i64) -> c_int {
    if len <= 0 || offset < 0 {
        return ffi::SQLITE_IOERR_WRITE;
    }
    unsafe {
        let j = (*file).pMethods.cast_mut().cast::<Journal>();
        if (*j).error != SQLITE_OK {
            return (*j).error;
        }
        #[cfg(test)]
        crate::packets::profile::journal_request();
        let used = (*j).bytes.len();
        if (*j).offset.checked_add(used as i64) != Some(offset) || len as usize > LIMIT - used {
            let rc = drain(file);
            if rc != SQLITE_OK {
                return rc;
            }
        }
        if len as usize > LIMIT {
            let Some(write) = (*(*j).native).xWrite else {
                return ffi::SQLITE_IOERR_WRITE;
            };
            #[cfg(test)]
            crate::packets::profile::journal_write(len as usize);
            return write(file, src, len, offset);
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
                let j = (*file).pMethods.cast::<Journal>();
                let Some(call) = (*(*j).native).$method else { return ffi::SQLITE_IOERR };
                #[cfg(test)]
                if stringify!($method) == "xSync" {
                    crate::packets::profile::journal_sync();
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

unsafe extern "C" fn close(file: *mut File) -> c_int {
    unsafe {
        let rc = drain(file);
        let journal = Box::from_raw((*file).pMethods.cast_mut().cast::<Journal>());
        (*file).pMethods = journal.native;
        let Some(close) = (*journal.native).xClose else {
            return ffi::SQLITE_IOERR_CLOSE;
        };
        let closed = close(file);
        if rc == SQLITE_OK { closed } else { rc }
    }
}
