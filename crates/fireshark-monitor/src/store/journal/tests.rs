use super::*;
use crate::{private_dir, store::Store};
use rusqlite::Connection;
use std::cell::Cell;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::process::Command;

thread_local! {
    static EXIT_ON_FAILURE: Cell<bool> = const { Cell::new(false) };
    static FAIL_AFTER: Cell<Option<usize>> = const { Cell::new(None) };
    static FAIL_SYNC: Cell<bool> = const { Cell::new(false) };
    static FAIL_WRITE: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn fail_write(database: bool) -> bool {
    if !database {
        return FAIL_WRITE.replace(false);
    }
    match FAIL_AFTER.take() {
        Some(0) if EXIT_ON_FAILURE.get() => std::process::exit(76),
        Some(0) => true,
        Some(n) => {
            FAIL_AFTER.set(Some(n - 1));
            false
        }
        None => false,
    }
}

pub(super) fn fail_sync() -> bool {
    FAIL_SYNC.replace(false)
}

fn create(dir: &Path) -> Store {
    assert!(name().is_some());
    let store = Store::open(dir, "packets.sqlite", 4 << 20, 60, true).unwrap();
    let db = &store.db;
    db.execute_batch(
        "INSERT INTO records VALUES (1,'old',1,2,1,zeroblob(1048576));
                      INSERT INTO pins VALUES (1,2);",
    )
    .unwrap();
    assert_eq!(
        db.query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "delete"
    );
    assert!(
        db.query_row("PRAGMA synchronous", [], |r| r.get::<_, u32>(0))
            .unwrap()
            >= 2
    );
    store
}

fn verify_original(dir: &Path) {
    // Reopen with SQLite's default VFS, as a previous release would.
    let db = Connection::open(dir.join("packets.sqlite")).unwrap();
    assert_eq!(
        db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
    let original: bool = db
        .query_row(
            "SELECT run='old' AND data=zeroblob(1048576)
        AND EXISTS(SELECT 1 FROM pins WHERE lo=1 AND hi=2) FROM records WHERE id=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(original);
}

#[test]
fn failed_journal_write_aborts_the_transaction() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("store");
    private_dir(&dir, true).unwrap();
    let mut store = create(&dir);
    let tx = store.db.transaction().unwrap();
    tx.execute("DELETE FROM pins", []).unwrap();
    // A sub-buffer transaction is still pending when SQLite enters commit.
    FAIL_WRITE.set(true);
    let err = tx.commit().unwrap_err();
    assert_eq!(
        err.sqlite_error().unwrap().extended_code,
        ffi::SQLITE_IOERR_WRITE
    );
    assert!(!FAIL_WRITE.get());
    drop(store);
    verify_original(&dir);
}

#[test]
fn interrupted_rotation_leaves_a_recoverable_journal() {
    const CHILD: &str = "FIRESHARK_TEST_JOURNAL_CHILD";
    if let Some(dir) = std::env::var_os(CHILD) {
        let dir = Path::new(&dir);
        std::fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        let store = create(dir);
        let database = dir.join("packets.sqlite");
        let before = std::fs::read(&database).unwrap();
        // Force dirty pages out of SQLite's cache while the transaction
        // is still open, then exit without running any Rust destructors.
        store
            .db
            .execute_batch(
                "PRAGMA cache_size=12; BEGIN IMMEDIATE;
                 DELETE FROM pins; UPDATE records SET run='new',data=randomblob(1048576);",
            )
            .unwrap();
        assert_ne!(before, std::fs::read(database).unwrap());
        std::process::exit(75);
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("store");
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "store::journal::tests::interrupted_rotation_leaves_a_recoverable_journal",
        ])
        .env(CHILD, &dir)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(75));
    assert!(dir.join("packets.sqlite-journal").metadata().unwrap().len() > LIMIT as u64);
    verify_original(&dir);
    assert!(!dir.join("packets.sqlite-journal").exists());
}

#[test]
fn repeated_spills_can_rollback_and_commit_on_the_same_connection() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("store");
    private_dir(&dir, true).unwrap();
    let store = create(&dir);
    store
        .db
        .execute_batch(
            "PRAGMA cache_size=12; BEGIN IMMEDIATE;
             DELETE FROM pins; UPDATE records SET data=randomblob(1048576); ROLLBACK;",
        )
        .unwrap();
    verify_original(&dir);
    store
        .db
        .execute_batch("UPDATE records SET data=zeroblob(262144);")
        .unwrap();
    let other = Connection::open(dir.join("packets.sqlite")).unwrap();
    assert!(
        other
            .query_row(
                "SELECT data=zeroblob(262144) FROM records WHERE id=1",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
    );
}

#[test]
fn interrupted_page_flush_recovers_through_native_sqlite() {
    const CHILD: &str = "FIRESHARK_TEST_PAGE_CHILD";
    if let Some(dir) = std::env::var_os(CHILD) {
        let dir = Path::new(&dir);
        std::fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        let mut store = create(dir);
        let tx = store.db.transaction().unwrap();
        tx.execute_batch(
            "DELETE FROM pins; UPDATE records SET run='new',data=randomblob(1048576);",
        )
        .unwrap();
        // Exit after two native page writes, before SQLite can sync the
        // database or remove the rollback journal.
        EXIT_ON_FAILURE.set(true);
        FAIL_AFTER.set(Some(2));
        let _ = commit(tx);
        panic!("child missed the mid-commit interruption");
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("store");
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "store::journal::tests::interrupted_page_flush_recovers_through_native_sqlite",
        ])
        .env(CHILD, &dir)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(76));
    assert!(dir.join("packets.sqlite-journal").metadata().unwrap().len() > LIMIT as u64);
    verify_original(&dir);
    assert!(!dir.join("packets.sqlite-journal").exists());
}

fn failed_replacement(fail_sync: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("store");
    private_dir(&dir, true).unwrap();
    let mut store = create(&dir);
    store
        .db
        .execute_batch(
            "INSERT INTO records VALUES (2,'old',3,4,1,zeroblob(1048576));
                            INSERT INTO records VALUES (3,'old',5,6,1,zeroblob(1048576));",
        )
        .unwrap();
    // Require eviction, then fail after real database pages have reached
    // the file. Neither the eviction nor the new blob can be published.
    if fail_sync {
        FAIL_SYNC.set(true);
    } else {
        FAIL_AFTER.set(Some(2));
    }
    let mut expired = 0;
    let data = vec![37; 1 << 20];
    let row = crate::store::Record {
        run: "replace",
        first: 7,
        last: 8,
        frames: 1,
        data: &data,
    };
    let err = store.append(&[row], &mut expired).unwrap_err();
    let crate::Error::Database(err) = err else {
        panic!("expected database error")
    };
    assert_eq!(
        err.sqlite_error().unwrap().extended_code,
        if fail_sync {
            ffi::SQLITE_IOERR_FSYNC
        } else {
            ffi::SQLITE_IOERR_WRITE
        }
    );
    assert_eq!(expired, 0);
    drop(store);
    verify_original(&dir);
    let db = Connection::open(dir.join("packets.sqlite")).unwrap();
    let count: u64 = db
        .query_row(
            "SELECT count(*) FROM records WHERE run='old' AND data=zeroblob(1048576)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 3);
}

#[test]
fn failed_database_write_preserves_old_segments() {
    failed_replacement(false);
}

#[test]
fn failed_database_sync_preserves_old_segments() {
    failed_replacement(true);
}

#[test]
fn rejects_lengths_the_unix_backend_cannot_represent() {
    assert!(valid_write(LIMIT as c_int, 0));
    assert!(valid_write(131071, 4096));
    assert!(!valid_write(131072, 0));
    assert!(!valid_write(0, 0));
    assert!(!valid_write(4096, -1));
}
