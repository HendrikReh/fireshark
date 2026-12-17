//! Offline cost breakdown for one flushed segment at a time.
//! None of these probes are present in release executables.
use super::*;
use std::cell::Cell;

thread_local! {
    static ENCRYPTED:Cell<Option<Instant>>=const {Cell::new(None)};
    static STORED:Cell<Option<Instant>>=const {Cell::new(None)};
    static COMMIT:Cell<Option<(Instant,u64,Instant)>>=const {Cell::new(None)};
    static JOURNAL:std::cell::RefCell<Option<PathBuf>>=const {std::cell::RefCell::new(None)};
}

#[derive(Default, Copy, Clone, serde::Serialize)]
pub(crate) struct JournalIo {
    requests: u64,
    writes: u64,
    bytes: u64,
    syncs: u64,
}

thread_local! {
    static IO: Cell<JournalIo> = Cell::default();
}

#[cfg(unix)]
pub(crate) fn journal_request() {
    let mut io = IO.get();
    io.requests += 1;
    IO.set(io);
}

#[cfg(unix)]
pub(crate) fn journal_write(len: usize) {
    let mut io = IO.get();
    io.writes += 1;
    io.bytes += len as u64;
    IO.set(io);
}

#[cfg(unix)]
pub(crate) fn journal_sync() {
    let mut io = IO.get();
    io.syncs += 1;
    IO.set(io);
}

pub(crate) fn sealed() {
    STORED.set(Some(Instant::now()));
}

pub(crate) fn encrypted() {
    ENCRYPTED.set(Some(Instant::now()));
}

pub(crate) fn before_commit() {
    JOURNAL.with_borrow(|path| {
        if let Some(path) = path {
            let at = Instant::now();
            let bytes = path.metadata().expect("SQLite rollback journal").len();
            COMMIT.set(Some((at, bytes, Instant::now())));
        }
    })
}

#[cfg(unix)]
#[test]
fn large_replacement_combines_journal_writes_without_skipping_syncs() {
    let (_temp, grant) = super::tests::setup();
    let store = Store::open(&grant.directory, "packets.sqlite", 4 << 20, 60, true).unwrap();
    store
        .db
        .execute(
            "INSERT INTO records VALUES (1,'old',1,2,1,zeroblob(1048576))",
            [],
        )
        .unwrap();
    IO.take();
    store
        .db
        .execute("UPDATE records SET data=randomblob(1048576)", [])
        .unwrap();
    let io = IO.take();
    assert!(io.bytes >= 1 << 20);
    assert!(io.writes >= io.bytes.div_ceil(64 << 10));
    assert!(io.requests > 10 * io.writes);
    assert!(io.syncs >= 2);
}

// Partition by committed segment, so timing excludes the per-packet clocks
// of the replay scheduler. Never change synchronization or journal settings.
#[test]
#[ignore = "offline release benchmark, run separately with --ignored --nocapture"]
fn recording_costs() {
    let (_temp, mut grant) = super::tests::setup();
    let policy = grant.packets.as_mut().unwrap();
    policy.max_bytes = 32 << 20;
    policy.segment_bytes = 1 << 20;
    let mut stats = PacketStats::default();
    let mut r = Recorder::new(policy, &grant.directory, "profile", 2048, &mut stats).unwrap();
    JOURNAL.set(Some(grant.directory.join("packets.sqlite-journal")));
    let seed = super::tests::sample();
    let f = Frame::builder()
        .origin(seed.origin().unwrap().clone())
        .timestamp(seed.timestamp().unwrap())
        .data(&seed.data()[..1500])
        .original_len(1500)
        .build()
        .unwrap();
    let mut results = Vec::new();
    let mut capacity = 0;
    for index in 0..96 {
        IO.take();
        let start = Instant::now();
        let mut capacity_changes = 0;
        for _ in 0..684 {
            r.push(&f, index, &mut stats).unwrap();
            let current = r.batch.as_ref().unwrap().writer.get_ref().capacity();
            if current != capacity {
                capacity_changes += 1;
                capacity = current;
            }
        }
        let encoded = Instant::now();
        let old = stats.expired_segments;
        r.flush(&mut stats).unwrap();
        let end = Instant::now();
        let encrypted = ENCRYPTED.take().unwrap();
        let sealed = STORED.take().unwrap();
        let (before, bytes, after) = COMMIT.take().unwrap();
        assert_eq!(stats.segments, index + 1);
        results.push(serde_json::json!({
            "rotation":stats.expired_segments>old,
            "buffer_changes":capacity_changes,
            "capacity":capacity,
            "serialize_ns":(encoded-start).as_nanos(),
            "encrypt_ns":(encrypted-encoded).as_nanos(),
            "hash_ns":(sealed-encrypted).as_nanos(),
            "sqlite_ns":(before-sealed).as_nanos(),
            "journal_bytes":bytes,
            "journal_io":IO.take(),
            "commit_ns":(end-after).as_nanos()
        }));
    }
    JOURNAL.set(None);
    assert_eq!(stats.stored_frames, 96 * 684);
    assert_eq!(stats.storage_loss, 0);
    for row in results {
        println!("PROFILE {row}");
    }
}
