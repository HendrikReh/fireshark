use fireshark_backend::{
    AnalysisError, AnalyzedCapture,
    browse::{BrowseError, Browser},
    budget::{AnalysisBudget, DEFAULT_BYTES},
    index::{Index, IndexError, IndexQuery},
};
use std::cell::Cell;
use std::path::PathBuf;
use std::sync::Barrier;

fn sample() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/smoke/minimal.pcap")
        .canonicalize()
        .unwrap()
}

fn synthetic(n: usize, distinct: bool) -> tempfile::NamedTempFile {
    let source = std::fs::read(sample()).unwrap();
    let mut bytes = source[..24].to_vec();
    let mut record = source[24..].to_vec();
    for i in 0..n {
        if distinct {
            record[50..52].copy_from_slice(&(i as u16).to_be_bytes());
        }
        bytes.extend_from_slice(&record);
    }
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), bytes).unwrap();
    file
}

#[test]
fn aggregate_is_atomic_and_growth_cannot_wrap() {
    assert_eq!(DEFAULT_BYTES, 512 * 1024 * 1024);
    let pool = AnalysisBudget::new(DEFAULT_BYTES);
    let mut charge = pool.reserve(1).unwrap();
    assert!(charge.grow(usize::MAX).is_err());
    assert_eq!(pool.used(), 1);
    drop(charge);
    let barrier = Barrier::new(8);
    std::thread::scope(|scope| {
        let jobs: Vec<_> = (1..=8)
            .map(|size| {
                scope.spawn({
                    let barrier = &barrier;
                    let pool = &pool;
                    move || {
                        let job = pool.reserve(size * (32 << 20));
                        barrier.wait();
                        assert!(pool.used() <= DEFAULT_BYTES);
                        job.is_ok()
                    }
                })
            })
            .collect();
        let accepted = jobs
            .into_iter()
            .map(|j| j.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert!((1..8).contains(&accepted));
    });
    assert_eq!(pool.used(), 0);
}

#[test]
fn rows_packets_and_flow_cardinality_share_one_limit() {
    let pool = AnalysisBudget::new(32 << 20);
    let repeated = synthetic(500, false);
    let unique = synthetic(500, true);
    let open = |p| AnalyzedCapture::open_budgeted(p, 500, &pool, || false).unwrap();
    let a = open(repeated.path());
    let b = open(unique.path());
    assert_eq!(b.streams().len(), 500);
    assert!(a.reserved_bytes() < b.reserved_bytes());
    assert_eq!(pool.used(), a.reserved_bytes() + b.reserved_bytes());
    let browser = Browser::open_budgeted(unique.path(), 500, &pool, |_| Ok(())).unwrap();
    assert!(pool.used() > a.reserved_bytes() + b.reserved_bytes());
    let held = pool
        .reserve(pool.limit() - pool.used() - (8 << 20) - 100_000)
        .unwrap();
    let before = pool.used();
    assert!(matches!(
        Browser::open_budgeted(unique.path(), 500, &pool, |_| Ok(())),
        Err(BrowseError::Budget(_))
    ));
    assert!(matches!(
        AnalyzedCapture::open_budgeted(unique.path(), 500, &pool, || false),
        Err(AnalysisError::Budget(_))
    ));
    assert_eq!(pool.used(), before);
    drop((held, browser, a, b));
    assert_eq!(pool.used(), 0);
}

#[test]
fn cancellation_and_sqlite_full_release_all_reservations() {
    let pool = AnalysisBudget::new(32 << 20);
    let file = synthetic(5000, false);
    let path = file.path().canonicalize().unwrap();
    let n = Cell::new(0);
    let cancelled = || {
        n.set(n.get() + 1);
        n.get() >= 3
    };
    assert!(matches!(
        AnalyzedCapture::open_budgeted(&path, 5000, &pool, cancelled),
        Err(AnalysisError::Cancelled)
    ));
    assert_eq!(pool.used(), 0);
    n.set(0);
    let result = Index::temporary(&path, 5000, 16 << 20, &pool, || {
        if cancelled() {
            Err(IndexError::Invalid("cancelled"))
        } else {
            Ok(())
        }
    });
    assert!(matches!(result, Err(IndexError::Invalid("cancelled"))));
    assert_eq!(pool.used(), 0);
    // Force SQLITE_FULL through the real pager without exhausting the host.
    assert!(matches!(
        Index::temporary(&path, 5000, 128 << 10, &pool, || Ok(())),
        Err(IndexError::TemporaryFull)
    ));
    assert!(matches!(
        Index::temporary(&path, 1, 16 << 20, &pool, || Ok(())),
        Err(IndexError::Limit(1))
    ));
    assert_eq!(pool.used(), 0);
    let (db, summary) = Index::temporary(&sample(), 1, 1 << 20, &pool, || Ok(())).unwrap();
    assert_eq!(summary.protocols.values().sum::<usize>(), 1);
    db.verify().unwrap();
    assert_eq!(db.query(&IndexQuery::default()).unwrap().hits.len(), 1);
    assert!(pool.used() > 0);
    drop(db);
    assert_eq!(pool.used(), 0);
}

#[test]
fn fallback_preserves_capture_identity_coverage_and_packet_limit() {
    use fireshark_backend::analysis::CaptureStorage;
    let pool = AnalysisBudget::new(32 << 20);
    let path = sample().with_file_name("mixed-interfaces.pcapng");
    let direct = AnalyzedCapture::open(&path).unwrap();
    let (index, summary) = Index::temporary(&path, 5, 1 << 20, &pool, || Ok(())).unwrap();
    assert_eq!(&summary.protocols, direct.protocol_counts());
    assert_eq!(&summary.unsupported, direct.unsupported_link_types());
    let segment = &index.segments()[0];
    assert_eq!(segment.decoded, direct.packet_count() as u64);
    assert_eq!(
        segment.frames - segment.decoded,
        direct.skipped_frames() as u64
    );
    drop(index);
    assert!(matches!(
        CaptureStorage::open(&path, 4, &pool, Some(1 << 20), || false),
        Err(AnalysisError::TooLarge { .. })
    ));
    let file = synthetic(20_000, false);
    let source = file.path().canonicalize().unwrap();
    let replaced = Cell::new(false);
    let opened = CaptureStorage::open(&source, 20_000, &pool, Some(64 << 20), || {
        if pool.used() > (10 << 20) && !replaced.replace(true) {
            std::fs::rename(synthetic(1, false).path(), &source).unwrap();
        }
        false
    });
    assert!(replaced.get());
    assert!(matches!(
        opened,
        Err(AnalysisError::Index(IndexError::Stale(0)))
    ));
    assert_eq!(pool.used(), 0);
}
