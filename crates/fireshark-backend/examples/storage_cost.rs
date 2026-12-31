//! Synthetic, local storage-only comparison. Never accepts capture data.
use fireshark_backend::storage::Key;
use rusqlite::Connection;
use std::time::Instant;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn sample(history: bool, key: Option<&Key>) -> Result<(u64, u128, u128)> {
    let tmp = tempfile::NamedTempFile::new()?;
    let connect = || -> Result<Connection> {
        let db = Connection::open(tmp.path())?;
        if let Some(key) = key {
            key.unlock(&db)?;
        }
        db.execute_batch("PRAGMA temp_store=MEMORY; PRAGMA page_size=4096")?;
        Ok(db)
    };
    let start = Instant::now();
    let db = connect()?;
    let insert = if history {
        db.execute_batch("PRAGMA auto_vacuum=FULL;
            CREATE TABLE records(id INTEGER PRIMARY KEY AUTOINCREMENT,run TEXT,first INTEGER,last INTEGER,frames INTEGER,data BLOB);
            CREATE INDEX age ON records(last)")?;
        "INSERT INTO records SELECT i, 'synthetic', i, i+1, 3, zeroblob(512) FROM n"
    } else {
        db.execute_batch("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF")?;
        db.execute_batch(include_str!("../src/index/schema.sql"))?;
        "INSERT INTO frames(seg,number,packet,stream,ts,record,head,cap,wire,context,src,dst,port,replay)
            SELECT 0,i,i-1,i%257,i*1000,i*96,16,80,80,1,'192.0.2.1','198.51.100.2',443,0 FROM n"
    };
    db.execute_batch(&format!(
        "BEGIN; WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<16384)
        {insert}; COMMIT;"
    ))?;
    drop(db);
    tmp.as_file().sync_all()?;
    let create = start.elapsed().as_micros();
    let bytes = tmp.as_file().metadata()?.len();
    let start = Instant::now();
    let db = connect()?;
    let query = if history {
        "SELECT data FROM records ORDER BY id DESC LIMIT 100"
    } else {
        "SELECT src FROM frames WHERE seg=0 ORDER BY number LIMIT 100"
    };
    let mut statement = db.prepare(query)?;
    let mut rows = statement.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        std::hint::black_box(row.get_ref(0)?);
        count += 1;
    }
    assert_eq!(count, 100);
    Ok((bytes, create, start.elapsed().as_micros()))
}

fn main() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("synthetic.key");
    // This fixed test vector is used only for the synthetic cost comparison.
    let mut file = tempfile::NamedTempFile::new_in(&dir)?;
    std::io::Write::write_all(&mut file, &[17; 32])?;
    file.persist(&path)?;
    let key = Key::read(&path)?;
    for history in [false, true] {
        let mut results = [Vec::new(), Vec::new()];
        for run in 0..10 {
            for mode in [run % 2, 1 - run % 2] {
                let observation = sample(history, (mode == 1).then_some(&key))?;
                if run > 0 {
                    results[mode].push(observation);
                }
            }
        }
        for (mode, rows) in results.iter_mut().enumerate() {
            rows.sort_by_key(|r| r.1);
            let (bytes, create, _) = rows[4];
            rows.sort_by_key(|r| r.2);
            println!(
                "history={history} encrypted={} bytes={bytes} create_us={create} reopen_page_us={}",
                mode == 1,
                rows[4].2
            );
        }
    }
    Ok(())
}
