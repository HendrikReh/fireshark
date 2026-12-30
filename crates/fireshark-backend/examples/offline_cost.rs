//! Open-session operations for scripts/bench_offline.py. Synthetic inputs only.
use fireshark_backend::{
    AnalyzedCapture,
    changes::{ChangesQuery, Recording, changes},
    index::Index,
};
use fireshark_filter::{compile_known, matches};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{error::Error, hint::black_box, path::PathBuf, time::Instant};

fn main() -> Result<(), Box<dyn Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("missing corpus directory")?,
    );
    let before = dir.join("before.pcapng");
    let after = dir.join("after.pcapng");
    let split = dir.join("split-tls-acks.pcapng");
    let session = Index::open(&dir.join("dense.sqlite"))?;
    let mixed = dir.join("trace.sqlite");
    let source = dir.join("part-0.pcapng");
    let capture = AnalyzedCapture::open(&after)?;
    let frames = capture.packets();
    let old = Recording::read(&before, |_, _| {})?;
    let new = Recording::read(&after, |_, _| {})?;
    let query = ChangesQuery {
        offset: Some(1000),
        limit: Some(25),
        ..Default::default()
    };
    let expressions = [
        "frame.len",
        "tcp.port == 443",
        r#"dns.qname contains "after" or (tcp.port == 443 and tls.sni)"#,
    ];
    let [field, port, compound] = expressions.map(compile_known);
    let filters = [field?, port?, compound?];
    let rounds = 20;
    let batches = 5000;
    let mut samples = Vec::new();
    let mut evidence = Sha256::new();
    // Include exact frame membership outside the timed loops. Counts alone
    // cannot detect swapping one selected frame for another.
    for filter in &filters {
        for frame in frames {
            evidence.update([u8::from(matches(filter, frame))]);
        }
    }
    for i in 0..=20 {
        let start = Instant::now();
        for _ in 0..batches {
            for text in expressions {
                black_box(compile_known(black_box(text))?);
            }
        }
        let compile = (batches * expressions.len()) as f64 / start.elapsed().as_secs_f64();
        let mut rates = Vec::new();
        let expected = [frames.len(), 2048 * 8, 2048 * 3];
        for (filter, hits) in filters.iter().zip(expected) {
            let start = Instant::now();
            let mut count = 0;
            for _ in 0..rounds {
                count += frames
                    .iter()
                    .filter(|f| matches(black_box(filter), f))
                    .count();
            }
            rates.push((rounds * frames.len()) as f64 / start.elapsed().as_secs_f64());
            assert_eq!(count, rounds * hits);
        }
        // Start a new SQLite session per pair. The OS may cache source bytes.
        let fresh = Index::open(&mixed)?;
        let number = fresh.segments()[0].frames * (i + 1) / 22;
        let start = Instant::now();
        let first = serde_json::to_vec(&fresh.detail(0, number, &source)?)?;
        let first_ms = start.elapsed().as_secs_f64() * 1000.0;
        let start = Instant::now();
        let second = serde_json::to_vec(&fresh.detail(0, number, &source)?)?;
        let warm = start.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(first, second);
        evidence.update(&first);

        let start = Instant::now();
        let hello = session.detail(2, 100, &split)?;
        let response = serde_json::to_vec(&hello)?;
        let stateful = start.elapsed().as_secs_f64() * 1000.0;
        evidence.update(response);
        assert!(
            hello
                .layers
                .iter()
                .any(|name| name.eq_ignore_ascii_case("tls"))
        );

        let start = Instant::now();
        let page = changes(&old, &new, &query);
        let response = serde_json::to_vec(&page)?;
        let comparison = start.elapsed().as_secs_f64() * 1000.0;
        evidence.update(response);
        assert_eq!(page.total_changes, 2048);
        assert_eq!(page.changes.len(), 25);
        if i > 0 {
            samples.push(json!({
                "compile_per_s": compile,
                "frame_len_per_s": rates[0],
                "tcp_port_per_s": rates[1],
                "compound_per_s": rates[2],
                "detail_fresh_ms": first_ms,
                "detail_repeat_ms": warm,
                "detail_split_tls_ms": stateful,
                "changes_page_ms": comparison,
            }));
        }
    }
    println!(
        "{}",
        json!({
            "evidence_sha256": hex::encode(evidence.finalize()),
            "expressions": expressions,
            "evaluations_per_filter": rounds * frames.len(),
            "compilations": batches * expressions.len(),
            "samples": samples,
        })
    );
    Ok(())
}
