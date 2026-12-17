# Offline index performance on Apple silicon

The M4 Pro met the three v0.13 targets in one local run on 17 December 2026.
The base 16 GiB Mac comparison remains unmeasured.

| Measurement | 64 GiB M4 Pro | Target |
|---|---:|---:|
| First provisional frame from launch | 21.835 ms | ≤ 2 s |
| Fresh 10 GiB import and index publication | 35.196 s | |
| First 25-row page after import | 6.041 ms | |
| Warm query p95 | 19.259 ms | < 250 ms |
| Peak importer RSS | 42.55 MiB | < 1 GiB |
| SQLite file | 1.350 GiB | |

[Machine-readable results and hashes](index-m4-pro.json) include the
binary SHA-256, corpus identifier, byte counts and per-query latencies.
The release binary ran natively on arm64 with Rust 1.100.1, macOS 27.0.1
and an external OWC Envoy Ultra volume. Both CLI and MCP bundle SQLite.

## Workload

The [generator](../../scripts/bench_index.py) writes ten 1 GiB pcapng
segments. Each begins with the synthetic Apple history trace and continues
with timestamped Ethernet and raw IP observations, TCP handshakes in progress,
TLS ClientHello, DNS responses, QUIC headers and UDP data. Variable ports
create more concurrent tuples than the importer's 4,096 cached entries.
The run covered 3,022,170 frames and 1,133,370 segment-local streams.
A final `index verify` checked SQLite integrity and rehashed all ten sources.

The generator uses repeated synthetic payloads and a high proportion of
jumbo datagrams. Apple process evidence is sparse. A 10 GiB capture with
many more small packets, identities or DNS names may take considerably
longer to index. The test measures offline analysis only.

## Timing

The fresh build starts without an existing index. Corpus generation happens
before timing. Filesystem caches are uncontrolled and may retain recently
written input. No system cache purge is required. The import clock starts
before launching the CLI and stops after it exits. The provisional time ends
on the first stderr observation. Full queries require successful publication.
The RSS counter comes from macOS `/usr/bin/time -l` for the importer and
excludes the Python generator and the operating system file cache.

Each query starts a new CLI process, opens the index and sends up to
25 JSON rows through stdout. Python parsing is outside the timer. The
first page is measured separately. Each query type has one warm-up and
20 measured calls. The overall p95 uses nearest rank across 120 calls.

| Warm query | p95 |
|---|---:|
| First page | 5.955 ms |
| Cursor continuation | 5.834 ms |
| Time lower bound in segment 7 | 5.502 ms |
| App candidate | 5.747 ms |
| Observed name | 5.887 ms |
| Segment 5, stream 20 | 19.460 ms |

An initial import was stopped when SQLite's query plan showed a reverse
scan on each connection cache miss. The reported run uses the corrected
lookup on segment and tuple. The regression test inspects the actual
query plan. Instruments was unavailable with the installed Command Line
Tools. These measurements contain no CPU profile or energy estimate.

## Reproduction

Use an idle Mac with at least 20 GiB free on the release binary's volume.
The script removes its temporary inputs and index on normal exit.

```bash
cargo build --locked --release -p fireshark-cli
python3 scripts/bench_index.py --quick
python3 scripts/bench_index.py > target/index-local.json
```

On a second Mac use the same revision, build profile and storage class.
The comparison checks the corpus identifier before calculating ratios.

```bash
python3 scripts/bench_index.py --compare docs/benchmarks/index-m4-pro.json > target/index-comparison.json
```

A comparison ratio is the current measurement divided by the recorded
baseline. Record power mode and disk conditions alongside any new report.
