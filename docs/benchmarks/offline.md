# Offline performance baseline

On 30 December 2026 the 64 GiB M4 Pro imported the 10 GiB mixed capture
in 216.862, 125.949 and 140.012 seconds. Peak importer RSS stayed below
42 MiB. The warm app and time queries both returned their first page
in under 23 ms at p95.

**The host was busy.** Seven spot checks of the one-minute load average
during the imports ranged from 186.49 to 236.99 on 14 logical CPUs.
Other Rust builds were active. The import range and the variability of
filter throughput make a speed comparison with the earlier study
inconclusive. No regression thresholds are enabled. The base 16 GiB
Apple silicon Mac remains **unmeasured**.

## Space for packet detail

On the 64 GiB M4 Pro, we compared fresh indexes of the same synthetic
sources with schema 2 (`88e408c`) and schema 3. Schema 3 uses a
checksum on each saved observation. The table counts the bytes
used by rows in `frames` and the old `replay_frames` index, including their
SQLite record headers. Other tables and unused page space are excluded.

| Corpus | Frames | Frames with saved observations | Observation bytes including checksums | Schema 2 bytes | Schema 3 bytes | Change |
|---|---:|---:|---:|---:|---:|---:|
| Mixed, 40 MiB | 11,920 | 0 | 0 | 981,942 | 957,074 | −24,868 |
| Dense with split TLS | 41,060 | 2 | 361 | 3,382,484 | 3,293,441 | −89,043 |
| QUIC | 37 | 25 | 5,034 | 3,002 | 7,879 | +4,877 |

Removing the old replay index saved more than the new column cost on the
two larger inputs. In [the QUIC fixture](../../fixtures/smoke/quic.pcapng),
most frames had a hello observation. Its complete database grew by one
4 KiB page, from 69,632 to 73,728 bytes. The number and contents of
hellos determine the cost on other captures.

To repeat, use `generate(directory, True)` in
[`bench_offline.py`](../../scripts/bench_offline.py) for the quick mixed
and dense source lists. Use `quic.pcapng` alone for the third index.
Run `fireshark index build` with each version on the same lists in order
and query each database with SQLite's `dbstat` module.

```sql
SELECT sum(payload) FROM dbstat WHERE name IN ('frames', 'replay_frames');
-- Schema 3 only
SELECT count(hello), coalesce(sum(length(hello)), 0) FROM frames;
```

## Reference run

The [samples, summaries and binary hashes](offline-m4-pro.json) cover
Fireshark `7e4ce13` plus the measurement harness in this change. The
release build used Rust 1.100.1, macOS 27.3 arm64, Python 3.15.3 and an
external OWC Envoy Ultra volume with 373.1 GiB free. The local user ran
without capture privileges or live monitoring. The reported power mode
was 0. macOS reported no recorded thermal warnings before or after.
Index format 2 was used for all six imports. All source verifications
passed.

| Corpus | Source bytes | Frames | Segment-local streams |
|---|---:|---:|---:|
| Mixed | 10,737,418,240 | 3,022,170 | 1,133,370 |
| Dense with split TLS | 4,697,160 | 41,060 | 8,194 |

Each row reports the median, nearest-rank p95 and median absolute
deviation (MAD) in the stated units. With only three fresh builds per
mix, p95 is the observed maximum. It provides little information about
rare delays. Source sizes exclude the SQLite files.

### Import and storage

| Measurement | Samples | Median | p95 | MAD |
|---|---:|---:|---:|---:|
| Mixed import (s) | 3 | 140.012 | 216.862 | 14.063 |
| Mixed first provisional frame (ms) | 3 | 50.567 | 90.461 | 11.464 |
| Mixed peak RSS (MiB) | 3 | 40.750 | 41.281 | 0.188 |
| Mixed index (MiB) | 3 | 1394.777 | 1395.164 | 0.387 |
| Dense import (s) | 3 | 0.802 | 1.168 | 0.180 |
| Dense first provisional frame (ms) | 3 | 23.323 | 31.105 | 3.380 |
| Dense peak RSS (MiB) | 3 | 35.188 | 36.547 | 0.141 |
| Dense index (MiB) | 3 | 13.824 | 13.922 | 0.008 |

### Latency in milliseconds

| Measurement | Samples | Median | p95 | MAD |
|---|---:|---:|---:|---:|
| First page after import | 3 | 12.994 | 13.748 | 0.754 |
| Warm timeline | 60 | 9.690 | 25.668 | 1.363 |
| Warm continuation | 60 | 9.889 | 17.731 | 1.306 |
| Warm time | 60 | 9.672 | 22.609 | 1.456 |
| Warm app | 60 | 10.688 | 19.183 | 1.979 |
| Warm name | 60 | 9.785 | 24.080 | 1.520 |
| Warm connection | 60 | 29.987 | 38.995 | 3.083 |
| Detail in a fresh session | 20 | 0.598 | 0.678 | 0.040 |
| Same detail again | 20 | 0.135 | 0.165 | 0.011 |
| Split TLS detail | 20 | 0.176 | 0.205 | 0.009 |
| Comparison page after 1,000 changes | 20 | 6.374 | 7.612 | 0.188 |

### Throughput in millions per second

Decoder rates count packets, compilation counts complete expressions
and the other filter rates count frame evaluations. For throughput the
p95 is on the fast side of the distribution.

| Measurement | Samples | Median | p95 | MAD |
|---|---:|---:|---:|---:|
| Plain packets | 20 | 8.862 | 10.510 | 1.109 |
| DNS over UDP | 20 | 2.163 | 3.330 | 0.918 |
| DNS over TCP | 20 | 1.109 | 2.896 | 0.369 |
| HTTP | 20 | 0.877 | 1.310 | 0.109 |
| Mixed packets | 20 | 1.346 | 3.569 | 0.360 |
| Compile filters | 20 | 1.457 | 3.708 | 1.178 |
| Bare frame length | 20 | 141.426 | 195.875 | 46.065 |
| TCP port equality | 20 | 5.559 | 15.225 | 1.304 |
| Compound DNS or TLS filter | 20 | 7.921 | 18.666 | 3.214 |

The mixed eight-frame round made 46 allocation requests for 6,855
bytes. Counts and requested bytes were stable across runs of each mix.
These figures describe allocator traffic. Peak RSS above includes the
importer's runtime and database memory.

## Reproduce the study

Use an idle Apple silicon Mac with at least 20 GiB free on the checkout
volume, a local Rust dependency cache and Python 3.9 or later. Run from
the repository root with the usual user permissions. Keep other builds
and large file operations out of the measurement window. Use the same
source revision and storage class for a second machine.

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo build --release --locked --offline -p fireshark-cli
cargo build --release --locked --offline -p fireshark-backend -p fireshark-dissectors --example offline_cost --example dispatch_cost
python3 -B scripts/bench_offline.py --quick > target/offline-smoke.json
python3 -B scripts/bench_offline.py > target/offline-local.json
python3 -B scripts/test_bench_offline.py
```

The [runner](../../scripts/bench_offline.py) uses only synthetic inputs.
It creates temporary sources and indexes beside the release binary and
removes them on exit. The smoke run uses 40 MiB of mixed traffic and one
import per mix. Keep its results separate. The tests recompute the
published statistics and check the fixed 10 GiB corpus against the
[earlier index study](index.md). They do not enforce speed thresholds.

## Timing and checks

- **Decode.** Each [dispatch run](dispatch.md#workload) warms up and
  decodes about 400,000 frames per mix in memory. The fifth mix is a
  [TCP DNS pair](dns-tcp.md). Allocation counts and requested bytes
  come from one separate round per process. Twenty processes repeat
  the same order. No capture I/O or stream tracking enters these rates.
- **Filters.** The [Rust example](../../crates/fireshark-backend/examples/offline_cost.rs)
  compiles three typed expressions 5,000 times each per sample. It
  evaluates each precompiled predicate over the 20,480 decoded frames
  of the second dense recording 20 times. It checks every batch against
  20,480 bare field hits, 16,384 TCP port hits and 6,144 compound hits
  per pass. The compound predicate combines a DNS name substring with
  TCP port and TLS SNI checks. The JSON includes the exact expressions.
- **Import.** Generate both datasets before timing. Alternate the mixed
  and dense imports three times, with a new SQLite file each time.
  The [index runner](../../scripts/bench_index.py) measures process
  launch through publication and exit. It times the first provisional
  observation separately and checks segment and frame identity. macOS
  `time -l` measures peak importer RSS. Index sizes are logical file
  lengths after publication. Each pass verifies source hashes and
  SQLite integrity outside the timer. The corpus ID hashes the ordered,
  concatenated hexadecimal segment hashes.
- **Paging.** Time the first mixed page separately. After one warm-up
  per query class per import, time 20 rounds per import. Each request
  launches the CLI, opens the index and emits up to 25 rows. Parsing
  and checking the JSON happens after the timer stops. Empty results
  and unavailable sources fail the run. The time query starts in
  segment 7. App and name searches use `Trace` and `example.com`.
- **Detail.** Start after opening the index and stop after serializing
  the response. Visit evenly spaced frames in segment 0 with a fresh
  SQLite connection per pair, then repeat the same request and compare
  the bytes. This isolates first access within a session. OS caches
  remain uncontrolled. A separate open session requests frame 100 of
  `split-tls-acks.pcapng` and requires the reconstructed TLS layer.
- **Comparison.** Read both recordings once. Time the service comparison
  and JSON response for 25 changes at offset 1,000. Require 2,048 total
  changes and a full page. Like detail and filter measurements, discard
  one warm-up and retain 20 samples.

The dense set combines two disjoint sets of 2,048 synthetic names and
the 100-frame split TLS fixture. Each name has a DNS exchange and a
successful TLS connection with its own client ports. The large mix
uses the original ten 1 GiB segments, with many jumbo datagrams.
Neither mix represents all captures.

For future comparisons, alternate baseline and candidate binaries on
the same input and host. Check the digests, work counts and evidence
before comparing times. Report noisy differences as inconclusive.
Repeat on the base 16 GiB Mac before making claims for that hardware.
