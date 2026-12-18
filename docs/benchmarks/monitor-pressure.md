# Concurrent recording under storage pressure

With four recording workers and four competing write streams on the external volume, the updated release dropped **31.7% fewer frames at the writer** across 20 saturated pairs. It stored **825,525 more frames** out of 20,971,520 per build. Every worker still lost frames at these rates. Median peak memory rose from 33.33 to 33.52 MiB per worker.

At 1 Gbit/s the [earlier 512-byte writer losses](monitor-latency.md) did not recur in either release. The 64-byte results varied between runs. In one series the updated build lost more frames at input even though the writer kept up. The runs below separate these effects.

## What changed

The [packet writer](../../crates/fireshark-monitor/src/store/journal.rs) combines adjacent writes in buffers of up to 124 KiB each, previously 64 KiB. One buffer serves the rollback journal. The other combines database pages during the synchronous packet commit. The bundled Unix SQLite implementation masks the write length with `0x1ffff` in `seekAndWriteFd`. Thirty-one 4 KiB pages fit below the limit. The wrapper checks the buffer limit at compile time and rejects invalid native write lengths.

The two buffers can reserve up to 120 KiB more in total. The writer queue still has a 16 MiB budget for 126 waiting jobs and two reusable batches. A full batch of 512 short frames still uses 64 KiB. Each encrypted section commits together with its evictions. Pending writes drain before the original syncs. Admission deadlines, receipt timestamps, pins, retention and on-disk formats are unchanged.

The [direct recording test](monitor-pressure-direct.jsonl) measures 96 sections of 684 frames of 1,500 bytes per worker. It bypasses replay and the queue. The table shows medians of the three run summaries during rotation. Each run pools sections across its workers.

| Workers | Journal writes | Database writes | Journal / database syncs | Median service, ms | p95 service, ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 19 → 10 | 21 → 14 | 2 / 1 both | 1.868 → 1.805 | 2.229 → 2.230 |
| 4 | 19 → 10 | 21 → 14 | 2 / 1 both | 3.172 → 3.052 | 3.902 → 3.743 |

## Paired release runs

The baseline is `20770bc` and the update is `491ecd3`. Both ran on an Apple M4 Pro with 14 logical CPUs, 64 GiB of RAM and macOS 27.0.1. All captures were offline fixtures. The [harness](../../scripts/bench_stalls.py) alternates build order by pair. Each group starts four recording processes with separate private directories, database files and keys on the same volume. Each process sees 64 synthetic UDP flows, a 1,024-frame input queue, 8 MiB of flow history, 1 MiB packet sections and a 32 MiB packet database.

Each competing stream writes a generated 64 KiB block in 4 KiB pages to a temporary file on that volume, calls `fsync`, then waits for any time left in its 128 MiB/s budget. The file wraps at 16 MiB. The rate below counts completed blocks across all four streams divided by group wall time, including setup and final checks. Each group repeats the same `competing_bytes` and `group_ns` in its four rows. Count them once. Rates measure completed fixture writes. Other work on the Mac and filesystem caching can change actual device load.

All arrows run from baseline to update. Loss counts and stored frames are sums. Stored frames include later expiry. Input and writer drops are disjoint. The harness rejected any other storage loss. Footprint is the process peak in MiB per worker. Percentiles use nearest rank.

### Saturated 512-byte recording

Each rate runs ten pairs with 262,144 frames per worker. Both series use four competing streams. The update reduced writer loss in 15 of 20 group comparisons and stored more frames in the same 15 groups.

| Mbit/s per worker | Median competing MiB/s | Input drops | Writer drops | Stored | Pairs with fewer writer drops |
| --- | ---: | ---: | ---: | ---: | ---: |
| [2,750](monitor-pressure-2750.jsonl) | 392 → 390 | 43,194 → 5,618 | 1,166,872 → 646,688 | 9,275,694 → 9,833,454 | 7 of 10 |
| [3,000](monitor-pressure-overload.jsonl) | 390 → 394 | 0 → 0 | 1,318,892 → 1,051,127 | 9,166,868 → 9,434,633 | 8 of 10 |

| Mbit/s per worker | Median CPU, ms | Median peak MiB | p95 peak MiB | Median elapsed, ms | p95 elapsed, ms |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 2,750 | 377 → 366 | 33.24 → 33.63 | 38.94 → 38.66 | 446 → 441 | 453 → 478 |
| 3,000 | 362 → 342 | 33.38 → 33.52 | 36.63 → 34.58 | 415.5 → 410 | 421 → 437 |

The writer still filled in all 80 workers per build. Median CPU and p95 footprint fell at both rates. Elapsed time at p95 increased even though median elapsed time improved.

### Recording at 1 Gbit/s per worker

The 64-byte fixture has 1,000,000 frames per worker and the 512-byte fixture has 262,144. The external series was repeated after the other release workloads. The internal control uses the Mac’s temporary volume. CPU load means nine threads hashing fixture bytes in memory. All rows except the unloaded control and CPU-only series use four competing streams.

| Series | Bytes | Pairs | Median competing MiB/s | Input drops | Writer drops | Median peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [External control](monitor-pressure-control.jsonl) | 64 | 4 | 0 | 0 → 0 | 0 → 0 | 17.09 → 16.71 |
| External control | 512 | 4 | 0 | 0 → 0 | 0 → 0 | 16.58 → 16.44 |
| [Internal](monitor-pressure-internal.jsonl) | 64 | 4 | 416 → 416 | 0 → 0 | 0 → 0 | 15.78 → 15.69 |
| Internal | 512 | 4 | 390 → 393 | 0 → 90,447 | 0 → 0 | 15.73 → 16.38 |
| [External](monitor-pressure-external.jsonl) | 64 | 6 | 148 → 177 | 0 → 0 | 6,239,654 → 5,986,203 | 22.89 → 23.09 |
| External | 512 | 6 | 424 → 422 | 0 → 2,004 | 0 → 0 | 16.77 → 16.93 |
| [External repeat](monitor-pressure-repeat.jsonl) | 64 | 6 | 369 → 314 | 1,453,195 → 2,839,590 | 0 → 0 | 17.38 → 17.58 |
| External repeat | 512 | 6 | 414 → 415 | 0 → 0 | 0 → 0 | 16.96 → 16.95 |
| [CPU only](monitor-pressure-loaded.jsonl) | 64 | 8 | 0 | 1,940,308 → 1,561,181 | 0 → 0 | 17.36 → 17.52 |
| [CPU and writes](monitor-pressure-mixed.jsonl) | 64 | 8 | 373 → 376 | 1,416,801 → 1,223,183 | 0 → 0 | 17.25 → 17.38 |

In the first external 64-byte series the update stored 253,451 more frames. In the repeat it stored 1,386,395 fewer. On the update, 2,839,189 of 2,839,590 input drops in the repeat were already late at admission. Maximum reader lag reached 203 ms. The two external series together recorded **1,132,944 fewer frames** on the update. Under CPU load the two series together recorded 572,745 more, with delivery p95 rising from 532.90 to 541.85 ms for CPU only and 527.28 to 535.20 ms with competing writes. These results leave the loaded replay tail open in `fireshark-zl4`.

The internal 512-byte input drops occurred in one group. Checkpoints lasted up to 101 ms and overlapped 90,391 of its 90,447 losses. The external 512-byte losses also came from one group. Checkpoint and late-arrival counters can overlap. They cannot establish why a thread was delayed. The [checkpoint and rotation follow-up](monitor-sync.md) separates flow I/O, packet syncs and decoder lock time.

## Writer timing

The [1 Gbit/s probe](monitor-pressure-probe.jsonl) runs three pairs per size with four competing streams. Neither build lost frames. Median sampled queue peaks were 30 → 36 jobs at 64 bytes and 8 → 9 at 512 bytes. For the [3 Gbit/s probe](monitor-pressure-probe3.jsonl), all 16 workers per build reached 126 waiting jobs. Median failed sends rose from 165.5 to 198 per worker and median final drain fell from 54.35 to 52.24 ms.

The table reports the median of each worker’s accumulated stage time divided by its completed sections at 3 Gbit/s. Stages overlap. The encoding estimate subtracts rotations from time spent walking batches. Sealing includes encryption and hashing. Storage includes eviction and commit. Native writes and syncs occur within storage. Eviction time is averaged over all sections including initial fill.

| Stage | Wall µs per section | Thread CPU µs per section |
| --- | ---: | ---: |
| Encoding and frame traversal | 40.8 → 40.7 | 41.1 → 40.9 |
| Seal | 504 → 504 | 497 → 496 |
| AES-GCM | 138 → 137 | 135 → 135 |
| SHA-256 | 362 → 363 | 358 → 358 |
| Storage | 2,701 → 2,695 | 1,348 → 1,146 |
| Eviction statement | 521 → 420 | 503 → 407 |
| Commit | 2,029 → 2,126 | 711 → 613 |
| Journal writes | 256 → 158 | 248 → 155 |
| Database writes | 215 → 131 | 211 → 131 |
| Journal syncs | 621 → 693 | 126 → 129 |
| Database syncs | 1,040 → 1,125 | 209 → 197 |

The reduction in native write CPU time persisted under pressure. Syncs dominated wall time. The longest single database sync grew from 8.65 to 37.53 ms. The diagnostic build lost more frames at the writer in two of four pairs, with 592,189 → 749,321 total. Clocks add work and device contention varied. Keep this instrumented comparison separate from the release results.

The optional `replay-profile` feature includes `packets.writer_profile` in the final report. Stage fields follow the [thread timing convention](monitor-latency.md#thread-timing). Queue depth is sampled after successful sends and can race a dequeue. A failed nonblocking send observes a full queue directly, including checkpoint jobs. Drain covers the final blocking send through thread exit and flush. Both probes used the instrumented code from `491ecd3` with the buffer limit set to 64 or 124 KiB. A [regression test](../../crates/fireshark-monitor/src/writer.rs) in `2ff9046` covers the window between receiving a job and counting the receive. All published samples were already within capacity. The subsequent diagnostic fix left the release binary byte-identical.

## Single-worker replay and burst controls

The [standard series](monitor-pressure-standard.jsonl) used 65,536 frames per recording. All 24 paced recordings per build finished without loss at 1 Gbit/s. Updated median delivery times for 64, 512 and 1,500 bytes were 33.54, 268.42 and 786.40 ms.

The burst comparison includes eight unpaced pairs per size in that series and [16 additional pairs](monitor-pressure-bursts.jsonl). To check a small decrease in stored large frames, we added [32 more 1,500-byte pairs](monitor-pressure-large.jsonl). The table includes all runs.

| Bytes | Pairs | Input drops | Writer drops | Stored | Median peak MiB | p95 peak MiB | Maximum MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 24 | 480,048 → 446,714 | 0 → 0 | 1,092,816 → 1,126,150 | 12.93 → 12.95 | 13.72 → 13.38 | 13.80 → 15.55 |
| 512 | 24 | 258,557 → 244,568 | 12,320 → 3,808 | 1,301,987 → 1,324,488 | 31.05 → 30.64 | 32.61 → 32.66 | 32.63 → 33.44 |
| 1,500 | 56 | 340,004 → 352,576 | 2,097,078 → 2,093,592 | 1,232,934 → 1,223,848 | 33.88 → 33.81 | 35.94 → 35.83 | 36.02 → 47.72 |

Every 1,500-byte burst filled the queue. The update stored 0.7% fewer frames at that size. The two peaks above 44 MiB in the supplemental series remain under investigation in `fireshark-n74`. Batch capacity stayed at or below 128 KiB and packet databases stayed within 32 MiB across all 944 observations.

Both releases could pin and export each other’s nine-frame Apple history and 4,096-frame synthetic recordings. The synthetic recording spanned six sections. Exports were byte-identical across directions and matched their receipt hashes. All 18 labeled frames retained the expected attribution roles. No live capture, kernel loss, energy or sleep measurements were taken.

## Reproduction

Build each revision with `cargo build --release --locked --workspace`. Keep the two executables separate. Set `OLD` and `NEW` to their paths. Run the scripts from the updated tree. By default the pressure harness uses the volume containing `NEW`. Each JSONL header records the binary hashes.

```sh
python3 -B scripts/bench_stalls.py --baseline "$OLD" --cli "$NEW" \
  --workers 4 --mode packets --write-workers 4 --repeats 10 \
  --size 512 --rate-mbps 2750
```

Use `--rate-mbps 3000` for the other saturated series. For the 1 Gbit/s series, omit `--rate-mbps` and run the pair counts above. Omit `--size` to run both sizes. Use `--work-dir /private/tmp` for the internal control on this Mac, `--write-workers 0` for runs without competing streams and `--load-workers 9 --size 64` for CPU load. To reproduce the two probes, build `491ecd3` with `LIMIT` in `store/journal.rs` set to `64 * 1024` and then `31 * 4096`. Compile each with `--features fireshark-monitor/replay-profile` and use three pairs at 1 Gbit/s and four at 3 Gbit/s.

For the direct test, build each test executable with `cargo test --release --locked -p fireshark-monitor --lib --no-run` and set `OLD_TEST` and `NEW_TEST` to the reported paths. The single-worker scripts use the updated release CLI by default.

```sh
python3 -B scripts/bench_writer.py --baseline "$OLD_TEST" --candidate "$NEW_TEST" --repeats 3
python3 -B scripts/bench_monitor.py --baseline "$OLD" --cli "$NEW" --repeats 8
python3 -B scripts/bench_monitor.py --baseline "$OLD" --cli "$NEW" --burst-only --repeats 16
python3 -B scripts/bench_monitor.py --baseline "$OLD" --cli "$NEW" --burst-only --size 1500 --repeats 32
```
