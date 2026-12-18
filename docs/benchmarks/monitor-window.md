# Packet window queries and storage syncs

A window query on an unexpired store used to commit a database header change. Eight queries on the same stopped synthetic recording produced **eight changes before the fix and zero after it**. A separate SQLite connection checked `PRAGMA data_version` after each query.

In [24 simultaneous release groups](monitor-window-shared.jsonl), p95 query time fell from **619.10 to 28.43 ms**. The update stored 304,528 more frames and finished ahead in 21 groups. Every recorder still dropped frames. The remaining stalls include slow native sync calls and time waiting for loss publication.

## Why a read could stall a writer

[Store setup](../../crates/fireshark-monitor/src/store.rs) assigned `PRAGMA auto_vacuum=FULL` on every connection. SQLite persists this setting in the database. Assigning the same value again takes a write reservation and writes the header. The new packet client checks the current mode first. Creation and connections that need to set the mode still do so. The [regression test](../../crates/fireshark-monitor/src/packets.rs) checks that a window leaves the version unchanged and reads the previous committed state during another connection’s uncommitted delete.

Client retries now sleep for 250 µs per attempt for the first 100 ms of requested sleep, then 5 ms per attempt. The two-second sleep budget and writer retry schedule are unchanged. The window releases its SQLite snapshot after reading metadata and digest prefixes, before reading the independently published gap file. Key checks, retention checks, expiry, pins and the 32-gap history still apply. A query with expired data can still delete rows.

The writer retains SQLite’s DELETE rollback journal, the original synchronous setting and the same commit boundaries. Exploratory runs with a truncated journal required another sync per commit. Splitting writes at 16 KiB boundaries increased the native write count. Neither experiment showed a consistent advantage and neither ships.

## Workload and timing

We used offline fixtures on an Apple M4 Pro with 14 logical CPUs, 64 GiB of RAM and macOS 27.0.1. The workspace was on an external drive with other tasks active. The baseline was [the previous overload study](monitor-overload.md) at `2104106`. The instrumented baseline was `e638eec`, the storage update was `92a4ed4` and the [comparison harness](../../scripts/bench_stalls.py) was `5ebbba8`. Each file records both executable hashes.

Unless specified, four recorders each replayed 1,048,576 synthetic 512-byte UDP frames over 64 flows at 3.8 Gbit/s. Each had a separate directory, key, grant, 1,024 input slots, 8 MiB flow history, 1 MiB packet sections and a 32 MiB packet database. Nine threads hashed fixture blocks. Four additional streams each synced 64 KiB at a time, wrapping at 16 MiB and targeting at most 128 MiB/s.

We scheduled eight independent CLI queries per recorder at 100 ms intervals after startup. Every query started while its recorder was running. Slow queries could overlap and some finished after the recorder stopped. Counts include every completed query. Times include launching the CLI. Arrows below show baseline → update. Percentiles use nearest rank. Stored frames include later expiry.

With `--shared-pressure`, two workers of each build ran together, alternating launch slots each group. All four shared the same pressure streams. The group’s `write_progress` pairs record elapsed nanoseconds and cumulative competing bytes after sync, sampled about every 100 ms and once at the end. Count these values once per group. `ready_ns` locates each recorder’s query schedule relative to group start. In the third release group, two adjacent intervals went from 276 to 117 MiB/s, then back to 290 MiB/s. A group average hides those swings.

## Simultaneous results

| Release measure | Baseline | Update |
| --- | ---: | ---: |
| Completed reads | 384 | 384 |
| Reads finished while running | 368 | 384 |
| Query median / p95 / max, ms | 33.03 / 619.10 / 1,193.01 | 15.57 / 28.43 / 46.21 |
| Input drops | 410,024 | 364,551 |
| Writer drops | 33,964,447 | 33,705,392 |
| Stored out of 50,331,648 | 15,957,177 | 16,261,705 |
| Worker peak footprint median / p95 / max, MiB | 30.68 / 34.52 / 36.67 | 30.84 / 34.33 / 38.13 |

The [20 instrumented groups](monitor-window-sharedprobe.jsonl) used `replay-profile`. The update stored more in 13 groups but fewer in aggregate, 16,595,544 → 16,452,569. Across 320 reads per build, p95 time sleeping in the client busy handler fell from 145.42 to 5.66 ms. The median writer’s cumulative busy sleep fell from 18.01 ms to zero. This clock measures actual elapsed time around requested sleeps and can include descheduling.

| Writer measure | Eight queries | [No queries, ten groups](monitor-window-sharedcontrol.jsonl) |
| --- | ---: | ---: |
| Commits | 8,623 → 8,549 | 4,093 → 4,048 |
| Mean commit, ms | 3.88 → 3.98 | 4.30 → 4.37 |
| Median worst commit per worker, ms | 13.50 → 12.85 | 13.65 → 13.27 |
| p95 worst commit per worker, ms | 56.19 → 35.85 | 16.59 → 24.62 |
| Maximum database sync, ms | 29.00 → 17.91 | 13.58 → 12.91 |
| Maximum journal sync, ms | 23.17 → 39.70 | 12.65 → 12.59 |
| Direct time per gap report, µs | 98.05 → 151.40 | 55.54 → 67.11 |

Across the 72,499 profiled packet commits in all files, each retained two journal syncs and one database sync. For the simultaneous query runs the p95 database call was in the ≤8 ms bucket and the p95 journal call in the ≤4 ms bucket on both builds. Database calls over 8 ms numbered 39 → 38 and journal calls over 8 ms numbered 18 → 19. The fix removes a separate client transaction. Native writer sync latency remains sensitive to the volume and scheduling.

The [bounded histograms](../../crates/fireshark-monitor/src/profile.rs) count each native writer sync once. The inclusive upper edges in microseconds are 125, 250, 500, 1000, 2000, 4000, 8000, 12000, 16000, 24000, 32000, 64000, 128000 and 256000, followed by overflow. The writer timeline also includes cumulative busy sleep. None of these clocks are enabled in the release measurements.

[Direct report time](monitor-gaps.md#diagnostic-timing) divides summed submission and reply waits by completed publications. With eight queries the update spent 23.7 µs submitting and 127.7 µs collecting each reply on average, up from 15.6 and 82.5 µs. Publication order and overlap are unchanged. `fireshark-tf5` tracks these waits and the remaining native sync outliers.

## Separate groups and replay controls

The [first ten release pairs](monitor-window-release.jsonl) and [ten more](monitor-window-repeat.jsonl) ran four workers of one build followed by four of the other, alternating build order. Each build completed 640 queries. P95 query time fell from 558.50 to 28.47 ms. Stored frames fell from **24,241,346 to 21,710,035**, with ten wins each. Only five pairs had both competing write and hash rates within 10% of the faster group. In those pairs storage rose from 5,599,232 to 5,972,917 frames. This subset is small and the pressure rates can themselves change with recording throughput. [Six pairs without queries](monitor-window-control.jsonl) stored 8,114,279 → 8,495,859 frames.

In [ten profiled pairs](monitor-window-reads.jsonl) and [eight repeats](monitor-window-repeatprobe.jsonl), mean commit time fell from 6.46 to 5.72 ms, but the worst rose from 50.42 to 105.78 ms. P95 query time fell from 694.16 to 29.99 ms. [Six profiled pairs without reads](monitor-window-noreads.jsonl) had no busy sleeps and mean commit times of 2.17 → 2.23 ms. In [four pairs without added CPU or disk load](monitor-window-quiet.jsonl), p95 query time fell from 773.40 to 21.46 ms. With [a forced 75 ms read lock](monitor-window-locked.jsonl), the median worst commit remained near 81 ms. A genuine reader can still delay a commit.

[Ten single-recorder pairs](monitor-window-standard.jsonl) delivered every paced frame at 1 Gbit/s, 655,360 per size per build, with all 18 labeled frames retaining expected process roles. Median delivery times at 64, 512 and 1,500 bytes were 33.55 → 33.53, 268.44 → 268.42 and 786.42 → 786.43 ms. [Six loaded 64-byte pairs](monitor-window-loaded.jsonl) with four recorders each and one million frames per recorder stored 16,062,935 → 16,039,643. All 24 recorders per build lost frames under that load.

The table combines the ten unpaced pairs per size with [24 additional bursts](monitor-window-burst.jsonl). Each run used 65,536 frames. Total storage rose at all sizes. More frames reached the writer at the larger sizes and writer drops also rose.

| Bytes | Input drops | Writer drops | Stored | Median peak MiB |
| ---: | ---: | ---: | ---: | ---: |
| 64 | 24,473 → 23,170 | 0 → 0 | 2,203,751 → 2,205,054 | 12.99 → 12.99 |
| 512 | 387,694 → 351,160 | 79,296 → 104,832 | 1,761,234 → 1,772,232 | 30.19 → 30.22 |
| 1,500 | 214,456 → 201,882 | 1,306,088 → 1,314,720 | 707,680 → 711,622 | 32.79 → 32.78 |

All 992 observations reconciled input, writer drops and stored counts. Cross-version checks used 524,288 synthetic 512-byte frames at 15 Gbit/s in an 8 MiB packet store. Polling saw 318 and 333 readable gap snapshots with 81 successive versions each. The final 32 gaps agreed with status and the reopened window. Both readers agreed on the window before and after pinning. Exporting 15,303 and 15,079 retained frames produced byte-identical files and matching SHA-256 receipts for each recording.

## Reproduce

Build the two revisions separately with `cargo build --locked --release --workspace` and set `BASELINE` and `UPDATE` to those binaries. Use `--features fireshark-monitor/replay-profile` on both diagnostic builds. Keep the temporary stores on the same volume.

```sh
python3 -B scripts/bench_stalls.py --baseline "$BASELINE" --cli "$UPDATE" \
  --mode packets --workers 4 --write-workers 4 --load-workers 9 \
  --size 512 --rate-mbps 3800 --long --repeats 24 \
  --progress --shared-pressure --scheduled-reads 8
python3 -B scripts/bench_monitor.py --baseline "$BASELINE" --cli "$UPDATE" --repeats 10
python3 -B scripts/bench_monitor.py --baseline "$BASELINE" --cli "$UPDATE" --burst-only --repeats 24
```

Omit `--shared-pressure` for alternating groups. Omit `--scheduled-reads` for the writer control or replace it with `--hold-packet-ms 75`. Each file’s first line records group settings and repeat count. The loaded 64-byte control uses `--size 64 --rate-mbps 1000` without `--long`.
