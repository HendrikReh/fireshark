# Packet memory and commit stalls during sustained writer overload

Across 12 paired groups of four recorders, the update reduced median process peak from **39.41 to 30.19 MiB** and p95 from **44.98 to 32.45 MiB**. It stored **799,233 more frames** out of 50,331,648 per build. All 48 writers per build still lost frames.

With a deliberate 75 ms reader lock, the median worst commit per worker fell from **90.38 to 82.76 ms**. Storage syncs still dominated the longest stalls. Without a competing reader the median worst commit fell while the p95 and maximum rose.

## Method

The baseline was [the loss reporting release](monitor-gaps.md) at `0789db0`. The [instrumented baseline](../../crates/fireshark-monitor/src/profile.rs) at `5f4335a` adds measurements to that code. `9725ee6` adds buffer reuse. `c5391f6` adds the reader and lock changes. The final build at `275c94d` also changes short-frame burst decoding. Each measurement file records both executable hashes.

All inputs were synthetic or labeled local captures. No capture device was opened. We used the same Apple M4 Pro, 14 logical CPUs, 64 GiB of RAM and macOS 27.0.1. The workspace is on an external drive. Other tasks were active. The [pressure harness](../../scripts/bench_stalls.py) alternates build order, with four recorders per build per pair. Each has a separate grant, key and directory, 1,024 input slots, 8 MiB of flow history, 1 MiB packet sections and a 32 MiB packet database.

Unless otherwise specified each recorder replays 1,048,576 synthetic 512-byte UDP frames over 64 flows at 3.8 Gbit/s. Nine threads hash 1 MiB fixture blocks and four competing writers each write 64 KiB in 4 KiB pages, sync, wrap at 16 MiB and target at most 128 MiB/s. Use the competing byte counts and elapsed time once per group. These counters include startup and verification and repeat in each worker row. The workers in each group share CPU and storage.

Arrows show baseline → update. Counts are sums across all pairs. Stored frames include later expiry. Memory is process peak footprint per worker unless marked otherwise. Percentiles use nearest rank. Timing probes use the optional `replay-profile` feature and are separate from release results.

## Buffer ownership

The [writer](../../crates/fireshark-monitor/src/writer.rs) consumes roughly nine 512-byte batches to fill a 1 MiB section. It can return them faster than the decoder needs them, then block for a commit. Previously the return channel held two cleared batches. The decoder frequently needed fresh allocations while the allocator still retained previously released pages.

The return channel can now hold up to 16 cleared batches, enough for a section of short frames. These come from the same pool of at most 128 batches. There is one producer. Before starting a fresh allocation it checks for a returned buffer. At that instant at most 126 batches can be waiting and one can be on the writer. A failed send reuses its own batch. The forward channel still takes 126 jobs, and a slot still has a 128 KiB limit. The writer wipes used payload bytes before reuse.

The first payload allocation is sized for uniform frames. For 224 frames of 512 bytes, 114,688 bytes exactly cover seven 16 KiB pages. Reserving all remaining space previously requested another 256 bytes. Total reserved batch bytes fell from 120,360 to 120,104. A mixed batch can still grow inside the same slot. A short batch still holds 682 frames in 60,056 bytes.

## Final release under pressure

The two sustained series used identical settings and 25,165,824 frames per build per series. The second series followed the other controls. The median throughput of the competing write streams dropped by more than half between series.

| Series | Competing MiB/s | Hashed GiB/s | Input drops | Writer drops | Stored | Median peak MiB | p95 peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [First six pairs](monitor-overload-finallong.jsonl) | 300 → 305 | 16.20 → 15.43 | 163,530 → 108,276 | 9,732,957 → 9,395,571 | 15,269,337 → 15,661,977 | 42.11 → 30.48 | 45.34 → 34.03 |
| [Second six pairs](monitor-overload-finallong2.jsonl) | 126 → 133 | 22.36 → 22.33 | 48,153 → 3,462 | 20,160,096 → 19,798,194 | 4,957,575 → 5,364,168 | 38.38 → 30.12 | 41.19 → 30.84 |
| Both | 211 → 221 | 19.81 → 19.54 | 211,683 → 111,738 | 29,893,053 → 29,193,765 | 20,226,912 → 21,026,145 | 39.41 → 30.19 | 44.98 → 32.45 |

Storage improved in eight of 12 pairs. Median process CPU rose from 982 to 1,023 ms. The maximum peak fell from 45.39 to 34.14 MiB. As in the previous study, a pair has comparable pressure if the slower competing rate reached at least 90% of the faster one for **both** writing and hashing. In the eight such pairs storage rose by 247,667 frames. Writer drops fell by 263,780 while input drops rose by 16,113. In the four comparable pairs of the second series storage rose by only 2,769 frames.

Each shorter run used 262,144 frames per worker. Competing writes reached only 126 → 127 MiB/s at the median across all 18 pairs. Every writer lost frames.

| Mbit/s per worker | Pairs | Input drops | Writer drops | Stored | Median peak MiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| [3,000](monitor-overload-finalmix3.jsonl) | 6 | 0 → 0 | 3,815,673 → 3,660,800 | 2,475,783 → 2,630,656 | 33.84 → 29.98 |
| [3,800](monitor-overload-finalmix38.jsonl) | 6 | 14,283 → 8,027 | 4,105,548 → 3,888,301 | 2,171,625 → 2,395,128 | 33.77 → 29.97 |
| [5,500](monitor-overload-finalmix55.jsonl) | 6 | 0 → 7,012 | 4,329,696 → 4,091,808 | 1,961,760 → 2,192,636 | 33.09 → 29.91 |

Overall, these shorter runs stored 609,252 more frames. The nine pairs with comparable pressure stored 51,107 more. The p95 elapsed time rose from 599 to 679 ms.

## Packet readers and commits

A query for up to 100 segments previously asked SQLite to take a substring from each blob. This could bring a full encrypted section into memory for a 32-byte digest. The [window query](../../crates/fireshark-monitor/src/packets.rs) now reuses a read-only incremental blob handle in the same transaction as the metadata query. It reads only the prefix and skips the lookahead payload. A truncated digest fails the query. Export still authenticates the full section.

A SQLite writer waiting for an exclusive lock can block new readers. The [packet connections](../../crates/fireshark-monitor/src/store.rs) now sleep for 250 µs on each of the first 16 retries, 2 ms on each of the next 48 and 10 ms on each of the last 190. This caps the requested sleep per retry at 10 ms while retaining the two-second cumulative sleep budget. Under prolonged contention the process can wake more often. Scheduling can extend actual delays. Flow connections use the previous timeout.

### How to read the timing probes

The optional `packets.writer_profile.timeline` records a sample after the first job, roughly every 16 committed sections, at first eviction, when the writer observes drain and at completion. It keeps at most 40 samples, reserving room for drain and completion. The queue reading is an estimate based on successful sends and observed dequeues. `discarded_buffers` counts cleared batches that could not be returned. Memory samples give process footprint and resident bytes on macOS. Peak footprint in the release measurements comes from the lifetime high-water mark.

Subtract adjacent cumulative samples for short intervals of committed payload throughput, commit time and sync time. We classify each nonempty interval by its **starting** sample. Fill runs through the first eviction, rotation continues until the writer observes drain, and drain covers the remaining commits. A transition inside a job can straddle these boundaries. Table percentiles of interval averages differ from percentiles of individual commits. The slowest commit per worker comes directly from `commit.max_wall_ns`. These numbers include scheduling and storage delays.

### Timing without a competing reader

The [first five pairs](monitor-overload-finalprobe.jsonl) crossed a large change in storage throughput. In pair three competing writes went from 329 to 201 MiB/s. In pair four they were 117 → 109 MiB/s and the median worker averaged about 12 ms per commit on both builds, up from roughly 2 ms in the first two pairs. We include all five and [seven additional pairs](monitor-overload-finalprobe2.jsonl).

| Phase | Intervals | Median committed payload MiB/s | Median commit ms | p95 commit ms | Median sampled queue | Median footprint MiB | Median resident MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Fill | 96 → 96 | 145.50 → 150.05 | 5.31 → 5.16 | 7.96 → 8.17 | 126 → 126 | 31.12 → 29.42 | 37.09 → 35.64 |
| Rotation | 394 → 397 | 234.98 → 145.33 | 2.43 → 5.10 | 14.59 → 14.06 | 126 → 126 | 36.56 → 30.05 | 42.53 → 36.03 |
| Drain | 48 → 48 | 68.85 → 75.76 | 12.31 → 11.06 | 13.60 → 17.25 | 0 → 0 | 39.20 → 30.23 | 45.18 → 36.26 |

Faster workers contribute more 16-section intervals. The rotation medians are sensitive to the mix of fast and slow periods. Across all commits the pooled mean was **6.19 → 6.21 ms**. Journal and database syncs together consumed 5.76 → 5.81 ms per commit. All 8,217 → 8,257 commits retained two journal syncs and one database sync each.

The median worker's worst commit took 26.14 → 23.75 ms, but its p95 rose from 114.72 to 143.88 ms. The longest call rose from 119.18 to 157.37 ms. In the update’s second group of the repeat, all four workers saw a commit above 109 ms, each using less than 0.73 ms of thread CPU during that call. These clocks alone cannot separate I/O latency from descheduling. The [follow-up study](monitor-window.md) separates packet client writes, busy waits and native sync durations under shared storage pressure.

Median discarded buffers fell from 717 to 112 per recorder. Median final drain fell from 205 to 182 ms. Across 6,623 → 6,612 reports, the writer spent 31.35 → 29.42 µs per report submitting and collecting results, measured as in the [loss study](monitor-gaps.md#diagnostic-timing). The probe stored 72,510 more frames overall. Writer drops rose by 21,177 while input drops fell by 93,687.

### Results with a competing reader

In the [forced lock probe](monitor-overload-finallock.jsonl), a separate read-only SQLite connection held a transaction on each recorder's packet database just after startup. Five pairs with a requested 75 ms hold produced a median actual hold of 76.25 → 77.15 ms. The median of each worker's **longest commit** fell from **90.38 to 82.76 ms**. Its p95 fell from 105.17 to 88.40 ms. The shorter waits did not reliably translate into fewer lost frames. In [four uninstrumented pairs](monitor-overload-finalheld.jsonl) actual holds were 77.06 → 79.36 ms and stored frames fell from 3,524,262 to 3,168,397. Median peak fell from 36.59 to 30.11 MiB.

In [six release pairs](monitor-overload-finalread.jsonl) each recorder received one real `monitor window` query 100 ms after startup. All 24 reads per build returned. Median query time including CLI startup fell from 87.86 to 13.59 ms and p95 from 1,318.76 to 33.28 ms. Earlier results also contained fewer segments, a median of 23 → 15. Storage rose from 4,796,909 to 6,397,084 frames as competing writes rose from 117 to 137 MiB/s. Only two pairs had comparable pressure and in those storage fell by 16,501 frames.

In a [four-pair diagnostic](monitor-overload-finalwindow.jsonl) we scheduled up to eight queries per recorder at 100 ms intervals. No query launched after the harness observed a stopped worker. Slow queries reduced the number issued. The builds completed 32 → 94 queries. Median query time fell from 562 to 53 ms. Median worst commit per worker rose from 23.80 to 28.55 ms. This measures a different workload from a single forced reader lock.

## Replay and burst controls

The [single-recorder comparison](monitor-overload-finalstandard.jsonl) used ten pairs of 65,536 frames per size at 1 Gbit/s. Both builds recorded every paced frame. Median delivery times were 33.555 → 33.563, 268.441 → 268.434 and 786.432 → 786.428 ms for 64, 512 and 1,500 bytes. All 18 labeled frames retained the expected process roles.

For unpaced packet replay the [decoder](../../crates/fireshark-monitor/src/worker.rs) can process up to 15 additional short frames that are already waiting. The [receiver](../../crates/fireshark-monitor/src/input.rs) takes only one at a time. The decoder stops draining on an error or after a frame larger than the writer's full-batch threshold. Checking for a checkpoint resumes after at most 16 frames. No credit, wait or retry was added to the producer. Live and rate-paced sources keep their previous paths.

The unpaced table combines [32 pairs](monitor-overload-limit.jsonl), ten from the single-recorder comparison and [24 more](monitor-overload-finalburst.jsonl). Each run used 65,536 frames. All three files have the same baseline and update hashes.

| Bytes | Input drops | Writer drops | Stored | Median peak MiB | p95 peak MiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 428,215 → 62,947 | 0 → 0 | 3,897,161 → 4,262,429 | 12.97 → 12.94 | 14.00 → 14.30 |
| 512 | 661,089 → 754,723 | 457,184 → 387,296 | 3,207,103 → 3,183,357 | 30.19 → 30.20 | 31.22 → 30.30 |
| 1,500 | 372,376 → 438,992 | 2,665,960 → 2,599,477 | 1,287,040 → 1,286,907 | 32.75 → 32.77 | 33.67 → 38.02 |

Short-frame recording stored 9.4% more frames, improving in 51 of 66 pairs. Its median CPU time fell from 35.75 to 31.52 ms. Both larger sizes dropped fewer frames at the writer but more at input. Net storage fell by 0.74% at 512 bytes and by 133 frames at 1,500 bytes. The largest burst peak rose from 40.23 to 47.31 MiB (`fireshark-n74`).

In [four pairs of four recorders with four competing write streams](monitor-overload-finalcontrol.jsonl) at 1 Gbit/s each, input drops stayed zero. Writer drops fell from 4,650,723 to 3,880,267 at 64 bytes and from 963,278 to 513,550 at 512 bytes. The workers replayed one million and 262,144 frames respectively. Competing writes reached only 151–173 MiB/s at the median across these groups.

With [nine hash threads added](monitor-overload-finalloaded.jsonl), the 64-byte replay dropped 223,065 → 332,753 frames at input and 12,636,929 → 10,680,254 at the writer over eight pairs. The update stored 1,846,987 more frames overall. Median peak fell from 26.12 to 23.63 MiB but p95 elapsed time rose from 699 to 716 ms (`fireshark-zl4`).

## Intermediate measurements

With [buffer reuse alone](monitor-overload-reuse.jsonl) and a [repeat](monitor-overload-reuse2.jsonl), the median number of discarded buffers per recorder fell from 1,773.5 to 112 across 12 profiled pairs. Median peak fell from 43.34 to 30.94 MiB. Mean commit time changed little at 2.214 → 2.207 ms. Without the competing hash threads [four more pairs](monitor-overload-reuse3.jsonl) had 39.13 → 32.68 MiB median peak but stored 484,517 fewer frames as input drops rose.

The next table compares the baseline against `c5391f6`, before changing short-frame decoding. Rates and sizes match the final comparisons above. All rows use release executables.

| 512-byte workload | Pairs | Writer drops | Stored | Median peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Sustained | [6](monitor-overload-long.jsonl) + [6](monitor-overload-long2.jsonl) | 19,058,979 → 18,975,464 | 30,992,408 → 31,150,135 | 43.52 → 30.43 |
| 75 ms reader lock | [6](monitor-overload-held.jsonl) | 11,137,442 → 10,825,914 | 13,911,348 → 14,301,319 | 43.71 → 30.46 |
| Up to eight queries per worker | [6](monitor-overload-read.jsonl) | 9,454,218 → 9,751,638 | 15,685,710 → 15,337,628 | 43.66 → 30.84 |
| Shorter runs at [3,000](monitor-overload-mix3.jsonl), [3,800](monitor-overload-mix38.jsonl) and [5,500](monitor-overload-mix55.jsonl) Mbit/s | 24 | 5,798,391 → 5,793,711 | 19,315,235 → 19,366,193 | 34.44 → 30.14 |

In [six instrumented pairs](monitor-overload-probe.jsonl), the median worker's worst commit took 8.95 → 9.01 ms. With a [75 ms reader lock](monitor-overload-lock.jsonl) it took 86.51 → 78.76 ms over four pairs. With [repeated queries](monitor-overload-window.jsonl) it took 11.41 → 9.06 ms over six pairs. The release trial with repeated queries completed 63 → 192 reads, so the two builds did different amounts of work. Median query time was 211 → 16 ms including CLI startup.

[Four concurrent recorders at 1 Gbit/s](monitor-overload-control.jsonl) lost no frames without competing hash threads. With [nine hash threads](monitor-overload-loaded.jsonl), 64-byte input drops rose from 52,653 to 105,473 and neither writer lost frames. Across the [single-worker controls](monitor-overload-standard.jsonl) and [extra bursts](monitor-overload-burst.jsonl), each of the 36 unpaced 64-byte pairs had zero writer loss. Input drops rose from 268,167 to 385,245. This 5.6% drop in stored frames motivated the bounded decoder change in `fireshark-27g`.

## Integrity and reproduction

The tests cover reuse with all 126 queue positions occupied, immediate drops and ordered receipt times, bounded timing history, the retry budget, a 101-row digest query and a truncated digest. Existing interrupted transaction, pinned eviction, publication failure and grant tests passed.

For the cross-version check each build produced 524,288 offline 512-byte frames at 15 Gbit/s with an 8 MiB packet store. Polling during overload yielded 275 and 266 readable snapshots, with 80 and 79 successive versions observed. Polling can miss intermediate versions. The final 32 gaps matched status and the reopened window in both directions. Each reader agreed on the window before and after pinning. Exporting the 14,855 and 14,901 retained frames yielded byte-identical files with matching SHA-256 receipts for each recording.

Build each revision separately with `cargo build --release --locked --workspace`. Set `BASELINE` and `UPDATE` to the respective executables. Use the updated harness for both builds on the same volume.

```sh
python3 -B scripts/bench_stalls.py --baseline "$BASELINE" --cli "$UPDATE" \
  --workers 4 --mode packets --write-workers 4 --load-workers 9 \
  --size 512 --rate-mbps 3800 --long --repeats 6
python3 -B scripts/bench_monitor.py --baseline "$BASELINE" --cli "$UPDATE" --repeats 10
python3 -B scripts/bench_monitor.py --baseline "$BASELINE" --cli "$UPDATE" --burst-only --repeats 24
```

Repeat the first command for the second sustained series. Use `--hold-packet-ms 75` or `--window-reads 1` for the reader controls. Omit `--long` for the shorter runs. For probes use `5f4335a` and the final build, both compiled with `--features fireshark-monitor/replay-profile`. The repeated reader probe uses `--window-reads 8`. The [fixture harness](../../scripts/bench_monitor.py) checks received, processed, stored and dropped totals and compares the reopened gap history with the final status.
