# Packet recording under simultaneous CPU and storage pressure

Across 48 paired groups of four 512-byte recorders, the updated writer dropped **4.3% fewer frames** and stored **108,990 more** of 50,331,648 frames per build. Median process peak fell from **33.63 to 32.33 MiB**. The writer still saturated in 169 of 192 workers. Total input drops rose by 36,734, mostly in the 3 Gbit/s series with nine competing CPU threads. Under a separate, forced packet commit stall the 64-byte writer dropped **23.4% fewer frames**.

## Method

The [previous build](monitor-sync.md) at `669f944` and `8873248` ran on the same Apple M4 Pro with 14 logical CPUs, 64 GiB of RAM and macOS 27.0.1. All inputs were offline fixtures. No capture device was opened. The [harness](../../scripts/bench_stalls.py) alternates which build runs first in each pair. A group runs four independent processes, grants, keys and temporary directories on the external workspace volume. Each recorder has 1,024 input slots, 8 MiB of flow history, 1 MiB packet sections and a 32 MiB packet database.

Each CPU thread repeatedly hashes a 1 MiB fixture block with SHA-256. Each of four competing writers sends a 64 KiB block in 4 KiB pages, calls `fsync`, wraps at 16 MiB and targets at most 128 MiB/s. Divide `hashed_bytes` and `competing_bytes` by the seconds in `group_ns` once per group. These totals repeat in each worker row. Throughput includes startup and history checks. Other processes were active on this Mac.

Arrows show baseline → update. Frame counts are sums. Stored frames include later expiry. Memory is process peak footprint per worker. Times and memory use medians and nearest-rank p95. Workers in a group share CPU and storage, so their results are correlated. The release trials exclude profiling.

## Concurrent recording

Each worker replays 262,144 synthetic 512-byte UDP frames across 64 flows. The update reduced writer loss in 30 of the 48 pairs. More frames reached storage in 29 pairs. Looking at input and writer losses separately matters. At 3 Gbit/s with nine competing threads, 96,672 fewer writer drops coincided with 101,917 more input drops.

| Mbit/s per worker | CPU threads | Competing MiB/s | Hashed GiB/s | Input drops | Writer drops | Workers with writer loss | Stored frames |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [3,000](monitor-concurrency-medium.jsonl) | 5 | 308 → 323 | 5.08 → 5.24 | 177,854 → 142,254 | 1,334,308 → 1,331,856 | 64 → 64 | 15,265,054 → 15,303,106 |
| [3,000](monitor-concurrency-heavy.jsonl) | 9 | 322 → 327 | 8.11 → 8.21 | 157,513 → 259,430 | 1,506,954 → 1,410,282 | 64 → 62 | 15,112,749 → 15,107,504 |
| [2,750](monitor-concurrency-pressure.jsonl) | 9 | 330 → 327 | 8.17 → 8.46 | 39,066 → 9,483 | 552,961 → 506,361 | 49 → 43 | 16,185,189 → 16,261,372 |
| All 48 pairs | | | | 374,433 → 411,167 | 3,394,223 → 3,248,499 | 177 → 169 | 46,562,992 → 46,671,982 |

In 29 pairs the slower competing rate reached at least 90% of the faster rate for **both** hashing and writing. In this subset writer drops fell 11.7% from 1,754,756 to 1,548,741, and input drops fell from 94,015 to 76,923. Results varied by rate. At 2,750 Mbit/s, the 13 matched pairs had 375,777 → 393,689 writer drops and 28,192 → 9,483 input drops. The headline includes all pairs.

| Mbit/s | CPU threads | Median elapsed ms | p95 elapsed ms | Median CPU ms | Median peak MiB | p95 peak MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3,000 | 5 | 411 → 409.5 | 424 → 426 | 415.3 → 412.1 | 33.75 → 32.51 | 35.02 → 33.64 |
| 3,000 | 9 | 412 → 410 | 437 → 429 | 399.8 → 397.9 | 33.95 → 32.64 | 35.16 → 34.02 |
| 2,750 | 9 | 441.5 → 440.5 | 461 → 462 | 408.2 → 410.9 | 32.77 → 31.45 | 35.66 → 33.16 |
| All | | 416 → 414 | 450 → 459 | 405.9 → 407.3 | 33.63 → 32.33 | 35.28 → 33.64 |

## Short frames and a blocked commit

The [writer](../../crates/fireshark-monitor/src/writer.rs) keeps the 126 waiting slots and two spare slots. A fresh single-interface batch stores the section and interface once. Another entry marks each change. Each 24-byte snapshot keeps the receipt clock, capture time and its validity, the original 32-bit wire length and the captured length bounded by the 65,535-byte grant limit. A fresh batch now fits 682 frames of 64 bytes in 60,056 reserved bytes, up from 512 frames in 65,536 bytes. Across the waiting slots this buys about 11 ms at 1 Gbit/s. Mixed batches still reserve room for changes within 128 KiB per slot. The 512-byte and 1,500-byte batches still hold 224 and 83 frames respectively.

The [reader lock trial](monitor-concurrency-stall.jsonl) holds a read-only SQLite transaction on each private packet database for a requested 50 ms just after startup. It delays a commit without changing any records. This isolates backlog from a blocked commit. It does not model every effect of a slow device. The median hold was 52.17 → 52.88 ms. Each worker replayed one million 64-byte frames at 1 Gbit/s. Five hash threads and four write streams ran throughout.

Across ten pairs, input drops were 3,142,597 → 2,726,602 and writer drops were 1,783,296 → 1,366,728. The update stored 35,906,670 frames, up 832,563. Median competing throughput was 299 → 308 MiB/s of writes and 5.48 → 5.52 GiB/s of hashing. Median process peak edged up from 23.35 to 23.55 MiB and p95 from 23.47 to 23.92 MiB. Median elapsed time was 541.5 → 548 ms. The byte limit on the queue does not bound total process memory.

With [nine hash threads and no forced lock](monitor-concurrency-loaded.jsonl), neither writer lost frames in 12 pairs. Input drops rose from 4,880,984 to 4,955,441 of 48 million frames. More than 99.9% of those drops on both builds were late arrivals. Median peak was 17.38 → 17.42 MiB, p95 peak was 19.42 → 19.20 MiB and p95 elapsed time rose from 626 to 646 ms. Median competing throughput was 335 → 341 MiB/s of writes and 7.75 → 8.42 GiB/s of hashing. This remains a difficult input workload (`fireshark-zl4`).

## Diagnostic timing

The [store](../../crates/fireshark-monitor/src/store.rs) reserves a zero-filled SQLite blob for packet records from 64 KiB through 1 MiB plus envelope overhead. Any required eviction occurs in that same transaction. It can allocate pages while the existing helper seals the section. Only the authenticated bytes can complete the write. A preparation error or length mismatch rolls back both changes. A full database can retry with the same ciphertext. The writer also reuses prepared eviction and page-count statements.

The [sealing helper](../../crates/fireshark-monitor/src/packets/seal.rs) still starts only after an expiry for sections of at least 512 KiB including the prefix. An experiment that also started the helper during initial fill hurt short bursts. The measured build keeps initial fill serial.

The [3 Gbit/s probe](monitor-concurrency-probe.jsonl) used nine hashing threads and four write streams in six pairs. Median competing throughput was 308 → 312 MiB/s of writes and 7.72 → 7.88 GiB/s of hashing. Writer drops fell from 867,120 to 513,568 and input drops from 50,150 to 33,889. Median failed sends per worker fell from 135 to 97 and median final drain from 65.87 to 58.82 ms. These instrumented runs are separate from the release results.

Times are medians of each worker's accumulated stage time divided by completed sections. The last column gives the longest individual call across workers. Storage includes eviction, reservation, waiting and commit. Sealing overlaps storage. Commit includes syncs. Avoid summing these stages.

| Stage | Wall ms per section | Thread CPU ms per section | Longest call ms |
| --- | ---: | ---: | ---: |
| Sealing | 0.706 → 0.687 | 0.612 → 0.611 | 4.217 → 5.750 |
| Eviction | 0.629 → 0.582 | 0.421 → 0.417 | 27.027 → 19.822 |
| Reservation, update only | 0.113 | 0.100 | 6.250 |
| Wait for sealed bytes | 0.161 → 0.121 | 0.003 → 0.003 | 8.870 → 5.336 |
| Storage | 2.888 → 2.712 | 1.224 → 1.210 | 40.558 → 21.576 |
| Commit | 1.790 → 1.753 | 0.614 → 0.624 | 39.696 → 20.510 |
| Journal syncs | 0.522 → 0.524 | 0.129 → 0.134 | 7.012 → 7.971 |
| Database sync | 0.818 → 0.791 | 0.180 → 0.184 | 7.976 → 7.853 |
| Gap publication | 0.070 → 0.069 | 0.036 → 0.031 | 36.541 → 25.974 |

The probe counted 2,798 → 2,989 commits, each with two journal syncs and one database sync. Subtracting thread CPU time from elapsed commit time per worker gives a median 1.181 → 1.131 ms per commit. That difference includes both I/O and scheduling waits. The longest updated commit consumed only 0.470 ms of thread CPU. The longest gap publication consumed 0.287 ms. The [loss reporting study](monitor-gaps.md) measures the delay and tests overlapping publication with packet preparation.

The [64-byte lock probe](monitor-concurrency-probestall.jsonl) repeated the 50 ms packet reader test in four pairs. Median lock holds were 52.99 → 51.94 ms. The longest commits took 81.59 → 66.11 ms. Writer drops fell from 899,072 to 536,052. Input drops increased from 1,701,099 to 1,811,112.

## Storage and checkpoint controls

All controls below used four competing write streams and no added hash threads.

| Workload | Pairs | Competing MiB/s | Input drops | Writer drops | Median peak MiB | p95 peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [512 bytes at 3 Gbit/s](monitor-concurrency-disk.jsonl) | 10 | 280 → 270 | 32,457 → 44,314 | 1,270,919 → 1,226,153 | 33.67 → 32.70 | 34.70 → 35.41 |
| [512 bytes at 1 Gbit/s](monitor-concurrency-control.jsonl) | 6 | 348 → 359 | 0 → 0 | 0 → 0 | 16.63 → 16.38 | 16.99 → 16.91 |
| [64 bytes at 1 Gbit/s](monitor-concurrency-control.jsonl) | 6 | 266 → 285 | 1,197,999 → 780,000 | 0 → 0 | 18.17 → 17.52 | 22.39 → 18.63 |
| [512 bytes with a forced flow lock](monitor-concurrency-flow.jsonl) | 4 | 356 → 353 | 44,759 → 39,603 | 0 → 0 | 16.56 → 16.27 | 17.78 → 16.83 |

The last row repeats the [flow checkpoint test](monitor-sync.md#checkpoint-isolation) at 700 Mbit/s with one-second retention and a 1,200 ms write lock on the private flow database. Checkpoints overlapped 44,202 → 39,603 input drops. `fireshark-arr` tracks the remaining ordered replay delays.

## Replay and burst controls

The [initial run](monitor-concurrency-standard.jsonl) used eight pairs of 65,536 frames per size at 1 Gbit/s and unpaced. A [burst-only run](monitor-concurrency-bursts.jsonl) added 24 pairs. A [confirmation run](monitor-concurrency-confirm.jsonl) added 24 pairs in both modes. These single-worker trials had no added contention. All three series are included.

The 32 paced pairs at each size had **zero writer drops**. Neither build lost 64-byte or 1,500-byte input. For 512-byte input, four runs on each build lost frames. Of 2,097,152 frames, 1,217 → 1,292 were lost before decoding, including 1,212 → 1,289 late arrivals. Median delivery times for 64, 512 and 1,500 bytes respectively were 33.555 → 33.564 ms, 268.432 → 268.438 ms and 786.444 → 786.444 ms.

| Unpaced bytes | Input drops | Writer drops | Stored frames | Median peak MiB | p95 peak MiB | Maximum MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 872,613 → 784,679 | 0 → 0 | 2,797,403 → 2,885,337 | 13.36 → 13.32 | 14.78 → 14.19 | 15.58 → 14.86 |
| 512 | 1,436,801 → 1,411,232 | 1,344 → 672 | 2,231,871 → 2,258,112 | 25.92 → 26.18 | 30.28 → 30.30 | 31.19 → 30.70 |
| 1,500 | 1,235,113 → 1,206,943 | 1,218,855 → 1,245,830 | 1,216,048 → 1,217,243 | 35.35 → 34.57 | 37.03 → 36.88 | 40.23 → 48.36 |

The 1,500-byte burst stored 1,195 more frames overall. Both builds saturated the writer in every run. The writer lost 50.06% → 50.58% of processed frames. The largest updated footprint was in confirmation pair two. `fireshark-n74` tracks these peaks and remaining burst loss.

## Verification and reproduction

`just check` passed 619 tests with one ignored benchmark. The separate release recording benchmark, 50 tests with `replay-profile` and Clippy with that feature passed. The [fixture harness](../../scripts/bench_monitor.py) verified input and storage accounting, expiry and database limits. Both paced and unpaced Apple process fixtures had all 18 labels accounted for with no wrong or missing roles.

In both directions the two builds pinned and exported byte-identical recordings with matching SHA-256 receipts. The cases covered nine Apple history frames, 4,096 synthetic frames across six sections and 4,756 retained frames across seven sections after rotating through 16,384 inputs. A one-second grant under a blocked flow checkpoint admitted frames through 999.588 ms of scheduled time and finished draining at 1,745 ms. One-slot and 100 Gbit/s overload checks still reported drops.

Build each revision with `cargo build --release --locked --workspace` in its own checkout. For the timing probes add `--features fireshark-monitor/replay-profile` on both builds. Set `BASELINE` to the corresponding earlier executable and run the updated scripts on the same volume. Each results file records binary hashes and run settings.

```sh
python3 -B scripts/bench_stalls.py --baseline "$BASELINE" --workers 4 \
  --mode packets --write-workers 4 --load-workers 9 --size 512 \
  --rate-mbps 3000 --repeats 16
python3 -B scripts/bench_stalls.py --baseline "$BASELINE" --workers 4 \
  --mode packets --write-workers 4 --load-workers 5 --size 64 \
  --rate-mbps 1000 --hold-packet-ms 50 --repeats 10
python3 -B scripts/bench_monitor.py --baseline "$BASELINE" --repeats 8
python3 -B scripts/bench_monitor.py --baseline "$BASELINE" --burst-only --repeats 24
python3 -B scripts/bench_monitor.py --baseline "$BASELINE" --repeats 24
```

For the other 512-byte mixed series change the first command to five hash threads or 2,750 Mbit/s. For the unblocked 64-byte series omit the lock and use nine hash threads. Set `--load-workers 0` for storage controls, with `--flow-age-secs 1 --hold-flow-ms 1200` at 700 Mbit/s for the flow checkpoint. Use the pair counts in each table.
