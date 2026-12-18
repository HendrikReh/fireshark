# Isolating stalls in paced replay

We tested the [intermittent losses](monitor-pacing.md) with synthetic files on an Apple M4 Pro with 64 GiB of RAM and macOS 27.0.1. The updated recorder eliminated input drops in the four-worker release comparison. Writer saturation still caused losses under concurrent load. The input queue covered about 0.524 ms of 64-byte traffic at the requested 1,000 Mbit/s. A frame reaching a full queue still has until 1 ms past its original deadline. Later deadlines remain fixed.

## What stalled

The decoder periodically checked for stop requests and wrote a status file. Serializing JSON directly to a temporary file triggered many small filesystem writes. The updated worker serializes in memory, writes the completed bytes and atomically replaces the previous file. A regression test verifies that serialization failure leaves the published status intact. Recording transactions and authenticated exports are unchanged.

We also reproduced a separate problem without wall-clock sleeps. When the decoder returned 32 single-frame groups after a full queue, the reader reclaimed one slot and immediately sent a one-frame group. It kept doing that even with 31 more slots available. The reader now reclaims already returned slots for up to one full group and reuses the largest returned buffer. It never waits to fill a group. The test received one frame on its first visit before the change and all 32 afterward, in order.

The 64-byte fixture with 262,144 frames takes about 134 ms, shorter than the first 250 ms checkpoint. Checkpoint stalls therefore cannot explain every historical loss. The new timing counters separate sleep overshoot, reader lateness, queue residence, group processing and periodic checkpoints. Durations are elapsed wall time and include thread scheduling. A drop during a checkpoint is a timing correlation. Maxima may come from different frames or different runs.

## Comparison with the previous release

The [standard runs](monitor-stalls.jsonl) and [longer 64-byte runs](monitor-stalls-long.jsonl) compare `c08a06a` with `753f7eb`. Each workload used eight pairs of release workers in alternating order. Both flow and packet history were enabled. The grants retained a 1,024-frame input queue, 2,048-byte snapshot, 16 MiB writer queue, 8 MiB flow store, 32 MiB packet store and 1 MiB segment limit.

Both releases recorded every paced frame in these runs. Each range shows the minimum, median and maximum actual delivery time in milliseconds. Delivery excludes startup, idle and drain.

| Bytes | Frames per run | Schedule ms | Previous delivery ms | Updated delivery ms |
|---:|---:|---:|---:|---:|
| 64 | 65,536 | 33.554 | 33.512 / 33.544 / 33.564 | 33.513 / 33.536 / 33.573 |
| 64 | 262,144 | 134.218 | 134.171 / 134.211 / 134.237 | 134.198 / 134.216 / 134.228 |
| 512 | 65,536 | 268.435 | 268.393 / 268.418 / 268.443 | 268.389 / 268.417 / 268.454 |
| 1,500 | 65,536 | 786.432 | 786.391 / 786.440 / 786.451 | 786.394 / 786.421 / 786.449 |

Unpaced traffic keeps the immediate overflow behavior. Across the standard burst sizes the previous build stored 782,927 frames and the update stored 783,314. The short 64-byte burst lost 0.52 percentage points more. These small differences fall within the variation seen across runs. Arrows below show previous and updated results. Peak is the median of each worker's lifetime maximum physical footprint. Elapsed time includes the final drain.

| Burst bytes | Frames per run | Input drops | Writer drops | Total loss | Peak MiB | Elapsed ms |
|---:|---:|---:|---:|---:|---:|---:|
| 64 | 65,536 | 205,426 → 208,138 | 0 → 0 | 39.18% → 39.70% | 15.31 → 15.37 | 14 → 13 |
| 64 | 262,144 | 828,954 → 832,163 | 0 → 0 | 39.53% → 39.68% | 19.15 → 19.18 | 46 → 45.5 |
| 512 | 65,536 | 99,743 → 99,450 | 93,632 → 91,616 | 36.88% → 36.44% | 34.55 → 34.55 | 52 → 51 |
| 1,500 | 65,536 | 61,792 → 62,911 | 329,344 → 327,435 | 74.60% → 74.45% | 35.01 → 34.99 | 62 → 57.5 |

## Parallel replay under storage pressure

The [release comparison with four workers](monitor-stalls-pressure.jsonl) used four alternating pairs of groups. Each group started four independent workers against the same read-only fixture with separate private directories, policies and keys. Each worker scheduled 1,000 Mbit/s. A row represents 16 workers per build. All storage drops in these trials were reported by the writer queue.

| Bytes | Frames per worker | Input drops | Writer drops | Total loss | Median peak MiB | Median elapsed ms |
|---:|---:|---:|---:|---:|---:|---:|
| 64 | 1,000,000 | 130,662 → 0 | 4,261,943 → 3,924,173 | 27.45% → 24.53% | 39.23 → 37.91 | 588.5 → 563 |
| 512 | 262,144 | 574 → 0 | 206,763 → 85,465 | 4.94% → 2.04% | 39.50 → 37.37 | 1,208 → 1,188.5 |

| Bytes | Runs with input loss | Input drops per run, min / median / max | Previous delivery ms | Updated delivery ms |
|---:|---:|---:|---:|---:|
| 64 | 16 → 0 | 4,000 / 7,662.5 / 12,482 → 0 / 0 / 0 | 511.953 / 511.996 / 512.019 | 511.957 / 511.980 / 512.017 |
| 512 | 2 → 0 | 0 / 0 / 488 → 0 / 0 / 0 | 1,073.700 / 1,073.734 / 1,073.761 | 1,073.703 / 1,073.743 / 1,073.762 |

These workloads exposed a separate limit after decoding. The 64-byte trial dropped about a quarter of all frames at the writer even after the input queue stopped dropping frames. Four simultaneous recordings put more pressure on storage than a single recording. Disk throughput, scheduling, thermal conditions and other machine activity were uncontrolled.

The [follow-up storage study](monitor-storage.md) measures the cost of rollback journal writes and repeats these workloads after combining adjacent writes.

## Stage measurements

For the [single-worker](monitor-stalls-single.jsonl), [four-worker](monitor-stalls-multi.jsonl) and [short four-worker](monitor-stalls-short.jsonl) controls, the baseline was `05aabb3` with timing counters added to the previous implementation. The updated build was the same workspace binary used above. The probe baseline was built with the CLI package alone. The comparison with the previous workspace release above checks the direction of the result independently.

In the single-worker control, neither build lost frames in decode-only, flow or combined recording mode. The table shows maximum observed durations in milliseconds for combined recording. Four-worker controls used three alternating pairs of groups, giving 12 observations per build and size. Single-worker controls used four pairs.

| Workers | Bytes | Max checkpoint ms | Max queue residence ms | Max group processing ms | Input drops during checkpoints |
|---:|---:|---:|---:|---:|---:|
| 1 | 64 | 1.054 → 0.193 | 1.060 → 0.249 | 0.502 → 0.132 | 0 → 0 |
| 1 | 512 | 2.019 → 0.366 | 1.954 → 0.303 | 0.127 → 0.140 | 0 → 0 |
| 4 | 64 | 3.918 → 0.550 | 3.932 → 0.668 | 0.127 → 0.223 | 55,793 → 0 |
| 4 | 512 | 4.091 → 0.481 | 4.025 → 0.715 | 0.082 → 0.123 | 0 → 0 |

For 64-byte combined recordings, 55,793 of 56,252 baseline input drops overlapped a checkpoint. The updated build had no input drops. At 512 bytes neither build had input drops in this control. Writer drops varied across experiments. In this control the 512-byte writer lost 69,216 frames, up from 32,152. The release comparison above showed the reverse.

The concurrent decode-only controls had zero input drops. The 64-byte flow-only control regressed from 118 to 5,556 input drops across 12 million frames. Three updated runs lost frames outside checkpoints and the largest wake overshoot reached 2.134 ms. No 512-byte flow-only run dropped frames.

The shorter four-worker experiment used the original 262,144-frame 64-byte file and 65,536-frame 512-byte file. Four of 12 baseline 64-byte workers lost 25,887 input frames in total, outside checkpoints. Peak reader lateness was 2.203 ms and peak wake overshoot was 1.987 ms. All updated workers recorded every frame at both sizes. Updated 64-byte delivery ranged from 134.170 to 134.230 ms with a median of 134.191 ms. The 512-byte range was 268.391 to 268.451 ms with a median of 268.413 ms.

These samples cannot guarantee zero loss in the presence of operating system pauses. The observations concern offline files only. Live performance, battery use and long-duration reliability remain unverified.

## Reproduction

Use separate release checkouts and the same toolchain. Build `c08a06a` and `753f7eb` with `cargo build --release --locked --workspace` and `05aabb3` with `cargo build --release --locked -p fireshark-cli`. Set `PREVIOUS` and `PROBE` to the absolute paths of the earlier release and probe executables. Run from the updated checkout.

```sh
python3 -B scripts/bench_monitor.py --baseline "$PREVIOUS" --repeats 8
python3 -B scripts/bench_monitor.py --baseline "$PREVIOUS" --size 64 --frames 262144 --repeats 8
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --repeats 4 --mode packets
python3 -B scripts/bench_stalls.py --baseline "$PROBE" --workers 1 --repeats 4
python3 -B scripts/bench_stalls.py --baseline "$PROBE" --workers 4 --repeats 3
python3 -B scripts/bench_stalls.py --baseline "$PROBE" --workers 4 --repeats 3 --short --mode packets
```

All 432 recorded worker trials balanced input and storage counts where applicable. We checked the wire schedule, retained segments, byte budgets and recorded executable digests. Separate paced attribution checks reported no wrong or missing roles across 18 labeled frames. Each release pinned and exported the other release's nine-frame fixture and produced identical bytes matching both receipts.
