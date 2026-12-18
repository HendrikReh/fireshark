# Burst recording and worker memory

On an Apple M4 Pro, the updated recorder stored **28.6% more frames** across 18 unpaced replays. Median peak worker memory fell at all three frame sizes. The largest bursts still overwhelmed the writer. Paced 64-byte input loss increased.

The [follow-up replay study](monitor-pacing.md) measures the input queue fix, actual delivery times and remaining intermittent drops.

## Paired replay

The [72 trial results](monitor-writer.jsonl) compare release builds of `0c84ad6` and `0d1ecd5` on macOS 27.0.1 with 64 GiB of RAM. Both builds replayed identical synthetic UDP files with 64 flows, in alternating order, in fresh private directories. Six repetitions of 65,536 frames supplied 393,216 frames per build per row. The [earlier study](monitor-ring.md) used the same harness. These comparisons use a fresh baseline because short runs are sensitive to scheduling, power and thermal conditions.

Both flow and packet history were enabled. The grants allowed 1,024 input frames, 2,048 captured bytes per frame, a 16 MiB writer queue, an 8 MiB flow store and a 32 MiB packet store with 1 MiB segments. The largest final packet database was 33,452,032 bytes for both builds. A rollback journal uses additional space during a transaction.

### Unpaced bursts

The reader supplied frames as quickly as it could. Across sizes, loss fell from 58.98% to 47.27% and recorded frames rose from 483,846 to 622,008. The counts include successfully written frames later removed by retention. Each pair of values goes from the baseline to the updated build.

| Frame bytes | Frames recorded | Input drops | Writer drops | Total loss |
|---:|---:|---:|---:|---:|
| 64 | 227,791 → 276,244 | 165,425 → 116,972 | 0 → 0 | 42.07% → 29.75% |
| 512 | 176,759 → 238,474 | 158,317 → 152,502 | 58,140 → 2,240 | 55.05% → 39.35% |
| 1,500 | 79,296 → 107,290 | 66,686 → 65,644 | 247,234 → 220,282 | 79.83% → 72.71% |

Peak measures the whole worker's lifetime maximum physical footprint. The table shows medians across six runs. Efficiency is computed for each run as `stored * 1048576 / peak_bytes` before taking the median. Disk writes include journal activity. All three bursts wrote more data as the writer retained more frames.

| Frame bytes | Peak MiB | Frames recorded per peak MiB | Disk writes MiB | Elapsed ms including drain |
|---:|---:|---:|---:|---:|
| 64 | 23.32 → 17.84 | 1,605 → 2,591 | 3.92 → 4.76 | 27.5 → 26 |
| 512 | 36.39 → 34.35 | 821 → 1,193 | 17.07 → 23.55 | 80 → 68 |
| 1,500 | 46.69 → 39.32 | 283 → 463 | 21.13 → 29.28 | 90.5 → 82.5 |

### Paced replay

The file reader scheduled 1,000 Mbit/s using frame lengths. The 64-byte trials lost more frames before decoding. Neither writer dropped frames at this pace. Short runs varied considerably during development, including several with zero 64-byte loss. Investigating that regression requires comparing input queue behavior and scheduler catch-up across repeated runs.

| Frame bytes | Input drops | Total loss | Median peak MiB | Median disk writes MiB | Median elapsed ms |
|---:|---:|---:|---:|---:|---:|
| 64 | 6,591 → 17,544 | 1.68% → 4.46% | 20.41 → 17.02 | 6.51 → 6.38 | 39.5 → 37 |
| 512 | 0 → 0 | 0% → 0% | 22.99 → 20.06 | 40.74 → 40.74 | 277 → 274.5 |
| 1,500 | 0 → 0 | 0% → 0% | 22.79 → 20.77 | 173.49 → 173.49 | 791.5 → 789 |

Every trial balanced input and storage counts. Writer loss is included in storage loss and accounted for all storage drops here. The harness also checked retained segment counts and 18 labeled frames, with zero wrong or missed process roles. Five frames had neither observed role. These trials used offline fixtures exclusively. Live loss, sustained line rate, energy and sleep/wake behavior remain unmeasured.

## Where the writer spends time

The [separate release profile](monitor-writer-profile.jsonl) runs the recorder directly, without scheduling or queueing. It writes 96 sections of 684 synthetic 1,500-byte frames each. Both builds wrote all 65,664 frames. The first 31 sections filled free space and the next 65 rotated existing data. The test samples the section vector's capacity after each frame. This measures growth of that allocation, excluding SQLite and other allocator activity.

| Median per section | Initial fill, prior → updated | Rotation, prior → updated |
|---|---:|---:|
| Observed capacity changes | 10 → 0 | 10 → 0 |
| Final buffer capacity, bytes | 1,634,304 → 1,048,636 | 1,634,304 → 1,048,636 |
| Record checks and pcapng serialization, µs | 44.6 → 41.0 | 44.5 → 40.8 |
| Nonce, context and AES-GCM, µs | 157.1 → 160.6 | 157.3 → 162.1 |
| Envelope assembly and SHA-256, µs | 2,108.5 → 412.4 | 2,116.9 → 412.4 |
| SQLite through insertion, µs | 342.4 → 337.3 | 2,988.4 → 3,006.4 |
| Journal size before commit, bytes | 21,032 → 21,032 | 1,075,760 → 1,075,760 |
| Commit through flush return, µs | 1,682.9 → 1,730.0 | 1,382.0 → 1,364.5 |

The largest saving came from sealing in the pcapng allocation and computing SHA-256 with ring. The measurement combines copy removal and hashing. SQLite work includes eviction, page reuse and journal writes. The probe samples the rollback journal's file length immediately before commit and excludes the metadata lookup from both timings. Journal length is a point-in-time measurement. The worker's disk counters above cover the full trial.

## Compatibility and bounds

The decoder reuses cleared layer and span arrays. The input thread stamps receipt before queueing, keeping decoder delays out of incident times. The packet writer packs just the captured bytes and recording fields. It clears used bytes before reusing a batch. Up to 126 queued batches and two returned batches share 128 slots of 128 KiB. Maximum batch counts rose from 410, 170 and 74 frames to 512, 224 and 83, respectively.

Each section still uses a fresh nonce and authenticates the run, time range and frame count. Both builds pinned and exported the other build's nine-frame `apple-history.pcapng` recording. The two exports were byte-identical and matched their SHA-256 receipts. The workspace tests cover tampering, restart, pinned evidence under rotation, all-pinned pressure, mixed snapshot lengths and reuse after a larger section. The SQLite retention and commit settings are unchanged.

## Reproduction

Build the baseline executable at `0c84ad6` and the updated executable at `0d1ecd5` with the same toolchain in separate checkouts. Run the comparison from the updated checkout.

```sh
cargo build --release --locked --workspace
python3 -B scripts/bench_monitor.py --baseline /absolute/path/to/baseline/fireshark --repeats 6 --frames 65536
```

For the isolated profile, run the following at `1541166` (baseline with test-only probes) and `0d1ecd5`. Each line beginning with `PROFILE` reports one flushed section. The probes are compiled only into tests.

```sh
cargo test --release --locked -p fireshark-monitor --lib recording_costs -- --ignored --nocapture
```
