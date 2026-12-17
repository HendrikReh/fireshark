# Paced replay and the 64-byte regression

The [recording study](monitor-writer.md) found increased 64-byte loss before decoding. The updated reader reduced that loss from **12.34% to 4.05%** in eight paired runs against the affected release. Six updated runs recorded every frame. Two runs dropped 18,880 and 2,329 frames, respectively. All paced losses occurred at the input queue.

The separate comparison with the build preceding the regression recorded all 1,048,576 paced frames. Longer workloads still produced intermittent loss. All measurements used synthetic files on a 64 GiB Apple M4 Pro running macOS 27.0.1. Scheduling, thermal state and background work were uncontrolled. Compare builds within each experiment. These measurements establish no live capture rate.

The [replay stall study](monitor-stalls.md) follows up on these losses with measurements of checkpoints, wake delays and concurrent storage pressure.

## Diagnosis and changes

At 1,000 Mbit/s, each 64-byte frame accounts for 512 ns of replay time. The 1,024-frame queue covers about 524 µs. A temporary timing probe found the reader starting roughly a millisecond behind schedule in several trials. Setup and the initial status write were already consuming replay time. Drops also occurred well into the file and in decode-only trials. Moving the clock alone or spinning for individual deadlines gave inconsistent results.

The reader in `8979a5b` starts the schedule after worker setup and still derives each deadline from cumulative original wire lengths. It hands off up to 32 frames at a time and flushes before a pacing sleep, idle or exit. Each frame occupies one place in the configured queue until its group finishes decoding. Returned buffers can be reused. Receipt timestamps are taken individually before queue admission.

If the queue fills, the reader may wait for a group to finish until 1 ms past that frame's original deadline. An expired deadline gives no extra wait. Subsequent deadlines remain fixed. This allows limited backpressure in rate-paced file replay. Live input, unpaced files and fixed-delay replay keep the immediate overflow behavior. The decoder, flow attribution, packet writer, database and authentication settings are unchanged.

## Comparison with the affected release

The [96 raw trials](monitor-pacing.jsonl) compare `69f326f` with `8979a5b`. Each row includes eight alternating pairs of 65,536 frames, or 524,288 frames per build. Both builds used the same deterministic UDP files and a fresh directory per run. Flow and packet history were enabled with a 2,048-byte snapshot, 1,024 input frames, 16 MiB writer queue, 8 MiB flow store, 32 MiB recording store and 1 MiB segments.

Values run from the affected build to the updated build. Drop counts are totals. The worker's peak physical footprint and elapsed time including drain are medians. Writer drops account for all storage loss in these trials.

| Mode | Bytes | Input drops | Writer drops | Total loss | Peak MiB | Elapsed ms |
|---|---:|---:|---:|---:|---:|---:|
| Paced | 64 | 64,702 → 21,209 | 0 → 0 | 12.34% → 4.05% | 18.05 → 18.85 | 38 → 39 |
| Paced | 512 | 0 → 1,622 | 0 → 0 | 0% → 0.31% | 20.79 → 20.78 | 276 → 276.5 |
| Paced | 1,500 | 114 → 0 | 0 → 0 | 0.02% → 0% | 24.91 → 24.50 | 791 → 793 |
| Burst | 64 | 193,282 → 197,896 | 0 → 0 | 36.87% → 37.75% | 18.96 → 17.81 | 24.5 → 25.5 |
| Burst | 512 | 278,478 → 265,896 | 0 → 1,344 | 53.12% → 50.97% | 31.13 → 30.53 | 62 → 64 |
| Burst | 1,500 | 211,051 → 189,535 | 180,691 → 195,880 | 74.72% → 73.51% | 38.57 → 38.31 | 94.5 → 95.5 |

Across burst sizes, the worker recorded 722,313 frames, up from 709,362. Median peak memory fell at all three burst sizes. The 64-byte burst lost 0.88 percentage points more and paced 64-byte peak memory rose by 0.80 MiB. One paced 512-byte run accounted for all 1,622 drops at that size. The large burst remains writer-limited. The largest recording database was 33,452,032 bytes and the largest writer batch occupied 131,072 bytes.

### Checking the offered schedule

The new final status reports the nominal schedule and the reader's actual elapsed time through the last handoff, excluding setup, idle and drain. The scheduler retains its 50 µs sleep threshold. Short trials can end slightly early. A recovered frame was admitted after waiting for a full queue. The counter excludes frames that never needed to wait and does not estimate how many frames the older build would have lost.

| Frame bytes | Scheduled ms | Delivery ms, min / median / max | Total recovered |
|---:|---:|---:|---:|
| 64 | 33.554 | 33.515 / 33.558 / 34.618 | 117 |
| 512 | 268.435 | 268.393 / 268.411 / 268.472 | 2 |
| 1,500 | 786.432 | 786.397 / 786.445 / 787.737 | 0 |

## Additional 64-byte comparisons

The [longer trial](monitor-pacing-long.jsonl) used eight pairs of 262,144 frames against `69f326f`. The [pre-regression comparison](monitor-pacing-original.jsonl) used sixteen pairs of 65,536 frames against `0c84ad6`. Each used the same updated executable. Neither comparison saw writer drops. The earlier build's 2.61% loss in this comparison differs from its 1.68% in the original study, illustrating the spread across sessions.

| Baseline | Mode | Input drops | Total loss | Peak MiB | Elapsed ms |
|---|---|---:|---:|---:|---:|
| Longer trial | Paced | 334,690 → 192,155 | 15.96% → 9.16% | 24.18 → 24.49 | 139 → 140 |
| Longer trial | Burst | 796,764 → 783,123 | 37.99% → 37.34% | 24.00 → 24.03 | 90 → 93 |
| Pre-regression | Paced | 27,362 → 0 | 2.61% → 0% | 20.49 → 15.37 | 40 → 38 |
| Pre-regression | Burst | 444,831 → 361,956 | 42.42% → 34.52% | 24.06 → 18.63 | 27 → 24 |

Longer paced delivery took a median 134.217 ms against 134.218 ms scheduled. Two of those runs accounted for 154,072 of the 192,155 input drops. In the pre-regression comparison delivery took a median 33.535 ms against 33.554 ms scheduled. Differences between short runs limit the predictive value of a single zero-loss result.

## Reproduction

Build the three revisions in separate checkouts using the same Rust toolchain. Each raw file records both executable digests. Run the following from the updated checkout, with `AFFECTED` and `ORIGINAL` set to the absolute paths of the release executables from `69f326f` and `0c84ad6`.

```sh
cargo build --release --locked --workspace
python3 -B scripts/bench_monitor.py --baseline "$AFFECTED" --repeats 8
python3 -B scripts/bench_monitor.py --baseline "$AFFECTED" --size 64 --frames 262144 --repeats 8
python3 -B scripts/bench_monitor.py --baseline "$ORIGINAL" --size 64 --repeats 16
```

The harness checks input, storage, expiry, budget and timing counters. A separate paced check of 18 labeled frames found no wrong or missed observed roles. Five frames had neither role. Each build pinned and exported the other build's nine-frame paced recording, producing identical pcapng bytes and matching SHA-256 receipts.
