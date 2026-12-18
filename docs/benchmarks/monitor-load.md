# Paced replay under CPU load

On this Apple M4 Pro, the updated release lost **93.5% fewer 64-byte frames in decode-only replay, 59.2% fewer with flows and 40.1% fewer when recording** under synthetic load. Recording combines two sets of trials. Without added load the updated build lost no frames across 60 million 64-byte inputs. Loaded recording still lost 2.70% of its inputs, with slower tail delivery and a higher median peak footprint.

We compared release binaries from `7e54188` and `4943764` on macOS 27.0.1 with 14 logical CPUs and 64 GiB of RAM. The [harness](../../scripts/bench_stalls.py) replays synthetic UDP files with 64 flows, alternates build order, and creates fresh private directories and keys. For loaded runs, nine additional threads repeatedly hash a 1 MiB block of the fixture in memory. Zero added threads describes the control. Other machine activity can still vary. Four workers within a group share system conditions, so individual workers are correlated.

Each 64-byte worker reads one million frames at 1,000 Mbit/s. Grants use a 1,024-frame input queue and a 2,048-byte snapshot. Recording retains the 16 MiB writer queue, 8 MiB flow store, 32 MiB packet store and 1 MiB segment limit from the [burst study](monitor-bursts.md).

## Follow-up under recording load

The [recording latency study](monitor-latency.md) compares `4943764` with `72b2cf6` across 50 more pairs of four workers on the same Mac. Each build received 200 million frames. Input losses fell from 9,403,251 to 5,903,922. Median peak memory fell from 22.56 to 17.14 MiB per worker. The 1 ms full-queue deadline and all queue budgets stayed fixed.

| Recording volume | Pairs | Reader lateness p95, ms | Delivery p95, ms | Peak memory p95, MiB |
|---|---:|---:|---:|---:|
| External | 30 | 32.08 → 23.95 | 518.13 → 516.25 | 42.25 → 23.20 |
| Internal | 20 | 55.04 → 49.60 | 530.13 → 535.63 | 25.45 → 17.84 |
| Pooled | 50 | 42.87 → 47.10 | 524.64 → 529.54 | 41.64 → 23.19 |

The updated writer lost 396,299 more frames during saturation on the external volume. Across all pairs the recorder still stored 3,103,030 more frames. The pooled tail regression and intermittent concurrent recording losses remain open.

## Where the stalls occurred

At 1,000 Mbit/s, 1,024 frames of 64 bytes cover just 0.524 ms. A scheduler delay can exhaust the input queue even when individual packets are cheap to decode. A reader trying to admit a frame to a full queue may wait only until the original scheduled time plus 1 ms. The next frame still uses its own absolute deadline.

The [diagnostic run](monitor-load-probe.jsonl) used the earlier handoff path at `e1da7c4` with `fireshark-monitor/replay-profile` enabled. This adds two thread-clock samples per group. The table shows the instrumented arm only, with 12 workers per mode. The CPU and elapsed times come from **the same group**, the slowest observed in each mode.

| Mode | Input drops | Already past cutoff | Longest group, µs | Thread CPU, µs |
|---|---:|---:|---:|---:|
| Decode only | 21,781 | 21,654 | 1,557.5 | 13.2 |
| Flows | 123,605 | 123,411 | 1,382.9 | 15.8 |
| Recording | 751,394 | 746,942 | 9,333.2 | 14.5 |

Over 99% of full-queue drops in each mode were already too late for a wait when the reader asked for space. The slowest groups spent most of their elapsed time off CPU, including the decode-only control with no flow or recording database. This implicates delays getting scheduled. Thread time alone cannot distinguish every cause of a wait, and a maximum cannot identify the cause of an individual drop. Probe builds are excluded from the release comparison.

## What changed

The [reader](../../crates/fireshark-monitor/src/input.rs) can decode a group of up to 32 admitted frames when it has every earlier slot back and at least one spare. It tries the [shared decoder](../../crates/fireshark-monitor/src/worker.rs) once. A busy checkpoint or possible synchronous flow flush sends the whole group to the usual worker. Both paths use the same flow state, receipt timestamps and writer. No later group can overtake queued work.

At 4 ms of reader lag the reader leaves decoding to the worker until lag falls below 1 ms. This avoids switching back and forth during short scheduling pauses. Neither threshold changes a full queue’s admission deadline. The cumulative wire clock uses 64-bit arithmetic with the same rounding and 24-hour limit. Unit tests compare it with the original wide calculation. Live, fixed-delay and unpaced sources keep their dedicated decoder and immediate full-queue drop behavior.

## Four readers under CPU pressure

The [loaded comparison](monitor-load-pressure.jsonl) used eight pairs of four simultaneous workers per mode. Each row represents 32 million input frames. The distribution is per worker. The 95th percentile uses nearest rank. Recording includes flow history, packet encryption and SQLite rotation.

| Mode | Release | Input drops | Workers with drops | Median drops | p95 drops | Worst drops | Storage drops |
|---|---|---:|---:|---:|---:|---:|---:|
| Decode | Previous | 1,328,524 | 28 | 7,131.5 | 201,247 | 264,830 | 0 |
| Decode | Updated | 86,980 | 5 | 0.0 | 19,899 | 45,030 | 0 |
| Flows | Previous | 498,491 | 30 | 9,647.5 | 47,105 | 52,196 | 0 |
| Flows | Updated | 203,358 | 15 | 0.0 | 29,528 | 35,864 | 0 |
| Recording | Previous | 1,902,772 | 30 | 67,829.0 | 101,071 | 104,220 | 0 |
| Recording | Updated | 1,167,213 | 30 | 22,210.5 | 144,038 | 170,200 | 0 |

The updated build dropped fewer frames in 8 of 8 paired decode groups, 7 of 8 flow groups and 6 of 8 recording groups. The reader processed 99.50%, 98.79% and 89.41% of admitted frames respectively. In recording, 1,165,012 of 1,167,213 drops were already at the cutoff before waiting. The worst recording worker lost more frames than before, even as the median fell.

The first four timing columns give the 95th percentile of each worker’s maximum in milliseconds. Delivery shows the median, p95 and maximum for a 512 ms schedule. CPU time and lifetime peak physical footprint are per-worker medians. Reader lag includes prior inline work. A group decoded on the reader contributes to decode time and has no queue handoff.

| Mode | Release | Reader lag | Wake delay | Queue | Decode | Delivery, ms | CPU, ms | Peak, MiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Decode | Previous | 52.136 | 3.701 | 16.137 | 9.037 | 511.993 / 526.349 / 552.491 | 438.6 | 10.75 |
| Decode | Updated | 4.763 | 3.656 | 2.617 | 1.162 | 512.021 / 513.645 / 513.963 | 325.5 | 10.38 |
| Flows | Previous | 8.145 | 6.038 | 6.717 | 1.991 | 512.010 / 512.383 / 514.306 | 503.5 | 11.44 |
| Flows | Updated | 11.608 | 5.032 | 4.578 | 3.883 | 512.091 / 513.598 / 513.660 | 433.0 | 11.02 |
| Recording | Previous | 6.590 | 2.938 | 7.868 | 4.625 | 512.046 / 512.925 / 513.125 | 672.9 | 20.76 |
| Recording | Updated | 29.707 | 8.135 | 6.947 | 8.589 | 512.518 / 525.619 / 531.011 | 624.9 | 22.02 |

Peak reader lag in recording reached 41.33 ms. The 4 ms threshold changes the choice at the next group. It cannot interrupt work already underway or force a thread to run. The higher tail latency and recording footprint under load matter when interpreting the drop totals.

The [recording repeat](monitor-load-repeat.jsonl) added 12 pairs of four workers. Drops fell from 1,705,380 to 993,839, with fewer losses in 7 of 12 pairs. Combining both sets gives **3,608,152 → 2,161,052** input drops out of 80 million per build. Writer loss was zero. Median drops fell from 30,253.5 to 16,766 per worker. The p95 fell from 111,369 to 91,045.

Across those 80 recording workers per build, median delivery was 512.027 → 512.279 ms. The p95 rose from 513.156 to 520.150 ms. Median CPU time fell from 669.1 to 607.0 ms while median peak footprint rose from 20.19 to 21.90 MiB. Reader lag reached 42.64 ms in the repeat. This remains a limitation for sustained recording on a busy machine.

## Controls

In the [four-worker comparison without synthetic load](monitor-load-quiet.jsonl), each build replayed 20 million 64-byte frames per mode. Decode drops fell from 287 to zero. Both builds handled every flow-only frame. Recording drops fell from 38,364 to zero. The updated workers had zero writer loss and all 60 deliveries finished within 0.05 ms of 512 ms.

The [loaded](monitor-load-heavy512.jsonl) and [unloaded](monitor-load-quiet512.jsonl) 512-byte recording comparisons each used four pairs of four workers with 262,144 frames per worker. Previous input drops were 768 under load and zero without it. The updated workers recorded all 8,388,608 frames across both sets. Neither build lost frames at the writer. Median peak footprint fell from 18.16 to 16.99 MiB under load and from 17.25 to 16.53 MiB without it.

The [single-worker comparison](monitor-load-standard.jsonl) used eight pairs of 65,536 frames per size. Both builds recorded every paced frame at 64, 512 and 1,500 bytes. Updated median delivery times were 33.540, 268.406 and 786.417 ms respectively.

To test fallback, a separate one-million-frame file at 100,000 Mbit/s scheduled just 5.12 ms of traffic. Only the first 22,336 decode-only frames ran on the reader. Delivery took 159.98 ms even with zero queue loss. The flow and recording modes dropped 100,133 and 38,307 frames. A separate one-slot test at the same rate processed 8,505 of 131,072 frames, dropped 122,567 at expired deadlines and decoded none on the reader. Arrival after a deadline only prevents waiting for a full queue. It does not discard an arrival with available space.

## Unpaced bursts and integrity

The standard pairs and [24 extra burst pairs](monitor-load-bursts.jsonl) give 32 runs per build and frame size. Each row represents 2,097,152 frames per release. Values show previous → updated. Storage drops all came from the writer queue.

| Bytes | Input drops | Writer drops | Frames stored | Median peak MiB | p95 peak MiB |
|---:|---:|---:|---:|---:|---:|
| 64 | 718,782 → 680,026 | 0 → 0 | 1,378,370 → 1,417,126 | 13.36 → 13.46 | 13.77 → 13.97 |
| 512 | 371,283 → 381,369 | 90,496 → 63,168 | 1,635,373 → 1,652,615 | 31.39 → 31.39 | 33.70 → 33.77 |
| 1,500 | 214,834 → 207,636 | 1,218,025 → 1,230,558 | 664,293 → 658,958 | 33.42 → 33.36 | 34.75 → 34.72 |

Median peak footprint stayed within 0.11 MiB at every size. The 1,500-byte writer still saturated in every run and stored 0.8% fewer frames. The largest observed peak for that size was 47.69 → 34.77 MiB. This comparison cannot rule out the [prior outlier](monitor-bursts.md). The shared capture timestamp optimization tried during development increased unpaced input loss and was discarded.

The harness checked frame accounting and byte limits. The largest retained database reached exactly 32 MiB. All 18 labeled frames retained the expected process roles. Each build pinned and exported the other build’s nine-frame Apple fixture and a 4,096-frame recording spanning six sections. Both pairs matched byte for byte and verified against their receipts. These are offline tests only. They do not measure live capture, kernel loss, power use or sustained line rate.

## Reproduction

Build both release commits in separate checkouts with `cargo build --release --locked --workspace`. Build the diagnostic executable at `e1da7c4` with the additional flag `--features fireshark-monitor/replay-profile`. From the updated checkout, set `PREVIOUS` and `PROBE` to the earlier and diagnostic CLI paths. Each command emits a separate JSONL stream. The first record includes the executable hashes.

```sh
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --cli "$PROBE" --workers 4 --size 64 --load-workers 9 --repeats 3
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --size 64 --load-workers 9 --repeats 8
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --size 64 --mode packets --load-workers 9 --repeats 12
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --size 64 --repeats 5
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --size 512 --mode packets --load-workers 9 --repeats 4
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --size 512 --mode packets --repeats 4
python3 -B scripts/bench_monitor.py --baseline "$PREVIOUS" --repeats 8
python3 -B scripts/bench_monitor.py --baseline "$PREVIOUS" --burst-only --repeats 24
```
