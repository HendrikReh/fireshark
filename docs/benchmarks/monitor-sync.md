# Packet rotation and flow checkpoint stalls

The [final build](#short-burst-follow-up) dropped **68.9% fewer frames at the writer** across 16 paired groups of four 512-byte recorders under storage pressure. It stored **774,893 more frames** of 16,777,216 per build. Median process peak fell from 34.11 to 33.22 MiB. Median CPU time per worker rose from 395 to 407 ms. In a separate forced flow-lock test, input drops during checkpoints fell 92.7%.

Native syncs can still stall. The update lets the reader keep decoding while a flow write waits and overlaps packet encryption with eviction. Under combined CPU and severe storage pressure the 64-byte run stored 0.25% fewer frames overall. Peak memory during large bursts remains variable.

## Builds and method

We compared the [previous release build](monitor-pressure.md) from `4e39e4f` with `bbbdac4`. A follow-up build at `19630f7` also enforces paced duration during a blocked checkpoint. The [confirmation runs](#duration-and-confirmation-runs) compare that build with the same baseline. The [short-burst follow-up](#short-burst-follow-up) tests the final build. Each series has its own paired baseline.

All runs used offline files on an Apple M4 Pro with 14 logical CPUs, 64 GiB of RAM and macOS 27.0.1. No interface was opened. The [harness](../../scripts/bench_stalls.py) alternates build order by pair. Each group starts four processes with independent grants, keys and private temporary directories on one volume. The default is the external workspace volume. Each process has 1,024 input slots. Combined recording uses 8 MiB of flow history, 1 MiB packet sections and a 32 MiB packet database.

Each competing stream writes 64 KiB of fixture bytes in 4 KiB pages, calls `fsync`, wraps at 16 MiB and targets at most 128 MiB/s. Competing throughput counts completed blocks over group wall time including startup and validation. Count `competing_bytes` and `group_ns` once per group. These totals repeat in each worker row. Other processes were active on this Mac.

Arrows show baseline → update. Drops and stored frames are sums. Stored frames include later expiry. Footprint is the process peak in MiB per worker. We report medians and nearest-rank p95. Worker observations within a group share the same machine and device.

## Packet pressure

Each worker replays 262,144 synthetic 512-byte UDP frames across 64 flows, with four competing streams. Neither release lost input frames at either stress rate in this series. The update reduced writer drops in 23 of 24 pairs and stored 1,642,595 more frames.

| Mbit/s per worker | Pairs | Median competing MiB/s | Writer drops | Workers with writer loss | Stored frames |
| --- | ---: | ---: | ---: | ---: | ---: |
| [2,750](monitor-sync-pressure.jsonl) | 12 | 394 → 388 | 829,024 → 0 | 48 → 0 | 11,753,888 → 12,582,912 |
| [3,000](monitor-sync-overload.jsonl) | 12 | 392 → 387 | 1,395,496 → 581,925 | 48 → 45 | 11,187,416 → 12,000,987 |

In 22 of 24 pairs, the slower competing throughput was at least 90% of the faster one. These pairs had 1,866,625 → 301,952 writer drops. The headline includes all pairs.

| Mbit/s | Median elapsed, ms | p95 elapsed, ms | Median CPU, ms | Median peak MiB | p95 peak MiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 2,750 | 443 → 419.5 | 451 → 432 | 372 → 387 | 33.09 → 27.18 | 36.20 → 32.89 |
| 3,000 | 413 → 402 | 420 → 440 | 352 → 374 | 33.66 → 32.95 | 34.99 → 35.58 |

### Where the writer spent time

After the first expiry, sections of at least 512 KiB including the reserved prefix can use one [sealing thread](../../crates/fireshark-monitor/src/packets/seal.rs) per recorder. It takes ownership of the existing section buffer for AES-GCM and SHA-256. The writer starts the SQLite transaction and makes room for the known ciphertext size. It waits for the sealed bytes before insertion. Small sections and initial fill use serial sealing, as does a recorder that cannot start the helper.

The [store](../../crates/fireshark-monitor/src/store.rs) resolves each replacement once. A failed preparation rolls back evictions. A retry reuses the same ciphertext. The writer can hold a transaction while waiting for the helper. In the [3 Gbit/s diagnostic run](monitor-sync-probe3.jsonl) this wait averaged 22 µs per completed section at the median worker. The existing queue, admission deadlines, receipt timestamps, pin checks and commit boundaries are unchanged.

The [direct test](monitor-sync-direct.jsonl) bypasses replay and writes 96 sections of 684 frames of 1,500 bytes per worker. During rotation the median stayed at ten native journal writes and fourteen database writes with two journal syncs and one database sync. Service time includes encoding, sealing, database work and commit, excluding the journal size probe. Overlapping work counts once. Values are medians of three group summaries.

| Workers | Median service, ms | p95 service, ms | Median commit, ms | p95 commit, ms |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1.824 → 1.466 | 2.251 → 1.839 | 0.861 → 0.863 | 1.269 → 1.222 |
| 4 | 2.889 → 2.505 | 3.608 → 3.283 | 1.810 → 1.786 | 2.504 → 2.557 |

Under concurrent 3 Gbit/s replay the six diagnostic pairs showed 732,443 → 196,448 writer drops. Median failed sends per worker fell from 139 to 37 and median drain fell from 52.58 to 44.11 ms. Individual syncs still stalled. The [combined CPU and storage study](monitor-concurrency.md) measures residual backlog and row reservation. Times below are medians of each worker’s stage total divided by completed sections. The last column gives the longest individual call across all workers.

| Stage | Wall ms per section | Thread CPU ms per section | Longest call, ms |
| --- | ---: | ---: | ---: |
| Seal | 0.504 → 0.528 | 0.497 → 0.514 | 0.989 → 1.050 |
| Eviction | 0.420 → 0.438 | 0.412 → 0.422 | 1.074 → 1.434 |
| Commit | 1.985 → 1.968 | 0.658 → 0.641 | 8.553 → 9.780 |
| Journal syncs | 0.607 → 0.637 | 0.130 → 0.130 | 6.248 → 7.063 |
| Database syncs | 1.061 → 1.020 | 0.212 → 0.207 | 7.860 → 8.070 |
| Gap publication | 0.068 → 0.019 | 0.066 → 0.019 | 0.590 → 0.686 |

The new `seal_wait` stage times the receive inside storage. Sealing overlaps storage, and commit includes syncs. Avoid summing nested or overlapping times. The probe counted 2,893 → 3,173 commits with exactly two journal syncs and one database sync per section on both builds.

## Checkpoint isolation

The [worker](../../crates/fireshark-monitor/src/worker.rs) reads the stop request, detaches a due flow interval, commits it and publishes status. Only detaching the interval and taking a status snapshot with the nonblocking packet handoff require the shared decoder. SQLite and filesystem calls run outside the decoder lock. The worker commits one bounded interval while the paced reader can fill the next. An older queued group, a clock gap or a full flow map can still require the worker.

At 700 Mbit/s the 512-byte fixture lasts 1.534 s. Setting flow retention to one second forces a periodic flow commit during replay. With the default one-hour retention the flush interval is five seconds and only the final flow drain runs in the shorter stress tests.

| Four recording workers and four write streams | Pairs | Median competing MiB/s | Input drops during checkpoints | Median longest checkpoint, ms | Stored frames |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Periodic flow write](monitor-sync-checkpoint.jsonl) | 6 | 427 → 419 | 0 → 0 | 1.158 → 0.968 | 6,291,456 → 6,291,456 |
| [Forced flow lock](monitor-sync-lock.jsonl) | 6 | 436 → 431 | 941,939 → 80,276 | 238.175 → 240.431 | 5,349,479 → 6,211,177 |

The current replay script holds the SQLite Unix VFS reserved byte on the
synthetic flow file for the same interval. This delays writers without
giving the benchmark reader a key to encrypted history.

The original forced test opens each private flow database after startup, reserves the write lock with `BEGIN IMMEDIATE` for 1,200 ms and rolls back without changing any records. This isolates a delay waiting for a transaction. Native sync calls are timed separately. The actual hold appears in `flow_lock_ns`. Total input losses were 941,977 → 80,279. All 24 baseline workers and two updated workers lost frames. Those two updated workers had maximum group queue times of 241 and 243 ms. `fireshark-arr` tracks that remaining delay. Neither release lost frames at the packet writer here.

### Diagnostic timing

With `replay-profile`, `pacing.profile.phases` reports decoder-thread [stage timings](monitor-latency.md#thread-timing). The `held` field excludes time waiting for the decoder lock. The update takes two short holds per checkpoint. Compare their summed duration per worker. `stop_read`, `publish`, `writer_tick`, `flow_flush` and `flow_drain` separate file operations, packet handoff, periodic flow writes and final flow drain. Native flow syncs include the final drain and exclude setup. Packet syncs appear in `packets.writer_profile`. Timings include scheduling delays. Instrumented runs are separate from release results.

| Probe at 700 Mbit/s | Pairs | Median total decoder hold, ms | Median periodic flow flush, ms | Median total flow database sync, ms | Input drops |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Flow history only](monitor-sync-probeflow.jsonl) | 3 | 2.292 → 0.019 | 0.800 → 0.794 | 0.202 → 0.230 | 0 → 1,655 |
| [Combined recording](monitor-sync-probe.jsonl) | 4 | 2.384 → 0.024 | 0.867 → 0.828 | 0.240 → 0.196 | 600 → 0 |
| [Combined with forced lock](monitor-sync-probelock.jsonl) | 3 | 239.258 → 0.022 | 238.113 → 240.667 | 0.212 → 0.220 | 458,478 → 80,117 |

In the forced case the checkpoint itself still took about 240 ms. The reader could keep decoding for most of that time. The unforced flow-only and combined probes lost no frames during checkpoints.

## Replay and burst controls

At 1 Gbit/s each process replayed one million 64-byte or 262,144 512-byte frames. Across four pairs per size in each of the [unloaded external](monitor-sync-control.jsonl), [external with writes](monitor-sync-external.jsonl) and [internal with writes](monitor-sync-internal.jsonl) controls, neither release lost frames at the writer. Of 60,582,912 frames per build, the only losses were 6,210 → 717 input frames on the internal 512-byte fixture. None coincided with checkpoints.

With nine threads hashing fixture bytes and four 64-byte recorders, the update stored 614,950 more frames across 64 million per build. Neither writer dropped frames. Median process peak was 17.68 → 17.72 MiB. Peak p95 rose from 18.89 to 20.74 MiB.

| CPU load at 1 Gbit/s | Pairs | Input drops | Drops during checkpoints | Delivery p95, ms |
| --- | ---: | ---: | ---: | ---: |
| [CPU only](monitor-sync-loaded.jsonl) | 8 | 2,121,452 → 1,819,225 | 27,037 → 26,123 | 528.80 → 532.03 |
| [CPU and four write streams](monitor-sync-mixed.jsonl) | 8 | 2,251,131 → 1,938,408 | 20,499 → 7,899 | 583.11 → 560.76 |

All 24 [single-worker paced recordings](monitor-sync-standard.jsonl) per build finished without loss at 1 Gbit/s. The eight unpaced pairs per size in the same file and [24 extra pairs](monitor-sync-bursts.jsonl) used 65,536 frames per recording. All sizes stored more frames. Both large sizes also lost a larger share of processed frames at the writer.

| Unpaced bytes | Input drops | Writer drops | Stored frames | Median peak MiB | p95 peak MiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 572,247 → 437,441 | 0 → 0 | 1,524,905 → 1,659,711 | 12.92 → 13.00 | 13.24 → 13.33 |
| 512 | 365,381 → 314,931 | 5,600 → 11,648 | 1,726,171 → 1,770,573 | 31.17 → 31.27 | 32.72 → 33.06 |
| 1,500 | 181,131 → 139,279 | 1,252,387 → 1,284,674 | 663,634 → 673,199 | 34.24 → 34.06 | 47.66 → 35.53 |

## Duration and confirmation runs

During a separate one-second replay at 200 Mbit/s, a flow database lock held for 1.63 s delayed the stop check. In `bbbdac4` the last accepted frame was scheduled at 1.671 s. In `19630f7` the reader stopped at 0.99971 s and final drain completed at 1.672 s. The reader caps sleeps at the grant deadline and rejects frames due or observed at expiry. A known stop skips periodic writes before draining. The [CLI test](../../crates/fireshark-cli/tests/monitor_command.rs) places frames at 500 and 1,000 ms in a one-second grant.

The duration fix reduced writer loss in all 16 high-rate pairs. It stored 979,776 more frames of 16,777,216 per build. Writer drops fell **71.1%** from 1,385,712 to 400,300. Input drops rose from 177,196 to 182,832. Median peak went from 33.95 to 32.55 MiB, p95 peak from 37.14 to 34.75 MiB and median CPU from 367 to 377 ms per worker. In the 11 pairs within the same 10% competing throughput window, neither release lost input frames and writer drops fell 71.9% from 754,433 to 211,904.

| Four workers and four write streams | Pairs | Median competing MiB/s | Input drops | Writer drops | Median peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| [2,750 Mbit/s](monitor-sync-final-pressure.jsonl) | 8 | 400 → 405 | 0 → 0 | 336,153 → 20,160 | 33.66 → 27.35 |
| [3,000 Mbit/s](monitor-sync-final-overload.jsonl) | 8 | 340 → 380 | 177,196 → 182,832 | 1,049,559 → 380,140 | 34.16 → 33.31 |
| [700 Mbit/s with forced flow lock](monitor-sync-final-lock.jsonl) | 4 | 427 → 425 | 622,292 → 0 | 0 → 0 | 17.11 → 16.40 |

In the [four diagnostic pairs at 3 Gbit/s](monitor-sync-final-probe3.jsonl) median drain fell from 56.62 to 47.95 ms. Native sync durations were mixed. Median journal sync time per section went from 0.607 to 0.588 ms and database sync time from 0.893 to 0.926 ms. The longest database sync was 7.25 → 8.18 ms. The improvement came from doing useful work concurrently and reducing backlog. These runs give no guarantee of lower device latency.

### Duration fix at 1 Gbit/s

The [four control pairs](monitor-sync-final-control.jsonl) had no 512-byte loss. One 64-byte worker on the update lost 13,617 frames at input. We added [12 more 64-byte pairs](monitor-sync-final-repeat.jsonl). With no added load, total input drops across all 16 pairs fell from 2,296,276 to 992,996 of 64 million frames per build. Neither writer lost frames. Other system activity varied over the study.

With [CPU load only](monitor-sync-final-loaded.jsonl), six pairs lost 1,178,720 → 819,814 frames at input with no writer loss. With [CPU and competing writes](monitor-sync-final-mixed.jsonl), the first six pairs included a group that lost 51,712 frames at the updated writer. With [ten more mixed pairs](monitor-sync-final-combined.jsonl), total stored frames increased from 57,318,076 to 58,053,018 of 64 million. Median peak fell from 17.90 to 17.49 MiB, while p95 rose from 19.34 to 23.45 MiB. In the eight mixed pairs with competing throughput within 10%, the update lost 1,000,327 more frames at input. Loaded replay remains variable and is tracked in `fireshark-zl4`.

### Duration fix with one worker

All 24 [paced runs](monitor-sync-final-standard.jsonl) per build finished without loss. Unpaced results changed direction between series. In the first 32 pairs per size, the update stored 57,219 fewer 64-byte and 10,476 fewer 512-byte frames, and 12,889 more 1,500-byte frames. To check variability we fixed a further 64 pairs per size. The totals below include the eight standard pairs and all [eight](monitor-sync-final-bursts.jsonl), [sixteen](monitor-sync-final-more.jsonl) and [sixty-four](monitor-sync-final-burst-control.jsonl) supplemental pairs.

| Unpaced bytes | Input drops | Writer drops | Stored frames | Median peak MiB | p95 peak MiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 1,879,178 → 2,084,048 | 0 → 0 | 4,412,278 → 4,207,408 | 12.99 → 13.02 | 13.55 → 13.59 |
| 512 | 1,236,698 → 1,268,239 | 19,712 → 37,184 | 5,035,046 → 4,986,033 | 30.82 → 31.15 | 32.78 → 33.55 |
| 1,500 | 716,854 → 676,507 | 3,419,766 → 3,434,623 | 2,154,836 → 2,180,326 | 34.23 → 34.42 | 47.58 → 36.53 |

## Short-burst follow-up

In the 96-pair series at `19630f7` the build stored 4.6% fewer 64-byte frames. All losses at that size occurred before decoding. We tried the compact IPv4 flow key for all file replay. This improved short bursts and raised writer losses in a 512-byte development trial.

The final build at `683cdba` chooses the [flow key](../../crates/fireshark-monitor/src/flows.rs) once per unpaced recording interval. If the first observed transport frame fits 512 copies in a 128 KiB batch including header reservations, the compact key is eligible. Larger first frames keep the full key. Mixed sizes cannot change representation within the map. Only unattributed IPv4 records without a flow ID or report match can use the compact form. Paced replay keeps the existing compact lookup.

The [eight standard pairs](monitor-sync-short-standard.jsonl) per size included both paced and unpaced replay. At 1 Gbit/s all 24 single-worker recordings per build completed without loss. Adding [56 burst pairs](monitor-sync-short-bursts.jsonl) per size gave 4,194,304 unpaced frames per build at each size.

| Unpaced bytes | Input drops | Writer drops | Stored frames | Median peak MiB | p95 peak MiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 1,199,573 → 634,326 | 0 → 0 | 2,994,731 → 3,559,978 | 13.40 → 13.61 | 13.89 → 14.30 |
| 512 | 703,470 → 711,363 | 187,712 → 174,272 | 3,303,122 → 3,308,669 | 31.31 → 31.34 | 33.45 → 32.91 |
| 1,500 | 443,554 → 391,277 | 2,327,403 → 2,372,472 | 1,423,347 → 1,430,555 | 34.16 → 34.34 | 36.19 → 46.91 |

The update stored 18.9% more 64-byte frames and won 53 of those 64 pairs. The two larger sizes stored about the same number of frames. All 1,500-byte bursts still saturated the queue. Five updated runs and two baseline runs at that size exceeded 40 MiB. Two of those five updated peaks occurred without an eviction, before the helper was active. The largest peaks were 47.16 → 48.67 MiB. `fireshark-n74` covers the remaining outliers.

### Concurrent checks on the final build

| Mbit/s per worker | Pairs | Median competing MiB/s | Input drops | Writer drops | Median peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| [2,750](monitor-sync-short-pressure.jsonl) | 8 | 382 → 368 | 77,956 → 286,216 | 382,368 → 59,808 | 33.91 → 29.28 |
| [3,000](monitor-sync-short-overload.jsonl) | 8 | 362 → 367 | 1,222 → 0 | 1,041,856 → 382,485 | 34.32 → 33.98 |
| [700 with forced lock](monitor-sync-short-lock.jsonl) | 4 | 415 → 406 | 565,445 → 41,299 | 0 → 0 | 17.50 → 16.71 |

Across the two high rates the update had fewer writer drops in 15 of 16 pairs. All updated input losses were in the fourth 2,750 Mbit/s group. Its four workers reported maximum reader lag between 28 and 37 ms. For the 13 pairs with competing throughput within 10%, writer loss fell from 1,218,332 to 346,197 and input loss fell from 19,551 to zero. Across all 16 pairs writer drops were 1,424,224 → 442,293, input drops were 79,178 → 286,216 and p95 process peak was 36.59 → 35.67 MiB.

In the forced lock test the median longest checkpoint stayed near 240 ms while input drops overlapping checkpoints fell from 565,417 to 41,299.

The [four pairs without synthetic load](monitor-sync-short-control.jsonl) also encountered pressure on the external volume. For 64-byte replay, input drops were 0 → 239,056 and writer drops were 730,210 → 0. For 512-byte replay, input drops were 458 → 0 and writer drops were 806,301 → 763,475. Both sizes stored more frames. The earlier series shows why a run without synthetic load can give very different results at another time.

With CPU and write pressure on the 64-byte fixture, median competing throughput was 122 → 116 MiB/s in the [first six pairs](monitor-sync-short-mixed.jsonl) and 341 → 353 MiB/s in [ten further pairs](monitor-sync-short-mixed-repeat.jsonl). Both builds lost frames at the writer in the first six groups and none in the next ten. Across all 16 pairs the update stored 53,240,696 frames, **131,532 fewer** than the baseline out of 64 million. Input drops were 4,347,817 → 3,090,647 and writer drops were 6,279,955 → 7,668,657. Median peak went from 18.06 to 17.84 MiB. Seven pairs met the 10% throughput comparison, all in the second series. They had 502,617 fewer input drops on the update. These runs do not establish an improvement under simultaneous CPU and severe storage contention.

## Checks and reproduction

The archived files contain 2,912 replay observations and 12 direct group summaries. We checked binary hashes, absolute wire schedules, frame and loss accounting, retention and queue bounds. All recording databases stayed within 32 MiB and batches within 128 KiB. Cross-version pin and export checks matched receipt hashes and bytes in both directions for the nine-frame Apple history fixture, a 4,096-frame recording and the 4,756 frames retained across seven sections after rotating a 16,384-frame fixture. Paced and unpaced attribution checks found no wrong or missing roles in 18 labeled frames. Live traffic, kernel drops, energy and sleep behavior were outside the test.

Build each revision with `cargo build --release --locked --workspace`. Keep separate CLI copies. Use the updated scripts and set `OLD` and `NEW` to the two binaries. For the diagnostic baseline use `a3db0d0` and add `--features fireshark-monitor/replay-profile` to both builds. The first release comparison used 12 high-rate pairs per rate, the confirmation and final build used eight each. Use the other pair counts above for each series.

```sh
python3 -B scripts/bench_stalls.py --baseline "$OLD" --cli "$NEW" \
  --workers 4 --mode packets --write-workers 4 --size 512 --rate-mbps 3000 --repeats 8
python3 -B scripts/bench_stalls.py --baseline "$OLD" --cli "$NEW" \
  --workers 4 --mode packets --write-workers 4 --size 512 --rate-mbps 700 \
  --flow-age-secs 1 --hold-flow-ms 1200 --repeats 4
python3 -B scripts/bench_monitor.py --baseline "$OLD" --cli "$NEW" --repeats 8
python3 -B scripts/bench_monitor.py --baseline "$OLD" --cli "$NEW" --burst-only --repeats 64
```

Omit `--hold-flow-ms` for the periodic flow control. Use `--mode flows` for flow-only diagnostics. For 1 Gbit/s omit the rate, use `--load-workers 9` for CPU load and `--write-workers 0` to remove competing writes. Set `--work-dir /private/tmp` for the internal volume on this Mac. The [direct test harness](../../scripts/bench_writer.py) takes `--baseline` and `--candidate` test executable paths from `cargo test --release --locked -p fireshark-monitor --lib --no-run` and `--repeats 3`.
