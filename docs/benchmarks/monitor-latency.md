# Recording latency and memory under load

Across 50 paired groups of four workers, the update stored **3,103,030 more of the 200 million frames per build**. Median peak memory fell from 22.56 to 17.14 MiB per worker, and the 95th percentile of peak memory fell from 41.64 to 23.19 MiB. The updated build reduced each group’s median peak in all 50 comparisons.

**Tail latency improved on the workspace volume and remained mixed overall.** Each volume had lower p95 reader lateness. Delivery p95 fell from 518.13 to 516.25 ms on the external volume and rose from 530.13 to 535.63 ms on the internal volume. Across all workers it rose from 524.64 to 529.54 ms. The internal series had higher delays on both builds. A pooled percentile depends on which observations fall near the cutoff and can move in a different direction from the individual volume percentiles.

We compared the [previous release build](monitor-load.md) from `4943764` with `72b2cf6`. The harness used synthetic offline captures and generated its CPU load from fixture bytes.

## Method

The [harness](../../scripts/bench_stalls.py) replays synthetic UDP captures with 64 flows on an Apple M4 Pro with 14 logical CPUs, 64 GiB of RAM and macOS 27.0.1. In the main series each worker reads one million 64-byte frames at 1,000 Mbit/s for a 512 ms schedule. Recording includes flow history, packet encryption and SQLite rotation. Except for the single-worker control, each group uses four simultaneous workers in separate private directories with fresh keys. The earlier and updated binaries run in alternating order.

Loaded groups run alongside nine additional threads hashing a 1 MiB block of the fixture in memory. Other work was also running on the Mac. The controls add no hash threads and can still face scheduling or storage delays. Use the paired runs here for comparisons.

Each paced replay uses a 1,024-frame input queue, 2,048-byte snapshot, 8 MiB flow store and 32 MiB packet store with 1 MiB sections when enabled. The writer has 126 waiting slots and two spare slots within 16 MiB. All percentiles use nearest rank. Individual workers in a group share the same machine conditions.

## How the recorder changed

Paced packet recording starts with groups of up to 64 frames. At 1,000 Mbit/s that covers 32.77 µs of 64-byte traffic. That spreads queue checks and decoder lock operations across twice as many frames. After handing work to the decoder thread the reader uses groups of up to 32 frames to get queue slots back sooner. It switches back to 64 only after it processes a group itself. Other modes keep their previous limits. The reader still flushes before a pacing sleep and as soon as the last input slot is used. A 67-slot test admits groups of 64 and 3, preserves every receipt timestamp in order, and drops the next frame when the queue is full and its deadline has passed.

After a group is admitted, the [reader](../../crates/fireshark-monitor/src/input.rs) can help decode it if all earlier work is finished and the decoder is available. Handing off at 2 ms in development moved work to a second thread even when the reader was already recovering. A progress check over 500 µs of wire time also cost input frames in some runs. Applying the shorter flow lookup to all modes sent more unpaced frames to a saturated writer. Fixed 64-frame recording groups improved delivery p95 on the internal volume but made it worse during heavy contention on the external volume. Their measurements are excluded from the final comparison.

The updated build keeps the original 4 ms handoff and resumes reader assistance below 1 ms. The full-queue deadline remains 1 ms past each frame’s scheduled time in every mode. Receipt time is still taken before queueing.

A [writer batch](../../crates/fireshark-monitor/src/writer.rs) now stores captured length as a checked 32-bit value. On this Mac the per-frame header went from 72 to 64 bytes. A batch of 512 short frames reserves 32 KiB of headers and 32 KiB of payload, down from a combined 128 KiB. For mixed traffic the payload can grow once to the previous budget. The writer wipes the old copy before releasing it. Batching still stops at 512, 224 and 83 frames for uniform 64-, 512- and 1,500-byte traffic respectively.

The paced reader and worker share a lock while processing a group. To reduce work under that lock, [flow lookup](../../crates/fireshark-monitor/src/flows.rs) packs the capture coordinates, normalized IPv4 addresses, ports and protocol into three words. The map uses this representation only for paced IPv4 traffic with no process metadata, flow ID or report match. Other traffic keeps the full key. Both paths use the map’s randomized hasher and full equality check.

Each recording section contains one interface with nanosecond resolution. The [encoder](../../crates/fireshark-monitor/src/packets.rs) writes its option-free enhanced packet blocks directly. Tests compare all bytes with the reference writer for both byte orders, all padding lengths and the largest nanosecond timestamp.

## Four 64-byte recording workers under load

Each pair uses four million input frames per build. The first three rows use the external workspace volume. The next two rows use a private directory on the Mac’s internal data volume. These are separate series on a shared machine. Both the storage volume and background activity differed between series, so a change between them cannot be attributed to the drive alone.

Reader lateness is the largest delay against the original schedule in a worker. Delivery measures time through the end of reading, including decoding performed by the reader. It excludes final writer drain. Each peak covers a single worker. Values show previous → updated.

| Paired groups | Input drops | Writer drops | Reader lateness p95, ms | Delivery p95, ms | Median peak, MiB | Peak p95, MiB |
|---|---:|---:|---:|---:|---:|---:|
| [External, 10 pairs](monitor-latency-external.jsonl) | 533,610 → 596,616 | 0 → 0 | 14.27 → 22.21 | 519.84 → 514.71 | 21.48 → 17.12 | 23.56 → 17.66 |
| [External, next 8](monitor-latency-loaded.jsonl) | 792,235 → 596,218 | 0 → 0 | 33.65 → 28.87 | 522.23 → 521.87 | 22.12 → 17.14 | 25.38 → 18.36 |
| [External, next 12](monitor-latency-repeat.jsonl) | 1,803,756 → 978,201 | 14,256,245 → 14,652,544 | 32.19 → 21.81 | 514.81 → 516.25 | 39.17 → 23.14 | 42.55 → 23.23 |
| [Internal, 10 pairs](monitor-latency-internal.jsonl) | 1,676,304 → 765,421 | 0 → 0 | 36.91 → 26.34 | 519.70 → 525.32 | 21.13 → 16.62 | 23.39 → 18.19 |
| [Internal, next 10](monitor-latency-internal2.jsonl) | 4,597,346 → 2,967,466 | 0 → 0 | 57.53 → 53.10 | 534.17 → 537.46 | 22.78 → 17.06 | 26.41 → 17.64 |
| External, all 30 | 3,129,601 → 2,171,035 | 14,256,245 → 14,652,544 | 32.08 → 23.95 | 518.13 → 516.25 | 23.20 → 17.49 | 42.25 → 23.20 |
| Internal, all 20 | 6,273,650 → 3,732,887 | 0 → 0 | 55.04 → 49.60 | 530.13 → 535.63 | 22.22 → 16.86 | 25.45 → 17.84 |
| All 50 pairs | 9,403,251 → 5,903,922 | 14,256,245 → 14,652,544 | 42.87 → 47.10 | 524.64 → 529.54 | 22.56 → 17.14 | 41.64 → 23.19 |

The update cut total input drops by 37.2%. Reader lateness p95 improved in both series by volume, yet the pooled p95 rose from 42.87 to 47.10 ms. The median of the per-worker maxima went from 11.58 to 7.72 ms. Median delivery was 512.78 → 512.32 ms and median worker CPU time was 595.89 → 563.78 ms. Comparing the slowest delivery in each four-worker group, the update finished earlier in 26 pairs and later in 24. Tail delivery remains sensitive to contention.

On the external volume, all 30 groups had a lower median peak footprint in the updated build. The slowest delivery in the group improved in 19 pairs and worsened in 11. The worst single reader delay rose from 46.69 to 81.87 ms and the slowest delivery rose from 540.07 to 541.97 ms. Including shutdown and writer drain, p95 elapsed time went from 596 to 602 ms. The median worker used 587.37 → 549.46 ms of CPU.

Writer losses in these 30 pairs were concentrated in the last 12, when both builds saturated. Across the external runs, input losses fell by 958,566 frames while writer losses rose by 396,299. The recorder stored 562,267 additional frames. Once the writer queue fills, admitting more input can move losses downstream.

The internal trials lost no frames at the writer. Input drops fell by 2,540,763 there. Consider delivery time alongside loss because the updated build processed more frames.

## Thread timing

A [separate diagnostic run](monitor-latency-profile.jsonl) used the `replay-profile` feature. The [stage counters](../../crates/fireshark-monitor/src/profile.rs) pair elapsed time with CPU time from the same thread. Each stage reports `samples`, total `wall_ns` and `cpu_ns`, and the pair `max_wall_ns` and `cpu_at_max_ns` from its longest sample. If a thread-clock read fails, the total CPU time is unavailable. The longest sample still has its own CPU reading when available.

* **Reading** starts when the reader has a free slot and ends at a group flush. It includes parsing and admission work. It excludes full-queue waits, deliberate pacing sleeps and group processing. Reads begun with no free slot are omitted.
* **Inline** covers groups the reader processed. **Worker** covers groups processed after handoff.
* **Checkpoint** includes waiting for the decoder lock, flushing flow history and handing status to the writer. `declined_groups` counts eligible groups whose inline attempt failed, including busy locks and possible flow flushes.

CPU and elapsed times are sampled separately, so a short interval can show a small clock discrepancy. Elapsed time in excess of thread CPU time includes scheduling delays, blocking and I/O. It cannot establish the cause of an individual drop. Some stages overlap on different threads. The release comparison excludes these instrumented runs.

The instrumented build ran 20 recording workers across five loaded groups. The middle columns show the median time per worker. The last two columns describe the same slowest sample in that stage across all workers.

| Stage | Median elapsed total, ms | Median CPU total, ms | Longest elapsed, µs | CPU at longest, µs |
|---|---:|---:|---:|---:|
| Reading | 236.08 | 203.53 | 13,658.38 | 20.04 |
| Inline | 179.05 | 156.17 | 8,957.67 | 23.38 |
| Worker | 22.92 | 21.16 | 3,138.67 | 22.08 |
| Checkpoint | 0.23 | 0.23 | 4,044.00 | 189.58 |

The longest reading and inline intervals spent about 13.64 and 8.93 ms off CPU respectively. The longest checkpoint spent about 3.85 ms off CPU. Of 56,821 groups sent to the worker, 16 followed declined inline attempts. None of the 818,177 input drops in this diagnostic sample coincided with a checkpoint. The long pauses while reading and decoding deserve more attention than checkpoint fallback on this workload.

## Replay and concurrent recording

On the external volume, the original eight pairs of loaded decode and flow runs were followed by 12 pairs per mode to match the previous 80 million frame comparisons. The [first controls](monitor-latency-quiet.jsonl) cover five pairs per mode with no added hash threads. A second series adds five more recording pairs. The [single worker](monitor-latency-single.jsonl) ran four pairs with no added load. The 512-byte workers each read 262,144 frames over 1,073.74 ms in four pairs per configuration. The internal volume controls also use four pairs per size.

| Workload | Frames per build | Input drops | Writer drops | Reader lateness p95, ms | Delivery p95, ms | Median peak, MiB |
|---|---:|---:|---:|---:|---:|---:|
| Loaded decode | 32,000,000 | 130,608 → 161,211 | 0 → 0 | 6.25 → 9.18 | 513.32 → 513.45 | 10.38 → 10.36 |
| [Loaded decode repeat](monitor-latency-decode.jsonl) | 48,000,000 | 1,341,341 → 815,437 | 0 → 0 | 19.32 → 21.15 | 512.90 → 513.04 | 10.38 → 10.36 |
| Loaded flows | 32,000,000 | 363,449 → 446,048 | 0 → 0 | 10.17 → 9.83 | 513.06 → 514.02 | 11.03 → 11.03 |
| [Loaded flows repeat](monitor-latency-flows.jsonl) | 48,000,000 | 1,738,129 → 1,148,086 | 0 → 0 | 12.23 → 12.04 | 514.70 → 513.65 | 11.05 → 11.03 |
| Control decode | 20,000,000 | 43,363 → 0 | 0 → 0 | 7.27 → 2.44 | 512.01 → 512.01 | 10.31 → 10.31 |
| Control flows | 20,000,000 | 281,552 → 0 | 0 → 0 | 28.85 → 3.00 | 512.02 → 512.27 | 10.95 → 10.91 |
| Control recording | 20,000,000 | 0 → 104,163 | 0 → 0 | 0.77 → 5.34 | 512.02 → 512.02 | 18.59 → 16.68 |
| [Control recording repeat](monitor-latency-concurrent.jsonl) | 20,000,000 | 46,642 → 0 | 0 → 0 | 4.21 → 3.17 | 512.01 → 512.02 | 18.58 → 16.60 |
| Single recording | 4,000,000 | 12,061 → 0 | 0 → 0 | 1.26 → 0.53 | 513.00 → 512.01 | 18.54 → 17.09 |
| [Loaded 512-byte recording](monitor-latency-heavy512.jsonl) | 4,194,304 | 0 → 323 | 0 → 0 | 4.67 → 5.20 | 1,074.89 → 1,073.97 | 17.17 → 17.13 |
| [Control 512-byte recording](monitor-latency-quiet512.jsonl) | 4,194,304 | 0 → 0 | 536,644 → 889,397 | 2.21 → 0.73 | 1,073.76 → 1,073.75 | 32.70 → 32.18 |
| [Internal control 64 bytes](monitor-latency-internal64.jsonl) | 16,000,000 | 0 → 0 | 0 → 0 | 2.05 → 2.69 | 513.72 → 512.02 | 18.00 → 16.15 |
| [Internal control 512 bytes](monitor-latency-internal512.jsonl) | 4,194,304 | 1,832 → 0 | 0 → 0 | 6.47 → 1.80 | 1,073.82 → 1,073.76 | 16.41 → 16.31 |
| All loaded decode | 80,000,000 | 1,471,949 → 976,648 | 0 → 0 | 15.24 → 10.52 | 512.90 → 513.13 | 10.38 → 10.36 |
| All loaded flows | 80,000,000 | 2,101,578 → 1,594,134 | 0 → 0 | 11.24 → 10.55 | 514.31 → 513.65 | 11.05 → 11.03 |
| All external four-worker 64-byte control recording | 40,000,000 | 46,642 → 104,163 | 0 → 0 | 4.02 → 5.25 | 512.02 → 512.02 | 18.59 → 16.60 |

Both loaded replay modes lost fewer frames across all 20 pairs. The updated four-worker control lost no frames in decode-only or flow-only replay. During recording, each build lost input frames in one of the ten external control groups. The update lost more in that group. The [single-worker control](monitor-latency-single.jsonl) and both internal controls completed without loss on the updated build.

All 16 recording workers per build lost frames at the writer in the external 512-byte control. The update lost 352,753 more frames there. The internal control and the loaded 512-byte comparison saw no writer loss. The [storage pressure follow-up](monitor-pressure.md) compares writer service times and losses with competing writes. These results do not establish lossless concurrent recording.

All [24 short paced recordings](monitor-latency-standard.jsonl) per build finished without losses. Each used 65,536 frames at 1,000 Mbit/s. Updated median delivery times for 64, 512 and 1,500 bytes were 33.55, 268.42 and 786.42 ms.

## Unpaced bursts

The [eight standard pairs](monitor-latency-standard.jsonl) and [24 extra burst pairs](monitor-latency-bursts.jsonl) cover 2,097,152 frames per size per build. Each worker received 65,536 frames without pacing. Stored counts include frames that later expired under the configured retention policy.

| Frame bytes | Input drops | Writer drops | Frames stored | Median peak, MiB | Peak p95, MiB |
|---:|---:|---:|---:|---:|---:|
| 64 | 613,134 → 616,939 | 0 → 0 | 1,484,018 → 1,480,213 | 14.36 → 13.56 | 15.56 → 13.97 |
| 512 | 327,424 → 386,897 | 218,624 → 180,768 | 1,551,104 → 1,529,487 | 31.77 → 31.78 | 33.17 → 32.78 |
| 1,500 | 194,407 → 210,559 | 1,247,075 → 1,215,784 | 655,670 → 670,809 | 34.15 → 34.48 | 49.19 → 43.91 |

The 64-byte writer lost no frames. At 512 bytes, the writer lost 10.57% of processed frames, down from 12.35%, while earlier input losses increased. At 1,500 bytes that fraction fell from 65.54% to 64.44%, and every run on both builds still filled the writer. Across sizes, the update stored 10,283 fewer frames overall (0.28%). The changes by size were −0.26%, −1.39% and +2.31%. The largest observed 1,500-byte worker peak was 49.38 → 44.81 MiB. The [large-frame memory outlier](monitor-bursts.md) remains unresolved.

## Compatibility and limits

Both builds pinned and exported the other’s recordings, including the nine-frame Apple history fixture and 4,096 synthetic frames across six sections. Both comparisons produced byte-identical exports and valid SHA-256 receipts. All 18 labeled frames retained the expected process roles with and without pacing. A one-slot overload and 100,000 Mbit/s replays exercised expired admissions and frame accounting.

These offline comparisons cannot measure live kernel drops, energy use or sustained line rate.

## Reproduction

Build both releases in separate checkouts using `cargo build --release --locked --workspace`. Set `PREVIOUS` to the earlier CLI’s absolute path. Build a separate copy of the updated CLI with `--features fireshark-monitor/replay-profile` and set `PROBE` to its path. For the internal-volume control on this Mac, copy the updated release into a private directory on the internal volume and set `NEW_INT` to its path. The harness puts the fixture and both sets of worker directories next to the updated executable. The regular builds here were on the external workspace volume. Run these commands sequentially from the updated checkout with the regular binary in `target/release`. Each command emits a separate JSONL stream with executable hashes.

```sh
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --size 64 --mode packets --load-workers 9 --repeats 10
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --cli "$NEW_INT" --workers 4 --size 64 --mode packets --load-workers 9 --repeats 10
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --size 64 --load-workers 9 --repeats 8
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --size 64 --repeats 5
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --size 512 --mode packets --load-workers 9 --repeats 4
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --size 512 --mode packets --repeats 4
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --size 64 --mode packets --load-workers 9 --repeats 12
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 1 --size 64 --mode packets --repeats 4
python3 -B scripts/bench_monitor.py --baseline "$PREVIOUS" --repeats 8
python3 -B scripts/bench_monitor.py --baseline "$PREVIOUS" --burst-only --repeats 24
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --cli "$NEW_INT" --workers 4 --size 64 --mode packets --load-workers 9 --repeats 10
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --size 64 --mode decode --load-workers 9 --repeats 12
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --size 64 --mode packets --repeats 5
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --cli "$PROBE" --workers 4 --size 64 --mode packets --load-workers 9 --repeats 5
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --size 64 --mode flows --load-workers 9 --repeats 12
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --cli "$NEW_INT" --workers 4 --size 64 --mode packets --repeats 4
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --cli "$NEW_INT" --workers 4 --size 512 --mode packets --repeats 4
```
