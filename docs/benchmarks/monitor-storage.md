# Packet recording under concurrent storage pressure

Four simultaneous recorders stored **30,291,456 of 30,291,456 paced frames** in this offline test. Combining adjacent SQLite rollback journal writes cut median rotation time from 7.81 ms to 3.63 ms with four workers. The [previous study](monitor-stalls.md) found the writer queue could fill even when the input queue kept up.

We compared release builds of `14e9eb3` and `b172d4e` on an Apple M4 Pro with 64 GiB of RAM and macOS 27.0.1. All comparisons alternated build order for each workload. Workers read synthetic UDP files with 64 flows, each at 1,000 Mbit/s unless unpaced. They shared a volume and used fresh private directories, independent databases and separate keys. Each grant allowed 1,024 input frames, 2,048 captured bytes per frame, a 16 MiB writer queue, an 8 MiB flow store and a 32 MiB packet store with 1 MiB segments. The absolute deadlines, 1 ms admission cutoff and receipt timestamps are unchanged.

## Concurrent and single-worker replay

Each pair of values shows previous → updated. Drops are totals across workers. All storage losses were writer queue drops. The harness checked input and storage accounting, retained segments, byte limits and the requested schedule. The largest packet database across these runs was 33,533,952 bytes. The transient rollback journal uses additional space.

| Workers | Frame bytes | Frames per build | Input drops | Writer drops | Workers with writer loss |
|---:|---:|---:|---:|---:|---:|
| 4 | 64 | 24,000,000 | 393,006 → 0 | 5,438,190 → 0 | 24/24 → 0/24 |
| 4 | 512 | 6,291,456 | 0 → 0 | 48,608 → 0 | 10/24 → 0/24 |
| 1 | 64 | 4,000,000 | 0 → 0 | 0 → 0 | 0/4 → 0/4 |
| 1 | 512 | 1,048,576 | 0 → 0 | 0 → 0 | 0/4 → 0/4 |

The [four-worker comparison](monitor-storage-pressure.jsonl) used six paired groups per size. All baseline input drops occurred in the first 64-byte group. The remaining five groups had zero input drops on either build and still lost 4,737,059 of 20 million frames at the baseline writer. The [single-worker control](monitor-storage-control.jsonl) used four pairs per size. A separate [four-worker decode-only control](monitor-storage-decode.jsonl) had no input drops in three pairs per size. The first group's input stalls cannot be attributed to storage alone.

The table reports per-worker medians. Peak is the lifetime maximum physical footprint. Delivery excludes startup and drain. Each 64-byte worker read 1,000,000 frames in a scheduled 512 ms. Each 512-byte worker read 262,144 frames in a scheduled 1,073.742 ms.

| Workers | Frame bytes | Delivery ms | Elapsed ms | CPU ms | Peak MiB | Disk writes MiB |
|---:|---:|---:|---:|---:|---:|---:|
| 4 | 64 | 511.996 → 511.983 | 567 → 515 | 831.5 → 679.5 | 39.26 → 23.87 | 118.14 → 164.06 |
| 4 | 512 | 1,073.738 → 1,073.723 | 1,184.5 → 1,078 | 1,113.0 → 630.8 | 35.83 → 21.31 | 262.24 → 262.23 |
| 1 | 64 | 511.994 → 512.010 | 514 → 514 | 652.0 → 540.3 | 21.58 → 21.55 | 164.06 → 164.06 |
| 1 | 512 | 1,073.731 → 1,073.717 | 1,078 → 1,076 | 617.2 → 425.2 | 18.84 → 19.70 | 262.23 → 262.23 |

The four-worker 64-byte run wrote more data because it recorded more frames. At equal frame counts, median disk writes were unchanged in the single-worker controls. The 512-byte single-worker peak rose 0.86 MiB. The four samples ranged from 18.28 to 21.91 MiB before and 18.31 to 21.33 MiB after.

## Where the writer gained time

A typical 64-byte frame occupies 96 bytes in its pcapng section. At this rate a worker fills 1 MiB in about 5.6 ms. A writer taking 7.81 ms per replacement will eventually fill its queue. Each old 4 KiB page normally requires three journal write requests for the page number, page contents and checksum. The recording connection now combines adjacent requests in at most 64 KiB of extra memory per open rollback journal. The Unix VFS still owns the file and performs all syncs. Noncontiguous writes, reads, size queries, file controls, truncation, sync and close drain pending bytes. Database pages, other connections and flow recording use native I/O.

The [direct profile](monitor-storage-profile.jsonl) removes the replay scheduler, decoder and queues. Each worker wrote 96 encrypted sections of 684 synthetic 1,500-byte frames. The first 31 filled the database and 65 replaced older sections. Each value is the median across four paired groups of the within-group statistic, pooling the workers in that group. The 95th percentile uses nearest rank. Total time sums the five timed stages for each section before computing percentiles. The stat call that samples journal size is excluded.

| Rotation per section, µs | One worker | Four workers |
|---|---:|---:|
| Serialization | 31.2 → 31.4 | 32.5 → 32.4 |
| Nonce, context and AES-GCM | 130.1 → 129.5 | 132.7 → 132.4 |
| Envelope and SHA-256 | 340.4 → 341.1 | 352.9 → 352.9 |
| SQLite through insertion | 2,207.0 → 464.1 | 4,817.6 → 609.1 |
| Commit through flush return | 1,234.4 → 1,239.3 | 2,458.4 → 2,481.7 |
| Median total | 3,961.9 → 2,210.7 | 7,810.0 → 3,625.1 |
| 95th percentile total | 4,542.4 → 2,602.2 | 11,461.1 → 4,679.2 |

During rotation the updated test counted a median **788 journal requests, 19 native writes, 1,075,772 bytes and two syncs** per section. The pre-commit file size excludes pending bytes and the final header update. The test-only counters include both. Initial fill had much smaller journals and changed little at four workers, from 4.16 to 4.04 ms per section. Across fill and rotation, median CPU time per four-worker process fell from 543 to 274 ms. Involuntary context switches per process fell from about 5,625 to 2,374. These process totals include setup and teardown. Wall times include scheduling delays. The trials do not separate device latency from filesystem contention or other activity on the Mac.

## Replay and burst checks

In the [standard](monitor-storage-standard.jsonl) and [longer 64-byte](monitor-storage-long.jsonl) trials, both builds recorded every paced frame in ten pairs per workload. The unpaced trials retained immediate overflow behavior. Across the three 65,536-frame workloads, recorded frames rose from 996,099 to 1,045,577. For larger frames the input queue passed more data to the writer, which dropped more frames. Overall loss decreased at every size. Median peak memory rose by 0.15–0.44 MiB in the short bursts.

| Burst bytes | Frames per run | Input drops | Writer drops | Total loss | Median peak MiB |
|---:|---:|---:|---:|---:|---:|
| 64 | 65,536 | 259,450 → 213,739 | 0 → 0 | 39.59% → 32.61% | 15.43 → 15.87 |
| 64 | 262,144 | 976,563 → 879,897 | 0 → 0 | 37.25% → 33.57% | 20.23 → 19.86 |
| 512 | 65,536 | 118,079 → 102,813 | 106,176 → 121,184 | 34.22% → 34.18% | 34.61 → 34.92 |
| 1,500 | 65,536 | 75,509 → 64,198 | 410,767 → 418,569 | 74.20% → 73.66% | 35.06 → 35.21 |

To check the earlier [burst and memory improvements](monitor-writer.md) directly, we also ran [eight fresh pairs per workload](monitor-storage-historical.jsonl) against the original `0c84ad6` executable. Its SHA-256 matches the earlier study. Burst retention rose from 631,803 to 833,647 frames, a 31.9% gain. Median peak MiB fell from 19.56 to 15.36 at 64 bytes, 34.93 to 34.74 at 512 bytes and 37.39 to 35.21 at 1,500 bytes. The earlier build lost 771 paced 64-byte input frames. The updated build lost none. These gains include the intervening queue and replay changes.

## Correctness and limitations

A regression test interrupts a child process after dirty database pages reach the file during an uncommitted transaction. Default SQLite recovery restored the original 1 MiB record and its pin and passed the integrity check. Other tests cover failed journal writes, rollback after multiple cache spills, reuse of the connection, pinned pressure and tamper rejection. Each release pinned and exported the other release's nine-frame fixture. The exports were identical and matched both SHA-256 receipts. Paced attribution checks reported no wrong or missed roles across 18 labeled frames.

The results apply to these offline files and one machine. A process interruption does not simulate loss of device power. The tests cannot establish sustained live throughput, energy use or a guarantee against scheduling stalls. Unpaced bursts still lose frames.

The [large-frame burst study](monitor-bursts.md) measures the subsequent changes to database page writes and repeats the paced comparisons on a busy machine.

## Reproduction

Build `14e9eb3`, `b172d4e` and `0c84ad6` with `cargo build --release --locked --workspace` in separate checkouts. For the first two builds also run `cargo test --release --locked -p fireshark-monitor --lib --no-run` and use the printed test executable paths. Set `PREVIOUS` and `HISTORICAL` to the first and third CLI paths, and `PREVIOUS_TEST` and `UPDATED_TEST` to the two test executables. Use absolute paths. Run from the updated checkout with both candidate executables on the volume under test.

```sh
python3 -B scripts/bench_writer.py --baseline "$PREVIOUS_TEST" --candidate "$UPDATED_TEST" --repeats 4
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --repeats 6 --mode packets
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 1 --repeats 4 --mode packets
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --repeats 3 --mode decode
python3 -B scripts/bench_monitor.py --baseline "$PREVIOUS" --repeats 10
python3 -B scripts/bench_monitor.py --baseline "$PREVIOUS" --size 64 --frames 262144 --repeats 10
python3 -B scripts/bench_monitor.py --baseline "$HISTORICAL" --repeats 8
```
