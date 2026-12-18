# Large-frame recording during unpaced bursts

The updated writer stored **202,635 more large frames** across the 512- and 1,500-byte burst trials, an 8.7% gain. Median peak worker memory fell at both sizes. All 38 updated 1,500-byte bursts still filled the writer queue.

We compared release builds of `e54b1b2` and `4af583d` on an Apple M4 Pro with 64 GiB of RAM and macOS 27.0.1. All inputs were synthetic offline UDP files with 64 flows. Each pair used the same file with fresh private directories and keys, alternating which build ran first. Every recording worker had a 1,024-frame input queue, 2,048-byte snapshot, 16 MiB writer queue, 8 MiB flow store and 32 MiB packet store with 1 MiB segments. No change was made to input admission, receipt timestamps, authentication, retention limits or pinning.

## Bursts

The [standard comparisons](monitor-bursts-standard.jsonl) used 14 pairs per size. After seeing a high individual memory peak, we collected [24 additional burst pairs](monitor-bursts-extra.jsonl) at every size. The tables include all 38 pairs, or 2,490,368 frames per build per row. Values show previous → updated. Input drops happen before decoding. All storage drops in these runs came from the writer queue. Stored frames include records later evicted within policy.

| Frame bytes | Input drops | Writer drops | Frames stored | Runs with full writer queue |
|---:|---:|---:|---:|---:|
| 64 | 647,648 → 695,599 | 0 → 0 | 1,842,720 → 1,794,769 | 0 → 0 |
| 512 | 737,304 → 772,706 | 107,296 → 7,168 | 1,645,768 → 1,710,494 | 22 → 2 |
| 1,500 | 687,768 → 680,501 | 1,106,141 → 975,499 | 696,459 → 834,368 | 38 → 38 |

At 512 bytes, the writer dropped 0.42% of the frames it received, down from 6.12%. The input queue lost 35,402 more frames and the recorder still gained 64,726. At 1,500 bytes the writer drop rate fell from 61.36% to 53.90%. The updated build stored more frames in 27 of 38 pairs at 512 bytes and every pair at 1,500 bytes. At 64 bytes all losses occurred before recording, with 47,951 fewer frames stored in total. Across all three sizes, recorded frames rose from 4,184,947 to 4,339,631.

Peak measures the lifetime maximum physical footprint of the whole worker. The 95th percentile uses nearest rank. Elapsed time includes the final drain.

| Frame bytes | Median peak MiB | 95th percentile peak MiB | Maximum MiB | Median elapsed ms |
|---:|---:|---:|---:|---:|
| 64 | 17.71 → 13.70 | 19.78 → 15.33 | 20.69 → 15.50 | 25.5 → 23 |
| 512 | 35.28 → 27.38 | 37.95 → 31.42 | 38.77 → 31.66 | 72 → 48 |
| 1,500 | 37.38 → 35.31 | 42.58 → 37.47 | 44.81 → 53.25 | 82 → 67 |

Peak was lower in every 512-byte pair and 37 of 38 pairs at 1,500 bytes. The 53.25 MiB maximum occurred in the sixth 1,500-byte standard pair. The lifetime counter cannot identify which allocation caused that peak. The 128 KiB slot limit and retained database budget held in every run.

## Why the first commits matter

With the writer paused, the [queue test](../../crates/fireshark-monitor/src/writer.rs) submits two full batches beyond the 126 waiting slots and checks the exact lost interval after draining. Each 128 KiB slot contains up to 224 frames of 512 bytes or 83 frames of 1,500 bytes. That gives the waiting queue room for 28,224 or 10,458 frames respectively. Two cleared slots remain available for reuse. The total allocation budget is still 16 MiB. The processing and assembling batches sit outside that limit.

None of the baseline large bursts expired a segment. On the updated build, 22 of 38 bursts at 1,500 bytes recorded enough frames to start rotation. The earlier [journal optimization](monitor-storage.md) mainly helps when replacing old data. To isolate the cost of filling an empty database, the [direct profile](monitor-bursts-profile.jsonl) runs the recorder without input, decoding or queues. Each worker writes 96 sections of 684 synthetic 1,500-byte frames each. The first 31 sections fill the store and the next 65 replace older sections. Each table entry is the median across four paired groups of the within-group median or nearest-rank 95th percentile, pooling workers in a group.

| Per section, ms | One worker | Four workers |
|---|---:|---:|
| Initial SQLite insertion | 0.240 → 0.212 | 0.235 → 0.218 |
| Initial commit through flush return | 1.843 → 0.872 | 4.258 → 1.066 |
| Initial total | 2.674 → 1.673 | 5.218 → 1.997 |
| Initial total p95 | 2.981 → 1.867 | 6.733 → 2.843 |
| Rotation total | 2.855 → 2.371 | 4.339 → 3.455 |
| Rotation total p95 | 3.305 → 2.817 | 6.348 → 4.827 |

The updated test counted a median of 261 database write requests combined into 20 native writes during initial fill and 263 into 21 during rotation. Each section still had one database sync and two journal syncs. The largest combined write was 65,536 bytes. The single-worker initial fill spent about 0.15 ms encrypting and 0.38 ms hashing a section on both builds. The timing totals sum serialization, encryption, hashing, SQLite insertion and commit, excluding the journal size probe. They include time waiting for the operating system.

The recorder reserves the final SQLite blob and writes ciphertext directly into it for envelopes from 64 KiB through 1 MiB plus 60 bytes. This avoids a large bound copy. Smaller and larger records keep the ordinary binding path to limit overhead and avoid spilling large placeholders from the 2 MiB page cache. On the bundled Unix backend the packet writer also combines adjacent database pages during commit, using up to 64 KiB alongside the existing 64 KiB journal buffer. Noncontiguous writes, reads, size checks, controls, truncation, syncs and unlocking drain pending data. Flow history, pins and exports use the regular database path. The file format and transaction boundaries are unchanged.

## Paced replay and concurrent recording

The [standard runs](monitor-bursts-standard.jsonl) recorded every paced frame at all three sizes. The [first longer 64-byte comparison](monitor-bursts-long.jsonl) used eight pairs of 262,144 frames each. Baseline input drops totaled 12,527 and updated drops totaled 70,961. One updated run contributed 62,187 drops and reached 51.49 ms reader lateness. A [12-pair repeat](monitor-bursts-repeatlong.jsonl) had 0 → 739 input drops. Neither build lost frames at the writer in those paced trials. The longer unpaced tests lost 1,612,263 → 1,679,885 input frames across the two sets, with zero writer drops.

The following comparisons ran independent workers at 1,000 Mbit/s each. Each 64-byte worker read 1,000,000 frames on a 512 ms schedule. Median delivery was within 0.05 ms of schedule in each group below. Each row pairs the same two releases. Both four-worker comparisons are included because the losses varied substantially.

| 64-byte recording | Frames per build | Input drops | Writer drops | Median peak MiB |
|---|---:|---:|---:|---:|
| [One worker](monitor-bursts-control.jsonl) | 4,000,000 | 0 → 0 | 0 → 0 | 23.08 → 17.44 |
| [Two workers](monitor-bursts-two.jsonl) | 8,000,000 | 135,684 → 3,195 | 0 → 0 | 23.35 → 18.28 |
| [Four workers](monitor-bursts-pressure.jsonl) | 24,000,000 | 797,196 → 1,395,946 | 5,824,633 → 4,455,551 | 40.67 → 34.59 |
| [Four workers repeated](monitor-bursts-repeat.jsonl) | 24,000,000 | 2,080,706 → 628,830 | 183,296 → 0 | 31.70 → 19.73 |

Across both four-worker 64-byte sets the updated build stored 41,519,673 of 48 million frames, up from 39,114,169. All corresponding 512-byte tests with 262,144 frames per worker had zero input and writer losses. The earlier [four-worker study](monitor-storage.md) recorded every frame on this Mac with the previous build. That result did not repeat for either build at 64 bytes.

The host was busy. The one-minute load average ranged from 13.32 to 18.50 at the boundaries of the repeated four-worker controls on 14 logical CPUs. In the [four-worker decode-only comparison](monitor-bursts-decode.jsonl), which bypassed the packet writer and flow storage, both builds lost 64-byte input frames. Drops totaled 1,322,836 → 2,154,767 out of 12 million per build. Neither lost 512-byte frames. These controls demonstrate stalls outside the storage path. They cannot establish how much of the difference between builds came from background activity. The original 1 ms admission cutoff and absolute deadlines remain in force. The [follow-up replay study](monitor-load.md) measures thread CPU time during stalls and compares all three modes under controlled background load.

## Integrity checks and scope

Tests interrupt a child process after two database writes during commit, inject write and sync errors during replacement, then reopen with ordinary SQLite. Prior records and pins survived. Tests also compare all bytes at both incremental blob thresholds. Each release pinned and exported the other release's nine-frame fixture and a 4,096-frame recording spanning six sections. Both pairs of outputs matched byte for byte and verified against their receipts. The harness checked closed-run frame counts, segment expiry and byte limits. The largest retained database was 33,546,240 bytes. The rollback journal requires additional temporary space.

All inputs were offline fixtures. These trials do not measure live capture, device power failure, sustained throughput or energy use.

## Reproduction

Build `e54b1b2` and `4af583d` in separate checkouts with `cargo build --release --locked --workspace` and `cargo test --release --locked -p fireshark-monitor --lib --no-run`. Run from the updated checkout with the candidate executables on the volume under test. Set `PREVIOUS` to the absolute path of the older CLI, and `PREVIOUS_TEST` and `UPDATED_TEST` to the two printed test executable paths. Each invocation produces a separate JSONL stream.

```sh
python3 -B scripts/bench_writer.py --baseline "$PREVIOUS_TEST" --candidate "$UPDATED_TEST" --repeats 4
python3 -B scripts/bench_monitor.py --baseline "$PREVIOUS" --repeats 14
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --repeats 6 --mode packets
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 1 --repeats 4 --mode packets
python3 -B scripts/bench_monitor.py --baseline "$PREVIOUS" --size 64 --frames 262144 --repeats 8
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --repeats 3 --mode decode
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 4 --repeats 6 --mode packets
python3 -B scripts/bench_monitor.py --baseline "$PREVIOUS" --size 64 --frames 262144 --repeats 12
python3 -B scripts/bench_monitor.py --baseline "$PREVIOUS" --burst-only --repeats 24
python3 -B scripts/bench_stalls.py --baseline "$PREVIOUS" --workers 2 --repeats 4 --mode packets
```
