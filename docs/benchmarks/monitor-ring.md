# Packet recording under queue and disk pressure

The M4 Pro replayed 72 short offline workloads across two release builds. The updated recorder lost fewer frames in five of six workloads. Both builds recorded every paced 512-byte frame. Unpaced 1,500-byte traffic still overwhelmed the writer. The [raw observations](monitor-ring.jsonl) include the binary digests, counts, worker footprint, disk writes and batch sizes.

The [follow-up recording profile](monitor-writer.md) measures the effect of reusing buffers and sealing each section in place.

## Method

The baseline was commit `1a04d59`. Each build processed six repetitions of each size and pace, alternating which build ran first. Every repetition used 65,536 frames from the same deterministic UDP fixture and a new private recording directory. Both flow and packet history were enabled. The grants kept a 2,048-byte snapshot, 1,024-frame input queue, 16 MiB writer queue, 8 MiB flow database, 32 MiB packet database and 1 MiB segment limit.

The machine was an Apple M4 Pro with 64 GiB of memory running macOS 27.0.1. Scheduling, thermal state and storage power mode were uncontrolled. The 1,000 Mbit/s setting is a schedule based on frame lengths. End-to-end time includes the final queue drain. Unpaced input runs as fast as the file reader can supply it. Neither trial exercises a live interface.

## Paced trials

Loss totals use 393,216 input frames per build per row. Disk writes and elapsed times are medians of six runs. Disk writes are worker counters, including SQLite journal traffic.

| Frame bytes | Prior loss | Updated loss | Prior writes (MiB) | Updated writes (MiB) | Prior time (ms) | Updated time (ms) |
|---:|---:|---:|---:|---:|---:|---:|
| 64 | 20,976 | 61 | 6.32 | 6.71 | 37 | 38 |
| 512 | 0 | 0 | 47.11 | 40.74 | 285.5 | 275 |
| 1,500 | 36,148 | 0 | 274.75 | 173.49 | 917 | 790.5 |

The 61 dropped frames occurred in the input queue in one 64-byte trial. Every other updated paced trial accounted for all frames as written. The updated 1,500-byte worker wrote about 1.85 bytes to disk per stored input byte, down from 3.21. Median disk writes fell by 37% while more frames were stored. The updated 64-byte worker wrote slightly more data as it retained more frames.

## Unpaced bursts

| Frame bytes | Prior loss | Updated loss | Updated input drops | Updated writer drops | Prior median peak (MiB) | Updated median peak (MiB) |
|---:|---:|---:|---:|---:|---:|---:|
| 64 | 58.79% | 38.85% | 152,771 | 0 | 18.66 | 22.97 |
| 512 | 76.97% | 54.71% | 117,207 | 97,920 | 24.96 | 37.07 |
| 1,500 | 82.95% | 79.48% | 35,024 | 277,500 | 35.55 | 53.74 |

Peak refers to the whole worker's physical footprint, including decoding, database pages, in-flight segments and allocator overhead. The updated worker handled more frames during bursts and used more memory. At 1,500 bytes the writer dropped more frames than the prior writer as the input stage delivered more work. This remains the largest bottleneck.

## What changed

The recorder now evicts eligible records and inserts the replacement within one transaction. This lets SQLite reuse pages before compaction and protects the previous evidence if the write fails. The largest final packet database measured 33,497,088 bytes. Pinned records remain excluded from rotation. A separate CLI regression test verifies a pinned incident after restart and 720 more frames under a 64 KiB cap.

The writer sizes batches against the actual owned buffer capacities and reserved frame slots. Each of the 128 queue slots allows 128 KiB. The largest observed batches held 410, 170 and 74 frames respectively. Ethernet decoding also reserves its layer and span arrays before parsing. The worker checks for readily available frames before setting a receive timeout.

For each run, the harness checks the input and storage counters, size limits and the number of segments remaining after expiration. Writer drops are part of storage loss. Expired segments were successfully written earlier.

## Reproduction

Build the baseline from `1a04d59` in a separate checkout and point `--baseline` to that release CLI. Run the updated branch with the same toolchain.

```sh
cargo build --release --locked --workspace
python3 -B scripts/bench_monitor.py --baseline /absolute/path/to/baseline/fireshark --repeats 6 --frames 65536
```

The [initial measurements](monitor.md) include the off and idle controls. The eight-hour energy comparison, live loss, sleep and wake behavior and sustained capture rate remain unverified.
