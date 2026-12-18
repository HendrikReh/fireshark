# Offline monitoring measurements on Apple silicon

See the [six-run comparison](monitor-ring.md) for updated queue loss, disk writes and memory usage after the rotation and batching changes on the v1.0 branch.

On 17 December 2026 a 64 GiB M4 Pro running macOS 27.0.1 replayed 65,536 frames per load trial. The input files were generated from local UDP fixtures with 64 repeating tuples. The process did not open a network interface. Each measurement is one run. Storage power mode and thermal conditions were uncontrolled.

The [raw results](monitor-m4-pro.jsonl) include the binary digest, labeled coverage, resource counters, loss by stage and segment expiry. The [first run](monitor-before-writer.jsonl) used synchronous segment commits. It led to a bounded recording thread. The two executions illustrate the change on this workload. Scheduler variation and short trials limit extrapolation.

## Observations

Of 18 labeled frames, 11 had a direct process and six had an effective process. Five had neither. Two conflicting direct references were retained. No incorrect or missed assignments were observed. These labels exercise pcapng metadata, distinct helper and app roles, a VPN copy, PID reuse and a source-clock jump. The [optional report comparison](../monitoring.md#optional-attribution-comparison) has separate integration tests.

Idle trials used a header-only file and a ten-second wait at EOF. Off means the harness slept without a worker. Flow mode used 0.098% of one core, and combined flow and packet mode used 0.175%. Both reported 40 interrupt wakeups and 8,192 disk-write bytes. The counter interval starts after opening the databases and ends before publishing final status. Worker usage excludes the launcher, any collector and the rest of the system.

A 1,000 Mbit/s schedule uses original frame lengths and excludes wire overhead. The rates below divide the complete fixture bit count by elapsed worker time, including queue drain. Dropped input still contributes to the input rate. Packet mode also records flow history.

| Frame bytes | Flow-only input Mbit/s | Flow-only loss | Combined input Mbit/s | Input queue loss | Writer queue loss | Frames written | Combined loss before writer change |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 64 | 986.90 | 155 | 906.88 | 104 | 456 | 64,976 | 21,403 |
| 512 | 997.90 | 0 | 951.90 | 0 | 0 | 65,536 | 1,483 |
| 1,500 | 999.28 | 0 | 897.75 | 0 | 0 | 65,536 | 8,837 |

All input frames were accounted for. The 1,500-byte combined run wrote 96 encrypted segments and expired 64 under a 32 MiB cap. The worker reported 324,562,944 disk-write bytes for 98,304,000 input bytes. Rotation and SQLite write cost warrant further profiling. A committed frame can subsequently expire.

Unpaced replay intentionally overruns the queues. With recording on, combined losses were 41,594 of 65,536 at 64 bytes, 50,376 at 512 bytes and 55,164 at 1,500 bytes. Decode failures were zero in these synthetic trials. Kernel counters are unavailable.

## Reproduction

```sh
cargo build --release --locked --workspace
python3 -B scripts/bench_monitor.py --idle-seconds 10 --frames 65536
```

The script generates files in a temporary directory, uses a 1,024-frame input queue and prints JSON lines. The packet segment limit is 1 MiB. The input file, private keys and temporary databases are removed on exit. Use `--idle-seconds 28800` for eight offline hours per mode. That setting still omits live collector work and system energy measurement.

**Release validation remains open.** These short trials do not establish eight-hour idle cost, energy, real sleep or wake behavior, live attribution coverage, sustained 1 Gbit/s capture or kernel loss on either target Mac.
