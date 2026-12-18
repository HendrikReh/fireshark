# Loss reporting under sustained packet writer overload

In the longer offline probe, the packet writer spent **16 µs per loss report**, down from **300 µs**. Replacing the report still took about 300 µs. The writer now spends much of that time preparing packets. The longest writer call for reporting fell from 5.98 to 2.50 ms in this probe but rose in a shorter one.

Across 72 uninstrumented pairs of overloaded recording groups the update stored **608,366 more frames** and cut writer drops **1.7%**. All three single-recorder burst sizes stored more frames overall. The gains were uneven, and memory use rose under sustained overload.

## What changed

The [writer](../../crates/fireshark-monitor/src/writer.rs) still groups consecutive failed batch sends into one exact interval, including its original receipt times and frame count. Accepted batches separate intervals. The first interval is published synchronously. On a subsequent interval, the [gap log](../../crates/fireshark-monitor/src/packets/gaps.rs) can start one helper per recorder. If it cannot start, publication stays synchronous. The helper takes ownership of the existing 32-entry history, replaces `packet-gaps.json` atomically and returns the history. It never receives packet bytes.

The writer can encode, seal and reserve space while publication runs. It must collect the result before the next gap, a checkpoint, a section commit or final drain. A slow publication can therefore extend an open SQLite transaction. If a replacement fails while preparing a section, the reservation and eviction roll back. The recorder joins the helper on exit. This keeps the original crash boundary for committed sections. The current uncommitted batch and the latest unpublished report can still be lost on interruption.

The [flow lookup](../../crates/fireshark-monitor/src/flows.rs) now borrows process references until it selects the flow key. Compact, unattributed IPv4 keys need no copies. The full key retains both roles, capture coordinates, flow ID and report match. This follow-up addresses the short-frame burst losses in the [first implementation](#first-implementation).

## Method

The [baseline](monitor-concurrency.md) was `e195cc1`. We compared it separately with the loss publisher at `85f5c0e` and the final build at `94d75a2`. Each results file contains the binary hashes. All inputs were offline captures on an Apple M4 Pro with 14 logical CPUs, 64 GiB of RAM and macOS 27.0.1. No interface was opened. Other processes were active on this Mac.

The [pressure harness](../../scripts/bench_stalls.py) alternates build order by pair. Each group starts four recorders with independent keys, grants and private temporary directories on the external workspace volume. Each recorder uses 1,024 input slots, 8 MiB of flow history, 1 MiB packet sections and a 32 MiB packet database. The writer queue still allows 126 waiting batches and two spares within 16 MiB. The [fixture harness](../../scripts/bench_monitor.py) compares the reopened window with final status, checks the last 32 gaps and reconciles their counts with total writer drops when the complete history fits.

Unless indicated otherwise, nine CPU threads hash 1 MiB fixture blocks and four other streams each write 64 KiB in 4 KiB pages, call `fsync`, wrap at 16 MiB and target at most 128 MiB/s. Count `competing_bytes`, `hashed_bytes` and `group_ns` once per group. These totals repeat in each worker row and include startup and verification. Workers share the same device and CPU.

Arrows show baseline → update. Drops and stored frames are sums. Stored frames include later expiry. Memory is process peak footprint. Percentiles use nearest rank. Diagnostic builds with `replay-profile` are separate from release results. These paired trials describe this host and workload.

## Release results

Each recorder replayed 262,144 synthetic 512-byte UDP frames across 64 flows, or 1,048,576 frames for the longer trial. We ran 3,800, 3,000, 5,500 Mbit/s and then the longer trial at 3,800 Mbit/s. A second series reversed that order. Each link gives the number of paired groups in one series. The first three rows total 75,497,472 frames per build. The longer trial adds 50,331,648 frames per build.

| Mbit/s per worker | Paired groups | Input drops | Writer drops | Workers with writer loss | Stored frames |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 3,000 | [12](monitor-gaps-final3.jsonl) + [12](monitor-gaps-back3.jsonl) | 22,890 → 38,903 | 9,756,865 → 9,653,890 | 94 → 95 | 15,386,069 → 15,473,031 |
| 3,800 | [12](monitor-gaps-final38.jsonl) + [12](monitor-gaps-back38.jsonl) | 136,783 → 89,606 | 8,833,115 → 8,509,386 | 96 → 96 | 16,195,926 → 16,566,832 |
| 5,500 | [12](monitor-gaps-final55.jsonl) + [12](monitor-gaps-back55.jsonl) | 42,753 → 18,591 | 14,722,400 → 14,596,064 | 96 → 96 | 10,400,671 → 10,551,169 |
| All three rates | 72 | 202,426 → 147,100 | 33,312,380 → 32,759,340 | 286 → 287 | 41,982,666 → 42,591,032 |
| 3,800 longer | [6](monitor-gaps-finallong.jsonl) + [6](monitor-gaps-backlong.jsonl) | 273,771 → 128,065 | 39,413,069 → 38,913,802 | 48 → 48 | 10,644,808 → 11,289,781 |

Writer drops fell in 39 of 72 pairs and stored frames rose in 41. In the longer trial both improved in nine of 12 pairs. Nearly every worker still saturated. Shared storage conditions varied enough that the 3,000 Mbit/s series lost more frames than the 3,800 Mbit/s series.

| Mbit/s | Median competing MiB/s | Median hashed GiB/s | Median elapsed ms | p95 elapsed ms | Median CPU ms | Median peak MiB | p95 peak MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3,000 | 165 → 177 | 20.02 → 20.48 | 488 → 463.5 | 601 → 620 | 273.9 → 288.1 | 32.88 → 33.34 | 35.56 → 37.09 |
| 3,800 | 251 → 269 | 14.92 → 12.62 | 364 → 368 | 379 → 423 | 304.6 → 313.0 | 33.48 → 34.05 | 36.83 → 38.66 |
| 5,500 | 151 → 148 | 20.57 → 21.06 | 328 → 348.5 | 449 → 433 | 207.0 → 212.1 | 33.29 → 33.45 | 35.91 → 36.50 |
| All three rates | 211 → 228 | 18.96 → 19.46 | 371.5 → 378 | 576 → 590 | 275.4 → 279.7 | 33.27 → 33.59 | 36.14 → 37.80 |
| 3,800 longer | 116 → 128 | 21.71 → 22.25 | 1,362.5 → 1,327 | 1,617 → 1,610 | 768.7 → 776.2 | 37.13 → 38.77 | 42.19 → 42.61 |

As in the previous study, we also counted pairs where the slower competing rate reached at least 90% of the faster one for **both** writing and hashing. In 26 of 72 pairs meeting that condition, writer drops fell from 13,050,874 to 12,751,239 and stored frames rose from 14,153,766 to 14,491,259. In just five comparable longer pairs, writer drops fell from 16,913,031 to 16,894,049 but input drops rose from 44,617 to 87,404. These five stored **23,805 fewer** frames. Group averages cannot resolve short storage stalls. The [sustained overload follow-up](monitor-overload.md) measures buffer reuse and stalls during concurrent window queries.

## Replay and burst controls

In the [single-recorder comparison](monitor-gaps-finalstandard.jsonl) each build recorded all 65,536 frames per run at 1 Gbit/s in 12 pairs per size. Median replay delivery stayed within 0.01 ms of baseline at all three sizes. Median process peaks were 12.25 → 12.28, 15.15 → 15.14 and 15.31 → 15.45 MiB respectively.

The table combines the unpaced half of that comparison with [20 initial pairs](monitor-gaps-borrowburst.jsonl), [48 extra short-frame pairs](monitor-gaps-borrow64.jsonl), [32 extra 512-byte pairs](monitor-gaps-borrow512.jsonl) and [24 final pairs](monitor-gaps-finalbursts.jsonl). Each run used 65,536 frames. The update has the same binary hash in all five files.

| Bytes | Pairs | Input drops | Writer drops | Stored | Median peak MiB | p95 peak MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 104 | 869,262 → 620,210 | 0 → 0 | 5,946,482 → 6,195,534 | 12.97 → 12.99 | 13.31 → 13.41 |
| 512 | 88 | 1,080,951 → 930,020 | 139,552 → 206,080 | 4,546,665 → 4,631,068 | 30.17 → 30.19 | 32.52 → 31.72 |
| 1,500 | 56 | 394,557 → 321,274 | 2,137,084 → 2,201,160 | 1,138,375 → 1,147,582 | 32.73 → 32.79 | 33.95 → 34.47 |

The final build stored 4.2%, 1.9% and 0.8% more frames, respectively. More frames reached the writer at every size. The two larger sizes also lost more at that queue. Median CPU rose by 0.53, 1.47 and 1.11 ms. Maximum footprint in the largest bursts was 34.97 → 41.06 MiB (`fireshark-n74`).

With [four recorders and four write streams](monitor-gaps-finalcontrol.jsonl) at 1 Gbit/s each, both builds recorded every 512-byte frame. At 64 bytes there were no input drops, but writers dropped 158,906 → 114,952 of 16 million frames.

Adding nine hash threads to the 64-byte workload gave different results in the [first six pairs](monitor-gaps-finalloaded.jsonl) and the [next 18](monitor-gaps-backloaded.jsonl). Across all 96 million frames per build, input drops fell from 1,056,017 to 658,741, writer drops rose from 172,546 to 521,730 and storage rose by 48,092 frames. All updated writer drops occurred in the four workers of pair six of the first series. Competing writes in that pair reached 227 → 201 MiB/s compared with overall medians of 299 → 299 MiB/s. Median peak was 17.15 → 17.26 MiB and p95 was 25.16 → 24.70 MiB. The largest batch still reserved 60,056 bytes. Loaded short-frame replay remains sensitive to stalls (`fireshark-zl4`).

## Diagnostic timing

`gap_publish` measures physical publication on the thread performing it. The updated build adds `gap_report` for synchronous publication or submission, including helper startup, and `gap_wait` for collecting an outstanding result. To estimate the writer's direct cost per report, sum `gap_report.wall_ns` and `gap_wait.wall_ns` across workers and divide by total `gap_publish.samples`. The synchronous baseline uses `gap_publish.wall_ns` alone. These measurements exclude the unchanged bookkeeping for the two rolling histories. The helper overlaps other work, so its physical time cannot be added to writer time.

The first implementation isolated CPU and I/O competition at 3,800 Mbit/s per worker. All rows used four concurrent recorders. “No extras” means the harness added no other load. Times in this table are pooled means in microseconds per report. The last column gives the largest individual synchronous report, submission or collection wait observed on the writer.

| Added load | Pairs | Reports | Physical wall µs | Publishing thread CPU µs | Writer cost µs | Longest writer call ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [No extras](monitor-gaps-probeplain.jsonl) | 4 | 537 → 620 | 217 → 311 | 209 → 283 | 217 → 12 | 0.56 → 0.43 |
| [Four write streams](monitor-gaps-probedisk.jsonl) | 4 | 648 → 695 | 264 → 378 | 254 → 330 | 264 → 13 | 0.57 → 0.48 |
| [Nine hash threads](monitor-gaps-probecpu.jsonl) | 4 | 753 → 666 | 257 → 325 | 227 → 268 | 257 → 37 | 2.64 → 2.20 |
| [Both](monitor-gaps-probe.jsonl) | 8 | 1,419 → 1,415 | 276 → 295 | 234 → 268 | 276 → 24 | 4.52 → 2.71 |
| [Both at 5,500 Mbit/s](monitor-gaps-probeover.jsonl) | 5 | 907 → 938 | 274 → 318 | 236 → 282 | 274 → 24 | 4.64 → 2.01 |

With both loads at 3,800 Mbit/s, the updated publication averaged 84 µs creating the temporary file, 5 µs encoding JSON, 22 µs writing, 156 µs replacing the previous snapshot and 24 µs closing. This explains why reducing serialization work alone would have little impact. The longest synchronous baseline call consumed 0.20 ms of thread CPU over 4.52 ms elapsed. Hash competition increased long pauses even without extra write streams. Wall time less thread CPU includes both scheduling and I/O waits. The clocks cannot identify the cause of an individual pause.

The filesystem operation itself took longer on average with the helper. Writer stalls fell because more of that time overlapped packet preparation. In the 3,800 Mbit/s combined probe, median writer time spent reporting per worker fell from 12.10 to 0.75 ms and median drain from 51.69 to 47.14 ms. Writer drops still rose from 1,779,670 to 1,813,291 in that probe. Release comparisons are reported separately.

### Final build at 3,800 Mbit/s

| Workload | Paired groups | Reports | Physical wall µs | Publishing thread CPU µs | Writer cost µs | Median total writer cost per worker ms | Longest writer call ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [262,144 frames](monitor-gaps-probefinal.jsonl) | 6 | 695 → 811 | 225.15 → 307.59 | 207.29 → 272.12 | 225.15 → 35.56 | 6.30 → 0.98 | 1.58 → 2.21 |
| [1,048,576 frames](monitor-gaps-probefinallong.jsonl) | 3 | 3,177 → 3,233 | 299.95 → 300.69 | 210.75 → 257.70 | 299.95 → 15.56 | 67.27 → 4.13 | 5.98 → 2.50 |

The helper returned 786 and 3,221 reports respectively. The writer spent 84% and 95% less time per report. For the longer workload the updated writer averaged 5.02 µs per submission or synchronous call and 10.58 µs per helper reply. The longest reply wait used 0.006 ms of writer CPU. Each commit still had two journal syncs and one database sync across 1,419 → 1,601 and 3,901 → 4,042 commits.

The two probes saw quite different load. Median competing writes reached 135 → 146 MiB/s in the shorter runs and 313 → 312 MiB/s in the longer ones. Median hashing reached 22.36 → 21.75 and 16.78 → 15.81 GiB/s respectively. Median writer drain fell from 207 to 201 ms in the shorter runs but rose from 53 to 57 ms in the longer ones. Duration alone cannot explain the difference between probes.

## First implementation

The original loss publisher at `85f5c0e` used the baseline's flow lookup. The table includes two series at each rate, in different rate orders. Of 92,274,688 frames per build, writer drops fell 2.4% but input drops rose by 408,756. Net storage rose by 90,945 frames. Both builds saturated the writer in 351 of 352 workers. Median process peak was 34.01 → 34.16 MiB and p95 was 37.95 → 37.55 MiB.

| Mbit/s per worker | Paired groups | Input drops | Writer drops | Stored |
| ---: | ---: | ---: | ---: | ---: |
| 3,000 | [16](monitor-gaps-prior.jsonl) + [16](monitor-gaps-repeat3.jsonl) | 30,444 → 58,457 | 2,232,755 → 2,276,154 | 31,291,233 → 31,219,821 |
| 3,800 | [16](monitor-gaps-mixed.jsonl) + [16](monitor-gaps-repeat38.jsonl) | 264,338 → 292,848 | 7,732,351 → 7,565,123 | 25,557,743 → 25,696,461 |
| 5,500 | [12](monitor-gaps-overload.jsonl) + [12](monitor-gaps-repeat55.jsonl) | 102,358 → 454,591 | 10,433,696 → 10,057,824 | 14,629,770 → 14,653,409 |

In [six longer groups](monitor-gaps-sustained.jsonl) at 3,800 Mbit/s, writer drops fell from 16,950,145 to 15,606,133. Stored frames rose from 7,985,547 to 9,421,584. Competing writes differed materially at 137 → 169 MiB/s. In the [longer diagnostic runs](monitor-gaps-probelong.jsonl), writer time per report fell from 246 to 44 µs, while writer drops rose from 9,999,940 to 10,313,648 and competing writes fell from 126 to 106 MiB/s. Faster reporting alone cannot ensure fewer losses.

The [first controls](monitor-gaps-standard.jsonl), [burst series](monitor-gaps-bursts.jsonl), [confirmation](monitor-gaps-confirm.jsonl) and [additional bursts](monitor-gaps-measburst.jsonl) yielded 66 unpaced pairs per size. The update stored 4.6% fewer 64-byte frames (3,720,912 → 3,549,595), with zero writer drops. It also stored 1.6% fewer 512-byte and 1.0% fewer 1,500-byte frames. This prompted the flow-key change.

The [1 Gbit/s control](monitor-gaps-control.jsonl) lost no frames. With [nine hash threads](monitor-gaps-loaded.jsonl), the 64-byte replay lost 32,009 → 6,596 at input and none at the writer. With [five hash threads and a 50 ms packet reader lock](monitor-gaps-stall.jsonl), input drops stayed zero and writer drops rose from 720,874 to 754,974. Each of the 24 workers per build reported a single gap. The publisher stayed synchronous in that test.

## Integrity checks

The [recorder tests](../../crates/fireshark-monitor/src/packets/gaps.rs) block publication with a channel while encoding continues, check ordered intervals across clock changes, truncation and restart, and force publication failures before a checkpoint, serial flush, drain and parallel commit. A failed publication after reserving a new row preserved the previous section and rolled back eviction.

Both builds could pin and export the other's offline Apple history and synthetic recordings before and after rotation. The exports matched byte for byte and verified against their receipts. In a separate overload check each version produced 524,288 synthetic 512-byte frames at 15 Gbit/s with an 8 MiB packet store. Polling the gap file during recording yielded 275 and 276 valid snapshots, with 75 and 82 distinct successive versions observed. Polling can miss intermediate versions. In both directions the final 32 entries matched the stopped status and the other version's reopened window. The other reader pinned and exported 13,738 and 14,944 retained frames respectively, with matching receipt hashes.

All 18 labeled frames retained their expected process roles. A one-second grant under a blocked flow checkpoint stopped admission at 999.75 ms and finished draining at 1,674 ms. Across the 3,248 recorded worker observations, frame totals balanced and no packet database exceeded 32 MiB. The tests used local files exclusively. They give no evidence about live capture or kernel drops.

## Reproduction

Build each revision separately with `cargo build --release --locked --workspace`. Set `BASELINE` to the earlier executable and use the updated scripts and release executable on the same volume. These commands exercise the central comparisons.

```sh
python3 -B scripts/bench_stalls.py --baseline "$BASELINE" --workers 4 \
  --mode packets --write-workers 4 --load-workers 9 --size 512 \
  --rate-mbps 3800 --repeats 12
python3 -B scripts/bench_stalls.py --baseline "$BASELINE" --workers 4 \
  --mode packets --write-workers 4 --load-workers 9 --size 512 \
  --rate-mbps 3800 --long --repeats 6
python3 -B scripts/bench_stalls.py --baseline "$BASELINE" --workers 4 \
  --mode packets --write-workers 4 --load-workers 9 --size 64 \
  --rate-mbps 1000 --repeats 6
python3 -B scripts/bench_monitor.py --baseline "$BASELINE" --repeats 12
python3 -B scripts/bench_monitor.py --baseline "$BASELINE" --burst-only --repeats 24
```

For the other 512-byte rates change `--rate-mbps` to 3000 or 5500 on the first command. Repeat in reverse order. For diagnostic runs rebuild both revisions with `--features fireshark-monitor/replay-profile` and pass their paths using `--baseline` and `--cli`. Use six pairs for the shorter final probe and three for the longer one. Set either competing worker count to zero to isolate a source of contention.
