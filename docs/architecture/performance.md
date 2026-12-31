# Performance specification

**Targets for qualification · Q2, Q10, Q13, Q46–Q47.** These budgets guide engineering decisions. Only measurements tied to a commit and workload establish observed performance.

## What to measure

| Measurement | Acceptance target | Clock or accounting boundary |
|---|---|---|
| Aggregate analysis budget | 512 MiB by default, configurable | Sum reserved and retained bytes across sessions, stream state, jobs, result pages and caches. Report actual process memory separately. |
| Peak importer RSS | Under 1 GiB | Maximum resident set of the importer for a fresh mixed 10 GiB import, excluding generation of inputs |
| First provisional observation | Within 2 s | Process launch to first provisional output, before index publication |
| Warm indexed app and time queries | p95 under 250 ms | Launch, open index, execute and emit first 25 rows. Report each query class separately. |
| Interactive detail | p95 under 100 ms | Open-session request to complete packet response. Include stateful and cold-page cases as separate series. |
| Cancellation acknowledgement | Under 250 ms | Cancellation request to acknowledgement. Record time to cleanup separately. |
| Idle monitoring | Below 1% of one core | Eight-hour comparison with monitoring off, flow-only and packet recording. Include worker and collector, energy, wakeups and writes. |
| Live recording | Qualify sustained 1 Gbit/s and short bursts | Compare known sent counts and packets per second at multiple sizes. Publish kernel, queue and storage losses separately and mark uncertain intervals. |

The allocation budget controls admission. RSS includes runtime, allocator and database costs. Measure both. Capture loss or a partial result must remain visible even when latency meets its goal.

## Reference runs

The [December index study](../benchmarks/index.md) measured 35.196 s to import and publish, 21.835 ms to first provisional output, 19.259 ms combined warm p95 and 42.55 MiB peak importer RSS on a 64 GiB M4 Pro. This was one synthetic workload with many large datagrams. The combined percentile cannot establish every per-query target. The base 16 GiB comparison remains outstanding.

Run on both a base 16 GiB Apple silicon Mac and an M4 Pro. Record commit, toolchain, build profile, CPU, memory, OS, power mode, storage location, available space, thermal state, dataset digest, frame and flow counts, index version, permissions and cache state. Keep synthetic generation outside the timed interval. Follow the [index methodology](../benchmarks/index.md#timing) for warm-up and nearest-rank p95. Report sample size, median, p95 and dispersion.

| Tier | Runs | Minimum coverage |
|---|---|---|
| Relevant PR | Short repeatable microbenchmarks | Decoder throughput, field access, predicate compilation and evaluation, allocations |
| Scheduled | Integrated offline workflows | Mixed 10 GiB import, dense small frames, high connection and name cardinality, concurrent opens, queries, audit, comparison beyond 1,000 changes, cancellation and cleanup |
| Release candidate | Controlled reference hardware | Repeat offline tests, compare storage protection overhead, measure responsiveness under load. Run live, sleep and energy trials only under separate operator approval. |

## Comparing a change

Alternate baseline and candidate on the same machine and input. Record the number of paired runs and repeat until the direction can be distinguished from normal variation. If results remain noisy, report them as inconclusive. Keep absolute targets and relative regressions separate. A baseline of zero needs an absolute comparison.

| Adverse change from baseline | Warning | Requires review |
|---|---:|---:|
| Throughput decrease | 5% | 10% |
| Query latency increase | 10% | 20% |
| Peak memory increase | 5% | 10% |
| Storage increase | 10% | 20% |

A reproducible review-level change needs an owner decision and documented tradeoff before release. Any unexpected evidence disagreement or incorrect direct attribution on labeled inputs blocks acceptance independently of speed. Report coverage, unknowns and conflicts. The live trial's 95% attribution target covers all eligible connections, including those without an assigned app.

Keep generators, methodology, important studies and representative baselines in Git. Link large new sample sets as versioned artifacts with checksums, environment and retention details. Preserve existing study paths and attribution. Do not include real trial data.
