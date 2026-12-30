# Offline regression reports

Use the [performance workflow](../../.github/workflows/performance.yml)
summary to check evidence parity first. If it fails, inspect the failing
probe or compare the evidence fingerprints in `samples.json` before
interpreting throughput. A faster run that loses observations fails.

## Which run to use

| Tier | Baseline | Work per revision |
|---|---|---|
| Relevant PR | PR base commit | Seven alternating pairs of in-memory decoder, allocation, field lookup, filter compile and predicate evaluation probes |
| Tuesday at 05:37 UTC or manual workflow run | `6589bb4`, the revision after the first offline study and IPv6 filters | Three pairs of integrated 10 GiB and dense workflows |
| Controlled Mac | A trusted local commit chosen by the operator | Five integrated pairs per recorded storage and load condition |
| Local smoke | A trusted local commit | One integrated pair with a 40 MiB mixed input for checking the harness |

The workflow runs on a hosted Mac with read-only repository access.
The PR tier covers Rust, fixture and benchmark changes. The scheduled
tier uses a fixed reference to reveal drift over multiple changes.
A controlled run requires a local operator on reference hardware.
No tier starts live collection or changes storage protection.

## Reproduce a report

Use macOS, stable Rust, Python 3.9 or later and the repository's Rust
build prerequisites. Run from the checkout root. The [runner](../../scripts/bench_regression.py)
builds both revisions with their lockfiles and separate Cargo targets.
It reads a Git archive of the trusted baseline, copies in the current
probes and synthetic frames, and removes its temporary files on exit.
Keep at least 20 GiB free before an integrated run. Use a new output
directory each time.

```sh
python3 -B scripts/test_bench_regression.py
python3 -B scripts/bench_regression.py --tier pr --base 6589bb4 --out target/pr-check
python3 -B scripts/bench_regression.py --tier smoke --base 6589bb4 --out target/smoke-check
python3 -B scripts/bench_regression.py --tier scheduled --base 6589bb4 --out target/offline-check
```

On the base 16 GiB Apple silicon Mac and the M4 Pro, use separate runs
for idle and loaded conditions. For example, on an idle Mac with a
protected checkout volume, run the following command.

```sh
python3 -B scripts/bench_regression.py --tier controlled --base 6589bb4 --storage protected --load idle --out target/controlled-01
```

The storage and load flags describe the actual conditions. For a storage
comparison, use preconfigured test volumes with the same storage class
and synthetic data. Use `--storage unprotected` only for an already
unprotected test volume. For responsiveness measurements, hold the
background workload constant and record the workload alongside
`--load loaded`. Compare the separate query and detail tails across
conditions. Keep machine qualifications separate and mark missing
combinations unmeasured.

## Reading the signals

Each pair uses the same inputs on one host. The baseline runs first in
odd pairs and second in even pairs. Each millisecond series contributes
one nearest-rank p95 per run. Other series contribute a median.
The two displayed medians summarize the revisions independently.
The signed percentage is the median of within-pair changes. Positive
values mean worse performance. Allocation counts, requested bytes and
metrics with a zero baseline use absolute differences.

| Metric | Warning | Owner review |
|---|---:|---:|
| Throughput decrease | 5% | 10% |
| Latency or duration increase | 10% | 20% |
| Peak importer RSS increase | 5% | 10% |
| Index size increase | 10% | 20% |

The [classifier](../../scripts/perf_report.py) includes the boundary in
each band. Fewer than three pairs, a range crossing a band boundary or
a spread wider than the warning threshold in percentage points yields
**inconclusive**. The current tiers use every pair. Repeat a noisy run
on a quiet reference Mac. A stable review signal calls for an owner
decision and a recorded tradeoff before release. Timing signals are
advisory. Absolute targets appear separately alongside the worst
observed candidate value.

### Evidence and coverage

- The PR tier uses the [decoder mixes](dispatch.md#workload), including
  [TCP DNS](dns-tcp.md), and checks exact expected packet membership
  for each [filter probe](../../crates/fireshark-filter/examples/filter_cost.rs).
- The integrated tiers reuse the [offline methods](offline.md#timing-and-checks).
  Each run builds new indexes, verifies source hashes and compares ordered
  query pages, selected frames, serialized details, an audit page and a
  comparison page after 1,000 changes. Two concurrent CLI opens must agree
  on the nine labeled history frames, including a reused PID, one missing
  process and one conflict. A wrong direct or effective identity fails
  even if both revisions return the same wrong answer.
- The cancellation probe terminates a disposable CLI importer after its
  first provisional frame. It checks that no index was published and
  separately measures process exit and cleanup by the harness. Cooperative
  cancellation acknowledgement remains unmeasured.

## Retention and provenance

The workflow links a versioned archive in each run summary. The name
includes the tier, tested commit, workflow run and attempt. Download it
within 30 days and verify it from the extracted directory.

```sh
shasum -a 256 -c SHA256SUMS
```

`report.md` summarizes the run. `report.json` records the revisions,
binary digests, hardware, toolchain, conditions and signals.
`samples.json` contains paired samples and synthetic evidence digests.
A failed run can have only the pairs completed before the error.
Store bulk data outside Git. For a release decision retain a versioned
copy in the release evidence store before expiry and record its link,
checksum, environment, owner and retention period in the release report.

Keep the [original index study](index.md), [dispatch comparison](dispatch.md),
[DNS study](dns-tcp.md), [offline baseline](offline.md) and
[monitor studies](monitor.md) at their original paths with their authors,
samples and limitations. A new representative study gets a new filename.
Change the pinned reference in a reviewed change that links both studies
and explains corpus or measurement differences.
