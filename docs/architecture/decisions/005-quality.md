# ADR 005 — Engineering gates and documentation ownership

Accepted 30 December 2026 · [Decision index](README.md)

## Context

The release workflow verifies packaging, while several contributor gates remain manual. Static test counts diverge between documents and optional dependencies can cause silent skips.

## Alternatives considered

One large CI job would conflate fast checks with hardware experiments. Manual reference tables and fixed coverage quotas offer weak evidence of behavioral correctness. Separate repeatable checks from controlled measurements.

## Decision

| ID | Accepted direction | Beads |
|---|---|---|
| Q40 | Require automated pre-merge verification, with applicable platform and contract checks. | `fireshark-p5b.1`, `fireshark-p5b.2`, `fireshark-ac5.2`, `fireshark-e6e.2`, `fireshark-0nd.2` |
| Q41 | Qualify Apple silicon for the complete product and Linux x86-64 and ARM64 for offline Rust tools. Track support honestly. | `fireshark-0nd.3` |
| Q42 | Declare and test compiler versions with locked dependencies, license reviews and separate dependency scopes. | `fireshark-0nd.2` |
| Q43 | Add invariant tests for identity, paging, streams, serialization, presentation independence and historical replay. | `fireshark-zwi.4`, `fireshark-p5b.3` |
| Q44 | Schedule bounded robustness testing, track target coverage and retain privacy-safe regression examples. | `fireshark-p5b.3` |
| Q45 | Run native-only and required TShark jobs separately with explicit versions and skips. | `fireshark-p5b.2` |
| Q46 | Use PR microbenchmarks, scheduled integration runs and controlled hardware qualification. Review repeated regressions. | `fireshark-d7l.1`, `fireshark-d7l.2` |
| Q47 | Retain historical research and baselines in Git. Link bulk experimental results as versioned artifacts. | `fireshark-d7l.2` |
| Q48 | Separate tutorials, operational guides, derived reference and architectural explanation while preserving links. | `fireshark-ac5.1`, `fireshark-ac5.2`, `fireshark-ac5.3` |
| Q49 | Generate inventories, schemas, versions, dependency diagrams and test status from authoritative sources. | `fireshark-ac5.2`, `fireshark-ca7.2`, `fireshark-f0h.3` |
| Q50 | Record consequential decisions with context, alternatives, consequences and reconsideration conditions. | `fireshark-ac5.3` |
| Q51 | Define API stability by consumer. Preserve historical cases and negotiate changes to machine-readable contracts. | `fireshark-zwi.3`, `fireshark-e6e.1`, `fireshark-e6e.4`, `fireshark-e6e.5` |
| Q52 | Require a readiness report including limitations, migration, packaging, publisher checks and experimental status. | `fireshark-0nd.1`, `fireshark-0nd.3`, `fireshark-0nd.4` |
| Q53 | Judge behavior, maintenance cost and measured performance. Use coverage and complexity to investigate risk. | `fireshark-p5b.3`, `fireshark-d7l.2` |

## Consequences and review

CI needs maintained runners, reference datasets and release owners. Revisit thresholds when hardware, input mixes or variance change. See [standards](../engineering.md), [performance](../performance.md) and [documentation migration](../documentation.md).
