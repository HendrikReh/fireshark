# Fireshark engineering decisions

On 30 December 2026 the project owner accepted 62 decisions after reviewing commit `25bf989`. The decisions describe the intended design. The [review](review.md) records the behavior observed at that commit. See the [release notes](../releases/v1.0.3.md) for what shipped.

Start with the [roadmap](../ROADMAP.md) for release order. Use the [decision records](decisions/README.md) to understand the tradeoffs.

| Question | Where to look |
|---|---|
| What could give an analyst a wrong answer? | [Review and reproduction evidence](review.md) |
| Where should a new query live? | [Target architecture and migration](engine.md) |
| What may an assistant see or retain? | [Authorization and data handling](privacy.md) |
| What constitutes a performance regression? | [Workloads, budgets and comparisons](performance.md) |
| What must a change or release demonstrate? | [Engineering and release standards](engineering.md) |
| Who maintains each guide and how will it move? | [Documentation migration](documentation.md) |

## Implementation in Beads

Run `bd ready --label architecture-roadmap --type task` for available changes. Use `bd show fireshark-zwi` to see an epic and `bd show fireshark-zwi.1` for an individual change. Each child records its acceptance criteria, release label and decision numbers. Dependencies attach to the affected changes so unrelated work can proceed. The table maps stable review identifiers to the local tracker. Beads owns task status.

| ID | Epic | Beads | Priority |
|---|---|---|---|
| E01 | Forensic correctness and evidence integrity | `fireshark-zwi` | P0 |
| E02 | Continuous integration and quality gates | `fireshark-p5b` | P0 |
| E03 | Documentation reconciliation and architecture decisions | `fireshark-ac5` | P0 |
| E04 | Performance baselines and regression infrastructure | `fireshark-d7l` | P1 |
| E05 | Typed protocol and field catalog | `fireshark-ca7` | P1 |
| E06 | Filter compiler and query semantics | `fireshark-c72` | P1 |
| E07 | Unified investigation engine | `fireshark-cbw` | P1 |
| E08 | Adaptive storage and resource management | `fireshark-s8o` | P1 |
| E09 | Authorization, privacy and retention | `fireshark-8v3` | P1 |
| E10 | Versioned analysis rules | `fireshark-f0h` | P2 |
| E11 | Interface convergence and API compatibility | `fireshark-e6e` | P2 |
| E12 | Release engineering and platform support | `fireshark-0nd` | P1 |

The existing `changes` issues own the trial, helper, workplace licensing decision and notifications. Their dependencies are independent of offline releases. The [trial criteria](../ROADMAP.md#recording-trial) govern any expansion of recording.
