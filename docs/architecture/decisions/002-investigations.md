# ADR 002 — Investigation sessions and storage

Accepted 30 December 2026 · [Decision index](README.md)

## Context

Sequential, materialized, browser and indexed analysis share packet types but retain different state. A later packet lookup can need observations made much earlier in the stream.

## Alternatives considered

Loading all frames simplifies repeated queries. Always creating an index adds startup cost and writes sensitive metadata even for small tasks. Choose a plan per authorized workload and test the results against direct analysis.

## Decision

| ID | Accepted direction | Beads |
|---|---|---|
| Q8 | Expose one Rust investigation API for queries, comparisons, audit and evidence across CLI, MCP and viewer. | `fireshark-zwi.1`, `fireshark-e6e.3`, `fireshark-c72.3`, `fireshark-cbw.1`, `fireshark-cbw.3`, `fireshark-cbw.4` |
| Q9 | Choose streaming, retained or indexed analysis within the budget. Require approval for temporary spill and opt-in for persistence. | `fireshark-s8o.3`, `fireshark-8v3.3` |
| Q10 | Adopt the memory, query, cancellation and idle targets with separate hardware qualification. | `fireshark-d7l.1`, `fireshark-e6e.3`, `fireshark-cbw.2`, `fireshark-s8o.3` |
| Q11 | Bind original frame coordinates to source identity and preserve state-dependent facts for equivalent later detail. | `fireshark-zwi.1`, `fireshark-zwi.4`, `fireshark-cbw.1`, `fireshark-s8o.1`, `fireshark-s8o.2` |
| Q12 | Start with internal modules. Extract storage, evidence, analysis and orchestration only when their boundaries are proven. | `fireshark-cbw.1`, `fireshark-cbw.3`, `fireshark-cbw.4` |
| Q13 | Use bounded workers. Protect acquisition capacity, interactive detail and ordinary queries ahead of background jobs. Preserve per-connection order. | `fireshark-cbw.2`, `fireshark-s8o.3` |
| Q14 | Treat derived indexes as replaceable generations. Verify sources, rebuild only when allowed and keep notes independently. | `fireshark-s8o.1`, `fireshark-s8o.2`, `fireshark-s8o.3` |
| Q15 | Retain an isolated Swift helper with a versioned local protocol. Keep external MCP access independent. | `fireshark-e6e.4` |
| Q16 | Migrate in small releases with paired results, a rollback path and existing implementations as references. | `fireshark-cbw.1`, `fireshark-cbw.3`, `fireshark-e6e.4`, `fireshark-cbw.4` |

## Consequences and review

Storage decisions become more complex and preserving derived context costs space. Revisit when the [performance budget](../performance.md) is missed, a source cannot be replayed or profiling identifies a simpler boundary. See [target architecture](../engine.md).
