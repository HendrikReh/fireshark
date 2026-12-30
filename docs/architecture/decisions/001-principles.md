# ADR 001 — Evidence and product boundaries

Accepted 30 December 2026 · [Decision index](README.md)

## Context

The same network observation can appear in the terminal, the viewer and an assistant's answer. Independent definitions let one view call a missing measurement zero. The [review](../review.md) documents a reproduced example.

## Alternatives considered

Independent analytical implementations would allow each interface to optimize locally but require three sets of evidence semantics. A single mandatory full-file representation would increase memory use. Share decisions and allow several execution plans.

## Decision

| ID | Accepted direction | Beads |
|---|---|---|
| Q1 | Make reproducible evidence the product priority. Qualify or withhold a claim when its source cannot be established. | `fireshark-zwi.1`, `fireshark-zwi.2`, `fireshark-zwi.4`, `fireshark-cbw.1`, `fireshark-s8o.2` |
| Q2 | Bound memory across large offline workflows, including retained connection state. | `fireshark-d7l.1`, `fireshark-s8o.3` |
| Q3 | Treat an MCP client as a separate permission boundary even for a local session. | `fireshark-8v3.1` |
| Q4 | Keep analysis in Rust and presentation, transport and interaction in the interfaces. | `fireshark-cbw.1`, `fireshark-cbw.3`, `fireshark-e6e.4`, `fireshark-cbw.4` |
| Q5 | Extend native protocol support with typed, compile-time definitions and shared field metadata. | `fireshark-ca7.1`, `fireshark-ca7.3` |
| Q6 | Permit explicit, versioned contract changes to correct misleading answers. Supply a migration path. | `fireshark-zwi.3`, `fireshark-e6e.1`, `fireshark-e6e.5` |
| Q7 | Require documentation, Rust and Swift checks, parity and applicable performance evidence before release. | `fireshark-p5b.1`, `fireshark-p5b.2`, `fireshark-ac5.1`, `fireshark-ac5.2`, `fireshark-0nd.4` |

## Consequences and review

The initial cost is a versioned contract and parity tests. Revisit the boundary if an interface needs a new class of evidence or a measured workload cannot be served by the shared contract.
