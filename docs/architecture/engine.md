# Target investigation architecture

**Accepted design.** [Current behavior](review.md) includes several independent analysis paths. This document defines where new behavior belongs and how to converge without a wholesale rewrite.

## A query from selection to evidence

```mermaid
flowchart TD
    CLI[CLI] --> Engine
    Viewer[SwiftUI] --> Helper[Versioned Rust helper]
    Helper --> Engine
    MCP[MCP server] --> Engine[Investigation API and authorization]
    Engine --> Analysis[Typed queries, rules and evidence]
    Analysis --> Plan{Execution plan}
    Plan --> Scan[Sequential scan]
    Plan --> Memory[Retained snapshot]
    Plan --> Index[SQLite generation]
    Scan --> Decode[Stateful capture pipeline]
    Memory --> Decode
    Index --> Decode
    Decode --> Sources[Selected files or authorized recordings]
    Analysis --> Adapter[Approved TShark operations]
```

Arrows show which component calls or depends on another. An index can answer a query from its stored facts. A request for additional packet detail may need the source again. All responses return through the engine's disclosure policy.

1. The CLI or viewer supplies a user selection. MCP resolves an operator grant. The Rust session binds the permitted source set, identity, visibility, resource budget and lifetime.
2. The engine validates the requested operation and every field used for filtering, grouping and sorting. It compiles the expression against a versioned catalog and selects streaming, memory or an authorized SQLite index.
3. Read capture records in file order. A stateful decoder and stream tracker create typed facts, physical frame references, coverage and bounded context. A collector only supplies records. TShark handles explicitly permitted work such as reassembly.
4. Analysis applies the same rule semantics on each execution path. Paging follows filtering. A cursor binds the query, source generation, effective permissions and stable ordering, including a tie breaker for equal timestamps.
5. The result reports the scope, original frame references, uncertainty, gaps, any truncation and the continuation cursor. Apply the disclosure policy before serialization. UI labels can change without altering identifiers.

For example, after a failed decode the first displayed packet may be physical frame 2 and decoded index 0. Its identity uses the source digest and original frame number. Preserve segment, section, interface, offset, timing precision and captured and wire lengths. The decoded index is an optional compatibility coordinate. A provisional observation carries an import identity until the final digest is available. It cannot be exported as verified evidence.

## Responsibilities

| Boundary | Ownership and allowed dependencies |
|---|---|
| CLI, MCP, SwiftUI | Parse requests, display results and obtain user choices. SwiftUI uses an isolated, versioned Rust helper with capability negotiation, restart and cancellation. MCP transport types stay in the adapter. |
| Engine | Session lifecycle, policy, task scheduling and application queries. Start inside `fireshark-backend`. |
| Analysis and evidence | Rules, summaries, history and comparisons consume typed facts. Evidence owns references, coverage, case versions, replay and optional attestations. |
| Storage | Streaming readers, retained facts, SQLite indexes, paging and generation management. Storage selects a plan without redefining rule semantics. |
| Core, file, dissectors, filter | Stable domain types, file formats, protocol parsing and typed predicates respectively. Keep presentation labels separate from field identity. |
| Monitor, collector, TShark | Bound recording independently. Only the collector opens live interfaces. Optional external tools receive authorized inputs through a controlled adapter. |

Candidate extractions are `fireshark-storage`, `fireshark-evidence`, `fireshark-analysis` and `fireshark-engine`. Establish module boundaries and measure the benefits first. Keep lower layers independent of applications and avoid dependency cycles.

## Execution contracts

| Plan | Appropriate use | Limits and recovery |
|---|---|---|
| Sequential | One-pass summaries and exports | Distinct streams and aggregations also consume memory. Bound state or request approved spill. Report partial coverage explicitly. |
| Retained | Small, repeatedly queried snapshots | Reserve bytes for concurrent opens, decoded facts, caches and results. Release session locks before decoding, running audits or waiting on external tools. |
| Indexed | Large captures and repeated searches | Publish a complete generation atomically. Use a conservative index selection and apply residual predicates with the same evaluator. Read original bytes only under current authorization. |

Keep a verified source snapshot or verify the source used for extraction. If it changed, stop that operation and explain how to reopen it. Store state-dependent derived observations or equivalent replay context for split TLS and QUIC. A fixed lookback alone cannot guarantee equivalence. If a necessary observation cannot be reconstructed, mark it unavailable.

Associate indexes with source digests, schema and applicable decoder, field, filter and rule versions. Record which facts each generation can answer. Screen changed files cheaply during browsing and perform full verification for evidence handoff. Rebuild only with authorization. Leave the last complete generation intact on failure. Keep analyst notes and saved queries separately keyed by investigation, source and finding.

Use asynchronous coordination with bounded workers for blocking I/O and CPU work. Protect recording capacity, then prioritize packet inspection, ordinary queries and background work. Preserve per-connection ordering. Cancel cooperatively at bounded intervals, invalidate outstanding cursors on revocation and drain resources before reporting completion. See [performance contracts](performance.md).

## Fields and extension points

A typed declaration supplies stable ID, canonical name, protocol, data type, multiplicity, presence, validity, sensitivity, operators, introduction version, index coverage, label and help. Resolve once when compiling. Maintain separate raw and interpreted access when validity matters. For example, the proposed `tcp.urgent_pointer.raw` exposes recorded bits while `tcp.urgent_pointer` requires URG in the new semantics. Old filters retain their meaning. Reject an incompatible literal with its source location and expected type. A permission denial must not look like an empty match.

Define field absence, bare boolean checks, repeated values and negation with executable examples. Preserve the existing port-pair convention where equality matches either endpoint and inequality requires neither to match. For new repeated fields, publish how empty sets and missing values behave before exposing them. Prioritize diagnostics, IPv6 prefixes, repeated DNS answers, app identity and QUIC fields before time, stream and parameterized filters.

Register native dissectors at compile time with parent, transport, ports, signature, minimum input, precedence and state needs. Preserve fast paths. Favor correctness first, then DHCP, mDNS, IPv6 and ICMPv6 details, DNS over TCP and TCP connection diagnostics. Evaluate observable HTTP/2, SSH, SMB and NTP facts against an investigation need. Leave general reassembly and long-tail coverage to the optional adapter.

Rules declare ID, version, required facts, thresholds, profile, severity, confidence, minimum proof, evidence selection, limitations and supported execution paths. A local declarative rule may combine allowed predicates, bounded groups and evidence limits. Record its content and parameters for replay. No arbitrary executable plugins. Expose field, protocol, rule and capability discovery to CLI, MCP and viewer help.

## Migration and rollback

Freeze released examples first. Pilot summary and detail through the new boundary. Compare old and new results on the same fixtures, then move one consumer at a time. Make changed data semantics explicit in the API version. If parity, resource use or authorization regresses, restore the previous compatible adapter with the same permission checks. Preserve the old index generation and case files. Remove old paths only after [release acceptance](engineering.md) and documented benefit.
