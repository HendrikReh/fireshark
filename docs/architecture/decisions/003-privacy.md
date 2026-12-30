# ADR 003 — Operator control and information disclosure

Accepted 30 December 2026 · [Decision index](README.md)

## Context

An operation that returns no raw packet bytes can still reveal process paths, DNS activity, destinations or filters. Granting access to a recording changes what a client can learn.

## Alternatives considered

A single read permission is convenient for local scripts but cannot distinguish aggregate analysis from content disclosure. Prefer explicit grants and predictable profiles. Preconfigured grants support unattended workflows.

## Decision

| ID | Accepted direction | Beads |
|---|---|---|
| Q17 | Start MCP with discovery only. Require scoped grants for offline inputs and history. | `fireshark-8v3.1` |
| Q18 | Authorize reads, recording, preservation, export and deletion independently. Check operation and disclosure separately. | `fireshark-8v3.1`, `fireshark-8v3.2`, `fireshark-8v3.4` |
| Q19 | Offer aggregate, pseudonymous, metadata, forensic and full visibility profiles with investigation-scoped aliases. | `fireshark-8v3.2` |
| Q20 | Treat all capture text as observations. Bound and escape output, cite sources and keep authority independent of content. | `fireshark-8v3.2` |
| Q21 | Protect persistent history, indexes, caches and notes with established key management, recovery, rotation and deletion. | `fireshark-8v3.3` |
| Q22 | Default recording and durable history to off. Require time and size limits and explicit pin choices. | `fireshark-8v3.3`, `fireshark-8v3.4` |
| Q23 | Keep acquisition in a minimal separately approved helper and decoding in an ordinary process. | `fireshark-8v3.4` |
| Q24 | Control external analyzers through explicit executable, input, resource, timeout and cancellation policies. | `fireshark-8v3.5` |
| Q25 | Record sensitive decisions locally with minimal metadata, independent retention and no sensitive query values. | `fireshark-8v3.5` |
| Q26 | Distinguish observed, verified and signed evidence. A valid signature and successful replay answer separate questions. | `fireshark-e6e.5` |
| Q27 | Operate offline by default. Any future online facility requires an independent choice and transfer disclosure. | `fireshark-8v3.1`, `fireshark-8v3.2`, `fireshark-8v3.5` |

## Consequences and review

Existing MCP configurations will need a migration guide. Storage protection requires recovery and performance tests. Revisit when adding new data classes, transports, persistence or a helper with additional privileges. The [policy](../privacy.md) defines the acceptance examples.
