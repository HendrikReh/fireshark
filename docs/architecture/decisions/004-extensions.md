# ADR 004 — Typed fields, predicates and analysis rules

Accepted 30 December 2026 · [Decision index](README.md)

## Context

A field currently crosses registration, evaluation, presentation and case verification. For TCP the urgent pointer can be present in recorded bits when the URG flag is clear.

## Alternatives considered

A second external schema could drift from Rust. Runtime plugins would add a new execution boundary. Prefer declarations near typed implementations, generated references and a bounded rule interpreter.

## Decision

| ID | Accepted direction | Beads |
|---|---|---|
| Q28 | Maintain one machine-readable typed Rust catalog for public fields, including validity, sensitivity and availability. | `fireshark-ca7.1`, `fireshark-ca7.2` |
| Q29 | Resolve field IDs and validate operators and constants before scanning. Report precise source locations. | `fireshark-c72.1`, `fireshark-c72.3` |
| Q30 | Distinguish raw bits from interpreted values and preserve previous filter meaning on replay. | `fireshark-ca7.1`, `fireshark-c72.1` |
| Q31 | Use familiar Wireshark-style syntax with explicit Fireshark semantics. Prioritize missing, repeated and typed values. | `fireshark-c72.1`, `fireshark-c72.3`, `fireshark-c72.2` |
| Q32 | Register dissectors in a deterministic compile-time order and preserve measured fast paths. | `fireshark-ca7.3` |
| Q33 | Prioritize native facts useful for investigation and leave deep reassembly and long-tail decoding to authorized adapters. | `fireshark-ca7.4` |
| Q34 | Require fixtures, errors, presentation, privacy, parity, robustness, performance, documentation and replay checks for each new protocol. | `fireshark-p5b.3`, `fireshark-ca7.3`, `fireshark-ca7.4` |
| Q35 | Version built-in rules and describe evidence, applicable scope, severity, confidence, limitations and thresholds. | `fireshark-f0h.1`, `fireshark-f0h.3` |
| Q36 | Allow bounded, declarative local rules over approved fields. Save the exact definitions for replay. | `fireshark-f0h.2` |
| Q37 | Defer arbitrary executable plugins. Support typed native contributions, declarative rules and controlled external adapters. | `fireshark-ca7.4`, `fireshark-f0h.2` |
| Q38 | Version case format, decoder, fields, filter semantics, rules, index and API independently. | `fireshark-e6e.1`, `fireshark-ca7.1`, `fireshark-c72.1`, `fireshark-s8o.1`, `fireshark-f0h.1`, `fireshark-e6e.5` |
| Q39 | Expose protocols, fields, rules, validation and capabilities through CLI and MCP discovery and viewer assistance. | `fireshark-ca7.2`, `fireshark-c72.2`, `fireshark-f0h.3` |

## Consequences and review

Catalog versions and historical fixtures must travel together. Reassess executable extensions only after demonstrating unmet demand. Benchmark dispatch changes before expanding them. See [extension points](../engine.md#fields-and-extension-points).
