# Native protocol contribution template

Copy the table below into the change description. Fill in each row with
evidence for the proposed protocol. State what is unmeasured and why. Use the
[contributor walkthrough](contributing.md#4-how-to-add-a-new-protocol-dissector)
for the files and commands involved. This template also applies to a new
transport for an existing protocol.

| Decision or evidence | What to provide |
|---|---|
| Investigation | A packet question that native decoding can answer, a fixture that demonstrates it and the unsupported cases. |
| Parent and precedence | Parent layer, transport, ports in each direction, signature, earlier and later candidates, and the expected winner when signatures overlap. |
| Byte limits | Bytes needed to claim a message, parser minimum, declared lengths and the enclosing payload bound. State which offset a truncated header reports. |
| State | Packet-only or capture-aware. For retained state, give the key, direction, byte and entry limits, expiry and reset policy. Show behavior on loss, reordering and an isolated detail request. |
| Typed output | Core layer, frame-relative spans, recoverable issues, summary label, and the conditions for emitting a partial layer or no layer. |
| Fields and privacy | Stable IDs, type, applicability, multiplicity, operators, privacy class, disclosure limits and historical meaning. Include generated filter reference rows. |
| Fixtures | Provenance, positive and negative captures, collision, one byte below the minimum, malformed input, truncation and padding. Use synthetic data for sensitive content. |
| Consumers | Expected and observed results for CLI summary and detail, MCP packet data and the viewer. Include offsets, frame numbers, omissions and failure messages. |
| Compatibility | Reproduce an earlier case, test any new format or decoder boundary and describe rollback. For stateful protocols compare sequential decode, direct detail and indexed replay. |
| Robustness | Fuzz entry point and seed, resource limits, adversarial lengths and results. Compare stable facts against TShark and explain differences. |
| Cost | Baseline revision, build, machine, corpus, paired sample count, throughput, allocations and variation. Describe any tradeoff and its measured benefit. |
| Documentation | User example, limits, reference and parity updates, relevant release note and test commands with results. |

## Register a detector

The [application dispatcher](../../crates/fireshark-dissectors/src/application.rs)
selects at most one parser per nonempty, transport-bounded payload. The order
in each compile-time list determines precedence. Once a detector claims the
bytes, a parser error belongs to that protocol. Never reinterpret its bytes
as a lower-priority protocol to hide the error.

| Parent | Order | Detector | Bytes to claim | State after packet decode |
|---|---:|---|---:|---|
| UDP | 1 | DNS on either port 53 | 1 | None |
| UDP | 2 | QUIC long header with a recognized version, except during pre-QUIC replay | 5 | The current capture decoder can join a client hello |
| TCP | 1 | TLS handshake record with a client or server hello | 9 | The capture decoder can join a split hello |
| TCP | 2 | HTTP method followed by a space, or an HTTP response prefix | 4 for the shortest method, 5 for `HTTP/` | None |
| TCP | 3 | [DNS over TCP](../guides/dns-tcp.md) on either port 53, one exact length-prefixed message | 14 to check the prefix and header, plus the complete body | None |

1. Add a typed parser variant and rule. Use `PacketOnly` for a single
   payload. Use `WithCapture` when later frames can add facts. Register it
   in the correct parent list at the intended precedence.
2. Implement `Rule::minimum` and `Rule::accepts` with bounded checks and
   no allocation. A detector can need fewer bytes than the parser. For
   example, one byte on UDP port 53 claims DNS, while a DNS header requires
   twelve. A short header produces a truncation issue even when those bytes
   resemble a QUIC header.
3. Add the parser arm to `Payload::decode`. Return the typed layer and its span and pass
   through any recoverable issues. The caller adds the span or records the
   error. Keep cross-packet observation in
   [CaptureDecoder](../../crates/fireshark-dissectors/src/link.rs) so a
   continuation can be recognized without a new signature.
4. Run the boundary tests and [paired decoder measurement](../benchmarks/dispatch.md).
   Include the original capture and case replay results in the review.

```sh
cargo test --locked -p fireshark-dissectors
cargo test --locked -p fireshark-cli --test case_command
just check
just docs-check
```

See the [required TShark comparisons](ci.md#required-tshark-comparisons),
[Swift checks](ci.md#swift-checks) and [fuzz targets](testing.md#fuzz-testing).
