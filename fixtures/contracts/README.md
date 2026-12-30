# Interface examples

These are outputs from two locked builds on the same synthetic captures.
[Reader compatibility](../../docs/references/compatibility.md) explains
which differences are intentional and how to verify them.

| Producer | Git commit | Build |
|---|---|---|
| [v1.0.3](v1.0.3/) | `d1d70e0b11df750e6fee2c2072fa4307257bc7f7` | Released tag |
| [Current](current/) | `ae287c23033be6392785e8357dae78c18d2d87ae` | Checkout before the contract tests |

Build each revision with `cargo build --locked -p fireshark-cli -p fireshark-mcp`
in a separate directory. Run the resulting binaries from the current workspace.
Use the [split TCP](../smoke/split-tls.pcapng) and [QUIC](../smoke/quic.pcapng)
inputs from this checkout for both binaries. The QUIC fixture was added after
the release. See [capture provenance](../smoke/PROVENANCE.md).

## Guide bookmarks

The [guide inventory](guide-links.txt) records every heading in the six
stakeholder guides and the documentation index at `343f24a`, before
migration. Paths follow the repository root in GitHub's `blob/master/`
URLs. Keep these bookmarks intact, including numbered duplicate headings.
The [documentation tests](../../scripts/test_check_docs.py) check their
fragments offline, even in a shallow checkout.

## CLI

```sh
fireshark summary fixtures/smoke/split-tls.pcapng --json -f tls.sni
fireshark detail fixtures/smoke/quic.pcapng 12 --json
fireshark case verify fixtures/smoke/quic.pcapng fixtures/smoke/quic-v1.0.3.json
```

The [summary](v1.0.3/summary.jsonl) is unchanged JSON Lines. Compare the
[released detail](v1.0.3/detail.json) and [current detail](current/detail.json)
as JSON objects, ignoring indentation and object key order. The frame bytes
in these examples are synthetic.

The existing [v1.0.3 case](../smoke/quic-v1.0.3.json) was reproduced byte
for byte with `case export` and `--filter tls`. Both versions export schema 2.
The [case test](../../crates/fireshark-cli/tests/case_command.rs) checks
the transition from `native-audit-3` to `native-audit-4`. The unversioned
[native](../smoke/mixed-streams-stats-native-v1.0.3.json) and
[TShark](../smoke/mixed-streams-stats-tshark-v1.0.3.json) stats examples
are shared with the [stats schema tests](../../crates/fireshark-cli/tests/stats_command.rs).

## Typed filter replay

The [field version 1 case](filter-untyped-v1.json) was exported by
`7c94beb2b8fd45fbeb11d49b3c212d7750ed70c7` against [minimal.pcap](../smoke/minimal.pcap).
Its query combines a raw TCP pointer with a quoted port and an address mask.
The earlier reader treated the latter two comparisons as false. Negating
their disjunction selected frame 1. The [case replay test](../../crates/fireshark-cli/tests/typed_filters.rs)
checks the same result and verifies that a new export rejects the query.

## Detached case attestation

The [version 1 attestation](case-attestation-v1.json) covers the unchanged
[released QUIC case](../smoke/quic-v1.0.3.json). It was made with a disposable
OpenSSL Ed25519 key. OpenSSL also verified the signature independently.
Only public material is retained. The [CLI tests](../../crates/fireshark-cli/tests/case_attestation.rs)
and [MCP tests](../../crates/fireshark-mcp/tests/stdio_smoke.rs) compare
the [expected report](case-report-v1.json) using a fixed test public key.
Keep these examples intact when the contract evolves.

## MCP over stdio

The [handshakes](v1.0.3/handshakes.json) map protocol dates to JSON-RPC
`result` objects. For each of 2025-03-26 and 2025-11-25, start a fresh
`fireshark-mcp` process and send `initialize` with that protocol date, empty
client capabilities and client name `fireshark-contract`, version `1`. Send
`notifications/initialized`, then `tools/list`. For 2026-07-28 use
`server/discover` with the protocol date and empty client capabilities in
request metadata. The [stdio test](../../crates/fireshark-mcp/tests/stdio_smoke.rs)
uses the SDK to negotiate all three.

For each capture, call `open_capture` with its absolute path. Pass the
returned session ID to the following tools. Only `result.structuredContent`
is saved, with indentation added. The two legacy handshakes produced the
same packet results.

| Tool | Capture | v1.0.3 | Current |
|---|---|---|---|
| `summarize_capture` | Split TCP | [Summary](v1.0.3/summary-mcp.json) | Unchanged |
| `get_packet`, index 2 | Split TCP | [Frame 3](v1.0.3/packet-tcp.json) | [Frame 3 with ECH flag](current/packet-tcp.json) |
| `get_packet`, index 11 | QUIC | [Frame 12](v1.0.3/packet-quic.json) | [Frame 12 with a TLS layer](current/packet-quic.json) |

Keep released examples immutable. Review new results against the originals
before adding a current example. Do not copy personal captures, absolute
paths, session IDs or live service responses into these fixtures.
