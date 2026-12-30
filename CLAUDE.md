# CLAUDE.md

## Project Overview

Fireshark is a library-first Rust packet analyzer. This checkout has 16 public CLI commands and 37 MCP tools. Verify those inventories with `fireshark --help` (exclude generated help and hidden helpers) and MCP `tools/list`. See the [capability tables](docs/references/feature-parity.md#command-reference) and [unreleased changes](CHANGELOG.md#unreleased) for differences from v1.0.3.

## Workspace Layout

| Crate | Purpose |
|---|---|
| `fireshark-core` | Domain types (`Layer`, `Packet`, `Frame`, `Pipeline`, `StreamTracker`, `TrackingPipeline`), summaries, decode issues |
| `fireshark-dissectors` | Protocol decoders: Ethernet, 802.11 (Radiotap or bare), PPP framing, Linux cooked (SLL, SLL2), ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS, TLS ClientHello, TLS ServerHello, HTTP, QUIC (long headers and the ClientHello in the first packets) |
| `fireshark-filter` | Display filter language: lexer, parser, evaluator (including `tcp.stream`/`udp.stream`, `contains`/`matches` string operators, `in {…}` sets, `&` bit masks, `frame[offset:length]` byte slices, `dns.qname`/`tls.sni` string-typed fields). Depends on `regex` crate |
| `fireshark-file` | pcap and pcapng file ingestion |
| `fireshark-cli` | `fireshark` commands and the hidden `browse` interface used by the Mac app. Check each command’s `--help` for flags and JSON support. |
| `fireshark-backend` | Backend abstraction: native pipeline and tshark subprocess adapters |
| `fireshark-tshark` | tshark subprocess discovery, execution, and output normalization |
| `fireshark-mcp` | MCP over stdio with native capture sessions, offline queries and operator-authorized monitoring |
| `fireshark-monitor` | Recording, replay, flow history and encrypted packet storage |
| `fireshark-collector` | Separate macOS capture helper |

- `fixtures/bytes/` — handcrafted binary blobs used in unit tests
- `fixtures/smoke/` — small pcap files for integration/CLI tests
- [Developer guide](docs/development/contributing.md#6-how-to-add-a-new-filter-field) — declare fields such as `dns.answer` in `crates/fireshark-filter/src/catalog.rs`, resolve them in `fields.rs`, then test evaluation and historical replay

## Build & Verify

Use Rust 1.89+ with rustfmt and Clippy, a C compiler for bundled SQLite, and `just`. See the [verification commands](docs/development/ci.md#verification-commands) for separate packaging, Swift and required TShark checks.

```bash
just check       # fmt-check + clippy + test (Rust workspace)
just test        # cargo test --workspace
just clippy      # cargo clippy --workspace --all-targets -- -D warnings
just fmt         # cargo fmt --all
just fmt-check   # cargo fmt --all -- --check
```

Always run `just check` before considering work complete.

## Code Conventions

- **Rust edition 2024**
- Clippy runs with `-D warnings` — all warnings are errors
- Errors use `thiserror` derive macros (`DecodeError` in dissectors, `CaptureError` in file)
- No `unwrap()` or `expect()` on data derived from untrusted packet input
- Dissector parse functions return typed results. For example, DNS returns a layer with recoverable issues and network dissectors return `NetworkPayload`.
- Each dissector module defines protocol constants (`ETHER_TYPE`, `IP_PROTOCOL`) at the top
- Layer types are plain structs with public fields, defined in `fireshark-core::layer`
- The `Layer` enum in core wraps each protocol's typed layer struct
- The decode pipeline is generic over frame source and decoder function
- `TrackingPipeline` wraps `Pipeline` to assign stream IDs via `StreamTracker` during iteration
- `StreamTracker` maps canonical 5-tuples (`StreamKey`) to monotonic stream IDs with per-stream metadata
- Application-layer protocols (e.g., DNS) are dispatched by port number after transport-layer decoding (DNS on UDP 53 and single, complete length-prefixed messages on TCP 53)
- TLS uses heuristic dispatch on any TCP port by inspecting the record header bytes (`0x16 0x03`), not port-based dispatch
- `CaptureDecoder` keeps state between frames to join a TLS hello split across TCP segments. Use one per capture. `decode_frame` decodes a frame on its own
- `CaptureDecoder` also decrypts the first packets of QUIC clients, whose keys are public, and joins the TLS hello in them. The packet then has a QUIC and a TLS layer
- HTTP uses ASCII signature heuristic dispatch on TCP payloads (GET, POST, HTTP/) to extract method, URI, host, status_code, content_type from the first packet without reassembly

## Dissector Pattern

Each protocol dissector in `fireshark-dissectors/src/` follows this structure:

1. Module-level constants (`ETHER_TYPE`, `IP_PROTOCOL`, `MIN_HEADER_LEN`)
2. A `parse(bytes: &[u8], ...)` function that validates and decodes
3. Explicit bounds checks before every slice access
4. Returns `DecodeError::Truncated` for short buffers, `DecodeError::Malformed` for invalid fields. Checksum failures produce `DecodeIssueKind::ChecksumMismatch` (zero and offloaded checksums, fragments and packets cut by the recording are skipped)
5. `link.rs` selects the link-layer dissector by the declared capture link type, never by inspecting bytes. Network-layer dissectors (IPv4, IPv6) return `NetworkPayload` with payload slice and offset
6. Link/transport-layer dissectors return `Layer` directly
7. Application-layer dissectors use port-based (DNS on UDP 53 and bounded DNS on TCP 53) or heuristic dispatch (TLS on any TCP port via record header inspection, HTTP on any TCP port via ASCII signature heuristic)

## Testing

- Dissector tests use `include_bytes!` with fixtures from `fixtures/bytes/`
- File reader tests use pcap/pcapng files from `fixtures/smoke/`
- CLI tests use `assert_cmd` and `predicates`
- Tests assert on layer presence, field values, and error cases (truncation, malformation)
- Add fixture files for new protocols rather than constructing bytes inline

## Issue Tracking

Uses **bd** (beads) — see AGENTS.md for full workflow. Do not use markdown TODOs.

## Design Rules

- File parsing stays separate from protocol dissection
- Decoding favors explicit, typed layers over ad hoc byte inspection
- APIs support streaming/iteration, not full-file loading
- Features are added in vertical slices, not speculative frameworks
- MCP types stay in `fireshark-mcp` — no protocol leakage into core crates
- Public features must be accessible both via MCP (for LLM-driven workflows) and via CLI (for direct human use)

## Native/tshark Ownership Model

Native dissectors own the packet facts fireshark reasons over. tshark owns breadth, reassembly, and deep long-tail protocol coverage.

**Keep native** — the control plane:
- Ethernet, 802.11 MAC header, ARP, IPv4 base header, IPv6 base header, TCP base header, UDP, ICMP common fields (errors with the addresses and ports they quote, neighbor and router discovery)
- Checksum validation (IPv4, TCP, UDP, ICMP, ICMPv6)
- Layer byte spans for hex dump coloring
- Typed fields that drive display filters (`tcp.flags.syn`, `dns.qname`, `tls.sni`)
- Stream identity (`StreamKey` from IP+port, `StreamTracker` metadata)
- Audit heuristic inputs (flag accumulation, endpoint counting, DNS query analysis)
- DNS query name + contents of common answer records: A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT (audit engine depends on `query_name`)
- TLS ClientHello/ServerHello metadata (SNI, ALPN, cipher suites, versions), also the ClientHello in QUIC v1 and v2

**Delegate to tshark** — the data plane:
- TCP reassembly and stream payload extraction (`follow --payload`)
- HTTP request/response parsing (`follow --http`)
- TLS certificate extraction (`get_certificates`)
- IP fragment reassembly and analysis beyond supported IPv6 extension headers
- TCP options parsing (MSS, window scale, SACK, timestamps)
- DNS rich record decoding (other record types, authority/additional sections, EDNS, DNSSEC)
- TLS beyond handshake metadata (certificates, session tickets, encrypted extensions)
- QUIC beyond long headers and the ClientHello
- 802.11 decryption, fragment reassembly, management frame contents, Radiotap radio metadata
- Broad protocol identification (3,000+ protocols)

**Backend selection.** The CLI accepts `--backend tshark` for unfiltered `summary`, `stats` and `diff`. Both `follow --payload` and `follow --http` imply TShark and accept explicit `--backend tshark`. `certificates` also invokes TShark. MCP `open_capture` accepts only `native`. The payload and certificate tools invoke TShark on demand. See [backend selection](docs/development/contributing.md#the-backendcapture-abstraction).

<!-- BEGIN BEADS INTEGRATION v:1 profile:minimal hash:cdcea925 -->
## Beads Issue Tracker

This project uses **bd (beads)** for issue tracking. Run `bd prime` to see full workflow context and commands.

### Quick Reference

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --claim  # Claim work
bd close <id>         # Complete work
```

### Rules

- Use `bd` for ALL task tracking — do NOT use TodoWrite, TaskCreate, or markdown TODO lists
- Run `bd prime` for detailed command reference and session close protocol
- Use `bd remember` for durable project facts — not per-tool memory files, which fragment across accounts; keep per-operator preferences in your harness's own memory

**Architecture in one line:** issues live in a local Dolt DB; sync uses `refs/dolt/data` on your git remote; `.beads/issues.jsonl` is a passive export. See https://github.com/gastownhall/beads/blob/main/docs/core-concepts/sync-concepts.md for details and anti-patterns.

## Agent Context Profiles

The managed Beads block is task-tracking guidance, not permission to override repository, user, or orchestrator instructions.

- **Conservative (default)**: Use `bd` for task tracking. Do not run git commits, git pushes, or Dolt remote sync unless explicitly asked. At handoff, report changed files, validation, and suggested next commands.
- **Minimal**: Keep tool instruction files as pointers to `bd prime`; use the same conservative git policy unless active instructions say otherwise.
- **Team-maintainer**: Only when the repository explicitly opts in, agents may close beads, run quality gates, commit, and push as part of session close. A current "do not commit" or "do not push" instruction still wins.

## Session Completion

This protocol applies when ending a Beads implementation workflow. It is subordinate to explicit user, repository, and orchestrator instructions.

1. **File issues for remaining work** - Create beads for anything that needs follow-up
2. **Run quality gates** (if code changed) - Tests, linters, builds
3. **Update issue status** - Close finished work, update in-progress items
4. **Handle git/sync by active profile**:
   ```bash
   # Conservative/minimal/default: report status and proposed commands; wait for approval.
   git status

   # Team-maintainer opt-in only, unless current instructions forbid it:
   git pull --rebase
   git push
   git status
   ```
5. **Hand off** - Summarize changes, validation, issue status, and any blocked sync/commit/push step

**Critical rules:**
- Explicit user or orchestrator instructions override this Beads block.
- Do not commit or push without clear authority from the active profile or the current user request.
- If a required sync or push is blocked, stop and report the exact command and error.
<!-- END BEADS INTEGRATION -->
