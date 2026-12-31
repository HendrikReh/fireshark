# Fireshark Architecture

## Table of Contents

- [1. System Overview](#1-system-overview)
- [2. Architecture Diagram](#2-architecture-diagram)
- [3. Data Flow](#3-data-flow)
- [4. Crate Boundaries](#4-crate-boundaries)
- [5. Key Design Decisions](#5-key-design-decisions)
- [6. Extension Points](#6-extension-points)
- [7. Cross-Cutting Concerns](#7-cross-cutting-concerns)
- [8. Constraints and Limitations](#8-constraints-and-limitations)
- [9. Phase Roadmap](#9-phase-roadmap)

## 1. System Overview

Fireshark is a Wireshark-inspired packet analyzer written in Rust. It is **library-first**: the CLI and MCP server are thin consumers of a shared library stack. There is no monolithic binary; all parsing, dissection, filtering, and analysis logic lives in reusable library crates.

The CLI and MCP share offline analysis and an optional recording worker. Only the macOS collector opens a live interface. The [checkout inventory](../references/feature-parity.md#command-reference) includes the [unreleased changes](../../CHANGELOG.md#unreleased).

## 2. Architecture Diagram

### Crate Dependency Graph

```text
SwiftUI viewer ── CLI subprocess
                    │
CLI and MCP ────────┼── monitor ─── macOS collector subprocess
                    │       │
                    └── backend
                           ├── file, dissectors, filter ── core
                           └── tshark ── TShark subprocess
```

This diagram shows the main call paths. The [workspace table](../../crates/README.md#dependency-layers) lists all direct workspace dependencies.

### Selected dependencies

See [runtime dependencies](../development/ci.md#runtime-dependencies) and `cargo tree --locked --workspace --depth 1 -e normal`. Core uses Serde and thiserror. The backend and monitor share bundled SQLite. The Rust collector builds a C adapter on macOS and links libpcap.

## 3. Data Flow

### CLI Path

```
capture.pcap
    |
    v
CaptureReader::open()          [fireshark-file]
    |  yields Iterator<Item = Result<Frame, CaptureError>>
    v
TrackingPipeline::new(reader, CaptureDecoder::default())   [native summary]
    |  yields Iterator<Item = Result<DecodedFrame, PipelineError>>
    v
+-- summary command --------------------------------------------------------+
|   DecodedFrame.summary() -> PacketSummary                                 |
|   Optional: compile_known(filter_str), matches(&filter, &decoded)          |
|   Print color-coded one-line-per-packet table                             |
+-- detail command ---------------------------------------------------------+
|   DecodedFrame.packet().layers() -> layer tree rendering                  |
|   DecodedFrame.packet().spans() + frame.data() -> color-coded hex dump    |
+---------------------------------------------------------------------------+
```

### MCP Path

```
MCP client (LLM)
    |  stdio JSON-RPC
    v
FiresharkMcpServer              [fireshark-mcp/src/server.rs]
    |  routes to ToolService
    v
ToolService                     [fireshark-mcp/src/tools.rs]
    |  acquires Mutex<SessionManager>
    v
SessionManager                  [fireshark-mcp/src/session.rs]
    |  manages CaptureSession lifecycle (open, touch, expire, close)
    v
AnalyzedCapture::open_with_limit()  [fireshark-backend/src/analysis.rs]
    |  CaptureReader -> CaptureDecoder + StreamTracker -> Vec<DecodedFrame>
    |  pre-computes protocol_counts, endpoint_counts
    v
query module / AuditEngine      [fireshark-mcp/src/query.rs, fireshark-backend/src/audit.rs]
    |  packet listing, search, protocol summary, security findings
    v
model module                    [fireshark-mcp/src/model.rs]
    |  serializable view types (serde) for MCP JSON responses
    v
MCP client
```

### Type Progression Through the Pipeline

| Stage | Type | Defined In |
|-------|------|------------|
| Raw file bytes | `Frame` | `fireshark-core::frame` |
| After dissection | `Packet` (layers + issues + spans) | `fireshark-core::packet` |
| Paired | `DecodedFrame` (Frame + Packet + optional stream ID) | `fireshark-core::pipeline` |
| Stream tracking | `StreamTracker` (assigns stream IDs via `TrackingPipeline`) | `fireshark-core::stream` |
| Summary | `PacketSummary` | `fireshark-core::summary` |
| Filter AST | `Expr` | `fireshark-filter::ast` |
| MCP response | `*View` structs | `fireshark-mcp::model` |

## 4. Crate Boundaries

### fireshark-core

**Responsibility:** Define domain types shared across crates.

**Key Exports:**

| Type | Purpose |
|------|---------|
| `Frame`, `FrameBuilder` | Raw captured frame with timestamp, captured/original length, raw bytes |
| `Packet` | Decoded protocol layers + decode issues + byte spans |
| [`Layer`](../../crates/fireshark-core/src/layer.rs) | Typed link, network, transport and application layers, including Wi-Fi, Linux cooked, TLS and QUIC |
| `LayerSpan` | Byte offset + length for hex dump coloring |
| `Pipeline<I, D>`, `DecodedFrame` | Generic iterator pairing frame source with decoder function |
| `TrackingPipeline<I, D>` | Wraps `Pipeline`, assigns stream IDs via `StreamTracker` during iteration |
| `StreamKey` | Canonical 5-tuple (lower addr/port, higher addr/port, protocol) for bidirectional conversations |
| `StreamMetadata` | Per-stream statistics: ID, key, packet count, byte count, first/last seen |
| `StreamTracker` | Maps `StreamKey` to monotonic `u32` stream IDs, accumulates metadata |
| `PipelineError<F, D>` | Enum distinguishing frame-source errors from decode errors |
| `PacketSummary` | One-line display summary (protocol, endpoints, ports, timestamp, length) |
| `DecodeIssue`, `DecodeIssueKind` | Structured decode problem at a byte offset (Truncated, Malformed, or ChecksumMismatch) |
| `TcpFlags`, `IcmpDetail` | Sub-types for protocol layer fields |

**Source:** `crates/fireshark-core/src/lib.rs`

### fireshark-file

**Responsibility:** Read pcap and pcapng files, yield `Frame` objects. Resolves each interface and link type during iteration.

**Key Exports:**

| Type | Purpose |
|------|---------|
| `CaptureReader` | `Iterator<Item = Result<Frame, CaptureError>>` over a capture file |
| `CaptureError` | Io, Parse, UnsupportedFormat, FrameBuild, TooManyReports. The dissector reports unsupported link types separately. |

**Depends on:** `fireshark-core`, `pcap-file`, `byteorder`, `sha2`, `thiserror`

**Source:** `crates/fireshark-file/src/lib.rs`

### fireshark-dissectors

**Responsibility:** Decode frames with their original link type into typed packets. Use one `CaptureDecoder` per capture to join split TLS hellos and recover QUIC client hellos.

**Key Exports:**

| Symbol | Purpose |
|--------|---------|
| `decode_packet(bytes: &[u8])` | Decode raw Ethernet bytes |
| `decode_frame(frame: &Frame)` | Decode one frame using its declared link type |
| `CaptureDecoder` | Maintain state across sequential frames |
| `DecodeError` | Truncated (with layer name + offset) or Malformed |

**Dispatch.** [link.rs](../../crates/fireshark-dissectors/src/link.rs) selects the link decoder. Network decoders provide a bounded payload to transport dispatch. The [application dispatcher](../../crates/fireshark-dissectors/src/application.rs) checks DNS before QUIC on UDP and a TLS hello before HTTP, then a single [DNS message](../guides/dns-tcp.md) on TCP. The first matching detector owns both the result and any error. See the [contribution template](../development/protocol-contribution.md) for minimum input and state requirements.

**Depends on:** `fireshark-core`, `ring`, `thiserror`

**Source:** `crates/fireshark-dissectors/src/lib.rs`

### fireshark-filter

**Responsibility:** Parse and evaluate Wireshark-style display filter expressions against decoded frames.

**Key Exports:**

| Symbol | Purpose |
|--------|---------|
| `parse(input: &str) -> Result<Expr, FilterError>` | Hand-written lexer + recursive descent parser |
| `evaluate(expr: &Expr, decoded: &DecodedFrame) -> bool` | Field resolution and comparison logic |
| `FilterError` | Lexer, syntax and type diagnostics with a zero-based UTF-8 byte offset |
| `ast::Expr`, `ast::Protocol`, `ast::Value`, etc. | AST types (public for inspection) |
| `compile_known`, `matches` | Bind native field IDs and validate operators and constants before scanning, then evaluate the compiled predicate per frame |

The [compiler](../../crates/fireshark-filter/src/compile.rs) binds each field
while the parser still has the token offsets. The syntax tree retains field
names for `parse`. The compiled tree uses catalog IDs in the same balanced
structure. Saved cases select the historical binding and validation rules
before matching any frame.

**Depends on:** `fireshark-core`, `thiserror`, `regex`

**Source:** `crates/fireshark-filter/src/lib.rs`

### fireshark-cli

**Responsibility.** The CLI provides [16 public commands](../references/feature-parity.md#command-reference). The hidden `browse` command serves the Mac app. Check `fireshark <command> --help` for flags and the [user guide](../guides/analysis.md) for output shapes.

**Modules:**

| Module | Purpose |
|--------|---------|
| `monitor.rs`, `index.rs` | Monitoring and disk-backed analysis |
| `case.rs`, `history.rs` | Offline cases and process queries |
| `field_list.rs` | Read the same filter catalog as MCP `list_fields` |
| `services.rs`, `changes.rs` | Service grouping and comparison by app |
| `summary.rs` | Packet listing with optional display filter, protocol coloring |
| `detail.rs` | Single-packet layer tree + hex dump, or JSON |
| `fields.rs` | Labeled layer fields for `detail --json` and `browse` |
| `follow.rs` | Follow stream: all packets in a TCP/UDP conversation by stream ID |
| `stats.rs` | Capture statistics: packets, streams, duration, protocols, endpoints |
| `issues.rs` | Decode issue listing |
| `audit.rs` | Security audit heuristics |
| `diff.rs` | Capture comparison: new/missing hosts, protocols, ports |
| `search.rs` | Multi-criteria packet search (protocol, address, port, text, issues) |
| `certificates.rs` | TLS certificate extraction via tshark |
| `viewer.rs` | Private [viewer protocol](../references/compatibility.md#keep-the-viewer-and-decoder-together) shared by packet browsing and comparison |
| `browse.rs` | Hidden `browse` command: one session per file for the Mac app, with JSON lines on standard input and output |
| `hexdump.rs` | Color-coded hex dump using `LayerSpan` data |
| `color.rs` | Protocol-to-ANSI-color mapping |

See [workspace dependencies](../../crates/README.md#dependency-layers).

Note: the CLI does **not** depend on `fireshark-mcp`. The audit command uses `AuditEngine` from `fireshark-backend`, and `browse` uses its `Browser`. A `Browser` reads the capture once and keeps one small row per packet, so searching and sorting need no second read. It reads and decodes the selected packet from the file again. For the services view, it passes each packet to the same `services::Services` as `fireshark services` and remembers the entry of the packet. It then arranges the entries of the current packet list and sends groups and entries in pages. For the changes view, the app runs `fireshark changes --json --interactive --viewer` as a second process. That helper retains a single comparison and answers page requests until the viewer closes it. Each change names the first frame of its connections, and `browse` finds their packets by these numbers.

**Source:** `crates/fireshark-cli/src/main.rs`

### fireshark-mcp

**Responsibility:** Local MCP server for offline analysis, security audits and optional grant-scoped monitoring. Stateful session model with idle timeout.

**Modules:**

| Module | Purpose |
|--------|---------|
| `server.rs` | `FiresharkMcpServer` implementing `ServerHandler` with `#[tool_router]` macro |
| `offline.rs` | Checks operator-selected captures, workspace lifetime and index inputs and outputs |
| `visibility.rs` | Applies [visibility profiles](../references/mcp-server.md#visibility-profiles) to tools, typed predicates and results. Creates session aliases and bounds the complete serialized response. |
| `tools.rs` | `ToolService` bridging MCP tool calls to session/query/audit logic |
| `session.rs` | `SessionManager` with `CaptureSession`, idle expiration, max-session cap |
| `query.rs` | Packet listing, search, decode issue listing, protocol summary, top endpoints |
| `model.rs` | Serializable view types (`*View` structs with serde + JsonSchema) for MCP JSON-RPC responses |
| `filter.rs` | Shared filter utilities |

Note: `AnalyzedCapture` and `AuditEngine` live in `fireshark-backend`, not here. The MCP crate re-exports them for backward compatibility but does not own the analysis or audit logic.

Tool API reference: [docs/references/mcp-server.md](../references/mcp-server.md)

The [37 tools](../references/feature-parity.md#command-reference) include native session queries, independent index operations and grant-scoped monitoring. TCP payload and certificate queries call TShark on demand through the backend. The MCP manifest lists `fireshark-tshark` only as a development dependency.

**Source:** `crates/fireshark-mcp/src/lib.rs`

## 5. Key Design Decisions

Record the problem, alternatives considered, decision, consequences and
conditions for revisiting it when changing a public contract or subsystem
boundary. Link the tests that demonstrate the chosen behavior.

### Keeping published guide links working

Readers bookmark individual headings. A directory move alone would
break those links. Keeping two copies would let the instructions diverge.
The [documentation index](../README.md) instead points to one maintained
home per task. Old guide paths retain the original headings or named
anchors with links to their current destinations.

Check the [pre-migration bookmarks](../../fixtures/contracts/guide-links.txt)
and [run the examples](../development/ci.md#documentation-checks) when
moving material. Release text stays at its tag and dated plans describe
past designs. If a move fails verification, restore the previous page
and its inbound links together. Revisit this arrangement if the publishing
platform can redirect both files and fragments with equivalent coverage.

### Separation of file parsing from protocol dissection

File parsing (`fireshark-file`) and protocol dissection (`fireshark-dissectors`) are in separate crates with no dependency between them. This means:

- `CaptureReader` produces generic `Frame` objects with raw bytes; it knows nothing about Ethernet, IP, or TCP.
- `decode_packet` takes a `&[u8]` slice; it knows nothing about pcap headers, file formats, or timestamps.
- The `Pipeline` type in `fireshark-core` composes them generically: `Pipeline<I, D>` where `I` is any frame iterator and `D` is any decode function.

This enables future frame sources (live capture, memory buffers, mock data) without touching dissection code, and enables dissector testing without real capture files.

### Typed layers over ad hoc byte inspection

Each protocol is a concrete Rust struct (`Ipv4Layer`, `TcpLayer`, etc.) wrapped in a `Layer` enum. All field extraction happens once, during dissection. Downstream code (summaries, filters, MCP queries, hex dump) operates on typed fields, never re-parsing raw bytes.

Benefits:
- Compile-time exhaustiveness checking on `Layer` match arms
- Field access is a struct field read, not a byte-offset calculation
- Adding a field to a layer struct is a compilation error until all consumers handle it

### Hand-written lexer and parser for filters

`fireshark-filter` uses a hand-written lexer (`lexer.rs`) and recursive descent parser (`parser.rs`) with no parser generator dependency. This was chosen because:

- The grammar is small (boolean operators, field comparisons, shorthands, CIDR literals)
- A hand-written parser gives precise error messages at specific token positions
- It avoids build-time code generation and keeps compile times fast
- The lexer must disambiguate IPv4 addresses, IPv6 addresses, CIDR notation, and integer literals -- context-sensitive tokenization that is awkward in generated parsers

### No chrono dependency for timestamps

Timestamps are stored as `std::time::Duration` (since Unix epoch) in `Frame`. The CLI formats them using the Hinnant `civil_from_days` algorithm in `crates/fireshark-cli/src/timestamp.rs` -- a 15-line function that correctly handles leap years and century rules. This avoids pulling in `chrono` (500+ types) for a single formatting operation.

### Parallel LayerSpan tracking instead of embedded offsets

Each `Packet` carries a parallel `Vec<LayerSpan>` alongside its `Vec<Layer>`. Spans record where each layer lives in the raw frame data (byte offset + length). This design was chosen over embedding offset fields in each layer struct because:

- Layer structs remain pure protocol data without presentation concerns
- Spans are only needed for hex dump coloring -- most consumers ignore them
- The `Packet::with_spans` constructor accepts an empty `Vec` when spans are not available, making them optional
- Keeping spans parallel avoids inflating every layer struct by 16 bytes

### Shared stream state and SQLite

`fireshark-core` supplies the TCP boundary decision and stream counters.
Serde preserves process and connection state across cache evictions. Only
`fireshark-backend` depends on SQLite. An index stores segment digests,
a directory of packet offsets and shared contexts, stream summaries,
observation tags and audit inputs. Importers recover evicted tuples by
segment, interface, section and canonical endpoints, using the latest stream
ID for that tuple. A query-plan regression test checks this lookup.

Each [SQLite generation](../../crates/fireshark-backend/src/index/generation.rs)
links the ordered source digests and file identities to one import. The
decoder, field catalog, filter semantics, audit rules and stored facts can
change independently of the schema. Update the corresponding version
when a change affects indexed evidence. Readers reject incompatible
generations before consulting recorded source paths. An explicit rebuild
validates a private staging file and checks that the sources and destination
are still the same before publishing it. Keep session notes and saved cases
outside the disposable index.

Original capture bytes are required for packet detail
and [indexed display filters](../guides/analysis.md#filter-indexed-packets).
The backend checks the index generation and all explicitly authorized
sources before planning. SQLite can narrow candidates using a necessary
frame length or stream comparison in a conjunction. Negations and
disjunctions stay with the native evaluator. The engine replays each
candidate using the packet detail decoder and applies the complete typed
predicate. One extra matching frame establishes whether to offer another
page. All cursors include the index generation, selectors and source
identities. Filtered cursors also bind the exact predicate text.

The same audit rules render findings for both retained snapshots and
disk-backed analysis.

### TrackingPipeline as an iterator adapter

`TrackingPipeline<I, D>` wraps `Pipeline<I, D>` and intercepts each successfully decoded frame to extract the 5-tuple and assign a stream ID via `StreamTracker`. The stream ID is set on `DecodedFrame` via `with_stream_id()`. After iteration, call `into_tracker()` to retrieve the accumulated `StreamTracker` with all stream metadata.

This design was chosen over baking stream tracking into `Pipeline` directly because:

- Native summaries use tracking for stream filters. Other consumers can use `Pipeline` directly.
- The tracker state (`HashMap` + `Vec<StreamMetadata>`) adds overhead per packet
- Keeping it as a wrapper follows the Rust iterator adapter pattern (like `Peekable`, `Enumerate`)
- Consumers that need stream data use `TrackingPipeline`; consumers that do not use `Pipeline`

### Canonical 5-tuple normalization

`StreamKey` normalizes the direction of a conversation by placing the "lower" `(addr, port)` pair first (lexicographic comparison). This ensures both directions of a TCP or UDP conversation map to the same key without maintaining separate forward/reverse entries. The protocol number (`6` for TCP, `17` for UDP) is part of the key, so TCP and UDP conversations between the same endpoints are distinct streams.

### Native vs tshark Backend Design Rationale

Fireshark includes an optional tshark backend (`fireshark-tshark`, `fireshark-backend`) for broad protocol coverage, but the native Rust dissectors are the core of the product -- not redundant with tshark.

**Why fireshark maintains its own dissectors despite tshark availability:**

The native dissectors produce a typed layer model (`TcpLayer.flags.syn`, `DnsLayer.query_name`) where every protocol field is a concrete Rust struct field. tshark emits flat string key-value pairs that cannot be pattern-matched, type-checked, or fed into Rust data structures without ad hoc string parsing. The typed model is the foundation that makes the rest of the product possible.

**Capabilities that are native-only:**

| Capability | Why it requires native dissectors |
|-----------|-----------------------------------|
| Security audit engine | Rules use typed packet facts such as TCP flags, DNS query names, TXT question counts and NXDOMAIN responses. |
| Stream tracking with `tcp.stream` filter and `follow` command | The `StreamTracker` assigns stream IDs during pipeline iteration by extracting 5-tuples from typed layers. tshark's conversation tracking is opaque and cannot participate in fireshark's filter or pipeline model. |
| Display filter evaluation (`tcp.flags.syn and ip.ttl > 64`) | The filter evaluator resolves field names against typed `Layer` variants. tshark has its own separate filter engine whose results cannot feed back into fireshark's pipeline. |
| Color-coded hex dump with per-layer byte spans | `LayerSpan` records are produced during native dissection. tshark does not expose byte offsets for individual protocol layers. |

**What tshark provides:**

| Capability | Detail |
|-----------|--------|
| Broad protocol identification | Protocol labels beyond the native typed layers |
| Quick triage of unsupported protocols | Useful when a capture contains protocols fireshark does not yet dissect |
| Correctness oracle for differential testing | tshark output serves as a reference to validate native dissector correctness |
| Stream reassembly | TCP stream payload reassembly and HTTP request/response extraction via `follow --payload` and `follow --http` |
| TLS certificate extraction | Subject CN, SAN DNS names, organization from TLS handshakes via `get_certificates` MCP tool |

[`BackendCapture`](../../crates/fireshark-backend/src/capture.rs) is a struct supporting native and TShark adapters. CLI `summary` without filters, `stats` and `diff` can select either. Both `follow --payload` and `follow --http` imply TShark and accept explicit `--backend tshark`. MCP `open_capture` only accepts `native`. See [backend selection](../development/contributing.md#the-backendcapture-abstraction).

### Native/tshark Ownership Model

Native dissectors own the packet facts fireshark reasons over. tshark owns breadth, reassembly, and deep long-tail protocol coverage. The boundary is: native runs per-packet in tight loops during pipeline iteration; tshark runs per-stream or per-capture on demand.

**Protocol ownership matrix:**

| Protocol | Native scope | tshark scope | Rationale |
|----------|-------------|-------------|-----------|
| Ethernet | Full (destination, source, EtherType, spans) | No gain | Tiny, stable, anchors framing and dispatch |
| 802.11 | MAC header (type, addresses, flags), LLC, first A-MSDU subframe | Decryption, fragments, management contents, radio metadata | Leads to IP and names the endpoints; the rest is broad and rarely feeds audits |
| PPP | IP payload selection | Control protocols | Two-byte framing |
| ARP | Full (operation, addresses) | No gain | Small parser, feeds endpoint identity |
| IPv4 | Base header (addresses, TTL, flags, checksum) | Options, reassembly | Core fields drive filters/streams/audit; rare options delegate |
| IPv6 | Base header and bounded traversal of Hop-by-Hop, Routing, Fragment and Destination Options headers | Deeper extension analysis and fragment reassembly | Reaching the transport header allows native stream tracking |
| TCP | Base header (ports, flags, seq/ack, window, data_offset, urgent pointer) | Options, reassembly, conversation details | Base fields are critical for streams/audit; reassembly is hard |
| UDP | Full (ports, length) | No need | Tiny, feeds DNS/app dispatch |
| ICMP | Echo, errors with the addresses and ports they quote, neighbor and router discovery | Exotic type-specific payloads, other discovery options | Common cases serve diagnostics; long tail is niche |
| DNS | Query name + contents of common answer types (A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT) | Authority and additional sections, other record types, EDNS, DNSSEC | Audit engine needs `query_name`; rich records delegate |
| TLS | ClientHello/ServerHello metadata (SNI, ALPN, versions, ciphers) | Certificates, session tickets, full record parsing | Hello metadata serves filters/triage; deep TLS delegates. `CaptureDecoder` joins only a hello split across segments, within fixed memory limits |
| QUIC | Long headers of versions 1 and 2, TLS ClientHello in the first packets | Everything else, with TLS keys from a key log | The server name serves services, history and filters. The keys of these packets are public, so `CaptureDecoder` decrypts them with `ring`, within the same memory limits. `decode_frame` and the live recorder do not |
| Checksums | IPv4/TCP/UDP/ICMP/ICMPv6 validation | N/A | Must be native — operates on raw bytes |
| HTTP | First-packet method, URI, host, status_code, content_type | Full reassembly, chunked encoding, multipart | First-packet heuristic covers common cases; deep HTTP delegates |
| Layer spans | Byte offset tracking for hex dump | N/A | Must be native — produced during dissection |

**When to add a native dissector vs delegate to tshark:**

- **Add native** when the protocol's fields feed filters, audit heuristics, stream tracking, or MCP tool results that need typed access.
- **Delegate to tshark** when you need reassembly, deep payload inspection, or broad protocol identification that would require disproportionate parser investment.
- **Split ownership** when a protocol has a simple base header (keep native) and complex extensions (delegate). DNS and TLS are examples of this pattern.

## 6. Extension Points

### Adding a New Protocol

Follow the [DNS contribution walkthrough](../development/contributing.md#4-how-to-add-a-new-protocol-dissector).
Define the typed layer in core and dispatch in the dissector crate.
A single decode supplies the CLI, MCP and viewer. Keep each presentation
in its own consumer and preserve earlier case semantics on replay.

### Adding a New CLI Command

Follow the [command guide](../development/contributing.md#7-how-to-add-a-new-cli-command). Add the command to the [parity matrix](../references/feature-parity.md) and identify any discovery or backend restrictions.

### Adding a New MCP Tool

1. **Define request/response types** in `crates/fireshark-mcp/src/server.rs` (request struct with `Serialize`, `Deserialize`, `JsonSchema`) and `crates/fireshark-mcp/src/model.rs` (response view struct).

2. **Add the business logic** to the appropriate module (`query.rs` for session queries or `fireshark-backend` for shared analysis).

3. **Add a method** to `ToolService` in `crates/fireshark-mcp/src/tools.rs`.

4. **Add the tool endpoint** in the `#[tool_router]` impl block in `server.rs`:
   ```rust
   #[tool(description = "Description of new tool")]
   async fn new_tool(
       &self,
       Parameters(request): Parameters<NewToolRequest>,
   ) -> Result<Json<NewToolResponse>, ErrorData> {
       self.tools.new_tool(/* ... */).await.map(Json).map_err(tool_error)
   }
   ```

### Adding a New Filter Field

Declare a stable ID, name and metadata in [`catalog.rs`](../../crates/fireshark-filter/src/catalog.rs). The exhaustive match in [`fields.rs`](../../crates/fireshark-filter/src/fields.rs) requires a resolver for each ID. The [`dns.answer` walkthrough](../development/contributing.md#6-how-to-add-a-new-filter-field) covers unknown names, missing values, fixture testing and replay compatibility. `evaluate.rs` owns operator semantics and protocol presence.

## 7. Cross-Cutting Concerns

### Error Handling Strategy

Fireshark uses a two-tier error model:

| Error Type | Crate | Purpose | Propagation |
|-----------|-------|---------|-------------|
| `DecodeError` | `fireshark-dissectors` | Hard parse failure (truncated Ethernet, malformed IPv4 version) | Returned as `Err` from `decode_packet` only for Ethernet failures |
| `DecodeIssue` | `fireshark-core` | Soft decode problem at an inner layer | Collected in `Packet.issues`, never prevents packet creation |
| `CaptureError` | `fireshark-file` | File I/O or format error | Propagated through `CaptureReader` iterator |
| `PipelineError<F, D>` | `fireshark-core` | Wraps either frame-source or decode errors | Propagated through `Pipeline` iterator |
| `FilterError` | `fireshark-filter` | Parse-time filter syntax error | Returned from `parse()` |
| `SessionError` | `fireshark-mcp` | Session management failure (not found, limit reached) | Mapped to MCP `ErrorData` |
| `ToolError` | `fireshark-mcp` | Tool-level errors wrapping session/query failures | Mapped to MCP `ErrorData` |
| `AnalysisError` | `fireshark-mcp` | Capture loading failure (too large, IO, decode) | Wrapped in `SessionError` |

The critical distinction is `DecodeError` vs `DecodeIssue`. When IPv4 parsing fails inside an Ethernet frame, the error is **demoted** to a `DecodeIssue` and attached to the packet. The packet still contains the successfully parsed Ethernet layer. Only a failure at the outermost (Ethernet) layer produces a `DecodeError` that prevents `Packet` creation. This mirrors Wireshark's behavior: a packet with a malformed TCP header is still visible and inspectable up to the IP layer.

All error types use `thiserror` derive macros. No `unwrap()` or `expect()` on untrusted input.

### Testing Strategy

| Category | Location | Approach |
|----------|----------|----------|
| Dissector unit tests | `crates/fireshark-dissectors/src/*.rs` | `include_bytes!` with fixtures from `fixtures/bytes/` |
| File reader tests | `crates/fireshark-file/src/reader.rs` | pcap/pcapng files from `fixtures/smoke/` |
| Filter tests | `crates/fireshark-filter/src/evaluate.rs` | Build `DecodedFrame` from fixture bytes, apply filter expressions |
| CLI integration tests | `crates/fireshark-cli/tests/` | `assert_cmd` + `predicates` against the compiled binary |
| MCP integration tests | `crates/fireshark-mcp/tests/` | `assert_cmd` + `predicates` |
| Fuzz testing | `fuzz/fuzz_targets/` | Three cargo-fuzz targets: `fuzz_decode_packet`, `fuzz_capture_reader`, `fuzz_quic_hello` |

Fixture files in `fixtures/bytes/` are handcrafted binary blobs (not extracted from captures) to ensure precise control over header fields and edge cases. New protocols add new fixture files rather than constructing bytes inline.

### Color and Formatting

All ANSI color output, protocol-to-color mapping, hex dump formatting, and timestamp rendering are confined to `fireshark-cli`. No other crate produces terminal output or depends on `colored`. The MCP crate uses `serde` serialization for structured JSON output.

## 8. Constraints and Limitations

### Current Constraints

| Constraint | Detail |
|-----------|--------|
| **Unsupported links** | The native decoder accepts Ethernet, 802.11, PPP, Linux cooked, loopback and raw IP. It reports skipped records individually. |
| **Monitoring** | An optional macOS helper owns libpcap. Its bounded worker also accepts offline replay. See [monitoring](../monitoring.md). |
| **Reassembly** | Native state joins selected TLS and QUIC hello fragments. General TCP payload reconstruction and HTTP stream extraction require TShark. Native IP fragment reassembly is unavailable. |
| **String filter operators** | Filter language supports `contains` (case-insensitive substring) and `matches` (regex) operators on any field type via string conversion. String fields include `dns.qname`, `tls.sni` and HTTP text fields. |
| **Filter sets, masks and slices** | `in {…}` accepts single values and subnets but no ranges. `&` works on integer fields. Byte slices exist for `frame` only, not for single protocols. |
| **Address families** | [IPv4 and IPv6 prefixes](../reference/display-filters.md#cidr-notation) compare only within the same family. A different family fails both equality and inequality against a prefix. |
| **Ethernet address limits** | `eth.type` is filterable as an integer, but Ethernet source and destination fields are unavailable. Wi-Fi addresses and `sll.src.eth` support MAC comparisons. |
| **Limited application-layer dissectors** | DNS over UDP port 53, TLS ClientHello/ServerHello over any TCP port, the ClientHello in QUIC v1 and v2, and HTTP first-packet parsing via ASCII signature heuristic are supported. On TCP port 53, native DNS requires a single complete length-prefixed standard query or reply. |
| **MCP capture sessions** | Use disk-backed tools for large segments. Ordinary capture sessions hold packets in memory. |
| **MCP: 8 sessions, 15-min timeout** | Concurrency is capped at 8 sessions. Sessions expire after 15 minutes of inactivity. |
| **MCP: stdio transport only** | No HTTP, WebSocket, or SSE transport. |

## 9. Phase Roadmap

Use the [roadmap](../ROADMAP.md) for planned work and the [changelog](../../CHANGELOG.md) for shipped milestones. Live collection remains experimental. The [monitoring guide](../monitoring.md) explains the scope of its macOS support.

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
