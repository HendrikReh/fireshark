# Developer Guide

This guide covers everything a contributor needs to build, test, and extend Fireshark. After reading it you should be able to add a new protocol dissector end-to-end.

## Table of Contents

- [1. Getting Started](#1-getting-started)
- [2. Code Conventions](#2-code-conventions)
- [3. Project Structure](#3-project-structure)
- [4. How to Add a New Protocol Dissector](#4-how-to-add-a-new-protocol-dissector)
- [5. Native Dissector vs tshark: When to Use Which](#5-native-dissector-vs-tshark-when-to-use-which)
- [6. How to Add a New Filter Field](#6-how-to-add-a-new-filter-field)
- [7. How to Add a New CLI Command](#7-how-to-add-a-new-cli-command)
- [8. Testing Guide](#8-testing-guide)
- [9. Common Patterns](#9-common-patterns)

---

## 1. Getting Started

### Prerequisites

| Tool | Purpose |
|---|---|
| **Rust toolchain** (1.89+, edition 2024) | Install stable Rust with rustfmt and Clippy. The locked `uuid` dependency declares Rust 1.89. |
| **cargo** | Comes with Rust |
| **C compiler** | Builds bundled SQLite. Available through the Command Line Tools on macOS. |
| **just** | Task runner -- install via `cargo install just` or your OS package manager |
| **cargo-fuzz** (optional) | For fuzzing targets -- `cargo install cargo-fuzz` |

### Clone and build

```bash
git clone https://github.com/HendrikReh/fireshark.git
cd fireshark
cargo build --locked --workspace
```

### Run the full gate

```bash
just check   # runs fmt-check, clippy, and all tests in sequence
just docs-check
```

These commands check the Rust workspace and its documentation. The [PR workflow](ci.md#verification-commands) also exercises mocked packaging, Swift and TShark. This guide describes the checkout. Consult [unreleased changes](../../CHANGELOG.md#unreleased) when working from a downloaded release.

### First run

```bash
# One-line packet summary listing
cargo run -p fireshark-cli -- summary fixtures/smoke/minimal.pcap

# Detail view for packet 1 (layer tree + color hex dump)
cargo run -p fireshark-cli -- detail fixtures/smoke/minimal.pcap 1

# With a display filter
cargo run -p fireshark-cli -- summary fixtures/smoke/fuzz-2006-06-26-2594.pcap -f "tcp and port 80"
```

### Available just recipes

Use `just --list` for the current inventory, including the Mac build and both Swift checks.

| Recipe | What it does |
|---|---|
| `just check` | `fmt-check` + `clippy` + `test` (local Rust checks) |
| `just test` | `cargo test --workspace` |
| `just clippy` | `cargo clippy --workspace --all-targets -- -D warnings` |
| `just fmt` | `cargo fmt --all` |
| `just fmt-check` | `cargo fmt --all -- --check` |
| `just docs-check` | Check links, reference inventories and selected [offline examples](ci.md#documentation-checks) |
| `just summary [file]` | Quick run of the summary command (defaults to `fixtures/smoke/minimal.pcap`) |

---

## 2. Code Conventions

### Rust edition and tooling

- **Edition 2024** -- declared in the workspace `Cargo.toml`.
- Clippy runs with **`-D warnings`** -- every warning is a build-breaking error. Fix them, do not suppress them.
- Formatting is checked by `cargo fmt --all -- --check`. Run `just fmt` before committing.

### Error handling

- Errors use **`thiserror`** derive macros. Dissectors use `DecodeError`; file readers use `CaptureError`.
- **Never** use `unwrap()` or `expect()` on data derived from untrusted packet input. Any byte slice from a capture file is untrusted.
- Check the parser’s return type. Transport parsers can return a `Layer`, DNS also returns recoverable issues and network parsers return `NetworkPayload`.

### Naming

- Protocol constants live at the top of each dissector module: `ETHER_TYPE`, `IP_PROTOCOL`, `MIN_HEADER_LEN`.
- Layer types are plain structs with public fields, defined in `fireshark-core::layer`.
- The `Layer` enum in core wraps each protocol's typed layer struct.

### Testing

- Use **fixture files** (`fixtures/bytes/`, `fixtures/smoke/`) rather than constructing raw bytes inline.
- CLI integration tests use `assert_cmd` and `predicates`.
- Issue tracking uses **bd** (beads) -- do not use markdown TODOs.

---

## 3. Project Structure

### Workspace layout

```
fireshark/
  Cargo.toml              # Workspace members, shared version and Rust edition
  Justfile                # Task runner recipes
  CLAUDE.md               # AI agent conventions
  crates/
    fireshark-core/       # Domain types: Layer, Packet, Frame, Pipeline, StreamTracker, TrackingPipeline, PacketSummary
    fireshark-dissectors/  # Protocol decoders: Ethernet, 802.11, PPP, Linux cooked, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS, TLS, HTTP, QUIC long headers and client hellos
    fireshark-file/       # pcap and pcapng file ingestion (CaptureReader)
    fireshark-filter/     # Display filter parser and evaluator (including tcp.stream/udp.stream)
    fireshark-backend/    # Analysis, indexing, auditing and capture comparison
    fireshark-tshark/     # TShark subprocess adapter
    fireshark-monitor/    # Bounded collection, metadata and encrypted packet storage
    fireshark-collector/  # macOS libpcap helper
    fireshark-cli/        # CLI binary with 16 commands including fields, monitor, index, history, services, changes, case export and replay
    fireshark-mcp/        # MCP server binary (37 tools) for LLM-driven capture analysis, stream reassembly, certificate extraction, finding escalation, and capture comparison
  fixtures/
    bytes/                # Handcrafted binary blobs for unit tests
    smoke/                # Small pcap/pcapng files for integration tests
  fuzz/
    fuzz_targets/         # Targets declared in fuzz/Cargo.toml
  docs/
    references/           # CLI and MCP capability tables
    reference/            # Display-filter syntax and field tables
    architecture/         # System design and decisions
    development/          # Contribution, verification and release guides
    guides/               # Operations, analysis and case handoff
    tutorials/            # Guided investigations
    stakeholders/         # Published guide bookmarks
```

### Crate dependency graph

See the [workspace dependency table](../../crates/README.md#dependency-layers) and verify it with `cargo tree --locked --workspace --depth 1 -e normal`. The CLI and MCP server share `AnalyzedCapture`, `AuditEngine` and comparison logic through `fireshark-backend`. Both use `fireshark-monitor`. The CLI has no dependency on `fireshark-mcp`. Keep MCP-specific views and tool schemas in the server crate.

### What lives where

| Directory | Contents |
|---|---|
| `fixtures/bytes/` | One binary file per protocol scenario (`ethernet_ipv4_tcp.bin`, `tcp_syn_ack.bin`, `icmp_dest_unreachable.bin`, etc.) |
| `fixtures/smoke/` | Small full captures (`minimal.pcap`, `minimal.pcapng`, `fuzz-2006-06-26-2594.pcap`) |
| `fuzz/fuzz_targets/` | Three fuzz harnesses: `fuzz_decode_packet.rs` (raw bytes through dissector chain), `fuzz_capture_reader.rs` (arbitrary bytes as pcap file) and `fuzz_quic_hello.rs` (encrypted as QUIC packets) |
| [Capability tables](../references/feature-parity.md) | CLI commands and MCP tool families |

---

## 4. How to Add a New Protocol Dissector

Start with a [working checkout](#1-getting-started). Use DNS as a worked
example and run the commands below from the repository root. Decide
[whether a native layer is needed](#5-native-dissector-vs-tshark-when-to-use-which).
If your protocol already has one, [start with the field](#6-how-to-add-a-new-filter-field).

### Step 1: Add the layer type to `fireshark-core`

Define the typed layer alongside [`DnsLayer`](../../crates/fireshark-core/src/layer.rs). Add its `Layer` variant and `Layer::name()` mapping, then export the type from [core](../../crates/fireshark-core/src/lib.rs). Preserve the distinction between declared and observed data. For example, `answer_count` comes from a header and `answers` holds the records the decoder could read.

### Step 2: Create the dissector module

Use [dns.rs](../../crates/fireshark-dissectors/src/dns.rs) as a model for returning both a layer and recoverable issues. A short DNS header prevents decoding. A damaged body may still yield a header and a `DecodeIssue`. Bound every read by the available bytes and the enclosing payload length. Preserve the frame offset in diagnostics.

### Step 3: Wire it into the decode pipeline

Declare the module in [the dissector crate](../../crates/fireshark-dissectors/src/lib.rs). Register application protocols in the [ordered dispatcher](../../crates/fireshark-dissectors/src/application.rs). For non-Ethernet inputs check [link dispatch](../../crates/fireshark-dissectors/src/link.rs). Record spans relative to the original frame and cover unsupported and partial input.

Use the [protocol contribution template](protocol-contribution.md) to record the detector, input bounds, state, evidence and costs. Its table shows where DNS and HTTP enter the decode pipeline and what wins when a second detector also matches.

### Step 4: Create test fixtures

Use synthetic bytes. The paired [query](../../fixtures/bytes/ethernet_ipv4_udp_dns.bin) and [response](../../fixtures/bytes/ethernet_ipv4_udp_dns_response.bin) exercise full Ethernet frames. The [DNS capture generator](../../fixtures/smoke/build_dns.py) also includes damaged and compressed records. Record the source of a new capture in [fixture provenance](../../fixtures/smoke/PROVENANCE.md).

### Step 5: Add unit tests

Test the parser in its module and exercise dispatch through [integration tests](../../crates/fireshark-dissectors/tests/dns.rs). Check typed values and spans on valid input, the failure or issue on short input, and that unrelated traffic keeps its original protocol.

```sh
cargo test --locked -p fireshark-dissectors --test dns
```

### Step 6: Update the summary module

[`PacketSummary::from_packet`](../../crates/fireshark-core/src/summary.rs) walks layers in reverse. Verify the displayed protocol and both endpoints. Some layers should leave the enclosing protocol visible. For example, a ClientHello carried by QUIC leaves the summary label as QUIC.

### Step 7: Update CLI detail rendering

Add a branch in [`render_layer`](../../crates/fireshark-cli/src/render.rs) for human-readable detail. Add the same layer to [`layer_fields`](../../crates/fireshark-cli/src/fields.rs) for JSON and the Mac viewer. Compare the output on the same frame.

```sh docs-check
cargo run --locked -p fireshark-cli -- detail fixtures/smoke/dns-records.pcap 1
cargo run --locked -p fireshark-cli -- detail fixtures/smoke/dns-records.pcap 1 --json
```

### Step 8: Add a color for the protocol

Extend [`protocol_color`](../../crates/fireshark-cli/src/color.rs) and its tests. Keep terminal escaping and color choices out of the protocol facts.

### Step 9: Update the MCP model

Update [`LayerView` and `LayerView::from_layer`](../../crates/fireshark-mcp/src/model.rs). Verify the returned JSON against the advertised schema, including how optional values appear. Keep request and response types in the MCP crate.

### Step 10: Update the filter field registry

Follow the [field walkthrough](#6-how-to-add-a-new-filter-field) for both the catalog declaration and the layer lookup. The DNS question and answer counts are `dns.qcount` and `dns.acount`. Add protocol presence separately.

### Step 11: Run the gate

Keep an old case and verify its original filter before and after the
change. Add a fixture for the new semantics and test the version boundary
in [case replay](../../crates/fireshark-cli/tests/case_command.rs).
Use [the compatibility guide](../references/compatibility.md#check-an-interface-change)
to identify affected readers. For stateful decoding, compare sequential
results with individual packet detail and index replay.

```bash
cargo test --locked -p fireshark-cli --test case_command
just check
just docs-check
```

Compare stable observations using the [TShark job](ci.md#required-tshark-comparisons)
where applicable. Exercise the [fuzz targets](testing.md#fuzz-testing) and
[Swift checks](ci.md#swift-checks) for affected paths. Include the fixture
provenance, expected and actual output, skips, measured costs and limits
in the review. Identify sensitive fields such as names and payload bytes.
Use synthetic examples and keep private recordings out of the repository.
Explain how to roll back a reader change without losing the source or case.

---

## 5. Native Dissector vs tshark: When to Use Which

Fireshark has two analysis backends: a native Rust pipeline and an optional tshark subprocess. As a developer, you need to decide when a protocol requires a native dissector and when tshark coverage is sufficient.

### Add a native dissector when:

- **The protocol needs typed fields for audit heuristics.** The security audit engine (`fireshark-backend/src/audit.rs`) pattern-matches on typed `Layer` fields. For example, scan detection inspects `TcpLayer.flags`, and DNS tunneling detection inspects query names and TXT query counts. If your protocol has security-relevant patterns, those patterns need typed fields to be detectable.
- **The protocol needs typed fields for filter evaluation.** The field resolver (`fireshark-filter/src/fields.rs`) resolves field names like `tcp.flags.syn` against concrete `Layer` variants. If users need to filter on specific fields of your protocol, those fields must exist as struct members.
- **The protocol needs typed fields for MCP tool results.** The MCP server returns structured JSON with per-field data (`LayerView` in `fireshark-mcp/src/model.rs`). An LLM client expects typed, named fields -- not opaque strings.
- **The protocol participates in stream tracking.** `StreamTracker` extracts 5-tuples from typed `Ipv4Layer`/`Ipv6Layer` + `TcpLayer`/`UdpLayer` fields. Any protocol that needs conversation tracking must have native layers.
- **The protocol needs per-layer byte spans for hex dump coloring.** `LayerSpan` records are produced during native dissection. tshark cannot provide this data.

### Rely on tshark when:

- **You only need protocol identification for summary/stats.** If the goal is to show "this packet is HTTP/2" in a summary line and count it in protocol statistics, the tshark backend already provides protocol names without needing a native dissector.
- **You need broad protocol coverage for triage.** When analyzing a capture with many unfamiliar protocols, `--backend tshark` gives immediate visibility into what protocols are present.
- **You are doing differential testing.** tshark serves as a correctness oracle. Compare native dissector output against tshark output to validate field extraction.

### The BackendCapture abstraction

[`BackendCapture`](../../crates/fireshark-backend/src/capture.rs) is a struct. `BackendKind` selects the adapter. The CLI supports `--backend tshark` for unfiltered `summary`, `stats` and `diff`. Native decoded frames supply filters, `detail`, `issues`, `audit`, `search` and ordinary `follow`.

[MCP sessions](../../crates/fireshark-mcp/src/server.rs) use `AnalyzedCapture`. Omit `backend` in `open_capture` or pass `"native"`. A request for `"tshark"` fails. TShark can still supply TCP reassembly and certificates on demand through `get_stream_payload` and `get_certificates`. The CLI equivalents are `follow --payload`, `follow --http` and `certificates`. Both reassembly flags imply TShark, accept explicit `--backend tshark` and reject `--backend native`.

---

## 6. How to Add a New Filter Field

### Adding a field to an existing protocol

Trace `dns.answer` from the decoded layer to a command a user can run.

1. Declare the spelling and a new permanent numeric ID in [`catalog.rs`](../../crates/fireshark-filter/src/catalog.rs). Never reuse an ID. Include the protocols, type, multiplicity, presence conditions, privacy class, first tagged release (`Unreleased` for new fields), index coverage, label and help. Use `Integer(16)` for a 16-bit unsigned field. [`compile_known`](../../crates/fireshark-filter/src/compile.rs) validates names, operators, constants and masks against the catalog. Plain `compile` allows unknown names and checks known fields.
2. Add the ID to the exhaustive match in [`resolve_field`](../../crates/fireshark-filter/src/fields.rs). Return `None` if the data is unavailable. A missing DNS layer has no `dns.answer` value. A decoded DNS query with no answers has the value `false`.
3. Check historical replay. The introduction version keeps new fields absent in old cases. When a spelling changes meaning, preserve the old interpretation in `FieldId::historical` and review `required_field_version`. Test both current and saved filters in the [public API tests](../../crates/fireshark-filter/tests/public_api.rs) and [case tests](../../crates/fireshark-cli/tests/case_command.rs).
4. Test a match, a nonmatch, a missing layer and a misspelled name. Run `just docs-fields` to regenerate the [protocol, operator and field tables](../reference/display-filters.md) from `fireshark fields --json`. Run `just docs-check` to verify them. Use `list_fields` in MCP to inspect the same catalog without opening a session.

The DNS resolver checks the decoded answer list. `dns.acount` reads the count advertised in the header. A damaged record can leave the two observations different.

```rust
DnsAnswer => on!(Dns(l) => Some(FieldValue::Bool(!l.answers.is_empty()))),
```

Run these commands from the repository root. The synthetic [DNS recording](../../fixtures/smoke/dns-records.pcap) has one matching frame, number 1. Its question requests an A record and its decoded answer list is nonempty.

```sh docs-check
cargo run --locked -p fireshark-cli -- summary fixtures/smoke/dns-records.pcap -f 'dns.answer and dns.qtype == 1' --json
```

```sh
cargo test --locked -p fireshark-filter dns_answer_bare_field
```

Changing `dns.answer` to `dns.answr` must produce an unknown-field error. The following negative example must exit with status 1 and report `expected integer for 'dns.qtype' at position 13`. Position 13 is the opening quote, counted in UTF-8 bytes from zero. Use the numeric type code `1` to select A records. For operator behavior see [`evaluate.rs`](../../crates/fireshark-filter/src/evaluate.rs), which also implements bare fields and protocol presence.

```sh docs-check
cargo run --locked -p fireshark-cli -- summary fixtures/smoke/dns-records.pcap -f 'dns.qtype == "A"' --json
```

### String-typed fields

Match the existing `FieldValue` variants. Integers use `u64`, addresses use `IpAddr`, MAC addresses use `[u8; 6]` and dual-port fields use `PortPair`. `Str` borrows the text from the layer. An absent query name stays unavailable.

```rust
DnsName => on!(Dns(l) => l.query_name.as_deref().map(FieldValue::Str)),
```

### Adding a new protocol to the filter system

1. Declare the keyword, any aliases and a label in `protocols!` in
   [ast.rs](../../crates/fireshark-filter/src/ast.rs). The lexer and
   discovery use that definition. The parser already accepts a protocol token.
2. Add the new variant to `has_protocol` in
   [evaluate.rs](../../crates/fireshark-filter/src/evaluate.rs).
3. Resolve and register the individual fields as described above. Run
   `just docs-fields` even for protocols without fields.

For both new and existing protocols, [verify the contribution](#step-11-run-the-gate)
before opening a pull request.

---

## 7. How to Add a New CLI Command

The CLI uses [clap](https://docs.rs/clap) with derive macros. Commands are defined as enum variants.

### Step 1: Add the subcommand variant

Read the public `Command` variants in [main.rs](../../crates/fireshark-cli/src/main.rs). Define the arguments, document defaults and inspect `fireshark <command> --help`. Reserve hidden commands for internal callers such as the Mac viewer.

### Step 2: Create the implementation module

Use [summary.rs](../../crates/fireshark-cli/src/summary.rs) as an example of a streaming command. Reuse shared logic in `fireshark-backend` for analysis that also serves MCP. When iterating a capture, use one `CaptureDecoder` for the whole file so its link types and split TLS hellos are respected.

### Step 3: Wire it up in main

Declare the module and dispatch the new variant in `run()`. Choose the [backend behavior](#the-backendcapture-abstraction) explicitly. Check invalid argument combinations and error reporting. Update the [parity matrix](../references/feature-parity.md).

### Step 4: Add an integration test

Use the [stats tests](../../crates/fireshark-cli/tests/stats_command.rs) as a template. The `support::repo_root()` helper locates fixtures from `CARGO_MANIFEST_DIR`. Check exit status, standard output and diagnostics separately.

### JSON Output (`--json` Flag)

Decide whether the result is one object (as in `stats`) or a sequence of JSON lines (as in `summary`). Keep diagnostics on stderr and color codes out of machine output. For an example of preserving old readers and distinguishing an unavailable value from zero, see [Reading stats JSON](../guides/analysis.md#reading-stats-json).

---

## 8. Testing Guide

### Unit tests

Unit tests live alongside the code they test (in `#[cfg(test)] mod tests` blocks). They cover:

- **Dissector parsing** -- correct field extraction, truncation errors, malformation errors
- **Filter evaluation** -- protocol matching, field comparisons, shorthand keywords, compound expressions
- **Color mapping** -- protocol-to-color assignments
- **Timestamp formatting** -- ISO 8601 output correctness
- **Hex dump rendering** -- layout, colorization, multi-row handling

Use `include_bytes!` for small byte fixtures and pass the full frame to `decode_packet` as shown in the [dissector test pattern](testing.md#dissector-test-pattern). The unit parser for an individual layer expects only the corresponding payload.

### Integration tests

Integration tests live in `crates/fireshark-cli/tests/`. They run the compiled binary via `assert_cmd`:

```rust
let mut cmd = Command::cargo_bin("fireshark").unwrap();
cmd.arg("summary").arg(&fixture);
cmd.assert()
    .success()
    .stdout(contains("TCP"));
```

See the [CLI integration tests](../../crates/fireshark-cli/tests/) for the current command inventory, fixtures and helpers.

### Creating fixture files

**Binary fixtures** in [fixtures/bytes](../../fixtures/bytes/) are handcrafted. Use synthetic data with known expected fields. For example, an Ethernet frame with a minimal IPv4 header and TCP SYN header is 54 bytes. See the [fixture guide](../../fixtures/README.md).

Naming convention: `<link>_<network>_<transport>[_variant].bin`
- `ethernet_ipv4_tcp.bin`
- `ethernet_ipv6_icmp.bin`
- `tcp_syn_ack.bin` (an Ethernet frame that includes a TCP SYN-ACK)
- `ipv4_fragment_first.bin`

**Smoke fixtures** (`fixtures/smoke/`): complete pcap or pcapng files with one or more packets. Used for CLI integration tests.

### Fuzz testing

The [fuzz manifest](../../fuzz/Cargo.toml) declares the target binaries. Follow the [replay guide](../../fuzz/README.md#scheduled-regression-replay) to exercise reviewed inputs and retain privacy-safe regression cases. The separate scheduled workflow records failures and skips.

### The `just check` workflow

Always run `just check` before considering any work complete. It runs three stages in sequence:

1. **`fmt-check`** -- fails if any file is not formatted
2. **`clippy`** -- fails on any warning (since `-D warnings` is set)
3. **`test`** -- runs all workspace tests

For locked Rust checks, mocked packaging, Swift viewer and MCP tests, and required TShark comparisons, see the [pull request verification commands](ci.md#verification-commands).

If clippy fails, fix the issue rather than suppressing the lint. If tests fail, investigate before proceeding.

---

## 9. Common Patterns

### The Layer / decode / summary pattern

This is the core data flow:

```
raw bytes ──[dissector]──> Packet (Vec<Layer>) ──[summary]──> PacketSummary
                                                              { protocol, source, destination, length }
```

1. `decode_packet(bytes)` in `fireshark-dissectors` parses an Ethernet frame into a `Packet` containing ordered `Layer` values.
2. `PacketSummary::from_packet()` walks the layers in reverse to find the most-specific protocol name, then extracts IP/port endpoints for display.
3. `Layer::name()` returns the human-readable protocol string used in summaries, detail views, and color mapping.

Each `Layer` variant wraps a typed struct (e.g., `Layer::Tcp(TcpLayer)`). Fields are public for direct access. No getters, no trait-based abstraction.

### The NetworkPayload pattern

Network-layer dissectors (IPv4, IPv6) return `NetworkPayload` instead of `Layer` directly:

```rust
pub(crate) struct NetworkPayload<'a> {
    pub layer: Layer,           // The decoded network layer
    pub protocol: u8,           // Next-header protocol number (6=TCP, 17=UDP, etc.)
    pub payload: &'a [u8],      // Remaining bytes after the network header
    pub payload_offset: usize,  // Byte offset where payload starts in the original frame
    pub issues: Vec<DecodeIssue>,
}
```

This allows `decode_packet()` to chain into transport-layer dispatch based on the `protocol` field. Transport-layer dissectors (TCP, UDP, ICMP) return `Layer` directly. The [packet-local dispatcher](../../crates/fireshark-dissectors/src/application.rs) checks transport, ports and signatures in order. The [DNS over TCP example](../guides/dns-tcp.md) shows how the application span can exclude a framing prefix.

### The Frame builder pattern

`Frame` uses a builder to construct instances with optional metadata:

```rust
let frame = Frame::builder()
    .captured_len(packet.data.len())
    .original_len(packet.orig_len as usize)
    .timestamp(packet.timestamp)
    .data(packet.data.into_owned())
    .protocol("UNKNOWN")
    .build()?;
```

- `captured_len` defaults to `data.len()` if not set
- `original_len` defaults to `captured_len` if not set
- `timestamp` is optional (pcapng SimplePacket blocks may not have one)
- `build()` consumes the builder

### The Pipeline iterator pattern

[`Pipeline`](../../crates/fireshark-core/src/pipeline.rs) pairs a frame iterator with a `FrameDecoder`. For full capture frames, pass `CaptureDecoder::default()`. For Ethernet-only byte fixtures, `decode_packet` is sufficient.

### The TrackingPipeline / StreamTracker pattern

`TrackingPipeline` wraps `Pipeline` and assigns stream IDs during iteration:

```rust
let reader = CaptureReader::open(path)?;
let mut pipeline = TrackingPipeline::new(reader, CaptureDecoder::default());

for result in pipeline.by_ref() {
    let decoded: DecodedFrame = result?;
    // decoded.stream_id() is Some(u32) for TCP/UDP, None for ARP/ICMP-only
}

// After iteration, retrieve accumulated stream metadata
let tracker = pipeline.into_tracker();
for meta in tracker.streams() {
    println!("Stream {}: {} packets", meta.id, meta.packet_count);
}
```

`StreamKey` normalizes both directions of a conversation: the "lower" `(addr, port)` pair is always first. This means `(A:80 -> B:12345)` and `(B:12345 -> A:80)` produce the same key. The protocol number (6=TCP, 17=UDP) is part of the key.

Native `summary` uses `TrackingPipeline` to support stream filters. Use `Pipeline` for consumers that do not need stream IDs.

### The color / protocol_color pattern

The `color` module in `fireshark-cli` maps protocol names to ANSI colors (Wireshark-inspired):

| Protocol | Color |
|---|---|
| TCP | Green |
| UDP | Blue |
| ARP | Yellow |
| ICMP | Cyan |
| DNS | Magenta |
| TLS, QUIC | BrightGreen |
| HTTP | BrightCyan |
| Ethernet, 802.11, SLL, IPv4, IPv6 | White |
| Unknown / other | Red |

Two functions are exposed:
- `protocol_color(name: &str) -> Color` -- returns the raw `colored::Color` value (case-insensitive)
- `colorize(protocol: &str, line: &str) -> ColoredString` -- colors an entire output line

When adding a new protocol, add a branch to `protocol_color()` before the final `else` clause. The detail renderer uses `protocol_color()` directly for per-layer header coloring; the summary renderer uses `colorize()` for full-line coloring.

### The subprocess I/O pattern

`fireshark-tshark` runs external `tshark` commands for field extraction, stream reassembly, and certificate parsing. When stdout or stderr are piped, **do not wait for the child to exit before reading those pipes**.

Why this matters:

- A child process can block trying to write into a full pipe buffer.
- If the parent is polling `try_wait()` but not draining output concurrently, the child may never reach exit even though it is otherwise healthy.
- A timeout loop does not fix this by itself; it only turns the deadlock into a slow failure.

The safe rule is:

- If you pipe stdout/stderr, drain them while the child is running.
- If you cannot do that, use a subprocess API that handles concurrent pipe draining for you.

This was the root cause of `fireshark-o5h`, where `native_and_tshark_agree_on_fuzz_fixture_packet_count` appeared hung because `run_with_timeout()` waited first and read output only after exit.

### The filter evaluate pattern

[`catalog.rs`](../../crates/fireshark-filter/src/catalog.rs) declares accepted names and [`fields.rs`](../../crates/fireshark-filter/src/fields.rs) resolves values from typed layers. Follow the [field walkthrough](#6-how-to-add-a-new-filter-field) for tests and saved-filter compatibility.

### The LayerSpan / hex dump pattern

Each layer tracks its byte range in the original frame via `LayerSpan { offset, len }`. The hex dump renderer uses these spans to colorize bytes by protocol:

```rust
let span_colors: Vec<(LayerSpan, &str)> = decoded
    .packet()
    .layers()
    .iter()
    .zip(decoded.packet().spans())
    .map(|(layer, span)| (*span, layer.name()))
    .collect();
hexdump::render(&mut out, decoded.frame().data(), &span_colors)?;
```

Spans are searched in reverse order so the innermost (most specific) layer wins when spans overlap.

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
