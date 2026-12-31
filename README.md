# Fireshark<img src="docs/assets/fireshark-logo.svg" width="40" height="40" align="right" alt="">

![A great white shark leaping through waves and flames beside the Fireshark wordmark](docs/assets/fireshark-banner.png)

[![Stable](https://img.shields.io/badge/stable-1.0.3-blue)](https://github.com/HendrikReh/fireshark/releases/latest)
[![Rust](https://img.shields.io/badge/rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org/)

Fireshark helps you inspect packet captures on your Mac, trace a connection to an observed process, and share evidence another analyst can verify. The SwiftUI viewer, Rust CLI and local MCP server use the same packet decoder.

**[Download the Mac app](https://github.com/HendrikReh/fireshark/releases/download/v1.0.3/Fireshark-v1.0.3-macOS-arm64.zip)** · [Command-line tools](https://github.com/HendrikReh/fireshark/releases/download/v1.0.3/fireshark-v1.0.3-aarch64-apple-darwin.zip) · [Release notes](https://github.com/HendrikReh/fireshark/releases/tag/v1.0.3) · [Website](https://hendrikreh.github.io/fireshark/)

**v1.0.3 runs on Apple silicon.** The app requires macOS 26 or newer. On macOS 14 or 15, use [RC1](https://github.com/HendrikReh/fireshark/releases/tag/v1.0.0-rc.1). Unzip the download, drag **Fireshark.app** to Applications and choose **Try Sample**. Filter for `Resolver` to see two DNS replies. Use **⌘O** to open a pcap or pcapng file. Click the moon or sun, or press **⇧⌘L**, to change the theme. The viewer remembers your choice.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/fireshark-viewer-dark.png">
  <img src="docs/assets/fireshark-viewer-light.png" alt="Fireshark showing nine packets in the bundled process attribution sample">
</picture>

The Mac app and all three command-line tools are signed with Developer ID and notarized by Apple. See the [viewer guide](apps/Fireshark/README.md) for a local build and the [checksums](https://github.com/HendrikReh/fireshark/releases/download/v1.0.3/SHA256SUMS) for both downloads. The v1.0.3 viewer previews up to 10,000 decoded packets. Live recording is [experimental](docs/monitoring.md): it matched `tcpdump` in tests on one Mac, but sleep and wake have not been tested.

**Source checkout and downloads.** The [v1.0.3 release](docs/releases/v1.0.3.md) has 13 public commands and 34 MCP tools. This checkout adds `services`, `changes` and `fields` with `list_services`, `list_changes` and `list_fields`, for 16 commands and 37 tools. The larger viewer, QUIC ClientHello support and versioned stats JSON also require the [unreleased changes](CHANGELOG.md#unreleased). See the [CI runs](https://github.com/HendrikReh/fireshark/actions/workflows/ci.yml) for results by commit.

## Table of Contents

- [Choose an interface](#choose-an-interface)
- [Why native dissectors when tshark exists?](#why-native-dissectors-when-tshark-exists)
- [System Requirements](#system-requirements)
- [Features](#features)
- [Quick Start](#quick-start)
- [Workspace Layout](#workspace-layout)
- [MCP Server](#mcp-server)
- [Development](#development)
- [Phases](#phases)
- [Design Rules](#design-rules)
- [Documentation](#documentation)
- [License](#license)

## Choose an interface

- **Mac app** — Browse a capture, see which services it talked to and what failed, compare it with an earlier recording, filter the packet table by protocol, endpoint or process, and copy addresses from a selected row.
- **[CLI](#quick-start)** — Inspect frame details, search indexed captures, follow conversations and verify cases. Optional TShark integration adds TCP and HTTP reassembly and TLS certificate extraction.
- **[MCP server](#mcp-server)** — Give a compatible client structured access to local packet evidence. [Monitoring](docs/monitoring.md) requires an explicit grant.

## Why native dissectors when tshark exists?

Fireshark ships both because they solve different problems.

`tshark` is the coverage engine: it gives Fireshark access to Wireshark's very broad protocol support, mature stream reassembly, and fast triage of captures that contain protocols Fireshark does not decode natively yet.

The native Rust dissectors are the semantics engine: they give Fireshark stable, repo-owned packet types, in-process filtering, byte spans for the hex dump, stream identity, and direct inputs for audit logic. That is the part of the system Fireshark can reason about, test, fuzz, and expose through MCP without depending on an external binary's output format.

| Dimension | Native Rust | tshark |
|-----------|-------------|--------|
| Protocol breadth | Narrower: 11 core protocols | Much broader: thousands of dissectors |
| Internal data model | Repo-owned typed layers and fields | External decode output that Fireshark must normalize |
| Display filters | Smaller feature set, but in-process and integrated with Fireshark packet objects | Fireshark rejects display filters with `--backend tshark` |
| Stream handling | Repo-owned stream IDs and per-stream metadata | Stronger reassembly and follow capabilities |
| Hex dump / byte-level UX | Native layer spans drive Fireshark's color-coded detail view | Not exposed in the same byte-span form |
| Audit inputs | Directly feeds Fireshark's audit engine | The native audit requires typed layers |
| Runtime dependencies | No Wireshark installation required | Requires the `tshark` binary |
| Best use in Fireshark | Deterministic analysis, filtering, audits, MCP semantics | Broad protocol triage, reassembly, compatibility, validation |

### Why native protocol coverage matters

The native dissectors are not trying to out-Wireshark Wireshark. They cover the protocols that most of Fireshark's higher-level features actually depend on:

- **Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP** provide the packet facts that drive summaries, endpoints, ports, TTL / hop limit checks, fragmentation state, stream IDs, and several audit heuristics.
- **802.11** provides frame types and Wi-Fi addresses from monitor-mode captures, and leads to the IP packet when a frame is not encrypted.
- **DNS** provides typed query names, query types, and response records, which directly support DNS-focused filtering and DNS-tunneling detection.
- **TLS ClientHello / ServerHello** provides native access to handshake metadata such as SNI, ALPN, versions, cipher selection, and key-share groups, which are useful security pivots even without full TLS decryption. The ClientHello is also read from QUIC connections, which most browsers use for HTTP/3.
- **HTTP** provides first-packet method, URI, host, status code, and content type extraction via ASCII signature heuristic dispatch, enabling HTTP-specific filtering and audit without reassembly.

That gives Fireshark a stable core it can own end-to-end:

- typed Rust fields instead of backend-specific string parsing
- deterministic in-process filter evaluation
- native stream tracking and packet-to-stream identity
- byte spans for the color-coded hex dump
- direct inputs for the audit engine
- zero-runtime-dependency operation for the default workflow

So the practical split is:

- **Use native** when you want Fireshark-owned semantics: audits, filtering, stream identity, MCP queries, and byte-accurate packet inspection on the core protocol set.
- **Use tshark** when you want breadth: unsupported protocols, richer reassembly, quick triage, and differential validation against Wireshark.

Both backends matter. `tshark` gives Fireshark reach. The native dissectors give Fireshark its own product behavior.

## System Requirements

### Runtime

Native offline analysis requires no Wireshark or libpcap installation. The optional macOS collector links system libpcap. Build the workspace together so the helper resides beside the CLI and MCP server.

The [release](https://github.com/HendrikReh/fireshark/releases/tag/v1.0.3) has separate downloads for the Mac app and command-line tools. Keep the three command-line executables in the same directory. Check the build with `fireshark --version` and `fireshark-mcp --version`.

| Dependency | Version | Required | Purpose |
|-----------|---------|----------|---------|
| [tshark](https://www.wireshark.org/) (Wireshark CLI) | 3.0.0+ | Optional | Broad protocol coverage via `--backend tshark` |

Fireshark discovers tshark automatically by checking `PATH` first, then known locations:
- `/Applications/Wireshark.app/Contents/MacOS/tshark` (macOS)
- `/usr/local/bin/tshark`
- `/usr/bin/tshark` (Linux)

```bash
# macOS
brew install --cask wireshark

# Debian/Ubuntu
sudo apt install tshark

# Fedora/RHEL
sudo dnf install wireshark-cli

# Verify
tshark --version   # must be >= 3.0.0
```

### Building from source

| Dependency | Version | Required | Purpose |
|-----------|---------|----------|---------|
| [Rust](https://www.rust-lang.org/) | 1.89+ (edition 2024) | Yes | Compiler toolchain |
| [cargo](https://doc.rust-lang.org/cargo/) | (bundled with Rust) | Yes | Build system and package manager |
| [just](https://github.com/casey/just) | any | Yes | Task runner (`just check`, `just test`, etc.) |
| [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) | any | Only for fuzzing | Fuzz testing targets |

## Features

- **[Indexed local history](docs/guides/analysis.md#index-large-captures)** — search multiple immutable captures by time, app, DNS or TLS name and connection, then decode a single original frame. See the [10 GiB Apple silicon benchmark](docs/benchmarks/index.md).
- **[Apple process history](docs/guides/analysis.md#investigate-a-process-on-macos)** — resolve process and effective process references in pcapng, inspect directional traffic, and follow DNS, TLS and QUIC evidence to original frames
- **Capture references** — original frame numbers, record offsets, section and interface IDs, exact capture clocks, captured and wire lengths
- **[Monitoring](docs/monitoring.md)** — replay fixtures, inspect bounded flow history and opt into encrypted packet recording. [Offline trials](docs/benchmarks/monitor.md) cover worker loss and attribution. Live recording is experimental.
- **[Offline cases](docs/guides/case-handoff.md#export-and-verify-an-offline-case)** — verify a source by SHA-256 and replay saved packet filters and audit profiles with CLI or MCP
- **Protocol dissection** — Ethernet, 802.11 (with or without Radiotap), PPP framing, Linux cooked captures (`tcpdump -i any`), ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS, TLS (ClientHello + ServerHello), QUIC (headers and ClientHello), HTTP with full RFC field extraction
- **Checksum validation** — IPv4 header, TCP, UDP, ICMP and ICMPv6 checksums verified; packets cut by the recording and checksums left to the network card are not reported; zero checksums skipped for NIC offload (IPv4) or flagged as invalid (IPv6 UDP per RFC 8200)
- **IPv6 extension headers** — Hop-by-Hop, Routing, Fragment, and Destination Options headers are skipped to reach transport; AH/ESP stop the walk (IPsec not decoded)
- **TLS handshake analysis** — heuristic dispatch on any TCP port, SNI extraction, cipher suites, ALPN, supported versions, signature algorithms, key share groups
- **DNS response parsing** — A, AAAA, CNAME, MX, NS, PTR, SOA, SRV and TXT answers with typed answer data; RFC 1035 compression pointer following with loop detection
- **Groups by service** — `fireshark services` lists connections with the DNS lookups before them under the name of the server, and shows what was refused, unreachable or not answered
- **What changed** — `fireshark changes <before> <after>` shows what each app does differently in the second of two recordings: new servers, servers that fail now, much more data sent, first unencrypted web requests
- **Stream tracking** — TCP/UDP conversation tracking with canonical 5-tuple keys, stream IDs, and per-stream statistics
- **Color-coded CLI** — Wireshark-style protocol coloring in summary output
- **Packet detail view** — decoded layer tree with color-coded hex dump (`fireshark detail`)
- **Follow stream** — `fireshark follow` shows all packets in a conversation by stream ID, with `--payload` for reassembled TCP payload hex dump and `--http` for HTTP request/response (requires tshark backend)
- **Stream reassembly** — tshark-backed TCP stream reassembly via `follow --payload` and `follow --http`
- **TLS certificate extraction** — `fireshark certificates` CLI command and `get_certificates` MCP tool extract subject CN, SAN DNS names from TLS handshakes (requires tshark)
- **Multi-criteria search** — `fireshark search` with `--protocol`, `--source`, `--destination`, `--port`, `--text`, `--has-issues` flags, combinable with display filters. `--text` also finds packets by process name in Apple captures
- **Display filters** — Wireshark-style expression language (`-f "tcp and port 443"`, `tcp.stream == 0`) with string operators (`contains`, `matches` for regex); misspelled field names are rejected
- **JSON export** — `--json` flag on `summary`, `detail`, `stats`, `issues`, `audit`, `search`, `certificates` for JSONL output (one JSON object per line, no color codes)
- **Capture comparison** — `fireshark diff <file1> <file2>` shows new/missing hosts, protocols, and ports between two captures
- **MCP server** — offline capture analysis for LLM-driven workflows and security audits with 37 tools across sessions, packets, streams, audit, comparison, and TLS
- **Robustness checks** — scheduled synthetic regression replay for the three [fuzz targets](fuzz/README.md)

## Quick Start

To build the published viewer from its tag, use macOS 26 or newer and install Rust 1.89 or later, a C compiler, `just` and Swift 6.2.3 or later.

```bash
git clone --branch v1.0.3 --depth 1 https://github.com/HendrikReh/fireshark.git
cd fireshark
just viewer
open target/Fireshark.app
```

For the CLI and MCP server, start at the repository root.

```bash
# Build and verify
just check

# Packet summary with color-coded output
cargo run -p fireshark-cli -- summary your-capture.pcap

# With a display filter
cargo run -p fireshark-cli -- summary your-capture.pcap -f "tcp and port 443"

# Inspect a single packet (layer tree + hex dump)
cargo run -p fireshark-cli -- detail your-capture.pcap 1

# Follow a TCP/UDP conversation
cargo run -p fireshark-cli -- follow your-capture.pcap 0

# Follow with reassembled TCP payload hex dump (requires tshark)
cargo run -p fireshark-cli -- follow your-capture.pcap 0 --payload

# Follow with HTTP request/response (requires tshark)
cargo run -p fireshark-cli -- follow your-capture.pcap 0 --http

# Capture statistics
cargo run -p fireshark-cli -- stats your-capture.pcap

# Security audit
cargo run -p fireshark-cli -- audit your-capture.pcap

# Security audit with a focused profile
cargo run -p fireshark-cli -- audit --profile security your-capture.pcap

# Query the synthetic macOS trace and inspect the TLS evidence
cargo run -p fireshark-cli -- history fixtures/smoke/apple-history.pcapng --app Trace
cargo run -p fireshark-cli -- detail fixtures/smoke/apple-history.pcapng 5

# Security audit with custom packet limit
cargo run -p fireshark-cli -- audit --max-packets 500000 large-capture.pcap

# Hand off a case with its original capture and replay the recorded queries
cargo run -p fireshark-cli -- case export your-capture.pcap case.json --profile security --filter tcp
cargo run -p fireshark-cli -- case verify your-capture.pcap case.json

# Multi-criteria search (combinable flags)
cargo run -p fireshark-cli -- search your-capture.pcap --protocol TCP --port 443
cargo run -p fireshark-cli -- search your-capture.pcap --source 192.168.1.0 --has-issues
cargo run -p fireshark-cli -- search fixtures/smoke/apple-history.pcapng --text Resolver

# TLS certificate extraction (requires tshark)
cargo run -p fireshark-cli -- certificates your-capture.pcap

# Compare two captures (new/missing hosts, protocols, ports)
cargo run -p fireshark-cli -- diff baseline.pcap suspect.pcap

# JSON export (JSONL: one JSON object per line, no color codes)
cargo run -p fireshark-cli -- summary your-capture.pcap --json
cargo run -p fireshark-cli -- search your-capture.pcap --protocol DNS --json
cargo run -p fireshark-cli -- certificates your-capture.pcap --json

# Unfiltered summary, stats and diff accept --backend tshark
cargo run -p fireshark-cli -- summary --backend tshark your-capture.pcap
```

### Display Filters

Run `fireshark fields` to discover [native filter fields](docs/reference/display-filters.md#supported-fields)
and operators. Use `fireshark fields dns.answer --json` for one definition.

```bash
# Filter by protocol
cargo run -p fireshark-cli -- summary capture.pcap -f "tcp"

# Filter by port
cargo run -p fireshark-cli -- summary capture.pcap -f "port 443"

# Complex expressions
cargo run -p fireshark-cli -- summary capture.pcap -f "tcp and port 443 and ip.ttl > 64"

# Address filtering with CIDR
cargo run -p fireshark-cli -- summary capture.pcap -f "src 10.0.0.0/8"
cargo run -p fireshark-cli -- summary fixtures/smoke/icmp-details.pcap -f "host 2001:db8::/32"

# Boolean field checks
cargo run -p fireshark-cli -- summary capture.pcap -f "tcp.flags.syn and not tcp.flags.ack"

# DNS queries only
cargo run -p fireshark-cli -- summary capture.pcap -f "dns and not dns.qr"

# DNS by transaction ID
cargo run -p fireshark-cli -- summary capture.pcap -f "dns.id == 0x1234"

# DNS NXDOMAIN responses
cargo run -p fireshark-cli -- summary capture.pcap -f "dns.rcode == 3"

# TLS handshakes
cargo run -p fireshark-cli -- summary capture.pcap -f "tls"

# TLS ClientHello only
cargo run -p fireshark-cli -- summary capture.pcap -f "tls.handshake.type == 1"

# TLS by cipher suite
cargo run -p fireshark-cli -- summary capture.pcap -f "tls.cipher_suite == 0x1301"

# HTTP requests
cargo run -p fireshark-cli -- summary capture.pcap -f "http"

# HTTP by method
cargo run -p fireshark-cli -- summary capture.pcap -f 'http.method contains "POST"'

# HTTP by URI
cargo run -p fireshark-cli -- summary capture.pcap -f 'http.uri contains "/api"'

# HTTP by host
cargo run -p fireshark-cli -- summary capture.pcap -f 'http.host contains "example.com"'

# HTTP by status code
cargo run -p fireshark-cli -- summary capture.pcap -f "http.status_code == 200"

# HTTP by content type
cargo run -p fireshark-cli -- summary capture.pcap -f 'http.content_type contains "json"'

# Wi-Fi frames of one access point
cargo run -p fireshark-cli -- summary capture.pcap -f "wlan.bssid == 02:00:00:00:00:01"

# Filter by stream ID (conversation)
cargo run -p fireshark-cli -- summary capture.pcap -f "tcp.stream == 0"
cargo run -p fireshark-cli -- summary capture.pcap -f "udp.stream == 1"

# String filter: case-insensitive substring match
cargo run -p fireshark-cli -- summary capture.pcap -f 'dns.qname contains "evil"'

# String filter: regex match
cargo run -p fireshark-cli -- summary capture.pcap -f 'tls.sni matches ".*\.example\.com"'

# Several ports, addresses or names
cargo run -p fireshark-cli -- summary capture.pcap -f 'tcp.port in {80, 443, 8080}'

# Bits of a number: SYN set and ACK not set
cargo run -p fireshark-cli -- summary capture.pcap -f 'tcp.flags & 0x12 == 0x02'

# Raw bytes of the frame: 2 bytes from offset 12
cargo run -p fireshark-cli -- summary capture.pcap -f 'frame[12:2] == 86:dd'
```

### Follow a Stream

```bash
# Show all packets in TCP/UDP conversation 0
cargo run -p fireshark-cli -- follow capture.pcap 0

# Show reassembled TCP payload as hex dump (requires tshark)
cargo run -p fireshark-cli -- follow capture.pcap 0 --payload

# Show HTTP request/response for a stream (requires tshark)
cargo run -p fireshark-cli -- follow capture.pcap 0 --http
```

```text
Stream 0: TCP 192.0.2.10:51514 ↔ 198.51.100.20:443
3 packets, 162 bytes, duration 0.200s
──────────────────────────────────────
   1  2024-01-15T10:30:45.123Z  TCP    192.0.2.10:51514       -> 198.51.100.20:443        54
   2  2024-01-15T10:30:45.200Z  TCP    198.51.100.20:443      -> 192.0.2.10:51514         54
   3  2024-01-15T10:30:45.300Z  TCP    192.0.2.10:51514       -> 198.51.100.20:443        54
```

### Packet Detail

```bash
cargo run -p fireshark-cli -- detail capture.pcap 1
```

Shows a decoded layer tree with field values and a color-coded hex dump where each byte is colored by its protocol layer.

## Workspace Layout

| Crate | Purpose |
|-------|---------|
| `fireshark-core` | Domain types (`Frame`, `Packet`, `Layer`, `Pipeline`, `StreamTracker`, `TrackingPipeline`), summaries, decode issues |
| `fireshark-file` | pcap and pcapng ingestion with timestamp/length extraction |
| `fireshark-dissectors` | Typed protocol decoders, including long headers and client hellos of QUIC v1 and v2 |
| `fireshark-filter` | Display filter language: lexer, parser, evaluator (including `tcp.stream`/`udp.stream`, `contains`/`matches` string operators) |
| `fireshark-monitor` | Shared worker, flow history and encrypted packet recording |
| `fireshark-collector` | Isolated macOS libpcap helper |
| `fireshark-cli` | 16 CLI commands including `fields`, `monitor`, `index`, `history`, `services`, `changes`, `case`, `summary`, `detail`, `stats`, `issues`, `audit`, `follow`, `diff`, `search`, `certificates` |
| `fireshark-backend` | Backend abstraction, `AnalyzedCapture`, `AuditEngine`, native pipeline and tshark subprocess adapters |
| `fireshark-tshark` | tshark subprocess discovery, execution, and output normalization |
| `fireshark-mcp` | MCP server (37 tools) for LLM-driven capture analysis, security audits, stream reassembly, certificate extraction, finding escalation, and capture comparison |

Other directories:

- `apps/Fireshark/` — native SwiftUI viewer for macOS
- `fixtures/` — handcrafted binary fixtures and smoke captures for testing
- `fuzz/` — cargo-fuzz targets for Ethernet decoding, capture reading and QUIC client hellos
- `docs/` — design specs and implementation plans

## MCP Server

The MCP server supports offline packet analysis, security audits and optional operator-authorized monitoring. Capture sessions use the native backend. TShark runs on demand for payload and certificate tools. Open a file once and reuse its session ID for queries. For complete tool reference, see [MCP Server Reference](docs/references/mcp-server.md).

```bash
cargo run -p fireshark-mcp -- --capture fixtures/smoke/minimal.pcap
```

| Family | Tools |
|--------|-------|
| Session | `open_capture`, `describe_capture`, `close_capture` |
| Packet queries | `list_packets`, `get_packet`, `search_packets`, `list_decode_issues`, `summarize_protocols`, `top_endpoints` |
| Streams | `list_streams`, `get_stream`, `get_stream_payload` |
| Capture overview | `summarize_capture`, `list_services` |
| Comparison | `list_changes`, `compare_captures` |
| Process history | `process_history` |
| [Monitoring](docs/monitoring.md) | `start_monitor`, `monitor_status`, `stop_monitor`, `monitor_flows`, `packet_window`, `pin_incident`, `export_incident` |
| Disk-backed captures | `build_index`, `verify_index`, `query_index`, `index_packet`, `audit_index` |
| Cases | `export_case`, `verify_case` |
| Audit | `audit_capture`, `list_findings`, `explain_finding`, `escalate_finding` |
| TLS | `get_certificates` |

Without [operator grants](docs/references/mcp-server.md#offline-grants), only tool and field discovery is available. Use [visibility profiles](docs/references/mcp-server.md#visibility-profiles) to limit what the client can query and see. Existing capture grants default to full access. Replace `/tmp/traffic.pcap` below with the path to your selected capture. File sessions use stdio, a configurable packet limit (default 100k), up to 8 concurrent sessions and a 15-minute idle timeout. Monitoring requires an operator grant and has independent limits.

### Connecting to Claude Code

Add fireshark as an MCP server so Claude can analyze packet captures during conversations:

```bash
# From the fireshark repo root — build first
cargo build -p fireshark-mcp --release

# Add to Claude Code
claude mcp add fireshark -- ./target/release/fireshark-mcp --capture /tmp/traffic.pcap
```

Or add manually to `~/.claude/mcp.json`:

```json
{
  "mcpServers": {
    "fireshark": {
      "args": ["--capture", "/tmp/traffic.pcap"],
      "command": "/path/to/fireshark/target/release/fireshark-mcp"
    }
  }
}
```

Claude can then use fireshark tools directly:

> "Open `/tmp/traffic.pcap` and tell me what's in it"
>
> → Claude calls `open_capture`, `summarize_capture`, then drills into findings with `list_findings` and `get_packet`

### Connecting to Codex

Add to your Codex MCP configuration (typically `codex-mcp.json` or equivalent):

```json
{
  "servers": {
    "fireshark": {
      "args": ["--capture", "/tmp/traffic.pcap"],
      "command": "/path/to/fireshark/target/release/fireshark-mcp",
      "transport": "stdio"
    }
  }
}
```

### Generic MCP Clients

Spawn `fireshark-mcp` as a local stdio subprocess. Use `server/discover` for MCP 2026-07-28 or an `initialize` handshake for older clients. See the [connection and tool contract](docs/references/mcp-server.md#generic-mcp-clients). On macOS 26, run `just mcp-swift-test` to exercise the Swift SDK against the bundled sample.

### Example LLM Workflow

A typical analysis session through MCP:

1. **Open** — `open_capture({ path: "/tmp/traffic.pcap" })` → session_id, packet count, protocol breakdown
2. **Summarize** — `summarize_capture({ session_id })` → protocols, top endpoints, streams, findings count
3. **Audit** — `audit_capture({ session_id, profile: "security" })` → security findings with evidence
4. **Drill down** — `get_packet({ session_id, packet_index: 42 })` → full layer decode for a suspicious packet
5. **Filter** — `list_packets({ session_id, filter: "tls and tls.handshake.type == 1" })` → all TLS ClientHellos
6. **Stream** — `get_stream({ session_id, stream_id: 5 })` → follow a conversation
7. **Reassemble** — `get_stream_payload({ session_id, stream_id: 5 })` → reassembled TCP payload hex dump
8. **Certificates** — `get_certificates({ session_id })` → TLS certificate details (subject CN, SAN DNS, org)
9. **Escalate** — `escalate_finding({ session_id, finding_id: "f1", notes: "confirmed C2 beacon" })` → mark finding for review
10. **Close** — `close_capture({ session_id })` → free resources

### Capture Size Limits

| Surface | Packet limit | Behavior |
|---------|-------------|----------|
| `summary`, `detail`, `stats`, `issues`, `follow`, `search`, `services`, `changes` | None -- streaming | Processes any capture size |
| `audit`, `case`, `history` | 100,000 (configurable via `--max-packets`) | Rejects capture if exceeded |
| `index` and disk-backed MCP tools | 1–1,024 sources, 16 MiB per frame | Query pages up to 1,000 rows |
| In-memory MCP sessions | 100,000 (configurable via `max_packets` parameter in `open_capture`) | Rejects capture if exceeded |
| tshark backend | 1 GiB of tshark output | Reports an error if exceeded |

For large captures use `fireshark index` or the disk-backed MCP tools. The ordinary `audit` command streams findings from a temporary SQLite index. The `case`, `history` and MCP `open_capture` workflows retain decoded packets in memory.

To analyze larger captures:

```bash
fireshark index build trace.sqlite first.pcapng second.pcapng
fireshark index query trace.sqlite --name example.com --limit 25

# Single-file audit with a temporary index
fireshark audit --max-packets 500000 large-capture.pcap
```

For MCP, pass `max_packets` when opening:
```json
{ "path": "/tmp/large.pcap", "max_packets": 500000 }
```

## Development

Builds use Rust, `cargo`, [`just`](https://github.com/casey/just) and a C compiler for bundled SQLite. On macOS, install the Command Line Tools.

```bash
just fmt          # cargo fmt --all
just fmt-check    # cargo fmt --all -- --check
just clippy       # cargo clippy --workspace --all-targets -- -D warnings
just test         # cargo test --workspace
just check        # all of the above
just viewer-test  # native viewer on macOS 26+
just mcp-swift-test  # Swift SDK 1.0 against the local Rust MCP server
```

### Fuzz Testing

Run the [weekly synthetic replay](fuzz/README.md#scheduled-regression-replay)
locally with stable Rust and Python 3.11 or later.

```bash
python3 -B scripts/robustness.py
```

## Phases

| Phase | Focus | Status |
|-------|-------|--------|
| **Crawl** | Offline capture parsing, dissection, CLI, MCP server, display filters, stream tracking | Complete |
| **Walk** | tshark backend, capture comparison, JSON export, checksum validation (IPv4+IPv6), tshark stream reassembly, TLS certificate extraction | Complete |
| **Run** | String filters, audit profiles, HTTP dissector, finding escalation, IPv6 extension headers, DNS compression pointers, RFC compliance hardening, CLI/MCP feature parity | Complete |
| **v0.11** | Forensic correctness, reliable reassembly, evidence-based audit and case verification | Included in v1.0.0 |
| **v0.12** | Apple trace import and offline process history | Included in v1.0.0 |
| **v0.13** | Indexed local history and large captures | Included in v1.0.0, hardware comparison pending |
| **v1.0** | Monitoring, BPF capture filters and bounded packet recording | Included in v1.0.0, live recording experimental |
| **v1.1–2.0** | Native macOS timeline, behavioral comparisons and optional local AI assistance | Planned |

## Design Rules

- File parsing stays separate from protocol dissection
- Decoding favors explicit, typed layers over ad hoc byte inspection
- APIs support streaming/iteration instead of forcing full-file loading
- Features are added in vertical slices, not as large speculative frameworks
- MCP view types stay in `fireshark-mcp` — domain logic (audit, analysis) lives in `fireshark-backend`
- CLI does not depend on MCP — shared logic accessed via `fireshark-backend`

## Documentation

Start at the [documentation index](docs/README.md) to
[investigate the sample](docs/tutorials/first-investigation.md),
[hand off a case](docs/guides/case-handoff.md) or
[contribute a protocol](docs/development/contributing.md#4-how-to-add-a-new-protocol-dissector).

| Document | Audience |
|----------|----------|
| [Architect Guide](docs/architecture/system.md) | System architecture, crate boundaries, design decisions, extension points |
| [Developer Guide](docs/development/contributing.md) | Getting started, adding protocols/filters/commands, code patterns |
| [Mac viewer](apps/Fireshark/README.md) | Install, open captures, switch appearance, filter packets and inspect decoded layers |
| [Release notes](docs/releases/v1.0.0.md) | Downloads, changes since v0.9.0 and known limits |
| [User Guide](docs/guides/analysis.md) | CLI commands, display filter reference, MCP tool guide, backend selection |
| [Tester Guide](docs/development/testing.md) | Test architecture, fixtures, coverage by crate, fuzz workflow |
| [DevOps Guide](docs/development/ci.md) | CI pipeline, release checklist, dependency inventory |
| [Ops Guide](docs/guides/operations.md) | Deployment, MCP server operation, runtime requirements, troubleshooting |
| [MCP Server Reference](docs/references/mcp-server.md) | MCP installation, all 37 tools with parameters, example workflow |
| [CLI / MCP Feature Parity](docs/references/feature-parity.md) | Side-by-side comparison of CLI and MCP capabilities |
| [RFC Compliance Audit](docs/references/rfc-compliance-audit.md) | Canonical RFC-level protocol compliance audit summary and source list |
| [Roadmap](docs/ROADMAP.md) | Release sequence, recording trial and measurement targets |
| [Architecture review and decisions](docs/architecture/README.md) | Evidence, target design, engineering standards and implementation epics |

## License

The [Fireshark Noncommercial License](LICENSE) permits noncommercial use,
modification and redistribution. Commercial use, including internal business
operations and paid analysis services, requires separate permission.

Earlier versions released under Apache-2.0 retain their original terms.
Third-party software and data retain their own licenses, see [`COPYRIGHT`](COPYRIGHT).

Copyright 2026 Hendrik Reh <hendrik.reh@blacksmith-consulting.ai>. See [`COPYRIGHT`](COPYRIGHT).

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
