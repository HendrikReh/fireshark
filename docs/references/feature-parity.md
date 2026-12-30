# CLI / MCP Feature Parity

This table covers the source checkout. [v1.0.3](../releases/v1.0.3.md) shipped 13 commands and 34 tools. The [unreleased changes](../../CHANGELOG.md#unreleased) add `services`, `changes`, `fields`, `list_services`, `list_changes` and `list_fields`.

The CLI and MCP server share the same monitoring worker. Only the optional macOS capture helper opens a live interface.

## Parity Matrix

| Capability | CLI | MCP | Status |
|---|---|---|---|
| Backend selection | `summary` without a filter, `stats` and `diff` accept `--backend tshark`. `follow --payload` and `follow --http` imply it and also accept it explicitly. | `open_capture` accepts only `native` | CLI only |
| Native field discovery | `fields` | `list_fields` | Parity |
| Packet listing with display filter | `summary -f` | `list_packets` | Parity |
| Packet detail | `detail` (layer tree + color hex dump) | `get_packet` (structured JSON) | Parity (different format) |
| Capture statistics | `stats` | `summarize_capture` + `summarize_protocols` + `top_endpoints` | Parity |
| Decode issue listing | `issues` | `list_decode_issues` | Parity |
| Process and app history | `history` | `process_history` | Parity |
| Connections and lookups by service or app | `services` | `list_services` | Parity |
| Changes by app and server between two recordings | `changes` | `list_changes` | Parity |
| Disk-backed captures | `index` | `build_index`, `verify_index`, `query_index`, `index_packet`, `audit_index` | Parity |
| Monitoring and retention | `monitor` | [Monitoring](mcp-server.md#monitoring) | CLI generates keys locally. MCP uses a fixed operator grant. |
| Offline case handoff | `case export`, `case verify` | `export_case`, `verify_case` | Both support [replay and signature reports](compatibility.md#case-reports-and-attestations) |
| Sign a reviewed case | `case sign` | — | Publisher keys stay with the local operator |
| Security audit | `audit --profile` | `audit_capture` with profile | Parity |
| Stream follow | `follow <id>` | `get_stream` | Parity |
| Stream reassembly | `follow --payload`, `follow --http` | `get_stream_payload` | Parity |
| Hosts, protocols and ports in two captures | `diff` | `compare_captures` | Parity |
| Multi-criteria search | `search` | `search_packets` | Parity |
| TLS certificates | `certificates` | `get_certificates` | Parity |
| JSON export | `--json` on most commands | All tools return JSON | Parity |
| Display filter | `-f` flag | `filter` parameter | Parity |
| Color hex dump | `detail` command | N/A | CLI only |
| Finding escalation | N/A | `escalate_finding` | MCP only (session-based) |
| Finding explanation | N/A (shown in `audit` output) | `explain_finding` | MCP only |
| Capture description | Embedded in `stats` | `describe_capture` | Minor gap |
| Session management | N/A (stateless) | `open_capture`, `close_capture` | MCP only (by design) |

## Design Rationale

**CLI-only: Color hex dump** — The `detail` command renders a color-coded hex dump where each byte is colored by its protocol layer (Ethernet, IPv4, TCP, etc.). This is a visual feature that doesn't translate to JSON. The MCP `get_packet` tool returns structured layer data instead.

**MCP-only: Finding escalation** — `escalate_finding` marks a finding as escalated with analyst notes. This is inherently session-based: the escalation persists for the lifetime of the MCP session so subsequent queries reflect it. The CLI is stateless — each invocation is independent — so escalation has no place.

**MCP-only: Session management** — The MCP server maintains sessions because LLM-driven analysis is iterative (open → query → drill → audit → close). The CLI processes captures in a single invocation.

## Command Reference

Verify the command list with `fireshark --help`. Exclude generated help and the private viewer command `browse`. Compare the tool names with [MCP discovery](mcp-server.md#generic-mcp-clients) via `tools/list`. TShark is required for reassembled payloads and certificates in both interfaces.

<a name="cli-15-commands"></a>

### CLI (16 commands)

| Command | Purpose |
|---------|---------|
| `fields` | List native filter fields, operators and protocol keywords |
| `summary` | List packets with color-coded protocol summary |
| `detail` | Inspect a single packet (layer tree + hex dump) |
| `stats` | Capture statistics (packets, streams, protocols, endpoints) |
| `issues` | List decode issues |
| `audit` | Run security audit heuristics |
| `monitor` | Control authorized recording, inspect history and preserve incidents |
| `index` | Build and verify disk-backed indexes, query and audit frames |
| `history` | Query offline process and application observations |
| `services` | Group connections and DNS lookups by service or app, with failures |
| `changes` | Show what each app does differently in the second of two recordings |
| `case` | Export or sign a JSON manifest, verify it against the original source and check an optional signature |
| `follow` | Follow a TCP/UDP stream (with optional reassembly) |
| `diff` | Compare the hosts, protocols and ports of two capture files |
| `search` | Multi-criteria packet search |
| `certificates` | Extract TLS certificates (requires tshark) |

<a name="mcp-36-tools"></a>

### MCP (37 tools)

| Family | Tools |
|--------|-------|
| Filter vocabulary | `list_fields` |
| Session | `open_capture`, `describe_capture`, `close_capture` |
| Packet queries | `list_packets`, `get_packet`, `search_packets`, `list_decode_issues`, `summarize_protocols`, `top_endpoints` |
| Streams | `list_streams`, `get_stream`, `get_stream_payload` |
| Overview | `summarize_capture`, `list_services` |
| Comparison | `list_changes`, `compare_captures` |
| Process history | `process_history` |
| [Monitoring](../monitoring.md) | `start_monitor`, `monitor_status`, `stop_monitor`, `monitor_flows`, `packet_window`, `pin_incident`, `export_incident` |
| Disk-backed captures | `build_index`, `verify_index`, `query_index`, `index_packet`, `audit_index` |
| Cases | `export_case`, `verify_case` |
| Audit | `audit_capture`, `list_findings`, `explain_finding`, `escalate_finding` |
| TLS | `get_certificates` |

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
