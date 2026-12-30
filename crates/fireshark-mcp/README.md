# fireshark-mcp

Local MCP server for offline packet analysis, security audits and optional grant-scoped monitoring.

## Overview

Exposes fireshark's capture analysis capabilities through the Model Context Protocol (MCP) over stdio transport. An LLM client opens a capture file, receives a session ID, and uses it for follow-up queries about packets, protocols, endpoints, security findings, and capture comparisons.

## Usage

```bash
cargo run -p fireshark-mcp
```

Run `fireshark-mcp --version` to check the release. The server speaks MCP over stdin/stdout. It supports 2026-07-28 discovery and older initialization handshakes. All 36 tools advertise output schemas and side-effect hints. Use `just mcp-swift-test` on macOS 26+ to exercise the [offline Swift client](../../docs/references/mcp-server.md#generic-mcp-clients).

## Tools

### Disk-backed captures

`build_index`, `verify_index`, `query_index`, `index_packet` and `audit_index` use local SQLite indexes independently of `open_capture`. See the [MCP reference](../../docs/references/mcp-server.md#disk-backed-captures).

### Session Management

| Tool | Description |
|------|-------------|
| `open_capture` | Open a pcap/pcapng file, decode all packets, return session metadata |
| `describe_capture` | Get capture summary: packet count, protocol breakdown, top endpoints |
| `close_capture` | Close a session and free resources |

### Packet Queries

| Tool | Description |
|------|-------------|
| `list_packets` | Paginated packet summaries with optional protocol/issue filters |
| `get_packet` | Full packet detail with all layer fields and decode issues |
| `search_packets` | Search packets by protocol, address, port, text, or issues |
| `list_decode_issues` | Paginated decode issues with optional kind filter |
| `summarize_protocols` | Protocol distribution across the capture |
| `top_endpoints` | Most active endpoints by packet count |

### Streams

| Tool | Description |
|------|-------------|
| `list_streams` | Paginated TCP/UDP conversation stream metadata |
| `get_stream` | All packets in a single conversation with stream metadata |
| `get_stream_payload` | Reassembled TCP payload for a stream (requires tshark backend) |

### Capture Overview

| Tool | Description |
|------|-------------|
| `summarize_capture` | Single-call capture summary: packets, streams, protocols, endpoints, timestamps, audit findings |
| `list_services` | Connections, DNS lookups and plaintext HTTP requests [by service or app](../../docs/references/mcp-server.md#list_services), with failures |

### Offline Cases

Use `process_history` to [query an open snapshot](../../docs/references/mcp-server.md#process-history) by process, role or app candidate.

| Tool | Purpose |
|------|---------|
| `export_case` | Return the session's [JSON manifest](../../docs/references/mcp-server.md#offline-cases) without notes or payload bytes |
| `verify_case` | Compare the digest and replay the recorded queries against a session. Open a fresh session to check the file on disk. |

### Comparison

| Tool | Description |
|------|-------------|
| `list_changes` | What each app does [differently in the later of two sessions](../../docs/references/mcp-server.md#list_changes): new servers, servers that fail now, much more data sent, first unencrypted web requests |
| `compare_captures` | Compare two open sessions to identify new/missing hosts, protocols, and ports |

### Security Audit

| Tool | Description |
|------|-------------|
| `audit_capture` | Run heuristic security analysis (scan detection, suspicious ports, cleartext credential exposure, DNS tunneling detection). Accepts optional `profile` parameter: `"security"`, `"dns"`, or `"quality"`. Default (no profile) runs all heuristics |
| `list_findings` | List audit findings with severity and evidence |
| `explain_finding` | Get detailed explanation of a specific finding |
| `escalate_finding` | Mark a finding as escalated with optional notes for investigation tracking |

### TLS

| Tool | Description |
|------|-------------|
| `get_certificates` | Return TLS certificate details with original frame references and decoded packet indexes. Requires TShark and an unchanged source file. |

For complete tool documentation including parameters and examples, see [MCP Server Reference](../../docs/references/mcp-server.md).

## Constraints

- Stdio transport only (no HTTP/WebSocket)
- Offline captures only (no live capture)
- 100,000 packet limit per capture
- 8 concurrent sessions maximum
- 15-minute idle session timeout
- Paginated query tools clamp `limit` to 1,000 results per call

## Architecture

| Module | Purpose |
|--------|---------|
| `server.rs` | MCP server with tool routing |
| `tools.rs` | Tool handler implementations |
| `session.rs` | Session lifecycle management |
| `analysis.rs` | Capture loading and analysis |
| `query.rs` | Packet query and filtering logic |
| `audit.rs` | Security heuristic engine (8 heuristics: decode issues, unknown traffic, scan activity, suspicious ports, cleartext credentials, DNS tunneling, NXDOMAIN storm, connection anomalies) with finding escalation support |
| `model.rs` | Serializable view types for MCP responses |
| `filter.rs` | Shared filter utilities |

---

**Version:** 1.0.3 | **Last updated:** 2026-12-26 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
