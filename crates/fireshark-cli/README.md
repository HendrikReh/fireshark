# fireshark-cli

Command-line interface for the fireshark packet analyzer.

## Overview

Run `fireshark --help` for the [public command list](../../docs/references/feature-parity.md#command-reference). This checkout adds `services`, `changes` and `fields` to the 13 commands in v1.0.3. See [unreleased changes](../../CHANGELOG.md#unreleased) for versioned stats output and viewer updates. The private `browse` command serves the Mac app.

Run `fireshark --version` to identify a release. See [monitoring](../../docs/monitoring.md) for opt-in recording and the [user guide](../../docs/guides/analysis.md) for process history and offline cases.

## Commands

### `fields`

List native protocol keywords, fields and operators without a recording.
Use `fireshark fields tcp.port` to inspect one name or `fireshark fields --json`
for the [complete catalog](../../docs/reference/display-filters.md#supported-fields).

### `monitor`

See [monitoring](../../docs/monitoring.md) for recording grants, replay and incident export.

### `search`

Combine protocol, address, text and display filter criteria. See `fireshark search --help`.

### `certificates`

Extract TLS certificate information using TShark with `fireshark certificates capture.pcap`.

### `index`

[Build, verify and query indexes](../../docs/guides/analysis.md#index-large-captures) over multiple captures. `index detail` seeks directly to a frame. `index audit` pages findings.

### `summary`

List packets with Wireshark-style protocol coloring.

```bash
fireshark summary capture.pcap
fireshark summary capture.pcap -f "tcp and port 443"
```

Output: one line per packet with index, timestamp (ISO 8601 UTC), protocol, source, destination, and length. Each row is colored by protocol (TCP=green, UDP=blue, ARP=yellow, ICMP=cyan, DNS=magenta, TLS=bright green, HTTP=bright cyan).

### `detail`

Inspect a single packet with decoded layer tree and color-coded hex dump.

```bash
fireshark detail capture.pcap 1
```

Output: header line, indented layer fields for each protocol (including DNS transaction ID, query/response, opcode, and question/answer counts), then a hex dump where each byte is colored by its protocol layer with a legend at the bottom.

### `follow`

Show all packets belonging to a TCP/UDP conversation by stream ID.

```bash
fireshark follow capture.pcap 0

# Show reassembled TCP payload as hex dump (requires tshark)
fireshark follow capture.pcap 0 --payload

# Show HTTP request/response for a stream (requires tshark)
fireshark follow capture.pcap 0 --http
```

Output: stream header (protocol, endpoints, packet/byte count, duration), then a color-coded packet listing of every packet in the conversation. With `--payload`, shows the reassembled TCP payload as a hex dump. With `--http`, shows the HTTP request/response.

### `stats`

Print capture statistics: packet count, stream count, duration, protocol distribution, and top endpoints.

```bash
fireshark stats capture.pcap
fireshark stats capture.pcap --json
fireshark stats capture.pcap --json --json-version 1
```

The default stats JSON schema is 2. `stream_count` and `skipped_frames`
are nullable. Version 1 reproduces the unversioned format with zero
placeholders. See [Reading stats JSON](../../docs/guides/analysis.md#reading-stats-json)
for the migration steps and examples.

### `issues`

List all decode issues (truncated/malformed) across the capture.

```bash
fireshark issues capture.pcap
```

### `audit`

Run heuristic security analysis: scan detection, suspicious ports, cleartext credentials, DNS tunneling.

```bash
fireshark audit capture.pcap

# Run only security-focused heuristics
fireshark audit --profile security capture.pcap

# Run only DNS-focused heuristics
fireshark audit --profile dns capture.pcap

# Run only quality-focused heuristics
fireshark audit --profile quality capture.pcap
```

Available profiles: `security`, `dns`, `quality`. Omitting `--profile` runs all heuristics.

### `history`

Query [process and app history](../../docs/guides/analysis.md#investigate-a-process-on-macos) with `fireshark history trace.pcapng --process TraceHelper --json`.

### `services`

List connections and their DNS lookups [by service](../../docs/guides/analysis.md#group-a-capture-by-service), and show which of them failed.

```bash
fireshark services capture.pcap
fireshark services capture.pcap --failures
fireshark services capture.pcapng --by app --json
```

### `changes`

Show what each app does differently [in the second of two recordings](../../docs/guides/analysis.md#see-what-changed-between-two-recordings).

```bash
fireshark changes before.pcapng after.pcapng
fireshark changes before.pcapng after.pcapng --app Zoom --json
```

### `case`

Save metadata, queries and findings to a new manifest. Keep the original capture alongside it for [verification](../../docs/guides/case-handoff.md#export-and-verify-an-offline-case).

```bash
fireshark case export capture.pcap case.json --profile security --filter tcp
fireshark case verify capture.pcap case.json
```

Use `case verify --report` to separate replay from signature status.
[Signing and verification](../../docs/guides/case-handoff.md#check-a-publisher-signature)
use a detached attestation and an independently obtained public key.

### `diff`

Compare two capture files to identify new/missing hosts, protocols, and ports. Use [`changes`](#changes) to compare by app and server.

```bash
fireshark diff baseline.pcap suspect.pcap
```

### `--json` Flag

Output JSONL (one JSON object per line, no color codes) on supported commands:

```bash
fireshark summary capture.pcap --json
fireshark stats capture.pcap --json
fireshark issues capture.pcap --json
fireshark audit capture.pcap --json
```

## Modules

| Module | Purpose |
|--------|---------|
| `summary.rs` | Summary command with optional display filter |
| `detail.rs` | Detail command with layer tree rendering |
| `follow.rs` | Follow stream command: packets by conversation ID |
| `stats.rs` | Capture statistics: packets, streams, duration, protocols, endpoints |
| `issues.rs` | Decode issue listing |
| `field_list.rs` | Native display filter discovery |
| `services.rs` | Connections and DNS lookups by service or app |
| `audit.rs` | Security audit heuristics |
| `browse.rs` | Hidden `browse` command: one session per file for the Mac app |
| `diff.rs` | Capture comparison: new/missing hosts, protocols, ports |
| `hexdump.rs` | Color-coded hex dump formatter |
| `color.rs` | Protocol-to-color mapping (Wireshark-inspired) |
| `monitor.rs`, `index.rs` | Authorized monitoring and disk-backed captures |
| `history.rs`, `case.rs` | Process queries and case handoff |
| `search.rs`, `certificates.rs` | Native search and TShark certificate extraction |
| `changes.rs` | Recording comparisons by app and service |
| `json.rs` | Output types. Summary timestamps use `fireshark_core::format_utc`. |

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
