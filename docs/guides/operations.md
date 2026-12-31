# Fireshark Operations Guide

## Table of Contents

- [Deployment](#deployment)
- [Runtime Requirements](#runtime-requirements)
- [CLI Operation](#cli-operation)
- [MCP Server Operation](#mcp-server-operation)
- [Resource Usage](#resource-usage)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)

## Deployment

Both native binaries include SQLite. Build them with the platform C compiler and Rust toolchain.

```bash
# Build the CLI binary
cargo build --release -p fireshark-cli

# Build the MCP server binary
cargo build --release -p fireshark-mcp
```

Release binaries are located at:

- `target/release/fireshark` -- CLI tool
- `target/release/fireshark-mcp` -- MCP server

Copy the binary to the target host. No installer, no package manager, no runtime needed.

### Build Requirements

- Rust toolchain 1.89 or newer
- `cargo` (ships with Rust)
- A C compiler for bundled SQLite, supplied by the Command Line Tools on macOS

## Runtime Requirements

| Requirement | CLI | MCP Server |
|-------------|-----|------------|
| Config files | None | None |
| Database | Bundled SQLite | Bundled SQLite |
| Network access | None | None |
| Filesystem | Read captures, write temporary audits or explicit indexes | Read selected captures and indexes, create explicitly granted new indexes |
| stdin/stdout | Normal terminal I/O | MCP stdio transport |
| Environment variables | None required | None required |

Fireshark is a zero-configuration tool. Point it at a pcap/pcapng file and it works.

### Optional: tshark Runtime Dependency

tshark (Wireshark's command-line tool) is **not required** for basic operation. Fireshark's native Rust dissectors handle all analysis by default.

Install TShark to select `--backend tshark` for unfiltered `summary`, `stats` or `diff`. Both `follow --payload` and `follow --http` select TShark automatically or accept explicit `--backend tshark`. The CLI `certificates` command also requires TShark. MCP `open_capture` accepts only `native`. Its `get_stream_payload` and `get_certificates` tools require TShark separately.

```bash
fireshark summary --backend tshark capture.pcap
```

**Discovery order:**

1. `tshark` on the system `PATH`
2. `/Applications/Wireshark.app/Contents/MacOS/tshark` (macOS Wireshark.app bundle)
3. `/usr/local/bin/tshark`
4. `/usr/bin/tshark`

**Minimum version:** 3.0.0. Fireshark checks the tshark version at invocation time and rejects older versions.

If discovery fails, commands requiring TShark return an error. Native summaries, audit and session queries continue to work.

## CLI Operation

The [command reference](../references/feature-parity.md#command-reference) lists the full CLI. Common commands follow.

```bash
# List all packets with color-coded protocol summary
fireshark summary <capture.pcap> [-f "filter expression"]

# Show detailed decode of a single packet (1-indexed)
fireshark detail <capture.pcap> <packet-number>

# Show all packets in a TCP/UDP conversation by stream ID
fireshark follow <capture.pcap> <stream-id>

# Capture statistics: packets, streams, duration, protocols, endpoints
fireshark stats <capture.pcap>

# List decode issues
fireshark issues <capture.pcap>

# Run security audit heuristics
fireshark audit <capture.pcap>

# Compare two captures (new/missing hosts, protocols, ports)
fireshark diff <baseline.pcap> <suspect.pcap>

# Examples of commands with JSON output. Check each command’s --help for flags.
fireshark summary <capture.pcap> --json
fireshark stats <capture.pcap> --json
fireshark issues <capture.pcap> --json
fireshark audit <capture.pcap> --json
```

Exit codes:

- `0` -- success
- `1` -- processing error (invalid file, bad filter expression, packet not found)
- `2` -- command-line usage error, such as an unknown option

Decode warnings (truncated/malformed packets) are printed to stderr but do not cause a non-zero exit.

## MCP Server Operation

The MCP server runs over stdio transport. It does not listen on a network socket. For installation and tool reference, see [MCP Server Reference](../references/mcp-server.md).

```bash
fireshark-mcp --capture /tmp/traffic.pcap
```

Replace the path with the selected capture. Without [operator grants](../references/mcp-server.md#offline-grants) the server allows discovery only. Connect from any MCP-compatible client (e.g., Claude Desktop, an LLM agent) by wiring its stdin/stdout to the server process.

### Session Limits

| Parameter | Value |
|-----------|-------|
| Transport | stdio only (no HTTP, no WebSocket) |
| Max concurrent sessions | 8 |
| Packets per capture | 100,000 by default, configurable via `max_packets` up to 1,000,000 |
| Idle session timeout | 15 minutes |
| Shared analysis reservations | [512 MiB per process by default](../references/mcp-server.md#analysis-budget-and-temporary-indexes) |

A session is created by calling `open_capture` with an authorized file path. The server returns a `session_id` for subsequent session queries. A temporary index belongs to its session. Durable indexes and monitoring have separate lifecycles. Sessions are closed explicitly with `close_capture` or automatically after 15 minutes of inactivity.

<a name="mcp-tool-families-36-tools"></a>

### MCP Tool Families (37 tools)

These are the tools in the checkout. [v1.0.3](../releases/v1.0.3.md) has 34 tools and predates `list_services`, `list_changes` and `list_fields`.

| Family | Tools |
|--------|-------|
| Filter vocabulary | `list_fields` |
| Session | `open_capture`, `describe_capture`, `close_capture` |
| Packet queries | `list_packets`, `get_packet`, `search_packets`, `list_decode_issues`, `summarize_protocols`, `top_endpoints` |
| Streams | `list_streams`, `get_stream`, `get_stream_payload` |
| Capture overview | `summarize_capture`, `list_services` |
| Comparison | `list_changes`, `compare_captures` |
| Process history | `process_history` |
| [Monitoring](../monitoring.md) | `start_monitor`, `monitor_status`, `stop_monitor`, `monitor_flows`, `packet_window`, `pin_incident`, `export_incident` |
| Disk-backed captures | `build_index`, `verify_index`, `query_index`, `index_packet`, `audit_index` |
| Cases | `export_case`, `verify_case` |
| Audit | `audit_capture`, `list_findings`, `explain_finding`, `escalate_finding` |
| TLS | `get_certificates` |

## Resource Usage

### Memory

Ordinary MCP sessions, case export and process history retain decoded packets.
The SQLite importer batches 8,192 records, keeps at most 4,096 active flows
and 256 metadata contexts in its Rust caches, and requests a 16 MiB SQLite
page cache. The indexed MCP tools open the index per call.

### CPU

CPU usage is bound during the decode phase. Parsing is single-threaded per capture. For the CLI, CPU usage spikes during file read and decode, then drops to zero during output. The MCP server decodes once on `open_capture` and serves queries from the in-memory representation.

### Disk

Ordinary audits use an unnamed temporary database with a disposable key.
Explicit builds publish a [protected index](analysis.md#index-large-captures).
Allow space for both generations during a rebuild. SQLite uses memory for
temporary sorting, which can add to peak memory on large groups.

### Protected storage

Choose a key and back it up before relying on an [index](analysis.md#index-large-captures)
or [flow history](../monitoring.md#flow-history). Both use SQLCipher. Keep the
database owner-only on a private local volume. A captured file, exported case,
plaintext packet export or independent backup keeps its own protection and
lifetime. Encryption leaves filenames, sizes and access times visible. Anyone
with both a database and its key can read it.

- The Mac viewer keeps recent paths in memory until cleared or quit. It removes
  its old plaintext recent list on launch. Viewer sessions do not create a key.
  MCP finding caches and escalation notes live in the session until close,
  idle eviction or process exit. Copy separately saved work to protected
  storage under your own retention policy.
- For unattended use, generate a private key with
  `fireshark monitor keygen /private/location/metadata.key` in an existing
  private directory. Set `FIRESHARK_STORAGE_KEY_FILE` to that absolute
  path for every CLI or MCP process using this key. Use a single-link,
  owner-only file containing 32 random bytes. Keep it outside the recording
  directory and separate from packet keys.
- On macOS, set `FIRESHARK_STORAGE_KEYCHAIN` to the account of an existing
  generic password for service `org.fireshark.storage`. The item must
  contain the 64 hexadecimal digits of a random 32-byte key. Provision and
  back up the item under the operator's login. Unlock the keychain and
  authorize the executable before use. A headless worker may be unable
  to present a keychain prompt. Set only one of the two variables.
- With neither selector, the first new durable write creates a private
  `~/.fireshark/metadata.key` under the operating user's home. Restrict
  `~/.fireshark` to mode 0700. This default shares a key across the user's
  indexes and flow databases. Use explicit keys for independent retention.
  An MCP client cannot select, rotate or delete the server's keys.

Stop recording and close all readers in the same directory before backup,
rotation or deletion. Keep a separate protected backup of the key and closed
database. To recover, restore the matching pair to private files and select the
original key. Run `fireshark index verify trace.sqlite` with the original
segments available or `fireshark monitor flows grant.json` with the matching
retention limits. Reading history expires old rows. A missing or wrong key
blocks access. Without a backup, rebuild an index from the originals at a new
destination. Lost history requires its original key.

To rotate one database, generate a different private key file. With the
current key still selected, run `fireshark index rotate-key trace.sqlite /private/location/next.key`
or `fireshark monitor rotate-history-key grant.json /private/location/next.key`.
Allow free space for the rollback journal. Select the new key for that database
and verify before retiring any old copy. Other databases and backups still
need their original key. Keep both keys if rotation is interrupted and
restore the backup if neither opens the database.

Explicit indexes persist until replaced or deleted. Use
`fireshark index delete trace.sqlite` or `fireshark monitor delete-history grant.json`
with the current key. These actions unlink the selected database and leave
keys, source captures, packet storage, backups, exports and monitor status
alone. Unlinking cannot guarantee physical erasure from snapshots or SSDs.

#### Storage cost

Run `cargo run --locked --release -p fireshark-backend --example storage_cost`
to compare identical synthetic writes with and without SQLCipher. On the M4 Pro
Mac, each run wrote 16,384 rows in one transaction, synced the file, then reopened
and read 100 rows. Values are medians of nine alternating pairs after one warm-up.

| Synthetic data | File bytes, plain → protected | Write and sync, ms | Reopen and page, ms |
|---|---:|---:|---:|
| Indexed frames | 2,510,848 → 2,555,904 | 21.52 → 26.35 | 0.326 → 0.343 |
| 512-byte flow records | 9,826,304 → 9,830,400 | 23.33 → 39.54 | 0.304 → 0.393 |

These measurements isolate database costs. They exclude capture decoding,
key provisioning and acquisition. Filesystem caches were uncontrolled.
Throughput and packet loss under live load remain unmeasured.

## Limitations

| Limitation | Detail |
|------------|--------|
| Capture scope | File input is the default. Live monitoring requires the macOS helper, an operator grant and explicit permission. |
| Capture links | Native decoding covers Ethernet, 802.11 (with or without Radiotap), PPP, Linux cooked, loopback and raw IP. Other links contribute to skipped record counts. |
| Protocol coverage | Ethernet, 802.11 headers, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS, TLS (ClientHello/ServerHello), QUIC (headers and ClientHello), HTTP (first-packet parsing). |
| Reassembly | The native decoder joins selected TLS and QUIC hello fragments. General TCP payload reconstruction and HTTP stream extraction require TShark. Native IP fragment reassembly is unavailable. |
| Packet limit | In-memory sessions default to 100,000 packets. The indexed workflow limits page size and working state instead. |
| macOS viewer | The v1.0.3 preview stops at 10,000 decoded packets. In this checkout the [SwiftUI app](../../apps/Fireshark/README.md) lists up to 20 million offline packets when they fit the analysis budget. The viewer reports an error if it runs out of budget. Use the CLI for recording and verified exports. |

## Troubleshooting

### Unsupported Link Type

```
warning: packet 3: decode error: unsupported capture link type 258
```

Check the numeric link type and the skipped frame count. Use a decoder that supports the missing link type to investigate those records. The case map preserves their source coordinates.

### File Too Large / Out of Memory

Use the [disk-backed tools](../references/mcp-server.md#disk-backed-captures)
to search across large captures without opening an in-memory session.
For a one-off CLI audit, `--max-packets` adjusts the import guard.
Check disk space for the temporary index before raising the guard.

To exercise the budget locally, run
`cargo test -p fireshark-mcp --test offline_grants concurrent_mixed_opens -- --nocapture`.
The test opens eight synthetic captures from 1 to 95,000 packets, checks
admission and closes every accepted session. On an M4 Pro with 64 GiB,
three debug runs accepted five or six sessions and returned to zero reserved
bytes. Peak RSS of the test process was 356–360 MiB with `/usr/bin/time -l`.
Scheduling affects which opens finish first. These figures describe this
fixture only.

### Invalid Filter Expression

```
Error: parse error: unexpected token ...
```

The display filter expression has a syntax error. Check the filter language reference. Common mistakes:

- Missing `and`/`or` between clauses: `tcp port 443` should be `tcp and port 443`
- Using `=` instead of `==`: `ip.ttl = 64` should be `ip.ttl == 64`
- Unsupported field name: only fields listed in the filter reference are recognized

### Decode Warnings

```
warning: packet 42: truncated
```

Packets that are too short for their declared protocol are decoded as far as possible. A `DecodeIssue` is recorded but the packet still appears in output. This is normal for captures with snaplen limits or damaged traffic.

### Packet Not Found

```
Error: packet 999 not found (capture has fewer packets)
```

The requested packet number exceeds the number of packets in the capture. Packet numbers are 1-indexed.

### Invalid Capture File

```
Error: not a pcap/pcapng file
```

The file does not have a valid pcap or pcapng magic number. Ensure the file is not compressed (`.pcap.gz`) -- decompress it first.

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
