# Fireshark Testing Guide

## Table of Contents

- [Test Architecture](#test-architecture)
- [Running Tests](#running-tests)
- [Fixture Files](#fixture-files)
- [Writing a New Test](#writing-a-new-test)
- [Fuzz Testing](#fuzz-testing)
- [Test Coverage by Crate](#test-coverage-by-crate)
- [Current Metrics](#current-metrics)

## Test Architecture

The Rust workspace combines unit and integration tests with reusable fixtures. The [PR checks](ci.md#verification-commands) add mocked packaging, platform and TShark coverage.

### Unit Tests (Inline)

Defined in `#[cfg(test)] mod tests` blocks inside source files. These test internal functions and logic at the module level.

Examples: color mapping, hex dump rendering, timestamp formatting, filter lexer/parser/evaluator.

### Integration Tests (Separate Files)

Defined in `crates/<crate>/tests/*.rs`. These test public APIs, cross-module behavior, and CLI commands from the outside.

Examples: dissector decode of full packets, capture file reading, CLI output verification, MCP session lifecycle.

### Fixture-Based Testing

Many dissector and file reader tests load binary fixtures. Others generate synthetic records with controlled boundaries or timestamps. This keeps tests readable and makes it easy to inspect fixtures with external tools (Wireshark, hex editors).

- `fixtures/bytes/` -- handcrafted binary blobs representing single protocol headers or full packets
- `fixtures/smoke/` -- small pcap/pcapng capture files for integration and CLI tests

Fixtures are loaded with `include_bytes!("../../../fixtures/bytes/<name>.bin")` in dissector tests, or by path in file reader and CLI tests.

## Running Tests

### Full Test Suite

```bash
just test
# or equivalently:
cargo test --workspace
```

### Single Crate

```bash
cargo test -p fireshark-core
cargo test -p fireshark-dissectors
cargo test -p fireshark-file
cargo test -p fireshark-filter
cargo test -p fireshark-cli
cargo test -p fireshark-mcp
cargo test -p fireshark-backend
cargo test -p fireshark-tshark
cargo test -p fireshark-monitor
cargo test -p fireshark-collector
```

### Single Test by Name

```bash
cargo test -p fireshark-dissectors tcp_syn_ack
cargo test -p fireshark-filter dns_answer_bare_field
```

### Full CI Gate

The [pull request checks](ci.md#verification-commands) cover native Rust, mocked packaging, the Mac viewer, an offline Swift MCP investigation and required TShark comparisons. Use `just viewer-test` and `just mcp-swift-test` on Apple silicon. Follow the [TShark preflight](ci.md#required-tshark-comparisons) to make missing or unsupported TShark fail the comparison suite.

For the local Rust checks alone, run the following command.

```bash
just check
# Runs: fmt-check, clippy (-D warnings), test
```

## Fixture Files

### `fixtures/bytes/` -- Protocol Binary Fixtures

Selected handcrafted binary blobs used by dissector unit/integration tests. Each file contains raw bytes representing one or more protocol headers as they would appear on the wire (no pcap framing).

| Fixture | Contents |
|---------|----------|
| `ethernet_arp.bin` | Ethernet + ARP request |
| `ethernet_ipv4_tcp.bin` | Ethernet + IPv4 + TCP |
| `ethernet_ipv4_udp.bin` | Ethernet + IPv4 + UDP |
| `ethernet_ipv6_icmp.bin` | Ethernet + IPv6 + ICMP |
| `arp_reply.bin` | ARP reply (no Ethernet header) |
| `arp_gratuitous.bin` | Gratuitous ARP |
| `ipv4_options.bin` | IPv4 with options (IHL > 5) |
| `ipv4_ttl_zero.bin` | IPv4 with TTL=0 |
| `ipv4_fragment_first.bin` | IPv4 first fragment (MF set) |
| `tcp_syn.bin` | TCP SYN segment |
| `tcp_syn_ack.bin` | TCP SYN-ACK segment |
| `tcp_rst.bin` | TCP RST segment |
| `tcp_data_offset_gt5.bin` | TCP with options (data offset > 5) |
| `icmp_echo_reply.bin` | ICMP echo reply |
| `icmp_dest_unreachable.bin` | ICMP destination unreachable |
| `udp_length_mismatch.bin` | UDP with length field mismatch |
| `ethernet_truncated.bin` | Truncated Ethernet frame |
| `ethernet_ipv4_tcp_dns.bin`, `ethernet_ipv4_tcp_dns_response.bin` | Length-prefixed DNS question and compressed response |
| `ethernet_ipv4_udp_dns.bin` | Ethernet + IPv4 + UDP + DNS query |
| TLS fixtures | Ethernet + IPv4 + TCP + TLS ClientHello/ServerHello handshake messages |

### `fixtures/smoke/` -- Capture Files

Selected pcap/pcapng files used by file reader, CLI, and MCP integration tests. See [fixture provenance](../../fixtures/smoke/PROVENANCE.md) for recording sources.

| Fixture | Format | Contents |
|---------|--------|----------|
| `minimal.pcap` | pcap | Minimal valid capture with one or more packets |
| `minimal.pcapng` | pcapng | Minimal valid pcapng capture |
| `fuzz-2006-06-26-2594.pcap` | pcap | Regression capture from fuzzing |
| `icmp-details.pcap` | pcap | ICMP errors, neighbor discovery and TCP flag bits, valid and damaged |
| `dns-tcp.pcap` | pcap | [DNS over TCP](../guides/dns-tcp.md) including split, coalesced and cut payloads |
| `dns-records.pcap` | pcap | DNS answers with common record types, valid and damaged |

## Writing a New Test

### Dissector Test Pattern

Use the [existing SYN-ACK example](../../crates/fireshark-dissectors/tests/edge_cases.rs) to check a layer without depending on its position.

```rust
use fireshark_core::Layer;
use fireshark_dissectors::decode_packet;

#[test]
fn decodes_syn_ack() {
    let bytes = include_bytes!("../../../fixtures/bytes/tcp_syn_ack.bin");
    let packet = decode_packet(bytes).unwrap();
    assert!(packet.layers().iter().any(|layer| {
        matches!(layer, Layer::Tcp(tcp) if tcp.flags.syn && tcp.flags.ack)
    }));
}
```

### File Reader Test Pattern

```rust
// In crates/fireshark-file/tests/read_<format>.rs

use fireshark_file::CaptureReader;

#[test]
fn reads_my_capture() {
    let reader = CaptureReader::open("../../fixtures/smoke/minimal.pcap").unwrap();
    let frames: Vec<_> = reader.collect::<Result<_, _>>().unwrap();

    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].captured_len(), 54);
}
```

### CLI Test Pattern

```rust
// In crates/fireshark-cli/tests/<command>.rs

use assert_cmd::cargo::cargo_bin_cmd;
use predicates::prelude::*;

#[test]
fn summary_shows_tcp() {
    cargo_bin_cmd!("fireshark")
        .args(["summary", "../../fixtures/smoke/minimal.pcap"])
        .assert()
        .success()
        .stdout(predicate::str::contains("TCP"));
}
```

### Error Case Test Pattern

```rust
#[test]
fn rejects_truncated_header() {
    let data = include_bytes!("../../../fixtures/bytes/ethernet_truncated.bin");
    assert!(fireshark_dissectors::decode_packet(data).is_err());
}
```

## Fuzz Testing

The ordinary Rust suite includes [deterministic invariant tests](../../crates/fireshark-backend/tests/invariants.rs).
Four fixed seeds generate synthetic pcap segments with tied clocks and skipped
records. The tests compare original frame numbers, file offsets, decoded indexes,
serialized references and normalized DNS results across different page sizes.

```sh
cargo test --locked -p fireshark-backend --test invariants
```

A [separate weekly job](../../.github/workflows/robustness.yml) replays the three
fuzz binaries on reviewed synthetic fixtures. A skipped target fails the job and
appears separately from a failed assertion. See the
[replay guide](../../fuzz/README.md#scheduled-regression-replay) for local
commands, the inventory and how to preserve regression inputs.

## Test Coverage by Crate

### fireshark-core

- Packet model construction and layer access
- Graceful degradation when layer spans are mismatched
- Frame summary generation (protocol, source, destination, length)
- Pipeline iteration over frame sources
- TrackingPipeline: stream ID assignment, metadata accumulation
- StreamTracker: key normalization, direction symmetry, IPv4/IPv6, protocol separation
- StreamKey: canonical 5-tuple ordering, protocol name
- Summary rendering: TCP, ARP, IPv6, HTTP, DNS, TLS protocol selection

### fireshark-dissectors

- Full decode of Ethernet + ARP, IPv4, IPv6 packets
- Transport protocol decoding: TCP (SYN, SYN-ACK, RST, options), UDP (including malformed length rejection), ICMP (echo, errors with quoted packets, neighbor and router discovery)
- Application-layer decoding: DNS (query, response, common answer records, multiple questions, truncated body issue tracking), TLS (ClientHello, ServerHello, SNI extraction, cipher suites, heuristic dispatch, truncated handshake issue tracking)
- Edge cases: truncated headers, malformed fields, zero-length payloads, TTL=0, fragments
- IPv4 options handling, data offset validation

### fireshark-file

- pcap file reading with correct frame data and metadata
- pcapng file reading
- Mixed Ethernet, loopback and raw IP records, partial coverage and section-local interface IDs
- Rejection of short/invalid capture files

### fireshark-filter

- Lexer tokenization for all token types
- Parser: protocol presence, field comparisons, boolean operators, shorthands, CIDR, parentheses, precedence
- Evaluator: field resolution against decoded packets, all comparison operators, boolean logic
- DNS names, counts, query types and `dns.answer` for queries and responses
- TLS filter fields: tls.handshake.type, tls.record_version, tls.client_version, tls.selected_version, tls.cipher_suite
- Stream filter fields: tcp.stream, udp.stream (presence check and integer comparison)
- Error cases: invalid syntax, unknown fields

### fireshark-cli

- Summary command output format and content
- Detail command: layer tree rendering, hex dump, packet-not-found errors
- Follow command: stream output, error on invalid stream ID
- Stats command: packet count, stream count, protocol distribution
- Issues command: decode issue listing
- Audit command: security heuristic output
- Backend selection: `--backend native|tshark` flag
- Display filter integration: filter flag parsing and application
- Color mapping: protocol-to-color assignments, case insensitivity, DNS=Magenta
- Hex dump: row formatting, multi-row, legend, span coloring
- Timestamp formatting: epoch, milliseconds, leap years
- Fuzz regression tests
- Runtime path and Justfile documentation consistency checks

### fireshark-mcp

- Session lifecycle: open, describe, close
- Packet queries: list, get, search
- Stream queries: list_streams, get_stream
- Capture overview: summarize_capture
- Audit: capture audit, findings, explain
- Server help output and stdio smoke test
- Session manager: creation, limits

### fireshark-backend

- BackendCapture: open with native and tshark backends
- `BackendKind` parsing from strings and rejection of unknown names
- `BackendCapabilities` queries for both backends
- BackendPacket: summary, layers, issues normalization
- Differential tests: native vs tshark output comparison for stable packet facts
- Capture comparison: identical captures, different captures, asymmetry (new/missing swap when A and B are reversed)
- Hosts `AnalyzedCapture` and `AuditEngine` (audit tests in fireshark-mcp test suite)

### fireshark-tshark

- TsharkVersion: parsing, comparison, validation
- Discovery: PATH search, known locations, version check
- Execution: TSV output parsing, field extraction
- Error handling: missing tshark, version too old, invalid output

### fireshark-monitor and fireshark-collector

See the [monitor tests](../../crates/fireshark-monitor/) for replay, policy and storage behavior. The [collector](../../crates/fireshark-collector/) links libpcap on macOS. A successful build alone cannot verify live capture. See the [monitoring guide](../monitoring.md) for platform limitations.

## Current Metrics

Use the [CI run](https://github.com/HendrikReh/fireshark/actions/workflows/ci.yml) for the exact commit. Report the runner, toolchain, test results, ignored tests and optional dependency skips separately. The following commands list the current inventories from the repository root.

```sh
cargo test --locked --workspace -- --list
git ls-files 'fixtures/bytes/*.bin' 'fixtures/smoke/*.pcap' 'fixtures/smoke/*.pcapng'
cargo metadata --locked --no-deps --format-version 1 --manifest-path fuzz/Cargo.toml
```

Listing tests does not execute them. Some optional TShark tests return early and can appear as passes. Check the [required job](ci.md#required-tshark-comparisons) for the TShark version and actual comparisons. Scheduled replay reports each declared [fuzz binary](../../fuzz/Cargo.toml) separately.

The [offline baseline](../benchmarks/offline.md) covers decoding, filters, import, paging, detail and comparison. The documentation checks recompute its statistics and verify corpus identity. Run the timed workloads separately on a quiet Mac. See also the [original index study](../benchmarks/index.md) and [monitor benchmarks](../benchmarks/monitor.md). The offline recording-cost benchmark is ignored by ordinary workspace runs. The [invariant tests](../../crates/fireshark-backend/tests/invariants.rs) run routinely with deterministic seeds.

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
