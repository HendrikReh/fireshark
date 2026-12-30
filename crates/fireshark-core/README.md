# fireshark-core

Core domain types for the fireshark packet analyzer.

## Overview

This crate supplies the domain types for native analysis. Its [manifest](Cargo.toml) lists Serde and thiserror as normal dependencies.

## Key Types

- **`Frame`** / **`FrameBuilder`** — raw captured frame with timestamp, captured length, original wire length, and raw bytes
- **`Packet`** — decoded packet containing layers, decode issues, and optional layer byte spans
- **`Layer`** — enum wrapping typed protocol layer structs (`EthernetLayer`, `Ipv4Layer`, `TcpLayer`, etc.)
- **`FrameOrigin`** / **`CaptureTimestamp`** — original source position, clock ticks, resolution and signed offset
- **`LayerSpan`** — byte offset and length marking where a layer lives in the raw frame data
- **`Pipeline`** / **`DecodedFrame`** — generic iterator that pairs frames with decoded packets
- **`TrackingPipeline`** — wraps `Pipeline`, assigns stream IDs via `StreamTracker` during iteration
- **`StreamKey`** — canonical 5-tuple (lower addr/port, higher addr/port, protocol) identifying a bidirectional conversation
- **`StreamMetadata`** — per-stream statistics: packet count, byte count, first/last seen timestamps
- **`StreamTracker`** — assigns monotonic IDs to UDP tuples and successive TCP connections, preserving statistics for each connection
- **`PacketSummary`** — one-line summary with protocol, endpoints, ports, timestamp, and length
- **`DecodeIssue`** — structured error with kind (truncated/malformed/checksum mismatch) and byte offset. `DecodeIssueKind::ChecksumMismatch` is produced when IPv4 header, TCP, UDP, ICMP or ICMPv6 checksums fail validation (zero and offloaded checksums are skipped)

## Layer Types

Each protocol has a plain struct with public fields:

| Struct | Fields |
|--------|--------|
| `EthernetLayer` | destination, source, ether_type |
| `WifiLayer` | frame type, flags, radio and endpoint addresses, BSSID, EtherType when available |
| `SllLayer` | Linux cooked packet type, device and interface metadata |
| `QuicLayer` | version, packet_type, source_id, destination_id |
| `ArpLayer` | operation, sender/target protocol addresses |
| `Ipv4Layer` | source, destination, protocol, TTL, ID, DSCP, ECN, flags, checksum |
| `Ipv6Layer` | source, destination, next_header, traffic_class, flow_label, hop_limit |
| `TcpLayer` | ports, seq, ack, data_offset, flags (`TcpFlags`), flag_bits, window, urgent_pointer |
| `UdpLayer` | ports, length |
| `IcmpLayer` | v6, type, code, detail (`IcmpDetail`), quoted (`QuotedPacket`: addresses, protocol and ports of the packet that an error is about) |
| `DnsLayer` | transaction_id, is_response, opcode, rcode, question_count, answer_count, query_name, query_type, answers |
| `DnsAnswer` | name, record_type, ttl, data (`DnsAnswerData`) |
| `DnsAnswerData` | A (IPv4), Aaaa (IPv6), Name (CNAME, NS, PTR), Mx, Soa, Srv, Txt, Other (raw bytes) |
| `TlsClientHelloLayer` | record_version (optional in the [checkout](../../CHANGELOG.md#unreleased)), encrypted_client_hello, client_version, cipher_suites, compression_methods, sni, alpn, supported_versions, signature_algorithms, key_share_groups |
| `TlsServerHelloLayer` | record_version, server_version, cipher_suite, compression_method, selected_version, alpn, key_share_group |
| `HttpLayer` | method, uri, host, status_code, content_type |

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
