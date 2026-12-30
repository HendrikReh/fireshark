# fireshark-dissectors

Protocol decoders for the fireshark packet analyzer.

## Overview

Decodes raw Ethernet frames into structured, typed protocol layers. Each dissector validates headers, extracts fields per RFC, validates checksums (IPv4 header, TCP, UDP, ICMP, ICMPv6), and reports decode issues (truncation, malformation, checksum mismatch) instead of panicking. Zero checksums (common with NIC offload) are skipped.

## Supported Protocols

| Protocol | Key Fields |
|----------|-----------|
| Ethernet | destination, source MACs, EtherType |
| 802.11 | MAC header, addresses, flags, first A-MSDU subframe |
| Linux cooked | SLL and SLL2 header fields |
| PPP, loopback and raw IP | Link framing and IP version selection |
| QUIC | Long header, version, connection IDs and [unreleased](../../CHANGELOG.md#unreleased) client hello decoding |
| ARP | operation, sender/target protocol addresses |
| IPv4 | addresses, TTL, ID, DSCP, ECN, DF/MF flags, fragment offset, checksum |
| IPv6 | addresses, next header, hop limit, traffic class, flow label |
| TCP | ports, seq, ack, flags (SYN/ACK/FIN/RST/PSH/URG/ECE/CWR), window, data offset, urgent pointer |
| UDP | ports, length |
| ICMP | type, code, typed detail (echo, destination unreachable, redirect, parameter problem, ICMPv6 packet too big, neighbor and router discovery), addresses and ports of the packet that an error quotes |
| DNS | transaction ID, query/response, opcode, question count, answer count, query name, query type, A, AAAA, CNAME, MX, NS, PTR, SOA, SRV and TXT answer records |
| TLS ClientHello | record version, client version, cipher suites, compression methods, SNI, ALPN, supported versions, signature algorithms, key share groups |
| TLS ServerHello | record version, server version, cipher suite, compression method, selected version, ALPN, key share group |
| HTTP | method, URI, host, status code, content type (first-packet parsing via ASCII signature heuristic) |

## Usage

```rust
use fireshark_dissectors::decode_packet;

let bytes: &[u8] = /* raw Ethernet frame */;
let packet = decode_packet(bytes)?;

for layer in packet.layers() {
    println!("{}", layer.name());
}
```

## Decode Pipeline

Use `decode_frame` for a single frame with a declared link type. For capture iteration use one `CaptureDecoder` per capture to retain the state needed for split TLS hellos and QUIC client hellos.

`decode_packet` chains dissectors: Ethernet -> (ARP | IPv4 | IPv6) -> (TCP | UDP | ICMP) -> (DNS | TLS | HTTP | QUIC). Application-layer protocols use three dispatch strategies: DNS is dispatched by port number (UDP port 53), TLS uses heuristic dispatch on any TCP port by inspecting the TLS record header bytes (`0x16 0x03`), and HTTP uses ASCII signature heuristic dispatch on TCP payloads (GET, POST, HTTP/). Each step:

1. Validates minimum header length
2. Extracts typed fields from network byte order
3. Returns the layer and a payload slice for the next dissector
4. Non-initial IPv4 fragments skip transport layer decoding

Layer byte spans are tracked alongside layers for hex dump coloring.

## Error Handling

- `DecodeError::Truncated` — buffer too short for the protocol header
- `DecodeError::Malformed` — header fields are invalid (wrong version, bad IHL, etc.)
- `DecodeIssueKind::ChecksumMismatch` — IPv4 header, TCP, UDP, ICMP or ICMPv6 checksum does not match computed value (skipped for zero checksums, checksums left to the network card, fragments and packets cut by the recording)

Decode errors at inner layers are captured as `DecodeIssue` on the packet, not propagated as `Err`. Use `CaptureDecoder` or `decode_frame` for mixed-link captures. Unsupported links, truncated link headers and contradictory IP families return an error for that record.

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
