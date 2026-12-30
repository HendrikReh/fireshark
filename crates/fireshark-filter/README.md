# fireshark-filter

Wireshark-style display filter language for the fireshark packet analyzer.

## Overview

Parses and evaluates filter expressions against decoded packets. Hand-written lexer and recursive descent parser. Supports string operators (`contains`, `matches`) via the `regex` crate, sets, bit masks and byte slices.

## Usage

```rust
use fireshark_filter::{parse, evaluate};

let expr = parse("tcp and port 443")?;
let matches = evaluate(&expr, &decoded_frame);
```

## Expression Language

### Protocol presence

```
tcp
udp
arp
dns
tls
http
not icmp
```

### Field comparisons

```
ip.ttl > 64
tcp.port == 443
ip.dst == 10.0.0.0/8
tcp.flags.syn == true
dns.id == 0x1234
dns.qcount > 0
dns.answer and dns.qtype == 1
```

### String operators

```
dns.qname contains "evil"         # case-insensitive substring match
tls.sni contains "example.com"    # works on any string-typed field
dns.qname matches ".*\.evil\.com" # regex match
tls.sni matches "^cdn\d+"         # regex match
ip.src contains "192.168"         # works on any field via string conversion
```

`contains` performs a case-insensitive substring search. `matches` evaluates a regular expression (powered by the `regex` crate). Both operators work on any field type -- non-string fields are converted to their string representation before matching.

### Sets, bits and bytes

```
tcp.port in {80, 443}                 # same as tcp.port == 80 or tcp.port == 443
ip.src in {10.0.0.0/8, 192.168.0.1}   # numbers, addresses, subnets or quoted text
tcp.flags & 0x12 == 0x02              # SYN without ACK
tcp.flags & 0x04                      # true if any of the selected bits is set
frame[0:4] == 0a:0d:0d:0a             # 4 bytes from offset 0
frame[23] != 06                       # one byte
```

`&` works on integer fields. `tcp.flags` holds all 12 flag bits, as in Wireshark. Byte
slices start at the first recorded byte of the frame, which belongs to the link header. A
frame that ends before the selected bytes counts as different.

### Shorthands

```
port 443          # TCP or UDP, either direction
src 192.168.1.2   # source address
dst 10.0.0.0/8    # destination with CIDR
host 192.168.1.1  # source or destination
host ::1          # IPv6 works in the same places
```

### Boolean operators

```
tcp and port 443
tcp or udp
not arp
(tcp or udp) and port 53
```

A filter can have up to 65,536 comparisons, counting each member of a set, and 128 levels of parentheses and `not`. Larger
ones are an error.

## Supported Fields

The [catalog](src/catalog.rs) maps each spelling to a permanent `FieldId`.
Use `FieldId::from_name` and `definition()` for a single field, or iterate
`catalog::FIELDS`. Each definition records its first tagged release, type,
multiplicity, protocols, presence conditions, privacy class and index coverage.
`value_type.operators()` lists the supported operators.

Use `tcp.urgent_pointer.raw` to read the recorded bits regardless of URG.
`tcp.urgent_pointer` is absent when URG is clear. For [saved cases](../../docs/references/compatibility.md#verify-cases-and-rebuild-indexes),
`compile_v1_0_3` preserves the old raw behavior and `compile_v1_0_2` treats
both names as unknown.

| Category | Fields |
|----------|--------|
| Frame | `frame.len`, `frame.cap_len` |
| IPv4 | `ip.src`, `ip.dst`, `ip.ttl`, `ip.id`, `ip.proto`, `ip.dscp`, `ip.ecn`, `ip.checksum`, `ip.flags.df`, `ip.flags.mf`, `ip.frag_offset` |
| IPv6 | `ip.src`, `ip.dst` (dual-stack), `ipv6.hlim`, `ipv6.flow`, `ipv6.tc`, `ipv6.nxt` |
| TCP | `tcp.srcport`, `tcp.dstport`, `tcp.port`, `tcp.seq`, `tcp.ack`, `tcp.window`, `tcp.hdr_len`, `tcp.urgent_pointer`, `tcp.urgent_pointer.raw`, `tcp.flags`, `tcp.flags.{syn,ack,fin,rst,psh,urg,ece,cwr}`, `tcp.stream` |
| UDP | `udp.srcport`, `udp.dstport`, `udp.port`, `udp.length`, `udp.stream` |
| ICMP | `icmp.type`, `icmp.code` |
| ARP | `arp.opcode`, `arp.spa`, `arp.tpa` |
| DNS | `dns.id`, `dns.qr`, `dns.opcode`, `dns.rcode`, `dns.qcount`, `dns.acount`, `dns.answer` (boolean, at least one decoded answer), `dns.qtype`, `dns.qname` (string) |
| TLS | `tls.handshake.type`, `tls.record_version`, `tls.client_version`, `tls.selected_version`, `tls.cipher_suite`, `tls.sni` (string) |
| HTTP | `http.method` (string), `http.uri` (string), `http.host` (string), `http.status_code` (integer), `http.content_type` (string) |
| Ethernet | `eth.type` |
| Wi-Fi | `wlan.fc.type`, `wlan.fc.subtype`, `wlan.fc.protected`, `wlan.fc.retry`, `wlan.ra`, `wlan.ta`, `wlan.da`, `wlan.sa`, `wlan.bssid` |
| Linux cooked | `sll.pkttype`, `sll.hatype`, `sll.src.eth`, `sll.etype`, `sll.ifindex` |

## Architecture

```
input string -> lexer -> tokens -> parser -> AST -> evaluator(packet) -> bool
```

- `ast.rs` — expression tree types
- `lexer.rs` — tokenizer with IPv4/IPv6/CIDR disambiguation
- `parser.rs` — recursive descent with correct operator precedence
- [catalog.rs](src/catalog.rs) — field IDs, names, metadata and historical interpretation
- [fields.rs](src/fields.rs) — value resolution by field ID
- [evaluate.rs](src/evaluate.rs) — protocol presence, comparisons and bare-field evaluation

Use `compile_known` for user input. The [field walkthrough](../../docs/development/contributing.md#6-how-to-add-a-new-filter-field) covers registration, replay compatibility and a working DNS example.

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
