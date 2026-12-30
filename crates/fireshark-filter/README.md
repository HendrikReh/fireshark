# fireshark-filter

Wireshark-style display filter language for the fireshark packet analyzer.

## Overview

Parses and evaluates filter expressions against decoded packets. Hand-written lexer and recursive descent parser. Supports string operators (`contains`, `matches`) via the `regex` crate, sets, bit masks and byte slices.

## Usage

```rust
use fireshark_filter::{compile_known, matches};

let filter = compile_known("tcp.port == 443")?;
let selected = matches(&filter, &decoded_frame);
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
host 2001:db8::/32  # either endpoint in the IPv6 prefix
ip.dst in {192.0.2.0/24, fe80::/10}
```

[Prefix comparisons](../../docs/reference/display-filters.md#cidr-notation)
accept lengths 0–32 for IPv4 and 0–128 for IPv6. Both `==` and `!=` require
a matching family. Rust callers matching the syntax tree exhaustively should
handle `Value::Cidr6` and `AddrValue::V6Cidr`.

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

See the [generated field, protocol and operator tables](../../docs/reference/display-filters.md)
or run `fireshark fields --json` for the full definitions. The
[field_names example](examples/field_names.rs) lists only spellings from Rust.

## Architecture

```
input -> lexer -> parser and catalog binding -> CompiledFilter -> matches(packet) -> bool
```

- `ast.rs` — expression tree types
- `lexer.rs` — tokenizer with IPv4/IPv6/CIDR disambiguation
- `parser.rs` — recursive descent with correct operator precedence
- [catalog.rs](src/catalog.rs) — field IDs, names, metadata and historical interpretation
- [compile.rs](src/compile.rs) — identifier binding, source-aware diagnostics and versioned replay
- [fields.rs](src/fields.rs) — value resolution by field ID
- [evaluate.rs](src/evaluate.rs) — protocol presence, comparisons and bare-field evaluation

Use `compile_known` for user input. For example, `tcp.port == "443"` reports
an expected integer at byte 12. `FilterError::position` is a zero-based UTF-8
byte offset. Use `compile` to retain unknown names for `unknown_field_names`.
It checks types for all known fields. Both forms bind field IDs once.

`parse` keeps spellings in the syntax tree for inspection. Use `evaluate`
on that tree only when syntax-level behavior is intended. Saved cases select
their original field and comparison semantics during verification.

When constructing a standalone expression without a field, Rust may need a
type annotation to infer the field type. With `Expr` and `Protocol` imported
from `fireshark_filter::ast`, use `let expr: Expr = Expr::HasProtocol(Protocol::Tcp);`
to select the default `FieldPath` type.

The [field walkthrough](../../docs/development/contributing.md#6-how-to-add-a-new-filter-field) covers registration, replay compatibility and a working DNS example.

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
