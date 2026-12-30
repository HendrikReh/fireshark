# DNS over TCP in one segment

Use this check to find a question or answer visible in a single packet.
A TCP connection can carry many queries. A missing DNS layer says only
that Fireshark did not recognize one complete message in that segment.

## Try the synthetic capture

Run these commands from the repository root with the current CLI.

```sh
fireshark summary fixtures/smoke/dns-tcp.pcap -f 'tcp.port == 53 and dns.qname == "example.test"'
fireshark detail fixtures/smoke/dns-tcp.pcap 2
fireshark summary fixtures/smoke/dns-tcp.pcap -f 'tcp.port == 53 and not dns'
fireshark issues fixtures/smoke/dns-tcp.pcap
```

The first filter returns frames 1, 2 and 10. The second filter returns
frames 3 through 8, including ordinary TCP segmentation. Only frame 8
has a truncation issue, at byte 84. A recording cut and a split message
have different meanings.

| Frame | Synthetic input | Native result | TShark 5.0.1 with reassembly |
|---|---|---|---|
| 1, 2 | IPv4 query and compressed reply | DNS on both | DNS on both |
| 3, 4 | Split after one length byte | TCP on both | DNS on 4 |
| 5, 6 | Split inside the question | TCP on both | DNS on 6 |
| 7 | Two messages in one segment | TCP | Two DNS questions |
| 8 | Recording ends two bytes early | TCP and truncation | DNS header only |
| 9 | Port 8053 | TCP | TCP |
| 10 | IPv6 query | DNS | DNS |

Use `fireshark summary --backend tshark fixtures/smoke/dns-tcp.pcap`
when authorized to invoke the [external adapter](analysis.md#--backend-tshark).
Its stream reassembly and protocol preferences can change the results.
The native decoder never launches it automatically.

## Interpret the evidence

[RFC 1035 section 4.2.2](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.2.2)
places the two-byte length before the DNS message. In frame 2 the TCP payload
starts at byte 54. The DNS span begins at byte 56 and covers 46 bytes.
The pointer `0xc00c` refers to byte 68, twelve bytes into that message.
CLI detail and MCP `get_packet` (zero-based packet index 1) show transaction
`0x1234`, question `example.test`, and address `192.0.2.42` with TTL 300.
The [viewer and index test](../../crates/fireshark-backend/tests/index.rs)
reads all ten packets in reverse order and compares them with sequential decode.

The [dispatcher](../../crates/fireshark-dissectors/src/application.rs)
keeps TLS hello and HTTP signatures ahead of this detector. Either TCP port
must be 53. One unfragmented, fully captured IP payload must contain a
complete TCP header followed by exactly one length-prefixed message.
The detector checks the prefix and twelve-byte DNS header. It accepts the
standard query opcode with one question and a clear reserved bit. A query
must have no answers. The [reader](../../crates/fireshark-dissectors/src/dns.rs)
requires a nonempty decoded question name, type and class bytes and a
complete record envelope for every record. It exposes up to 100 answers,
walks at most 100 additional and authority records combined, and declines
larger counts. It does not interpret those last two sections. Unsupported
answer data follows the existing UDP representation.

No cross-packet DNS state is retained. A segment boundary can coincide by
chance with a plausible message inside a stream. Treat this as a packet
observation. It cannot establish the number of unique requests, pair all
responses, or recover encrypted DNS. Retransmissions can repeat observations.
Service lookup pairing and address-to-name attribution still use UDP DNS.
TCP traffic retains its connection identity.

## Fields, privacy and replay

The existing [DNS fields](../reference/display-filters.md#supported-fields)
use IDs 61 through 69. The question name has the name privacy class and
the transaction ID is an identifier. A name, answer or filter may disclose
an investigation target. Treat captures, indexes, query text and exported
results as sensitive. A fresh index can store a normalized name tag for
these packets. Rebuild older indexes before searching for newly visible
names or comparing audit results. Existing case signatures cover the
[decoder marker](../references/compatibility.md#verify-cases-and-rebuild-indexes)
when present.

See the [generated inputs](../../fixtures/smoke/PROVENANCE.md#dns-tcppcap),
[boundary tests](../../crates/fireshark-dissectors/tests/dns_tcp.rs),
[fixed regression inputs](../../fuzz/Cargo.toml) and
[paired measurements](../benchmarks/dns-tcp.md).
