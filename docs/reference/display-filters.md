# Display Filters

This reference covers the checkout. See the [user guide](../guides/analysis.md#examples) for complete commands and [unreleased changes](../../CHANGELOG.md#unreleased) for differences from v1.0.3.

Fireshark supports a Wireshark-style display filter language. Pass a filter expression with the `-f` flag on the summary command. A misspelled field name is an error, not an empty result.

Run `fireshark fields` to see the native vocabulary without opening a capture.
Use `fireshark fields dns.answer` for one field. Add `--json` or call
[MCP `list_fields`](../references/mcp-server.md#list_fields) for the same
machine-readable definitions, including stable IDs and first release versions.

## Protocol Presence

A bare keyword matches a packet with that layer. Use `ip` for IPv4.
The fields `ip.src` and `ip.dst` work for both IPv4 and IPv6.

<!-- catalog protocols -->
| Expression | Matches |
|---|---|
| `arp` | ARP |
| `dns` | DNS |
| `eth`, `ethernet` | Ethernet |
| `http` | HTTP |
| `icmp` | ICMP |
| `ip` | IPv4 |
| `ipv6` | IPv6 |
| `quic` | QUIC |
| `sll` | Linux cooked capture |
| `tcp` | TCP |
| `tls` | TLS ClientHello or ServerHello |
| `udp` | UDP |
| `wlan` | Wi-Fi (802.11) |
<!-- end catalog protocols -->

## Boolean Operators

Combine expressions with `and`, `or`, and `not`:

| Operator | Example | Meaning |
|----------|---------|---------|
| `and` | `tcp and udp` | Both must be present |
| `or` | `tcp or udp` | Either must be present |
| `not` | `not arp` | ARP must not be present |
| `()` | `(tcp or udp) and port 53` | Grouping for precedence |

Operator precedence (highest to lowest): `not`, `and`, `or`. Use parentheses to override.

## Shorthands

Convenience expressions that expand to common multi-field checks:

| Shorthand | Equivalent | Meaning |
|-----------|-----------|---------|
| `port 443` | `tcp.port == 443 or udp.port == 443` | TCP or UDP port, either direction |
| `src 192.168.1.2` | `ip.src == 192.168.1.2` | Source IP address |
| `dst 10.0.0.0/8` | `ip.dst == 10.0.0.0/8` | Destination IP with CIDR |
| `host 192.168.1.1` | `ip.src == 192.168.1.1 or ip.dst == 192.168.1.1` | Source or destination IP |
| `host 2001:db8::/32` | `ip.src == 2001:db8::/32 or ip.dst == 2001:db8::/32` | Either endpoint in an IPv6 prefix |

`ip.src`, `ip.dst` and the shorthands also take IPv6 addresses, such as `host ::1` or
`src 2001:db8::1`. A filter can have up to 65,536 comparisons.

## Field Comparisons

Compare specific protocol fields against values:

```
<field> <operator> <value>
```

### Comparison Operators

`bare` means using a field alone. A bare boolean must be true. Any other bare
field matches if present. A missing field fails every comparison, including
`!=`. For example, on a UDP packet `tcp.port != 443` is false and
`not (tcp.port == 443)` is true.

The native compiler checks field names, operators, bit masks and every set
member before matching packets. Diagnostics count UTF-8 bytes from zero.
For `tcp.port == "443"` the opening quote at byte 12 is the error location.
Use `tcp.port == 443`. Likewise, compare `dns.qtype` with `1` for A records.

Integer literals and masks must fit the declared unsigned width. Ports
accept 0 through 65535 and `tcp.flags` accepts 0 through `0xfff`. Use an
unquoted address or [IPv4 or IPv6 prefix](#cidr-notation) for address fields. MAC addresses use six
colon-separated hexadecimal byte pairs. Use `true` or `false` for booleans.
The string operators below still accept formatted non-text fields.

[Saved cases](../references/compatibility.md#verify-cases-and-rebuild-indexes)
retain the comparison behavior of the original exporter, including
previously accepted comparisons that could never match.

<!-- catalog operators -->
| Field type | Supported operators |
|---|---|
| address | `bare`, `==`, `!=`, `in`, `contains`, `matches` |
| boolean | `bare`, `==`, `!=`, `in`, `contains`, `matches` |
| integer | `bare`, `==`, `!=`, `in`, `contains`, `matches`, `<`, `<=`, `>`, `>=`, `&` |
| mac | `bare`, `==`, `!=`, `in`, `contains`, `matches` |
| string | `bare`, `==`, `!=`, `in`, `contains`, `matches` |
<!-- end catalog operators -->

| Operator | Meaning |
|----------|---------|
| `==` | Equal |
| `!=` | Not equal |
| `>` | Greater than |
| `<` | Less than |
| `>=` | Greater than or equal |
| `<=` | Less than or equal |

### String Operators

| Operator | Meaning |
|----------|---------|
| `contains` | Case-insensitive substring match |
| `matches` | Regular expression match (regex crate syntax) |

String operators work on any field type. Non-string fields are converted to their string representation before matching.

```bash
# Find DNS queries for a specific domain (case-insensitive)
fireshark summary capture.pcap -f 'dns.qname contains "evil.com"'

# Find TLS connections to CDN hosts using regex
fireshark summary capture.pcap -f 'tls.sni matches "^cdn\d+\.example\.com"'

# Works on non-string fields too (via string conversion)
fireshark summary capture.pcap -f 'ip.src contains "192.168"'
```

### Sets, Bits and Bytes

| Syntax | Meaning |
|--------|---------|
| `field in {a, b}` | The field equals one of the values |
| `field & mask` | At least one of the bits in the mask is set |
| `field & mask == value` | The bits in the mask have this value |
| `frame[offset:length] == 0a:0d` | The frame has these bytes at the offset, counted from 0 |

```bash
# Several ports at once
fireshark summary capture.pcap -f 'tcp.port in {80, 443, 8080}'

# Several addresses and subnets
fireshark summary capture.pcap -f 'ip.src in {10.0.0.0/8, 192.168.1.5}'

# SYN set and ACK not set
fireshark summary capture.pcap -f 'tcp.flags & 0x12 == 0x02'

# EtherType IPv6 in an Ethernet capture, without relying on a decoder
fireshark summary capture.pcap -f 'frame[12:2] == 86:dd'
```

Put the filter in single quotes, since the shell gives `&`, `{` and `[` a meaning of
their own. A mask works on integer fields and can be written as `0x12` or `18`.
Bytes are pairs of hexadecimal digits, compared with `==` or `!=`. `frame[12]`
selects a single byte. A frame that is too short for the selected bytes counts as
different.

### Supported Fields

The `port_pair` fields hold both endpoint ports. Either port can satisfy
equality, ordering, a mask or set membership. For `!=`, both must differ.
String operators see the two ports as `source,destination`.

`single` means at most one value. For example, `dns.answer` is one boolean,
even in a response with multiple answers. A DNS message without a decoded
answer has the value `false`. A frame without DNS has no value for that field.
`dns.acount` counts the answers declared in the header, even if decoding fails.

`frame` values describe the recording. `layer` values require the listed protocol.
`optional` values can be absent even on that layer. `tracked_stream` requires
stream tracking. The remaining conditions specify a TCP flag or TLS message.

<!-- catalog fields -->
| Field | Type | Protocol | Values | Presence | Meaning |
|---|---|---|---|---|---|
| `arp.opcode` | integer | `arp` | single | layer | ARP operation number. |
| `arp.spa` | address | `arp` | single | layer | Sender protocol address. |
| `arp.tpa` | address | `arp` | single | layer | Target protocol address. |
| `dns.acount` | integer | `dns` | single | layer | Number of answers declared in the header. |
| `dns.answer` | boolean | `dns` | single | layer | True when at least one answer was decoded. |
| `dns.id` | integer | `dns` | single | layer | Identifier used to pair DNS messages. |
| `dns.opcode` | integer | `dns` | single | layer | DNS header operation code. |
| `dns.qcount` | integer | `dns` | single | layer | Number of questions declared in the header. |
| `dns.qname` | string | `dns` | single | optional | First decoded DNS question name. |
| `dns.qr` | boolean | `dns` | single | layer | True for a response, false for a query. |
| `dns.qtype` | integer | `dns` | single | optional | First decoded DNS question type number. |
| `dns.rcode` | integer | `dns` | single | layer | DNS header response code. |
| `eth.type` | integer | `eth` | single | layer | Recorded Ethernet type. |
| `frame.cap_len` | integer | any | single | frame | Recorded length in bytes. |
| `frame.len` | integer | any | single | frame | Original length in bytes. |
| `http.content_type` | string | `http` | single | optional | HTTP Content-Type header value. |
| `http.host` | string | `http` | single | optional | HTTP Host header value. |
| `http.method` | string | `http` | single | optional | Request method when decoded. |
| `http.status_code` | integer | `http` | single | optional | HTTP response status. |
| `http.uri` | string | `http` | single | optional | Request target, which may contain private query values. |
| `icmp.code` | integer | `icmp` | single | layer | ICMP or ICMPv6 message code. |
| `icmp.type` | integer | `icmp` | single | layer | ICMP or ICMPv6 message type. |
| `ip.checksum` | integer | `ip` | single | layer | Recorded IPv4 header checksum. |
| `ip.dscp` | integer | `ip` | single | layer | Differentiated services code point. |
| `ip.dst` | address | `ip`, `ipv6` | single | layer | IPv4 or IPv6 destination address. Try ip.dst == fe80::/10. |
| `ip.ecn` | integer | `ip` | single | layer | Explicit congestion notification bits. |
| `ip.flags.df` | boolean | `ip` | single | layer | Whether the DF bit is set. |
| `ip.flags.mf` | boolean | `ip` | single | layer | Whether the MF bit is set. |
| `ip.frag_offset` | integer | `ip` | single | layer | Recorded fragment offset in eight-byte units. |
| `ip.id` | integer | `ip` | single | layer | IPv4 datagram identification. |
| `ip.proto` | integer | `ip` | single | layer | Upper-layer protocol number. |
| `ip.src` | address | `ip`, `ipv6` | single | layer | IPv4 or IPv6 source address. Try ip.src == 2001:db8::/32. |
| `ip.ttl` | integer | `ip` | single | layer | Remaining IPv4 forwarding lifetime. |
| `ipv6.flow` | integer | `ipv6` | single | layer | IPv6 flow identifier. |
| `ipv6.hlim` | integer | `ipv6` | single | layer | Remaining IPv6 hop count. |
| `ipv6.nxt` | integer | `ipv6` | single | layer | IPv6 next header number. |
| `ipv6.tc` | integer | `ipv6` | single | layer | IPv6 traffic class octet. |
| `sll.etype` | integer | `sll` | single | optional | Ethernet type when the protocol field carries one. |
| `sll.hatype` | integer | `sll` | single | layer | Linux link-layer device type. |
| `sll.ifindex` | integer | `sll` | single | optional | Interface number in Linux cooked version 2. |
| `sll.pkttype` | integer | `sll` | single | layer | Linux cooked packet type. |
| `sll.src.eth` | mac | `sll` | single | optional | Sender MAC address when available. |
| `tcp.ack` | integer | `tcp` | single | layer | Recorded TCP acknowledgment number. |
| `tcp.dstport` | integer | `tcp` | single | layer | TCP receiver port. |
| `tcp.flags` | integer | `tcp` | single | layer | All twelve recorded TCP flag bits. |
| `tcp.flags.ack` | boolean | `tcp` | single | layer | Acknowledgment field is significant. |
| `tcp.flags.cwr` | boolean | `tcp` | single | layer | Congestion window reduced bit. |
| `tcp.flags.ece` | boolean | `tcp` | single | layer | ECN echo bit. |
| `tcp.flags.fin` | boolean | `tcp` | single | layer | Sender has finished sending. |
| `tcp.flags.psh` | boolean | `tcp` | single | layer | Push buffered data. |
| `tcp.flags.rst` | boolean | `tcp` | single | layer | Reset the connection. |
| `tcp.flags.syn` | boolean | `tcp` | single | layer | Synchronize sequence numbers. |
| `tcp.flags.urg` | boolean | `tcp` | single | layer | Urgent pointer is significant. |
| `tcp.hdr_len` | integer | `tcp` | single | layer | TCP header length in bytes. |
| `tcp.port` | integer | `tcp` | port_pair | layer | Either TCP endpoint port. For != both must differ. |
| `tcp.seq` | integer | `tcp` | single | layer | TCP sequence number. |
| `tcp.srcport` | integer | `tcp` | single | layer | TCP sender port. |
| `tcp.stream` | integer | `tcp` | single | tracked_stream | Conversation ID assigned by stream tracking. |
| `tcp.urgent_pointer` | integer | `tcp` | single | tcp_urg | TCP urgent pointer only when URG is set. |
| `tcp.urgent_pointer.raw` | integer | `tcp` | single | layer | Recorded TCP pointer bits regardless of URG. |
| `tcp.window` | integer | `tcp` | single | layer | Recorded TCP receive window before scaling. |
| `tls.cipher_suite` | integer | `tls` | single | server_hello | Cipher suite selected by the server. |
| `tls.client_version` | integer | `tls` | single | client_hello | ClientHello legacy version. |
| `tls.handshake.type` | integer | `tls` | single | layer | One for a client hello, two for a server hello. |
| `tls.record_version` | integer | `tls` | single | tls_record | Version of the TLS record, absent in QUIC. |
| `tls.selected_version` | integer | `tls` | single | optional | Version in the server supported versions extension. |
| `tls.sni` | string | `tls` | single | optional | ClientHello server name, possibly an ECH cover name. |
| `udp.dstport` | integer | `udp` | single | layer | UDP receiver port. |
| `udp.length` | integer | `udp` | single | layer | UDP length in bytes, including the header. |
| `udp.port` | integer | `udp` | port_pair | layer | Either UDP endpoint port. For != both must differ. |
| `udp.srcport` | integer | `udp` | single | layer | UDP sender port. |
| `udp.stream` | integer | `udp` | single | tracked_stream | Conversation ID assigned by stream tracking. |
| `wlan.bssid` | mac | `wlan` | single | optional | Basic service set identifier when present. |
| `wlan.da` | mac | `wlan` | single | optional | Final destination MAC address when present. |
| `wlan.fc.protected` | boolean | `wlan` | single | layer | Whether the frame body is protected. |
| `wlan.fc.retry` | boolean | `wlan` | single | layer | Whether the frame is a retransmission. |
| `wlan.fc.subtype` | integer | `wlan` | single | layer | 802.11 frame control subtype. |
| `wlan.fc.type` | integer | `wlan` | single | layer | 802.11 frame control type. |
| `wlan.ra` | mac | `wlan` | single | optional | Receiving radio address when present. |
| `wlan.sa` | mac | `wlan` | single | optional | Original source MAC address when present. |
| `wlan.ta` | mac | `wlan` | single | optional | Transmitting radio address when present. |
<!-- end catalog fields -->

### Comparing both ports

Frames 23 to 25 have source port 51514 and destination port 23. The first
filter matches all three because each endpoint can satisfy a comparison.
The second matches nothing. The third matches frames 1 to 22 because
they lack TCP and therefore fail the equality test.

```sh docs-check
fireshark summary fixtures/smoke/icmp-details.pcap -f 'tcp.port == 51514 and tcp.port == 23' --json
fireshark summary fixtures/smoke/icmp-details.pcap -f 'tcp.port != 23' --json
fireshark summary fixtures/smoke/icmp-details.pcap -f 'not (tcp.port == 23)' --json
```

### TCP flags and urgent pointers

Use `tcp.flags & mask` with FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08,
ACK=0x10, URG=0x20, ECE=0x40, CWR=0x80 and AE=0x100.

Frames 23 and 24 in this recording both carry the value 5. Only frame 23 sets URG.
The first command finds frame 23. The second finds both frames.

```sh docs-check
fireshark summary fixtures/smoke/icmp-details.pcap -f 'tcp.urgent_pointer == 5' --json
fireshark summary fixtures/smoke/icmp-details.pcap -f 'tcp.urgent_pointer.raw == 5' --json
```

In frame 24 the interpreted pointer is absent, so even `tcp.urgent_pointer != 0`
is false. Use `tcp and not tcp.flags.urg` to select TCP frames with URG clear.
To reproduce a v1.0.3 filter manually, use `tcp.urgent_pointer.raw`.
[Saved cases](../references/compatibility.md#verify-cases-and-rebuild-indexes)
retain their original interpretation.

### TLS hellos across segments

Large hellos often span several TCP segments. The packet that completes one
carries all of its fields, so `tls.sni` matches there. The first packet shows
only the fields it contains. `detail` marks both. Fireshark joins segments that
arrive out of order if the capture includes the start of the connection. An
index built before this was added needs `--rebuild` to find the extra names.

### Names in QUIC

Browsers use QUIC for HTTP/3. The first packets of a QUIC client are encrypted, but
their keys follow from the packet itself, so everyone on the way can read them.
Fireshark decrypts them for the TLS hello with the server name. All later packets
have secret keys and stay encrypted.

```bash docs-check
fireshark summary fixtures/smoke/quic.pcapng -f 'tls.sni == "split.example"'
fireshark detail fixtures/smoke/quic.pcapng 12
```

The packet keeps the protocol QUIC in lists and has a TLS layer in `detail`. The
filters for a client hello work as above. A hello can be split over several packets in
any order, and `detail` marks the first and the last one. Repeated packets show no
second hello. Fireshark reads QUIC versions 1 and 2. A name is missing if the recording
lacks one of these packets or cut it short. An index needs `--rebuild` here, too.

The live monitor does not read these names. They appear when you open a finished
recording.

**Encrypted Client Hello.** A client can hide the server name and send a cover name
instead, such as the name of the network that hosts the server. `detail` then shows
"Encrypted Client Hello" below the name. Browsers also send this part with random
content when the server does not support it, and the recording does not show which of
the two it is. The name is therefore probably right for most servers, but not certain.

### Link-layer fields

`wlan.fc.type` uses 0 for management, 1 for control and 2 for data.
Management subtype 8 is a beacon. Linux cooked `sll.pkttype` uses 0 for this
host, 1 for broadcast, 2 for multicast, 3 for another host and 4 for packets
sent by this host. Device types include 1 for Ethernet and 772 for loopback.

MAC addresses need no quotes: `wlan.sa == 02:00:00:00:00:02`. Use `contains`
with a quoted string for part of an address.

### CIDR Notation

Fireshark uses `ip.src` and `ip.dst` for both families. When translating
a Wireshark display filter, write `ip.src == 2001:db8::/32` for
`ipv6.src == 2001:db8::/32` and use `ip.dst` for `ipv6.dst`.
The bare keyword `ip` still means IPv4. Use `ipv6` for IPv6.

This example selects frames 10 through 22 in the mixed capture. Either
endpoint can be in the prefix.

```bash docs-check
fireshark summary fixtures/smoke/icmp-details.pcap -f 'host 2001:db8::/32' --json
```

Specify the number of leading bits to compare in decimal, from 0 to 32
for IPv4 or 0 to 128 for IPv6. Host bits are ignored. For example,
`src 2001:db8::1/64` and `src 2001:db8::/64` select the same packets.
`::/0` covers every IPv6 address and `::1/128` covers only loopback.

```
ip.src == 10.0.0.0/8
ip.dst == 192.168.1.0/24
dst 172.16.0.0/12
dst fe80::/10
ip.src in {192.0.2.0/24, 2001:db8::/32}
```

Prefix comparisons require the same address family, including for `!=`.
On an IPv4 packet, both `ip.src == fe80::/10` and `ip.src != fe80::/10`
are false. To include other families and packets with no IP source, use
`not (ip.src == fe80::/10)`. IPv4-mapped literals such as
`::ffff:192.0.2.0/120` stay IPv6. A mixed `in` set tests each member
independently. Exact address comparisons keep their existing behavior,
so an IPv4 address differs from an exact IPv6 address.

### Boolean Field Checks

Boolean fields (TCP flags, IP flags) can be compared against `true` or `false`:

```
tcp.flags.syn == true
ip.flags.df == true
tcp.flags.ack == false
```

Used alone, a boolean matches only when its value is true.
