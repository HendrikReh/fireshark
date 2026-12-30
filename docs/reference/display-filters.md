# Display Filters

This reference covers the checkout. See the [user guide](../guides/analysis.md#examples) for complete commands and [unreleased changes](../../CHANGELOG.md#unreleased) for differences from v1.0.3.

Fireshark supports a Wireshark-style display filter language. Pass a filter expression with the `-f` flag on the summary command. A misspelled field name is an error, not an empty result.

## Protocol Presence

Match packets containing a specific protocol:

| Expression | Matches |
|-----------|---------|
| `tcp` | Any packet with a TCP layer |
| `udp` | Any packet with a UDP layer |
| `arp` | Any packet with an ARP layer |
| `icmp` | Any packet with an ICMP layer |
| `dns` | Any packet with a DNS layer |
| `tls` | Any packet with a TLS layer (ClientHello or ServerHello) |
| `http` | Any packet with an HTTP layer |
| `ipv4` | Any packet with an IPv4 layer |
| `ipv6` | Any packet with an IPv6 layer |
| `ethernet` | Any packet with an Ethernet layer |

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

`ip.src`, `ip.dst` and the shorthands also take IPv6 addresses, such as `host ::1` or
`src 2001:db8::/32`. A filter can have up to 65,536 comparisons.

## Field Comparisons

Compare specific protocol fields against values:

```
<field> <operator> <value>
```

### Comparison Operators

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

**Frame fields:**

| Field | Type | Description |
|-------|------|-------------|
| `frame.len` | integer | Original wire length |
| `frame.cap_len` | integer | Captured length |

**Ethernet fields:**

| Field | Type | Description |
|-------|------|-------------|
| `eth.type` | integer | EtherType value |

**IPv4 fields:**

| Field | Type | Description |
|-------|------|-------------|
| `ip.src` | address | Source IP (also matches IPv6) |
| `ip.dst` | address | Destination IP (also matches IPv6) |
| `ip.ttl` | integer | Time to live |
| `ip.id` | integer | Identification |
| `ip.proto` | integer | Protocol number |
| `ip.dscp` | integer | DSCP value |
| `ip.ecn` | integer | ECN value |
| `ip.checksum` | integer | Header checksum |
| `ip.flags.df` | boolean | Don't Fragment flag |
| `ip.flags.mf` | boolean | More Fragments flag |
| `ip.frag_offset` | integer | Fragment offset |

**IPv6 fields:**

| Field | Type | Description |
|-------|------|-------------|
| `ip.src` | address | Source IP (dual-stack, shared with IPv4) |
| `ip.dst` | address | Destination IP (dual-stack, shared with IPv4) |
| `ipv6.hlim` | integer | Hop limit |
| `ipv6.flow` | integer | Flow label |
| `ipv6.tc` | integer | Traffic class |
| `ipv6.nxt` | integer | Next header |

**TCP fields:**

| Field | Type | Description |
|-------|------|-------------|
| `tcp.srcport` | integer | Source port |
| `tcp.dstport` | integer | Destination port |
| `tcp.port` | integer | Either source or destination port |
| `tcp.seq` | integer | Sequence number |
| `tcp.ack` | integer | Acknowledgment number |
| `tcp.window` | integer | Window size |
| `tcp.hdr_len` | integer | Header length in bytes |
| `tcp.urgent_pointer` | integer | Urgent pointer, present only when URG is set |
| `tcp.urgent_pointer.raw` | integer | Recorded 16 bits regardless of URG |
| `tcp.flags` | integer | All 12 flag bits, for use with `&` (FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20, ECE=0x40, CWR=0x80, AE=0x100) |
| `tcp.flags.syn` | boolean | SYN flag |
| `tcp.flags.ack` | boolean | ACK flag |
| `tcp.flags.fin` | boolean | FIN flag |
| `tcp.flags.rst` | boolean | RST flag |
| `tcp.flags.psh` | boolean | PSH flag |
| `tcp.flags.urg` | boolean | URG flag |
| `tcp.flags.ece` | boolean | ECE flag |
| `tcp.flags.cwr` | boolean | CWR flag |
| `tcp.stream` | integer | TCP stream ID (conversation number, assigned by `TrackingPipeline`) |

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

**UDP fields:**

| Field | Type | Description |
|-------|------|-------------|
| `udp.srcport` | integer | Source port |
| `udp.dstport` | integer | Destination port |
| `udp.port` | integer | Either source or destination port |
| `udp.length` | integer | UDP datagram length |
| `udp.stream` | integer | UDP stream ID (conversation number, assigned by `TrackingPipeline`) |

**ICMP fields:**

| Field | Type | Description |
|-------|------|-------------|
| `icmp.type` | integer | ICMP message type |
| `icmp.code` | integer | ICMP message code |

**DNS fields:**

| Field | Type | Description |
|-------|------|-------------|
| `dns.id` | integer | Transaction ID |
| `dns.qr` | boolean | Query/response flag (true=response) |
| `dns.opcode` | integer | Operation code |
| `dns.qcount` | integer | Question count |
| `dns.acount` | integer | Answer count advertised in the DNS header |
| `dns.answer` | boolean | True when at least one answer was decoded. A damaged response may declare answers without yielding one. |
| `dns.qtype` | integer | Query type (1=A, 28=AAAA, etc.) |
| `dns.qname` | string | Query name (e.g., "example.com") |
| `dns.rcode` | integer | Response code (0=NOERROR, 3=NXDOMAIN, etc.) |

**TLS fields:**

| Field | Type | Description |
|-------|------|-------------|
| `tls.handshake.type` | integer | Handshake type (1=ClientHello, 2=ServerHello) |
| `tls.record_version` | integer | TLS record layer version (not in QUIC) |
| `tls.client_version` | integer | ClientHello version (ClientHello only) |
| `tls.selected_version` | integer | Selected version from supported_versions extension (ServerHello only) |
| `tls.cipher_suite` | integer | Selected cipher suite (ServerHello only) |
| `tls.sni` | string | Server Name Indication (ClientHello only) |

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

**HTTP fields:**

| Field | Type | Description |
|-------|------|-------------|
| `http.method` | string | HTTP method (GET, POST, etc.) |
| `http.uri` | string | Request URI |
| `http.host` | string | Host header value |
| `http.status_code` | integer | Response status code |
| `http.content_type` | string | Content-Type header value |

**ARP fields:**

| Field | Type | Description |
|-------|------|-------------|
| `arp.opcode` | integer | ARP operation (1=request, 2=reply) |
| `arp.spa` | address | Sender protocol address |
| `arp.tpa` | address | Target protocol address |

**Wi-Fi fields:**

| Field | Type | Description |
|-------|------|-------------|
| `wlan` | protocol | Any 802.11 frame |
| `wlan.fc.type` | integer | 0=management, 1=control, 2=data |
| `wlan.fc.subtype` | integer | Subtype within the type (type 0, subtype 8 is a beacon) |
| `wlan.fc.protected` | boolean | Encrypted body |
| `wlan.fc.retry` | boolean | Retransmission |
| `wlan.sa`, `wlan.da` | MAC | Original source and final destination |
| `wlan.ta`, `wlan.ra` | MAC | Transmitting and receiving radio |
| `wlan.bssid` | MAC | Network identifier, usually the access point |

**Linux cooked fields:**

| Field | Type | Description |
|-------|------|-------------|
| `sll` | protocol | Any packet with a Linux cooked header |
| `sll.pkttype` | integer | 0=to this host, 1=broadcast, 2=multicast, 3=to another host, 4=sent by this host |
| `sll.hatype` | integer | Linux device type (1=Ethernet, 772=loopback) |
| `sll.ifindex` | integer | Interface number, only in version 2 |
| `sll.src.eth` | MAC | Sender |
| `sll.etype` | integer | EtherType |

MAC addresses need no quotes: `wlan.sa == 02:00:00:00:00:02`. Use `contains`
with a quoted string for part of an address.

### CIDR Notation

IP address fields support CIDR subnet matching:

```
ip.src == 10.0.0.0/8
ip.dst == 192.168.1.0/24
dst 172.16.0.0/12
```

### Boolean Field Checks

Boolean fields (TCP flags, IP flags) can be compared against `true` or `false`:

```
tcp.flags.syn == true
ip.flags.df == true
tcp.flags.ack == false
```

Or used as bare expressions for protocol presence checks.
