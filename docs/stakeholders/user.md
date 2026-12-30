# Fireshark User Guide

This guide covers the source checkout. [v1.0.3 downloads](../releases/v1.0.3.md) predate `services`, `changes`, QUIC ClientHello decoding, versioned stats JSON and the expanded viewer. See the [unreleased changes](../../CHANGELOG.md#unreleased) before comparing output across versions.

## Table of Contents

- [Installation](#installation)
- [Quick Start](#quick-start)
- [Display Filters](#display-filters)
- [Color Coding](#color-coding)
- [Packet Detail](#packet-detail)
- [MCP Server](#mcp-server)
- [Examples](#examples)

## Installation

### Apple silicon downloads

[Download the Mac app](https://github.com/HendrikReh/fireshark/releases/download/v1.0.3/Fireshark-v1.0.3-macOS-arm64.zip) for macOS 26 or newer. On macOS 14 or 15, use [RC1](https://github.com/HendrikReh/fireshark/releases/tag/v1.0.0-rc.1). Unzip the download and move **Fireshark.app** to Applications. Use **Try Sample** to inspect a synthetic capture, **⌘O** to open a file, and the moon or sun icon to change appearance. The app and its bundled decoder are signed with Developer ID and notarized by Apple. See the [viewer guide](../../apps/Fireshark/README.md) for local build instructions.

The [tools archive](https://github.com/HendrikReh/fireshark/releases/download/v1.0.3/fireshark-v1.0.3-aarch64-apple-darwin.zip) includes `fireshark`, `fireshark-mcp` and `fireshark-collector`. Keep them together on your PATH. Run `fireshark --version` to check for `1.0.3`. See [release notes and checksums](../releases/v1.0.3.md) and [monitoring limits](../monitoring.md).

### Prerequisites

The downloads need none of these. To build the Mac viewer yourself, use macOS 26 or newer on Apple silicon with Swift 6.2.3 or later.

- [Rust](https://www.rust-lang.org/tools/install) 1.89 or newer (includes `cargo`)

### Build the published tools

```bash
git clone --branch v1.0.3 --depth 1 https://github.com/HendrikReh/fireshark.git
cd fireshark
cargo build --locked --workspace --release
```

Add the release directory to your current shell’s search path.

```bash
export PATH="$PWD/target/release:$PATH"
```

## Quick Start

### Packet Summary

List all packets in a capture file with color-coded protocol output:

```bash
fireshark summary capture.pcap
```

Output format:

```
   1  2024-01-15T10:30:45.123Z  TCP    192.0.2.10:51514       -> 198.51.100.20:443        54
   2  2024-01-15T10:30:45.200Z  UDP    10.0.0.5:53214         -> 8.8.8.8:53               72
   3  2024-01-15T10:30:45.300Z  ARP    00:1a:2b:3c:4d:5e      -> ff:ff:ff:ff:ff:ff        42
```

Each line shows: packet number, timestamp (UTC), protocol, source, destination, and captured length in bytes.

### Packet Detail

Inspect a single packet with full layer decode and hex dump:

```bash
fireshark detail capture.pcap 1
```

Output:

```
Packet 1 . 54 bytes . 2024-01-15T10:30:45.123Z
-----------------------------------------------
> Ethernet
    Destination: 00:1a:2b:3c:4d:5e
    Source:      aa:bb:cc:dd:ee:ff
    EtherType:   0x0800 (IPv4)
> IPv4
    Source:      192.0.2.10
    Destination: 198.51.100.20
    TTL: 64  Protocol: 6 (TCP)  ID: 0x1234
    DSCP: 0  ECN: 0  Checksum: 0xabcd
> TCP
    51514 -> 443  Seq: 100  Ack: 0  [SYN]  Win: 65535
    Data Offset: 5 (20 bytes)
--- Hex Dump ----------------------------------
0000  00 1a 2b 3c 4d 5e aa bb  cc dd ee ff 08 00 45 00  ..+<M^........E.
0010  00 28 12 34 40 00 40 06  ab cd c0 00 02 0a c6 33  .(.4@.@........3
...
  # Ethernet  # IPv4  # TCP
```

Each byte in the hex dump is colored by its protocol layer.

Add `--json` for one JSON object with labeled fields, the byte range of each layer, decode issues and the packet bytes as hex.

```bash
fireshark detail capture.pcap 1 --json
```

### Follow a Stream

Show all packets in a TCP/UDP conversation by stream ID:

```bash
fireshark follow capture.pcap 0
```

Output:

```
Stream 0: TCP 192.0.2.10:51514 ↔ 198.51.100.20:443
3 packets, 162 bytes, duration 0.200s
──────────────────────────────────────
   1  2024-01-15T10:30:45.123Z  TCP    192.0.2.10:51514       -> 198.51.100.20:443        54
   2  2024-01-15T10:30:45.200Z  TCP    198.51.100.20:443      -> 192.0.2.10:51514         54
   3  2024-01-15T10:30:45.300Z  TCP    192.0.2.10:51514       -> 198.51.100.20:443        54
```

The stream header shows the conversation's protocol, endpoints, packet/byte count, and duration. Use `fireshark summary capture.pcap --json` to find the native `stream_id`.

#### Stream Reassembly (requires tshark)

The `follow` command supports reassembled stream views via the tshark backend:

```bash
# Show reassembled TCP payload as hex dump
fireshark follow capture.pcap 0 --payload

# Show HTTP request/response for a stream
fireshark follow capture.pcap 0 --http
```

The `--payload` flag shows the reassembled TCP payload as a hex dump, reconstructing the byte stream from individual TCP segments. The `--http` flag shows the HTTP request and response for HTTP streams. Both flags require tshark to be installed.

`>>>` marks data from the client and `<<<` data from the server. Both flags choose
the client in the same way. The first rule that fits decides:

1. The side that sent the SYN or received the SYN+ACK.
2. The sender of the first HTTP request or, if there is no request, the receiver
   of the first HTTP response. Fireshark finds a message only at the start of a TCP
   segment, and a request only with one of nine common methods such as GET or POST.
3. The sender of the first recorded packet. That can be the actual server.

Use the same native stream ID with either flag. Fireshark writes the selected
IP packets to an anonymous temporary file and passes it to TShark.
Each section and interface tracks its own streams. A packet observed on a
physical interface and on a VPN remains two observations.
Allow temporary space for the selected conversation. Fireshark assigns a
new TCP stream ID when a SYN follows FIN or RST, when a new handshake
follows a midstream capture, or when an opener's initial sequence changes.
Repeated SYNs with the same sequence stay together during an active connection.
If the capture misses every opener, reuse can be indistinguishable from
continuing traffic. Payload requests reject UDP and any selection that TShark
splits or cannot match. Ordinary `follow` still works without TShark.

### Interpret cleartext findings

`fireshark audit capture.pcap --profile security` distinguishes a low-severity
HTTP request or Telnet negotiation from a high-severity observation of an
authentication field. A handshake on a service port is insufficient evidence.
Findings omit the authentication value. Raw packets and reassembled payloads
can still contain it. See the [audit reference](../references/mcp-server.md#security-audit)
for the recognized messages and limits.

### TLS Certificate Extraction

Use [`get_certificates`](../references/mcp-server.md#get_certificates) to
inspect TLS certificate messages visible to TShark. Keep the original capture
available and unchanged. Each result includes the original frame and the
packet index you can pass to `get_packet`.

Look in `san_dns_names` for DNS names listed in the certificate. The
`common_name` field contains printable strings from TShark and may include
other names. The current adapter leaves `organization` empty. This tool
does not validate the certificate or verify the identity of the server.

### Compare Two Captures

Compare a baseline and suspect capture to find new or missing hosts, protocols, and ports:

```bash
fireshark diff baseline.pcap suspect.pcap
```

The output shows which hosts, protocols, and ports appeared in one capture but not the other — useful for detecting changes between a known-good baseline and a new capture. To compare what each app does, see [what changed between two recordings](#see-what-changed-between-two-recordings).

### JSON Export

Add `--json` to `summary`, `stats`, `issues`, or `audit` to get machine-readable output. Each line is one JSON object (JSONL format), with no ANSI color codes:

```bash
# JSONL packet summaries
fireshark summary capture.pcap --json

# JSONL statistics
fireshark stats capture.pcap --json

# JSONL decode issues
fireshark issues capture.pcap --json

# JSONL audit findings
fireshark audit capture.pcap --json
```

Native packet and issue JSON includes a `frame` reference. Use its one-based
`frame_number` with `detail`. CLI packet numbers count source records. MCP
`index` counts successfully decoded packets from zero. Filtering preserves both.
Audit evidence cites original records in `frame_numbers`.

The reference gives the source basename, zero-based section and interface,
byte offset of the record header, captured length and original wire length.
For precise timing, read `timestamp_ticks` as a decimal integer. Divide by
10 raised to `timestamp_resolution`, or by 2 raised to its low seven bits
when the high bit is set. Add `timestamp_offset_seconds` to get Unix seconds.
Simple packet blocks have no timestamp. Classic pcap uses section and interface 0.

#### Reading stats JSON

`fireshark stats --json` writes one object with `"schema_version": 2` by
default. The version applies only to the `stats` command. The keys
`stream_count` and `skipped_frames` are always present. A number is a
measurement, including zero. A JSON `null` means the backend did not supply
the measurement. The TShark adapter does not track native streams or count
records skipped by the native decoder.

| Input and backend | `packet_count` | `stream_count` | `skipped_frames` |
|---|---:|---:|---:|
| `mixed-streams.pcapng`, native | 11 | 3 | 0 |
| `mixed-streams.pcapng`, TShark | 11 | `null` | `null` |
| One decoded ARP request, native | 1 | 0 | 0 |

To migrate a script that expects integers, temporarily request the v1.0.3
format on the new CLI. Then update the reader to accept nullable counts
and switch to version 2.

```sh
fireshark stats --json --json-version 1 --backend tshark fixtures/smoke/mixed-streams.pcapng
fireshark stats --json --json-version 2 --backend tshark fixtures/smoke/mixed-streams.pcapng
```

Treat a missing `schema_version` as version 1. In that format, both TShark
counts were zero placeholders. Older results omit the backend name, so
consult the original command before interpreting a zero. If the backend is
unknown, rerun the capture with the native backend to measure the counts.
Reject unfamiliar versions. Keep unavailable counts out of sums and averages.

### Mixed captures

Native commands read Ethernet, Wi-Fi (802.11 with or without Radiotap), PPP,
Linux cooked captures,
NULL and LOOP loopback, raw IP, IPv4 and IPv6 records in capture order. The frame reference includes the interface name
when available and the numeric link type. Unsupported records, including raw
PKTAP, remain in the case map. Check `stats --json` for `skipped_frames`
and stderr for record numbers. MCP reports counts by unsupported link type
when opening or describing a capture. A malformed record boundary stops
the reader because subsequent record positions cannot be trusted.

Ethernet frames without a readable IP or ARP header are listed as `Unknown` with
their MAC addresses. This covers other protocols and damaged headers.

### Wi-Fi captures

Monitor-mode captures list every 802.11 frame with its type and MAC addresses.
Unencrypted data frames continue to IP, so streams, filters and audits work as
they do on Ethernet. Fireshark stops at the 802.11 header, and shows why, when:

- the frame is encrypted. This applies to WEP, WPA and later networks.
- the frame is one fragment of a larger one.
- the capture marks the frame as damaged. It gets a checksum issue.

For aggregated frames (A-MSDU), only the first packet is decoded. The detail
view says so. Use tshark for decryption, network names and signal strength.

An index built by an earlier version still lists these frames as unsupported.
Run `index build` again with `--rebuild` to include them.

### Linux captures from all interfaces

`tcpdump -i any` on Linux replaces the link header with a "cooked" one. Fireshark
reads both versions and shows them as `SLL`, as Wireshark does. The header says
whether the computer sent or received the packet and gives the sender's MAC
address, but no destination address. Version 2 adds the number of the interface.
Select one with `sll.ifindex == 2`.

A packet that crosses several interfaces, such as a container bridge and a network
card, is recorded once on each. Fireshark lists every copy, and they count
separately in statistics and streams.

An index built by v1.0.1 or earlier still lists these packets as unsupported.
Run `index build` again with `--rebuild` to include them.

### Index large captures

Keep your original pcap and pcapng segments immutable. Give each segment once,
in a stable order. The first file is segment 0. Frame numbers start at 1 in
each file. Use the same input order when rebuilding to preserve those IDs.

```bash
fireshark index build trace.sqlite fixtures/smoke/apple-history.pcapng fixtures/smoke/mixed-interfaces.pcapng
fireshark index verify trace.sqlite
fireshark index detail trace.sqlite 0 5 fixtures/smoke/apple-history.pcapng
fireshark index audit trace.sqlite 0 --profile security --limit 25
```

Add `--progress` to `index build` for one provisional JSON record per
segment on stderr. It shows the first decoded observation. Only a
successful exit and the segment directory on stdout confirm completion.

Detail supports `--json`. Supply the original capture path for that segment.
The viewer and index can read up to 64 earlier frames of the same stream to
reconstruct a TLS hello over TCP or QUIC. Empty TCP acknowledgements do not
consume that allowance. For example, frame 100 of
[`split-tls-acks.pcapng`](../../fixtures/smoke/split-tls-acks.pcapng)
completes the hello from frame 2 with the server name `in-order.example`.
If detail reports incomplete context, the hello may still be present. Read
the capture sequentially with `fireshark detail <capture> <frame-number>`.

New indexes use SQLite schema 2 to record each frame's role in replay.
Schema 1 indexes remain readable. When earlier frames might affect the
result and the old index has more than 64 preceding frames in that stream,
detail asks for `index build --rebuild`. Use the original capture list.
Older Fireshark versions need their own index built with that version.

An audit page includes a `next_offset` when more
results exist. Pass it to `--offset`. An index keeps the decoded facts of the version
that built it. One from v1.0.2 or earlier can still count DNS answers as tunneling
queries, and one from v1.0.1 or earlier can still rate a shortened capture as HIGH,
until you build it again with `--rebuild`. The ordinary `audit` command now uses a
temporary index, cleaned up on exit, and keeps its `--max-packets` guard.

An index contains sensitive metadata including paths, endpoints, process
identities and DNS names. Store it privately, keep only trusted local indexes,
and delete it when finished. Packet bytes stay in the originals. A file
identity, size or timestamp change invalidates a segment. Run `index verify`
for a full source SHA-256 comparison and SQLite integrity check. Rebuild with
`index build --rebuild` and the complete source list. A failed import leaves
the previous generation in place. The index is derived data. Use a case
manifest for independent evidence handoff.

### Search across segments

```bash
fireshark index query trace.sqlite --app Trace --name example.com
fireshark index query trace.sqlite --start-ns 3000000000 --end-ns 4000000000
fireshark index query trace.sqlite --segment 0 --stream 1 --limit 2
```

Each hit represents one original frame. For the first query, frame 5 in
segment 0 carries the observed TLS server name. The earlier DNS lookup
came from a different process. The index searches names on the frame
itself, including DNS questions and answer owners. Names ignore ASCII
case and trailing dots. Use `history` for inferred DNS associations.
App, process and PID filters must match the same recorded role. App
candidates use the same path rules as `history`.

Time bounds are decimal Unix nanoseconds. The start is inclusive and the end
exclusive. Untimed frames come first without bounds and are excluded by a
time filter. Ties sort by segment then original frame number. Pass
`next_cursor` to `--after` with the same filters to read the next page.
A null cursor ends the result. The default page has 100 rows, up to 1,000.
A stream ID requires a segment. Connection totals cover the entire native
stream in that segment, including frames outside the query.

Check `unavailable` for missing, changed or unreadable sources. Their hits
are omitted. Restart pagination when availability changes. `segments`
retains each original digest, time range and counts. `gaps` lists open
intervals between the merged timestamp ranges of available segments.
These intervals alone cannot distinguish quiet traffic from missing capture.
Drop reports, skipped frames and absent clocks are separate evidence limits.

### Group a capture by service

`fireshark services` shows which servers a capture is about, and what failed.
Each group holds the connections to one server name with the DNS lookups before
them. Try it with the [synthetic example](../../fixtures/smoke/services.pcap).
The [Mac app](../../apps/Fireshark/README.md#see-the-services) shows the same groups
with time bars.

```bash docs-check
fireshark services fixtures/smoke/services.pcap
fireshark services fixtures/smoke/services.pcap --failures
fireshark services fixtures/smoke/services.pcap --name api.example -f "tcp.port == 8443"
fireshark services fixtures/smoke/services.pcap --sort bytes --limit 5 --json
fireshark services fixtures/smoke/apple-history.pcapng --by app
```

```
www.example
  1 connection · 12 packets · 1048 bytes · 11.0 ms · from 2027-01-15T08:00:07.140Z
  1 failed
  HTTP     192.0.2.10:50010 → 198.51.100.100:80  12 packets · 1048 bytes · 11.0 ms · stream 12 · HTTP 404, 503
           GET / → 200 · 1.0 ms
           GET /missing → 404 · 2.0 ms
           GET /broken → 503 · 2.0 ms
           GET /unanswered → no response recorded
```

**Names.** The name comes from the TLS hello, also in QUIC, or the HTTP `Host` header
if the client sent one. The first name in a connection counts. Otherwise Fireshark looks
for DNS answers that gave the same client this address and were still valid. Such a
name is marked as inferred. If several names fit, the IP address stays the title and
the names are listed beside it. All addresses and ports of a name share one group,
and names that differ, such as `www.example` and `api.example`, stay apart.

**Lookups.** A lookup is listed with the connections of the same client to the name
it asked for, whether it came before or after them. If there are none, it is listed
with the next connection to an address from its answer. All other lookups are in
"DNS lookups without a connection". ARP, ping and other packets without a connection
are in "Other traffic". ICMP errors count to the connection that they quote.

**Failures.** Fireshark reports only what the capture shows:

- **connection refused**: the server answered the first TCP packet with a reset.
- **no reply recorded**: a TCP connection or DNS query has no reply in the capture.
  The reply may exist if the recording has gaps.
- **unreachable**: an ICMP message said that the server cannot be reached.
- **DNS** errors such as NXDOMAIN, and **HTTP** status codes from 400 to 599.

A reset after a reply is shown as "reset later". Many programs close connections
this way, so it is not a failure.

**Selection.** With `-f`, a connection or lookup is listed if one of its packets
matches. Its numbers still cover all its packets. Use `--offset` and `--limit` for
more groups, and `--entry-offset` and `--entry-limit` for more connections in each
group. `--by app` needs a capture with process data and uses the app that a helper
worked for, if it was recorded.

Requests inside TLS and QUIC are encrypted and not listed. The command reads files of
any size, but not live recordings.

### See what changed between two recordings

`fireshark changes` compares two recordings and shows what each app does differently
in the second one. Use it after an app update, or when something worked yesterday and
does not today. Try it with two [synthetic](../../fixtures/smoke/changes-before.pcapng)
[recordings](../../fixtures/smoke/changes-after.pcapng).

```bash docs-check
fireshark changes fixtures/smoke/changes-before.pcapng fixtures/smoke/changes-after.pcapng
```

```
log.chatter.example no longer works for Chatter: connection refused
  before frame 19 · stream 2 · TLS 1.3 198.51.100.11:443 · log.chatter.example · 10 packets · 984 bytes
  after  frame 69 · stream 7 · TCP 198.51.100.11:443 · 2 packets · 108 bytes · connection refused
  after  frame 71 · stream 8 · TCP 198.51.100.11:443 · 2 packets · 108 bytes · connection refused
  after  frame 73 · stream 9 · TCP 198.51.100.11:443 · 2 packets · 108 bytes · connection refused
```

Open the packets with `fireshark follow` and the stream number, or
`fireshark detail` and the frame number, in the file that the line names.

The [Mac app](../../apps/Fireshark/README.md#see-what-changed) shows the same changes in
its **Changes** view and opens the packets behind each one.

**Recording with app names.** The apps are known only if the recording names
processes. macOS can do that with administrator rights:

```bash
sudo tcpdump -i pktap -w before.pcapng
```

Stop it with Control-C. Do the same later for `after.pcapng`, for about as long and
while using the same apps. The files contain your network traffic, so treat them as
private. If one of the files does not name processes, Fireshark compares all traffic
together.

**What counts as a change.**

- **New server**: the app contacts a main domain that it did not contact before. The
  main domain is the part that someone registered, such as `example.co.uk`, so
  another server of a known company is no change. Customers of hosting services, such
  as `one.github.io` and `two.github.io`, count as different. If the name is unknown,
  Fireshark compares the address and says so.
- **Server no longer works** means at least one attempt worked before and
  every attempt in the later recording failed. If some failed and others
  remain unresolved, Fireshark shows both counts. For example, an unanswered
  TCP attempt or DNS query in the final five seconds can still get a reply
  after recording stops. Fireshark omits this change if any later attempt
  succeeds or all are unresolved. See [services](#group-a-capture-by-service) for failure
  reasons. If DNS cannot find the server, Fireshark shows the lookups.
- **Sends much more**: the app sends at least 3 times as much per hour, and at least
  5 MB in the second recording. Both must last at least a minute. Only the contents of
  connections count, not their headers.
- **Unencrypted web requests**: the app sends HTTP requests that anyone on the way can
  read, and did not before.

The three examples for a failing server show failures first, then unresolved
attempts if space remains. Try `fireshark changes fixtures/smoke/changes-before.pcapng fixtures/smoke/changes-mixed.pcapng`.
The first three attempts are unresolved. The first example starts at frame 4
and shows the refusal in frame 5.

**Which app.** Browsers do not report new servers, because you visit new websites.
Use `--ignore-new-servers` for other apps, such as a mail app that loads images. All
background services of macOS count as one app, "macOS", and the names of the services
are listed below the change. If the file has only process names, as from `tcpdump`,
Fireshark recognizes these services and browsers by name. macOS shortens process names
to 16 characters.

**What is not a change.** An app that is in only one of the recordings has nothing to
compare, so it is only listed at the end. Connections inside this Mac, connections
from other devices to this Mac, and a server that failed before and still fails are not
reported. If nothing gets a reply in the second recording, the Mac was probably
offline, and failing servers are not listed.

**Read the notes at the end.** They say what makes the result less certain. The most
common reason is a missing name: Fireshark cannot read the name if the connection
started before the recording or hides it with Encrypted Client Hello. A
well-known server can then look new because its address is. Short recordings miss
servers that an app contacts rarely.

`--app` shows the changes of one app, `--offset` and `--limit` select a page, and
`--json` prints one JSON object. The same recordings always give the same result.

### Investigate a process on macOS

Use an existing Apple pcapng trace. The [synthetic example](../../fixtures/smoke/apple-history.pcapng)
works offline without a system extension or capture permissions.

```bash docs-check
fireshark history fixtures/smoke/apple-history.pcapng
fireshark history fixtures/smoke/apple-history.pcapng --app Trace --role effective
fireshark history fixtures/smoke/apple-history.pcapng --process TraceHelper --json
fireshark history fixtures/smoke/apple-history.pcapng --section 0 --process-index 0
fireshark search fixtures/smoke/apple-history.pcapng --text helper
fireshark detail fixtures/smoke/apple-history.pcapng 5
fireshark summary fixtures/smoke/apple-history.pcapng -f quic
```

Frames 3, 5 and 6 show a helper acting for TraceClient. Two packets went
out and one came in. Frame 5 contains the TLS ClientHello, and frame 6 has
a reset. Frame 4 is a second observation on a VPN with no reported process.
Fireshark keeps that observation separate. Byte counts include each observed
frame and can exceed the bytes transferred by the application.

**Choosing an identity.** `--process`, `--pid`, `--app` and `--process-index`
must match the same role. Choose `--role direct`, `effective` or `either`
(the default). Use `--section` and `--process-index` together to revisit a
specific process block. A PID may recur. Names are exact and case sensitive.
An app candidate such as `Trace` comes from a recorded path containing
`Trace.app/`. It does not establish a bundle identifier or signing identity.

**Searching packets by process.** `search --text` and the MCP tool
`search_packets` list the packets whose recorded process name contains the
text, ignoring case. They also look at protocols, addresses and layer names.
The search field of the Mac app skips layer names and looks for each word
separately, while these look for the text as a whole. All of them ignore paths,
the effective process and records that conflict or cannot be read. Use
`history` to find an effective process or an app by its path.

**Reading the evidence.** Each row groups one native stream, section,
interface, flow ID and pair of process references. Records without streams
stand alone. Times are Unix nanoseconds in decimal text. Direction comes
from packet flags and can be unknown. Outcomes describe observed TCP flags.
Use `frame_numbers` with CLI detail and `packet_indexes` with MCP get_packet.
Page through groups with `--offset` and `--limit` (100 by default, up to 1000).
Coverage counts refer to the whole capture, including when a filter is active.
One direct and one effective identity can coexist on the same frame.

**Interpreting names.** Earlier successful DNS answers become candidates
when their A or AAAA address, client, interface, section and TTL match the
first observation in a group. The response can belong to a resolver process.
At most 32 names are shown, with `dns_candidates_truncated` indicating more.
A shared IP can suggest several names. TLS fields come from visible hello
messages, and from the hello of a QUIC client, see [names in QUIC](#names-in-quic).
The QUIC decoder shows the first recognizable v1 or v2 long header of a UDP
datagram and does not correlate short headers. See
[RFC 9000 §17.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2)
and [RFC 9369 §3](https://www.rfc-editor.org/rfc/rfc9369.html#section-3).

**Unknowns.** The [Apple pcapng metadata format](https://github.com/apple-oss-distributions/libpcap/blob/main/libpcap/pcap/pcap-ng.h#L287-L324)
uses section-local process blocks and independent direct and effective
references. Check the status of each role. Missing, invalid, unresolved
and conflicting references do not yield a PID. A valid role remains usable
if the other role is ambiguous. Process names and paths in exports may be sensitive.

### Export and verify an offline case

Keep the original capture unchanged and save the manifest to a new file.
Give the recipient both files through a trusted channel.

```bash
fireshark case export capture.pcapng case.json --profile security --filter 'tcp and port 443'
fireshark case verify capture.pcapng case.json
```

To try verification offline, replay the synthetic QUIC case exported by
v1.0.3. The JSON result should report `"verified": true`.

```sh docs-check
fireshark case verify fixtures/smoke/quic.pcapng fixtures/smoke/quic-v1.0.3.json
```

Export refuses to overwrite an existing path. The default profile runs all
native rules. Choose `security`, `quality` or `dns` to narrow the audit.
The independent display filter marks `matches_filter` in the frame map.
The audit always examines the full capture. Both commands accept `--max-packets`.

The JSON manifest records the SHA-256 digest of the original file, its size,
schema, tool and rule versions, executed rules, queries, source coordinates,
stream membership and findings. An undecodable record retains its frame
number and error with a null packet index. The map flags truncation and
retains decode issues. When present, pcapng capture filters retain their
original encoding byte and data. Packet, interface and OS drop reports may
overlap. A null `drop_reports` means loss is unknown.

Fireshark exports schema 2. Verification also accepts schema 2 manifests from v1.0.3, v1.0.2, v1.0.1, v1.0.0, RC1 and RC2
and schema 1 and 2 manifests from builds labeled `0.10.0`. It replays them with the rules of that version. Unknown producer
versions are rejected. Schema 2 records interface names, link types and Apple packet metadata.
Fireshark verifies schema 1 Ethernet cases using the original capture-wide
stream IDs and the UDP decoder that preceded QUIC support. Current analysis
keeps streams separate by section and interface and checks QUIC long headers.
Schema 2 cases that recorded Wi-Fi, PPP or Linux cooked frames as unsupported are replayed
without them. It still checks the source hash, packet and stream mappings, query results
and findings. New metadata cannot be verified against a case that omitted it.

Verification reads the supplied capture, checks the digest and versions,
and replays the queries. A successful run prints JSON with the reproduced
findings. A mismatch exits with an error. A renamed copy can verify because
the digest identifies the source. Keep a trusted copy of the manifest.
Replay checks consistency and provides no signature or proof of authorship.

The manifest omits packet bytes and analyst notes. Store notes separately,
keyed by source digest and finding ID. Treat manifests as sensitive because
they can contain addresses, filenames and filters. See the [MCP tools](../references/mcp-server.md#offline-cases)
for session-based handoff.

### Checksum Validation

Fireshark validates IPv4 header, TCP, UDP, ICMP and ICMPv6 checksums during dissection. If a checksum does not match the computed value, a `ChecksumMismatch` decode issue is recorded on the packet. Zero checksums (common when NIC offload is enabled, meaning the checksum was computed by hardware after capture) are skipped — they are not flagged as errors.

Two more cases are not reported, because the capture cannot show whether the checksum was right:

- The recording cut the packet short. It gets a `Truncated` issue instead.
- The recording computer sent the packet and left the checksum to its network card. Such packets hold only the sum of the addresses, protocol and length.

A UDP checksum covers the length in the UDP header. Extra bytes that the IP packet carries after the datagram do not matter. A UDP length past the end of the IP packet gets a `Truncated` issue. Versions up to 1.0.2 checked the whole IP payload instead.

Versions up to 1.0.0 also reported cut and offloaded packets as mismatches and did not check ICMP. Cases exported by those versions still verify. An index built by them keeps the old warnings until you build it again with `--rebuild`.

Checksum issues appear in the `issues` command output and in `detail` view decode issue indicators.

### Backend Selection

fireshark supports two analysis backends. The choice affects which features are available and how broad protocol coverage is.

#### `--backend native` (default)

The native backend is the default. Its built-in Rust dissectors support the following features.

- Deep protocol analysis with typed field extraction, including server names in QUIC
- Security audit heuristics (scan detection, DNS tunneling, cleartext credentials, etc.)
- TCP/UDP stream tracking with `follow` command and `tcp.stream`/`udp.stream` filters
- Display filter evaluation on all supported fields (`tcp.flags.syn and ip.ttl > 64`)
- Color-coded hex dump with per-layer byte spans in `detail` view
- Offline analysis without Wireshark installed

```bash
fireshark summary capture.pcap                    # native is the default
fireshark summary --backend native capture.pcap   # explicit
fireshark audit capture.pcap                      # audit requires native
fireshark follow capture.pcap 0                   # follow requires native
```

#### `--backend tshark`

Use `--backend tshark` for unfiltered summaries, statistics and capture comparisons. TShark can recognize protocols beyond the native decoder. [Stats JSON](#reading-stats-json) marks measurements the adapter cannot supply.

```sh
fireshark summary --backend tshark capture.pcap
fireshark stats --backend tshark capture.pcap
fireshark diff --backend tshark before.pcap after.pcap
```

Keep the native backend for filters, detail, audit, issues, search and ordinary stream listings. `follow --payload` and `follow --http` invoke TShark automatically. Both flags accept explicit `--backend tshark` and reject `--backend native`. `certificates` also invokes TShark.

MCP `open_capture` accepts only `native`. The [payload and certificate tools](../references/mcp-server.md#tshark-backed-tools) invoke TShark separately.

#### When to use each

| Scenario | Recommended backend |
|----------|-------------------|
| Deep analysis of TCP/IP traffic | `native` |
| Security audit of a capture | `native` |
| Following a TCP/UDP conversation | `native` |
| Filtering packets by field values | `native` |
| Inspecting packet bytes with hex dump | `native` |
| Reassembled TCP stream payload | `tshark` |
| HTTP request/response extraction | `tshark` |
| TLS certificate extraction | `tshark` |
| Triage of a capture with many unknown protocols | `tshark` |
| Quick protocol distribution overview | either |
| Validating fireshark output against Wireshark | `tshark` |

Note: tshark must be installed on your system for `--backend tshark` to work. If tshark is not found, fireshark will report an error. See the operations guide for tshark discovery details.

### Capture Statistics

```bash
fireshark stats capture.pcap
```

Shows packet count, stream count, capture duration, protocol distribution, and top endpoints.

### Filtered Summary

Apply a display filter to show only matching packets:

```bash
fireshark summary capture.pcap -f "tcp and port 443"
```

## Display Filters

Fireshark supports a Wireshark-style display filter language. Pass a filter expression with the `-f` flag on the summary command. A misspelled field name is an error, not an empty result.

### Protocol Presence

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

### Boolean Operators

Combine expressions with `and`, `or`, and `not`:

| Operator | Example | Meaning |
|----------|---------|---------|
| `and` | `tcp and udp` | Both must be present |
| `or` | `tcp or udp` | Either must be present |
| `not` | `not arp` | ARP must not be present |
| `()` | `(tcp or udp) and port 53` | Grouping for precedence |

Operator precedence (highest to lowest): `not`, `and`, `or`. Use parentheses to override.

### Shorthands

Convenience expressions that expand to common multi-field checks:

| Shorthand | Equivalent | Meaning |
|-----------|-----------|---------|
| `port 443` | `tcp.port == 443 or udp.port == 443` | TCP or UDP port, either direction |
| `src 192.168.1.2` | `ip.src == 192.168.1.2` | Source IP address |
| `dst 10.0.0.0/8` | `ip.dst == 10.0.0.0/8` | Destination IP with CIDR |
| `host 192.168.1.1` | `ip.src == 192.168.1.1 or ip.dst == 192.168.1.1` | Source or destination IP |

`ip.src`, `ip.dst` and the shorthands also take IPv6 addresses, such as `host ::1` or
`src 2001:db8::/32`. A filter can have up to 65,536 comparisons.

### Field Comparisons

Compare specific protocol fields against values:

```
<field> <operator> <value>
```

#### Comparison Operators

| Operator | Meaning |
|----------|---------|
| `==` | Equal |
| `!=` | Not equal |
| `>` | Greater than |
| `<` | Less than |
| `>=` | Greater than or equal |
| `<=` | Less than or equal |

#### String Operators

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

#### Sets, Bits and Bytes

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

#### Supported Fields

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
| `tcp.urgent_pointer` | integer | Urgent pointer, meaningful if the URG flag is set |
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

#### Names in QUIC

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

#### CIDR Notation

IP address fields support CIDR subnet matching:

```
ip.src == 10.0.0.0/8
ip.dst == 192.168.1.0/24
dst 172.16.0.0/12
```

#### Boolean Field Checks

Boolean fields (TCP flags, IP flags) can be compared against `true` or `false`:

```
tcp.flags.syn == true
ip.flags.df == true
tcp.flags.ack == false
```

Or used as bare expressions for protocol presence checks.

## Color Coding

Summary output is color-coded by the highest-layer protocol:

| Protocol | Color |
|----------|-------|
| TCP | Green |
| UDP | Blue |
| ARP | Yellow |
| ICMP | Cyan |
| DNS | Magenta |
| TLS | Bright Green |
| HTTP | Bright Cyan |
| Ethernet, 802.11, SLL, IPv4, IPv6 | White |
| Unknown / other | Red |

Colors follow Wireshark conventions. The hex dump in the detail view colors each byte by its protocol layer, with a legend at the bottom.

## Packet Detail

The `detail` command shows three sections for a single packet:

### Header

```
Packet 1 . 54 bytes . 2024-01-15T10:30:45.123Z
```

Packet number, captured length, and UTC timestamp.

### Layer Tree

Each decoded protocol layer is shown with all extracted fields:

- **Ethernet** -- destination MAC, source MAC, EtherType
- **SLL** (Linux cooked) -- direction, device type, interface number, source, protocol
- **802.11** -- frame type, destination, source, BSSID, relaying radios, flags, EtherType
- **ARP** -- operation, sender IP, target IP
- **IPv4** -- source, destination, TTL, protocol, ID, flags (DF/MF), DSCP, ECN, checksum
- **IPv6** -- source, destination, next header, hop limit, traffic class, flow label
- **TCP** -- ports, sequence, acknowledgment, flags (SYN/ACK/FIN/RST/PSH/URG/ECE/CWR), window, data offset
- **UDP** -- ports, length
- **ICMP** -- type (with name), code, and type-specific detail: echo ID/seq, MTU, redirect gateway, position of a parameter problem, and IPv6 neighbor and router discovery with the announced MAC address. Error messages show the addresses and ports of the packet that caused them
- **DNS** -- transaction ID, query/response, opcode, question count, answer count, query name, query type, and the contents of A, AAAA, CNAME, MX, NS, PTR, SOA, SRV and TXT answers. Other or damaged records are listed by type and size
- **QUIC** -- packet type, version and connection IDs of long headers. The first packets of a client also show their TLS ClientHello
- **TLS ClientHello** -- record version (not in QUIC), client version, cipher suites, SNI, whether an Encrypted Client Hello is present, ALPN, supported versions, signature algorithms, key share groups
- **TLS ServerHello** -- record version, server version, cipher suite, selected version, ALPN, key share group
- **HTTP** -- method, URI, host, status code, content type

### Decode Issue Indicators

If a packet has decode issues, they appear after the layer tree:

```
! Truncated at offset 34
! Malformed at offset 14
```

### Hex Dump

A 16-bytes-per-line hex dump with:

- Offset column (hex)
- Hex bytes colored by protocol layer
- ASCII column (printable characters, dots for non-printable)
- Legend mapping colors to protocol names

## MCP Server

The MCP server provides LLM-driven capture analysis over stdio transport. For the complete MCP tool reference with all parameters, see [MCP Server Reference](../references/mcp-server.md).

### Starting the Server

```bash
# From source
cargo run -p fireshark-mcp

# Or the release binary
fireshark-mcp
```

The server communicates over stdin/stdout using the Model Context Protocol.

### Connecting to Claude Code

```bash
# Build the release binary
cargo build -p fireshark-mcp --release

# Register with Claude Code
claude mcp add fireshark ./target/release/fireshark-mcp
```

Or add manually to `~/.claude/mcp.json`:

```json
{
  "mcpServers": {
    "fireshark": {
      "command": "/path/to/fireshark/target/release/fireshark-mcp"
    }
  }
}
```

Once connected, Claude can analyze captures directly:

> "Open `/tmp/traffic.pcap` and audit it for security issues"

### Connecting to Codex

Add to your Codex MCP configuration:

```json
{
  "servers": {
    "fireshark": {
      "command": "/path/to/fireshark/target/release/fireshark-mcp",
      "transport": "stdio"
    }
  }
}
```

### Example Analysis Workflow

A typical LLM-driven session through MCP:

1. `open_capture({ path: "/tmp/traffic.pcap" })` → session_id + protocol breakdown
2. `summarize_capture({ session_id })` → protocols, endpoints, streams, findings
3. `audit_capture({ session_id })` → security findings with evidence
4. `get_packet({ session_id, packet_index: 42 })` → full layer decode
5. `list_packets({ session_id, filter: "tls and tls.handshake.type == 1" })` → TLS ClientHellos
6. `get_stream({ session_id, stream_id: 5 })` → follow a conversation
7. `escalate_finding({ session_id, finding_id: "f1", notes: "confirmed C2 beacon" })` → mark finding for review
8. `close_capture({ session_id })` → free resources

### Generic MCP Clients

Any MCP-compatible client can connect by spawning the binary as a subprocess over stdio.

### Tool Reference

The tables below cover common file queries. See the [complete tool inventory](../references/feature-parity.md#command-reference) for monitoring, disk-backed analysis and case handoff.

#### Session Management

| Tool | Parameters | Returns |
|------|-----------|---------|
| `open_capture` | `path` (string), optional `backend` (`"native"` only), optional `max_packets` (integer, default 100000, max 1000000) | Session ID, packet count, protocol summary |
| `describe_capture` | `session_id` (string) | Capture metadata, protocol breakdown, top endpoints |
| `close_capture` | `session_id` (string) | Confirmation |

#### Packet Queries

| Tool | Parameters | Returns |
|------|-----------|---------|
| `list_packets` | `session_id`, optional `offset`, `limit`, `protocol`, `has_issues` | Paginated packet summaries |
| `get_packet` | `session_id`, `packet_number` | Full packet detail with all layer fields |
| `search_packets` | `session_id`, optional `protocol`, `source`, `destination`, `port`, `text`, `has_issues`, `filter` | Matching packet list |
| `list_decode_issues` | `session_id`, optional `kind` filter | Paginated decode issues |
| `summarize_protocols` | `session_id` | Protocol distribution table |
| `top_endpoints` | `session_id` | Most active endpoints by packet count |

#### Streams

| Tool | Parameters | Returns |
|------|-----------|---------|
| `list_streams` | `session_id`, optional `offset`, `limit` | Paginated TCP/UDP conversation metadata |
| `get_stream` | `session_id`, `stream_id` | Stream metadata plus all packets in the conversation |
| `get_stream_payload` | `session_id`, `stream_id` | Reassembled TCP payload hex dump (requires TShark in a native session) |

#### Capture Overview

| Tool | Parameters | Returns |
|------|-----------|---------|
| `summarize_capture` | `session_id` | Single-call summary: packets, streams, protocols, endpoints, timestamps, findings |

#### Comparison

| Tool | Parameters | Returns |
|------|-----------|---------|
| `list_changes` | `session_id_before`, `session_id_after`, optional `app`, `ignore_new_servers`, `offset`, `limit` | What each app does differently in the later recording, with packets |
| `compare_captures` | `session_id_a`, `session_id_b` | New/missing hosts, protocols, and ports between two captures |

#### Security Audit

| Tool | Parameters | Returns |
|------|-----------|---------|
| `audit_capture` | `session_id`, optional `profile` (`"security"`, `"dns"`, `"quality"`) | Heuristic security analysis results (filtered by profile if specified) |
| `list_findings` | `session_id` | Audit findings with severity and evidence |
| `explain_finding` | `session_id`, `finding_id` | Detailed explanation of a specific finding |
| `escalate_finding` | `session_id`, `finding_id`, optional `notes` | Mark a finding as escalated with investigation notes |

#### TLS

| Tool | Parameters | Returns |
|------|-----------|---------|
| `get_certificates` | `session_id` | TLS certificate fields and packet references from a verified capture copy (requires TShark) |

### Workflow Example

A typical MCP session:

```
Client: open_capture(path: "/tmp/suspect.pcap")
Server: { session_id: "abc123", packets: 1500, protocols: { TCP: 1200, UDP: 250, ARP: 50 } }

Client: describe_capture(session_id: "abc123")
Server: { packet_count: 1500, duration: "5m30s", top_endpoints: [...] }

Client: audit_capture(session_id: "abc123")
Server: { findings: [{ id: "f1", severity: "high", title: "Port scan detected", ... }] }

Client: explain_finding(session_id: "abc123", finding_id: "f1")
Server: { detail: "Sequential SYN packets to ports 22, 80, 443, 8080 from 10.0.0.5...", evidence: [...] }

Client: search_packets(session_id: "abc123", source: "10.0.0.5")
Server: { packets: [{ number: 1, protocol: "TCP", ... }, ...] }

Client: close_capture(session_id: "abc123")
Server: { status: "closed" }
```

### Constraints

- Stdio transport only -- no HTTP or WebSocket
- [Monitoring](../monitoring.md) requires an explicit grant. Live recording is experimental.
- Default packet limit: 100,000 (configurable via `max_packets` parameter in `open_capture`, capped at 1,000,000)
- Maximum 8 concurrent sessions
- Sessions expire after 15 minutes of inactivity

### Capture Size Limits

| Surface | Packet limit | Behavior |
|---------|-------------|----------|
| `summary`, `detail`, `stats`, `issues`, `follow`, `services`, `changes` | None -- streaming | Processes any capture size |
| `audit`, `case` and `history` CLI commands | 100,000 (configurable via `--max-packets`) | Rejects capture if exceeded |
| MCP `open_capture` | 100,000 (configurable via `max_packets` parameter) | Rejects capture if exceeded |
| tshark backend | 1 GiB of tshark output | Reports an error if exceeded |

Native `summary`, `detail`, `stats`, `issues` and ordinary `follow` read frames incrementally. Memory use can grow with the number of streams, endpoints and protocol observations. `services` and `changes` retain connection summaries. CLI `audit` uses a temporary index. MCP file sessions retain decoded packets in memory. For larger sources, use the [disk-backed tools](../references/mcp-server.md#disk-backed-captures).

To analyze larger captures:

```bash
# CLI: increase the limit for audit
fireshark audit --max-packets 500000 large-capture.pcap
```

For MCP, pass `max_packets` when opening:
```json
{ "path": "/tmp/large.pcap", "max_packets": 500000 }
```

## Examples

### Find All SYN Packets (Connection Initiations)

```bash
fireshark summary capture.pcap -f "tcp.flags.syn == true and tcp.flags.ack == false"
```

### Show Only DNS Traffic

```bash
fireshark summary capture.pcap -f "dns"
```

### DNS Queries Only (Not Responses)

```bash
fireshark summary capture.pcap -f "dns and not dns.qr"
```

### DNS by Transaction ID

```bash
fireshark summary capture.pcap -f "dns.id == 0x1234"
```

### DNS A Record Queries

```bash
fireshark summary capture.pcap -f "dns.qtype == 1"
```

From the repository root, select the response with a decoded answer and an A question in the [synthetic DNS example](../../fixtures/smoke/build_dns.py). Only frame 1 matches.

```sh docs-check
fireshark summary fixtures/smoke/dns-records.pcap -f 'dns.answer and dns.qtype == 1' --json
```

### Filter by Subnet

```bash
fireshark summary capture.pcap -f "src 10.0.0.0/8"
fireshark summary capture.pcap -f "dst 192.168.0.0/16"
```

### Inspect a Specific Packet

```bash
fireshark detail capture.pcap 5
```

### Show Only ARP Traffic

```bash
fireshark summary capture.pcap -f "arp"
```

### Find RST Packets (Connection Resets)

```bash
fireshark summary capture.pcap -f "tcp.flags.rst == true"
```

### Traffic Between Two Hosts

```bash
fireshark summary capture.pcap -f "host 192.168.1.10 and host 192.168.1.20"
```

### ICMP Only (Pings, Errors)

```bash
fireshark summary capture.pcap -f "icmp"
```

### High TTL Packets

```bash
fireshark summary capture.pcap -f "ip.ttl > 200"
```

### TCP Traffic on Non-Standard Ports

```bash
fireshark summary capture.pcap -f "tcp and not port 80 and not port 443 and not port 22"
```

### Show Fragmented Packets

```bash
fireshark summary capture.pcap -f "ip.flags.mf == true"
```

### UDP Traffic Excluding DNS

```bash
fireshark summary capture.pcap -f "udp and not port 53"
```

### HTTP Traffic

```bash
fireshark summary capture.pcap -f "http"
```

### HTTP POST Requests

```bash
fireshark summary capture.pcap -f 'http.method contains "POST"'
```

### HTTP by Host

```bash
fireshark summary capture.pcap -f 'http.host contains "example.com"'
```

### HTTP by URI

```bash
fireshark summary capture.pcap -f 'http.uri contains "/api"'
```

### HTTP by Status Code

```bash
fireshark summary capture.pcap -f "http.status_code == 200"
```

### Show All TLS Handshakes

```bash
fireshark summary capture.pcap -f "tls"
```

### TLS ClientHello Only

```bash
fireshark summary capture.pcap -f "tls.handshake.type == 1"
```

### TLS ServerHello Only

```bash
fireshark summary capture.pcap -f "tls.handshake.type == 2"
```

### TLS by Cipher Suite

```bash
fireshark summary capture.pcap -f "tls.cipher_suite == 0x1301"
```

### Filter by Stream ID

```bash
# Show all packets in TCP conversation 0
fireshark summary capture.pcap -f "tcp.stream == 0"

# Show all packets in UDP conversation 1
fireshark summary capture.pcap -f "udp.stream == 1"
```

### Follow a Specific Stream

```bash
fireshark follow capture.pcap 0
```

### String Filters

```bash
# Case-insensitive substring match on DNS query name
fireshark summary capture.pcap -f 'dns.qname contains "evil"'

# Regex match on TLS SNI
fireshark summary capture.pcap -f 'tls.sni matches ".*\.example\.com"'

# String conversion: works on any field
fireshark summary capture.pcap -f 'ip.dst contains "10.0"'
```

### Audit Profiles

```bash
# Run all heuristics (default)
fireshark audit capture.pcap

# Security-focused audit only
fireshark audit --profile security capture.pcap

# DNS-focused audit only
fireshark audit --profile dns capture.pcap

# Quality-focused audit only
fireshark audit --profile quality capture.pcap
```

The quality audit reports a HIGH finding when at least half of the packets have
decode issues. Packets that are only missing bytes because the recording
shortened them do not count. `fireshark issues` still lists them.

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
