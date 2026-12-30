# Fixture Provenance

## dns-tcp.pcap

Run `python3 -B fixtures/smoke/build_dns_tcp.py` from the repository root.
It writes the ten-frame capture and the first two Ethernet frames as
`ethernet_ipv4_tcp_dns.bin` and `ethernet_ipv4_tcp_dns_response.bin`.
All names and addresses are synthetic. The [coverage table](../../docs/guides/dns-tcp.md)
identifies the query, compressed answer, split, coalesced, shortened,
other-port and IPv6 records. The raw frames and capture seed the
[scheduled regression replay](../../fuzz/README.md#scheduled-regression-replay).

The [unmarked manifest](dns-tcp-audit-4.json) was exported with the
original CLI at `7c94beb` using `case export fixtures/smoke/dns-tcp.pcap
fixtures/smoke/dns-tcp-audit-4.json --filter dns`. Preserve that file.
Its ten false matches identify the historical UDP-only decoder.

## cleartext-observations.pcap

Synthetic TCP messages built from the HTTP GET fixture with distinct source
ports, adjusted IPv4 lengths and dummy marker values. Frames 1–6 contain
a body resembling a header, an HTTP authorization header on port 8080,
FTP and POP3 PASS commands, IMAP LOGIN and Telnet option negotiation.
Frames 7–11 cover empty, incomplete, binary and unrelated payloads.
No real credentials or recorded user traffic are present.

## reused-tcp.pcap and ipv6-hop-tcp.pcap

Both use the synthetic TCP header in minimal.pcap. The first records a SYN,
a reset and another SYN with a different initial sequence number on the same
tuple. The second wraps a SYN in IPv6 with a Hop-by-Hop extension header.

## mixed-streams.pcapng

Concatenate the existing PPA DNS, TCP handshake and retransmission files in
that order, retaining the three pcapng sections and their original bytes.
Frames 3–5 are native stream 1 but TShark TCP stream 0. Frames 6–11 belong
to a different connection. This is a regression fixture for CLI and MCP.

```sh
cat ppa-dns-query-response.pcapng ppa-tcp-handshake.pcapng ppa-tcp-retransmissions.pcapng > mixed-streams.pcapng
```

The two `mixed-streams-stats-*-v1.0.3.json` files preserve the single-line
output of Fireshark tag `v1.0.3` (commit `d1d70e0`) with its locked dependencies.
The TShark run used 5.0.1. From this directory, the release commands were

```sh
fireshark stats --json --backend native mixed-streams.pcapng > mixed-streams-stats-native-v1.0.3.json
fireshark stats --json --backend tshark mixed-streams.pcapng > mixed-streams-stats-tshark-v1.0.3.json
```

Preserve these examples when the current schema changes. The legacy TShark
output used zero placeholders for unavailable stream and skipped-frame counts.

## wireshark-dns.pcap

- **Source:** https://gitlab.com/wireshark/wireshark/-/wikis/SampleCaptures (dns.cap)
- **Original size:** 38 packets, 4.3 KB
- **Trimmed to:** 8 packets (first 4 query-response pairs)
- **Why added:** Real-world DNS with TXT (google.com), MX responses, and name compression. Validates DNS dissector against production traffic patterns our hand-crafted fixtures cannot replicate.

## wireshark-ipv4frags.pcap

- **Source:** https://gitlab.com/wireshark/wireshark/-/wikis/SampleCaptures (ipv4frags.pcap)
- **Original size:** 3 packets, 3.0 KB
- **Why added:** Real IPv4 fragmentation: ICMP echo request (1400 bytes) split into first fragment (MF=1, offset=0) and continuation (offset=122). Tests fragment flag parsing and transport-layer skip on non-initial fragments with real-world packet structure.

## fuzz-2006-06-26-2594.pcap

- **Source:** Included from project inception
- **Why kept:** Fuzzing regression — 691 packets of mixed traffic (UDP, ARP, DNS, Unknown) exercising the full pipeline with potentially adversarial content.

## minimal.pcap / minimal.pcapng

- **Source:** Hand-crafted for the project
- **Why kept:** Minimal single-packet captures for fast CLI integration tests. Both pcap and pcapng formats covered.

## ppa-dns-query-response.pcapng
- **Source:** Practical Packet Analysis, 3rd Edition exercise captures
- **Original file:** ppa3ecaptures/dns_query_response.pcapng
- **Size:** 2 packets, 280 bytes
- **Why added:** Real DNS query/response pair — tests DNS dissector against production traffic with name compression

## ppa-tcp-handshake.pcapng
- **Source:** Practical Packet Analysis, 3rd Edition
- **Original file:** ppa3ecaptures/tcp_handshake.pcapng
- **Size:** 3 packets, 336 bytes
- **Why added:** Complete TCP 3-way handshake — validates stream tracking and connection anomaly audit does NOT flag normal connections

## ppa-synscan.pcapng
- **Source:** Practical Packet Analysis, 3rd Edition
- **Original file:** ppa3ecaptures/synscan.pcapng
- **Trimmed to:** First 100 packets (from 2011)
- **Why added:** Real SYN scan — tests scan detection audit heuristic against actual attack traffic

## ppa-arppoison.pcapng
- **Source:** Practical Packet Analysis, 3rd Edition
- **Original file:** ppa3ecaptures/arppoison.pcapng
- **Size:** 165 packets, 66K
- **Why added:** ARP poisoning attack — tests ARP parsing and endpoint extraction under adversarial conditions

## ppa-icmp-traceroute.pcapng
- **Source:** Practical Packet Analysis, 3rd Edition
- **Original file:** ppa3ecaptures/icmp_traceroute.pcapng
- **Size:** 54 packets, 6.9K
- **Why added:** Traceroute with TTL-exceeded ICMP — tests varied ICMP types beyond echo

## ppa-tcp-retransmissions.pcapng
- **Source:** Practical Packet Analysis, 3rd Edition
- **Original file:** ppa3ecaptures/tcp_retransmissions.pcapng
- **Size:** 6 packets, 4.4K
- **Why added:** TCP retransmissions — tests stream tracking stability with duplicate sequence numbers

## ppa-cryptowall4-c2.pcapng
- **Source:** Practical Packet Analysis, 3rd Edition
- **Original file:** ppa3ecaptures/cryptowall4_c2.pcapng
- **Size:** 162 packets, 137K
- **Why added:** Malware C2 traffic — comprehensive integration test for audit heuristics (suspicious ports, connection patterns)

## mixed-interfaces.pcapng

Generated by `python3 fixtures/smoke/build_apple.py` from local test bytes.
The trace repeats one synthetic TCP SYN across Ethernet, raw IP on utun3
and big-endian loopback, with a Darwin IPv6 loopback record and an intentionally
unsupported LINKTYPE_PKTAP record in between. The PKTAP record contains
Ethernet-shaped bytes to detect accidental fallback. No network traffic was captured.

## apple-processes.pcapng and apple-conflicts.pcapng

The same generator writes synthetic [Apple process blocks and packet options](https://github.com/apple-oss-distributions/libpcap/blob/main/libpcap/pcap/pcap-ng.h#L287-L324).
All names, identifiers and paths are invented. The first file exercises delegated
traffic, absent identity and PID reuse in a second section. Cross-check with
`/usr/sbin/tcpdump -n -k INPDUft -r fixtures/smoke/apple-processes.pcapng`.
The negative control has conflicting, malformed and stale references, an
invalid process block followed by a valid one, and a big-endian section.

`apple-processes-v1.json` is the unmodified output of `fireshark case export`
at commit `1f3c50c` for `apple-processes.pcapng`. The schema 1 export groups
frames 1–4 in one stream across both sections.

## udp-headers.pcapng

`build_apple.py` combines one visible QUIC handshake, two damaged long
headers and a separate UDP checksum error. `udp-headers-v1.json` comes from
`fireshark case export` with `--filter udp` at commit `1f3c50c`. That version
records only the checksum error. Current cases retain all three issues.

## apple-history.pcapng

Generated by `build_apple.py` from local Ethernet, DNS and TLS test bytes.
The two DNS responses map different names to one documentation address.
The trace includes direct and delegated traffic, a VPN copy without a process,
a reset, a QUIC header after TTL expiry, conflicting references and PID reuse.
The generator also writes the QUIC byte fixtures with synthetic opaque tails.

Run `cargo test -p fireshark-backend --test history_coverage -- --nocapture`
to compare each role with the labels across the three Apple process traces.
The 18 records have 11 direct and 6 effective labels. Overlap gives 13 records
with either role. These synthetic controls measure parser behavior only.

## wifi-ppp.pcapng

Generated by `python3 fixtures/smoke/build_wifi.py` from local test bytes with
invented, locally administered MAC addresses. No radio traffic was captured.
It covers Radiotap, bare 802.11, PPP and PPP with HDLC framing: a beacon, a
padded QoS frame, a retry, encrypted data, an acknowledgment, a deliberately
wrong checksum, a fragment, a cut Radiotap header, an aggregate, a four-address
frame and link control. Cross-check with
`tshark -r fixtures/smoke/wifi-ppp.pcapng -o wlan.check_checksum:TRUE`. TShark
decodes IP in frame 6 despite its bad checksum. Fireshark intentionally does not.

`wifi-ppp-rc1.json` is the unmodified output of `fireshark case export` at
commit `ef1ad5a`, which recorded every frame as an unsupported link type.

## split-tls-acks.pcapng

Generated by `python3 fixtures/smoke/build_tls.py` from the first three
synthetic frames of `split-tls.pcapng`. Frames 3 through 98 are empty TCP
acknowledgements on the same stream. Frame 99 belongs to another stream.
Frame 100 completes the ClientHello from frame 2 with SNI `in-order.example`.

## split-tls.pcapng

Generated by `python3 fixtures/smoke/build_tls.py` with documentation addresses
and invented names. No real traffic was captured. TLS hellos continue in later
segments: in order, out of order, with a retransmission, a padded three-byte
segment and a wrapping sequence number, with the rest missing, with a first
frame cut by the recording, and after a reset on the same ports. Cross-check with
`tshark -r fixtures/smoke/split-tls.pcapng -o tcp.reassemble_out_of_order:TRUE`.
TShark joins frame 21 with frame 19 from before the reset. Fireshark
intentionally does not.

`split-tls-rc1.json` is the unmodified output of `fireshark case export` with
`--filter 'tls.sni contains "."'` at commit `346b47d`, which decoded each segment
on its own and reported the start of every split hello as truncated.

## checksums.pcap

Generated by `python3 fixtures/smoke/build_checksums.py fixtures/smoke/checksums.pcap`
with documentation addresses. No real traffic was captured. It holds valid and
damaged TCP, ICMP and ICMPv6 checksums, packets whose checksum was left to the
network card, packets cut by the recording, and common ICMPv6 messages.
Cross-check with `tshark -r fixtures/smoke/checksums.pcap -o
tcp.check_checksum:TRUE -o udp.check_checksum:TRUE`.

`checksums-v1.0.0.json` is the unmodified output of `fireshark case export` from
the published v1.0.0, which reported offloaded and cut packets as mismatches and
did not check ICMP.

## shortened.pcap

The synthetic `cleartext-observations.pcap` cut to 60 bytes per packet with
`editcap -F pcap -s 60`, as a recording with a short snapshot length would.

`shortened-v1.0.1.json` is the unmodified output of `fireshark case export` from
the published v1.0.1, which rated any capture with many cut packets as HIGH.

## declared-lengths.pcap

Generated by `python3 fixtures/smoke/build_lengths.py fixtures/smoke/declared-lengths.pcap`
with documentation addresses and invented names. No real traffic was captured. It
holds UDP lengths that are shorter and longer than the IP packet, TLS server names
after the end of their record and after the end of their list, a non-ASCII server
name, a connection with a SYN and ACKs but no SYN+ACK, and 101 NXDOMAIN answers.
Cross-check with `tshark -r fixtures/smoke/declared-lengths.pcap -o
udp.check_checksum:TRUE`. TShark reads neither misplaced server name either.

`declared-lengths-v1.0.2.json` is the unmodified output of `fireshark case export`
with `--filter 'tls.sni contains "example" and not tls.sni contains "ü"'` from the
published v1.0.2, which read past those lengths and miscounted the rest.

## http-chunks.pcap and http-server-first.pcap

Generated by `python3 fixtures/smoke/build_http.py fixtures/smoke/http-chunks.pcap
fixtures/smoke/http-server-first.pcap` with documentation addresses and invented
text. No real traffic was captured.

The first file holds one HTTP connection with two requests and two answers. The
bodies have empty lines, tabs, non-ASCII bytes, lines that look like a length or a
header of TShark's follow output, and no line break at the end.

`http-chunks-tshark-5.0.1.txt` is the unmodified output of TShark 5.0.1 for
`tshark -n -r fixtures/smoke/http-chunks.pcap -q -z follow,http,ascii,0`.

The second file holds ten connections that show which side is the client in
different ways. Streams 0 to 5 and 8 use port 80, the others are not HTTP:

- 0: a handshake, then a response before the first request
- 1 to 4: no handshake. They start with an ACK from the client, an ACK from the
  server before a request, a response with a later request, and a response alone
- 5 and 9: only the SYN+ACK and the ACK of the handshake
- 6: the SYN+ACK was recorded before the SYN
- 7: neither a handshake nor HTTP, and the first packet is from the server
- 8: the side that sent the SYN answers a request, and there is no SYN+ACK

The client text in streams 6, 7 and 9 starts with an HTTP method but is not HTTP.
Cross-check with `tshark -n -r fixtures/smoke/http-server-first.pcap -q
-z follow,tcp,raw,2 -z follow,http,ascii,2`. TShark takes the sender of the first
packet or of the first HTTP message for Node 0, so its two modes can differ.
Fireshark intentionally does not follow that order.

## linux-cooked.pcapng and linux-sll2.pcap

Generated by `python3 fixtures/smoke/build_cooked.py` from project test bytes and
invented, locally administered MAC addresses. No real traffic was captured. They
hold Linux cooked headers in versions 1 and 2: sent, received, broadcast,
multicast and loopback packets, a bridge frame without an EtherType, a device
without a link header, one packet seen on two interfaces, and a short header. The
first file also has a Wi-Fi frame, the second is a classic pcap file.
Cross-check with `tshark -r fixtures/smoke/linux-cooked.pcapng`.

`linux-cooked-v1.0.1.json` is the unmodified output of `fireshark case export`
from the published v1.0.1, which decoded the Wi-Fi frame and recorded the others
as unsupported link types.

## icmp-details.pcap

Generated by `python3 fixtures/smoke/build_icmp.py fixtures/smoke/icmp-details.pcap`
with documentation addresses and an invented MAC address. No real traffic was
captured. It holds ICMP and ICMPv6 errors that quote a packet, whole and cut in
several places, IPv6 neighbor and router discovery with valid and damaged options,
and TCP segments with an urgent pointer and the accurate ECN flag. Cross-check with
`tshark -r fixtures/smoke/icmp-details.pcap -V`.

## dns-records.pcap

Generated by `python3 fixtures/smoke/build_dns.py fixtures/smoke/dns-records.pcap`
with documentation addresses and reserved names. No real traffic was captured.
Frames 1 to 7 are valid. The records in frames 8 to 13 do not fit their type or, for
type 99, are not decoded. TShark reads some of them past their end. Fireshark
intentionally shows only their size. Cross-check with
`tshark -r fixtures/smoke/dns-records.pcap -V`.

## services.pcap

Generated by `python3 fixtures/smoke/build_services.py fixtures/smoke/services.pcap`
with documentation addresses, reserved names and invented MAC addresses. No real
traffic was captured. It holds DNS lookups with the connections they belong to,
several names for one address, an expired answer, a reused TCP port, HTTP requests,
and connections and lookups that were refused, unreachable or not answered.
Cross-check with `tshark -r fixtures/smoke/services.pcap`.

## changes-before.pcapng, changes-after.pcapng and changes-mixed.pcapng

Generated by `python3 fixtures/smoke/build_changes.py` with documentation addresses,
reserved names, invented apps and MAC addresses. The names of macOS services and
browsers are real, because Fireshark recognizes them. No real traffic was captured. The
files show the same Mac on two days: an updated app with new servers, a refused one
and its first HTTP request, a name that DNS no longer finds, an HTTP error, a large
upload, and traffic that must not be reported, such as a known domain with another
server, a browser, a connection from another device and one that the end of the
recording cuts off. Packets keep at most 256 bytes. Cross-check with
`tshark -r fixtures/smoke/changes-after.pcapng -T fields -e frame.number -e frame.darwin.process_info.pname -e _ws.col.info`.

Compare the same first day with `changes-mixed.pcapng` for a short alternative
second day. Chatter sends three SYNs with less than five seconds left to
observe replies. A fourth attempt starts at frame 4 and gets a refusal at
frame 5. A different server refuses a connection and then accepts one.

## quic.pcapng and quic-rfc9369.pcapng

Generated by `python3 fixtures/smoke/build_quic.py` with documentation addresses,
reserved names and invented MAC addresses. No real traffic was captured. `quic.py`
encrypts the packets without any code of Fireshark. It builds the examples in appendix A
of [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html#appendix-A) and
[RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html#appendix-A) and stops if they
differ from the printed packets. These are the first two packets of each file. Those of
RFC 9369 have a file of their own, because TShark takes equal connection IDs for one
connection. The other packets hold whole hellos in versions 1 and 2, split and reordered
ones, a new start after a Retry packet, several packets in one datagram, two connections
from one port, repeated, damaged, cut and missing packets, an Encrypted Client Hello and
a hello without a name. Cross-check with `tshark -r fixtures/smoke/quic.pcapng
-Y tls.handshake.extensions_server_name -T fields -e frame.number
-e tls.handshake.extensions_server_name`.

`quic-v1.0.3.json` is the unmodified output of `fireshark case export --filter tls` from
v1.0.3, which did not read these hellos.
