# Changelog

This file lists the notable changes in each published version of Fireshark, newest first. Each version number links to its release page with the downloads and full release notes.

Versions that are missing here, such as 0.6 or 0.10, were never published. Their changes are listed under the next published version.

## Unreleased

### Added

- Offline sessions, viewer rows and index work share a [512 MiB analysis budget per process](docs/references/mcp-server.md#analysis-budget-and-temporary-indexes). Operators can allow MCP to retry a memory-limited open with a temporary index.
- [Protected storage](docs/guides/operations.md#protected-storage) for indexes and flow history with recovery, key rotation and deletion. Rebuild plaintext indexes from the originals. Start flow history in a new directory. History stays off by default and the viewer keeps recent paths only until quit.

- MCP operators can [restrict queries and disclosures](docs/references/mcp-server.md#visibility-profiles) to aggregate counts, pseudonymous groups, metadata, forensic detail or full access. Existing capture grants default to full access. Tool results report the active profile and have a serialized size limit.
- [Indexed display filters](docs/guides/analysis.md#filter-indexed-packets) apply the native predicate to decoded packets after selecting index candidates. CLI `index query -f` requires explicit sources. MCP `query_index` requires operator authorization for its new `filter` option.
- [IPv6 prefixes](docs/reference/display-filters.md#cidr-notation) work in native display filters, including `host 2001:db8::/32` and mixed address sets. Affected cases record their filter grammar version.
- [DNS over TCP](docs/guides/dns-tcp.md) exposes the existing DNS fields for a single complete standard query or response on port 53. Split and coalesced messages stay TCP-only. Affected cases record the decoder version so older cases still replay.
- [Case handoff](docs/guides/case-handoff.md#check-a-publisher-signature) supports optional detached Ed25519 signatures. `case verify --report` and MCP `verify_case` can show the observed source, replay and publisher status separately. Existing unsigned manifests and default replay responses stay unchanged.
- Discover native filter fields, protocol keywords and operators without opening a capture. Use `fireshark fields [NAME] --json` or MCP `list_fields`. The [reference tables](docs/reference/display-filters.md) come from this same catalog.

- The [typed field catalog](crates/fireshark-filter/src/catalog.rs) assigns permanent IDs and records field types, applicability and compatibility. Use `tcp.urgent_pointer.raw` to read the recorded bits. New filters see `tcp.urgent_pointer` only when URG is set. [Saved cases](docs/references/compatibility.md#verify-cases-and-rebuild-indexes) retain their original meaning.

- `fireshark changes` and the MCP tool `list_changes` compare two recordings and show what each app does differently: new servers, servers that worked and now fail, much more data sent, and first unencrypted web requests. Each change names the packets that show it. `fireshark diff` stays as it is.
- The Mac app shows these changes in a new view. Choose an earlier recording for the one that is open, and see one plain sentence for each change, by app. **Show Packets** opens the packets behind it, in the recording that has them.
- `fireshark services` and the MCP tool `list_services` group connections and their DNS lookups by server name or by app. They show which connections were refused, unreachable or not answered, and list DNS errors and failed HTTP requests.
- The Mac app shows the same services in a second view. Bars show when each connection was active, and a double-click lists its packets.
- Server names in QUIC connections (HTTP/3), which browsers use for many websites. `services`, `changes`, `history`, `detail`, the filter `tls.sni`, the Mac app and the MCP tools show them. Indexes need `--rebuild` to find them.
- `detail` and MCP show if a client sent an Encrypted Client Hello. The visible server name can then be a cover name.
- The Mac app lists and searches whole captures, up to 20 million packets instead of the first 10,000. Large files show their progress while they load.
- The Mac app opens damaged or incomplete files and shows the packets before the damage. It notices when a file has changed since it was opened.
- `search --text` and the MCP tool `search_packets` also find packets by the name of the recorded process, as the Mac app does.

### Changed

- MCP starts with discovery only. [Configure offline grants](docs/references/mcp-server.md#offline-grants) for selected files, directories or a workspace. Process history, case export and index creation each require explicit permission. Direct CLI and viewer selection remain available.
- Application detection now declares its order separately for UDP and TCP. The [protocol contribution template](docs/development/protocol-contribution.md) documents how to preserve precedence and check decoder costs.
- Native [display filters](docs/reference/display-filters.md#comparison-operators) validate types and integer bounds before scanning. For `tcp.port == "443"` the CLI and MCP report the expected integer at byte 12. Use `tcp.port == 443`. Saved cases keep their original interpretation.
- The Mac viewer checks that its bundled decoder supports the requested operation and result format before opening a recording. Collapsed packet summaries now use stable field identities so translated labels keep the same meaning.
- The Mac viewer searches every change and shows the matching range on each page. The same search is available through `changes --text` and the optional `text` argument to MCP `list_changes`. Rust callers that construct `ChangesQuery` directly can set `text: None` to retain the previous behavior.
- `stats --json` now writes `schema_version: 2`. TShark reports `null` for `stream_count` and `skipped_frames`. Native counts still include measured zeroes. Use `--json --json-version 1` for the previous format while [migrating readers](docs/guides/analysis.md#reading-stats-json).
- Changes now shows how many attempts failed and how many remain unresolved. The CLI, MCP and viewer show failures first in the three examples. The JSON result adds `unresolved` to each side of a change.
- MCP `get_certificates` now returns the original `frame` alongside the decoded `packet_index`. It rejects changed files and reports an error if a certificate cannot be linked to a decoded packet.
- Rust `TlsCertInfo` now includes the one-based `frame_number` from TShark. Its existing `packet_index` remains the zero-based file position.
- MCP: `record_version` is `null` for a TLS hello in QUIC, because QUIC has no TLS records.
- Rust crates: `TlsClientHelloLayer::record_version` is now an `Option`, and `encrypted_client_hello` is new.

## [1.0.3] - 2026-12-26

### Added

- Filters for sets, bits and bytes: `tcp.port in {80, 443}`, `tcp.flags & 0x12 == 0x02` and `frame[12:2] == 86:dd`. The fields `tcp.flags` and `tcp.urgent_pointer` are new.
- ICMP errors show the packet that caused them, with addresses and ports. Redirects, parameter problems, and IPv6 neighbor and router messages show their contents.
- CNAME, MX, NS, PTR, SOA, SRV and TXT answers in DNS show their contents.

### Changed

- Long live recordings save their status less often, so the counters of a running recording can be a few seconds old. The final status is exact.
- MCP: in `http` mode, `get_stream_payload` returns one segment for each header block and body, instead of one for each line. ICMP messages that were reported as `other` can now have their own type.
- Rust crates: `TcpLayer` and `IcmpLayer` have new fields. `IcmpDetail`, `DnsAnswerData` and the filter's `Expr` have new variants.

### Fixed

- The viewer, indexed packet detail and indexed display filters restore TLS and QUIC hellos from the original scan, even across long gaps. New indexes store decoded handshake metadata without packet bytes.
- SQLite schema 4 ties each index generation to its source digests and decoder, field, filter and audit versions. [Rebuild schemas 1 to 3](docs/guides/analysis.md#rebuild-an-incompatible-index) from the originals and restart pagination. Saved cases and session notes stay separate.
- Live recordings no longer drop packets that arrive in bursts. In one test, v1.0.2 lost 7,221 of 16,000 packets.
- The audit counts all failed DNS lookups instead of stopping at 100, and DNS answers no longer count as signs of tunneling. A connection counts as half-open only if the server replied to the first packet.
- `follow --http` labels every line with the side that sent it, and names the same client as `follow --payload`.
- Filters accept addresses that start with `::` and text such as `ü`. A filter with more than 65,536 comparisons gives an error instead of a crash.
- Fireshark no longer reads past the declared end of a TLS hello, and it checks UDP checksums over the declared length.
- Control characters in names, headers and certificates are shown as text, so a packet cannot change your terminal.
- The TShark time limit also ends its child processes. TShark output is limited to 1 GiB, and names are never looked up on the network.
- MCP: `open_capture` refuses folders and named pipes, which could block the server.

## [1.0.2] - 2026-12-23

### Added

- Linux captures made with `tcpdump -i any`, in both versions of the "cooked" format. Earlier versions skipped every packet.
- Filters for them: `sll`, `sll.pkttype`, `sll.hatype`, `sll.src.eth`, `sll.etype` and `sll.ifindex`.

### Changed

- The audit no longer treats packets that the recording cut short as damaged. `fireshark issues` still lists them as truncated.
- Rust crates: `Layer` has a new variant, `Sll`.

## [1.0.1] - 2026-12-23

### Changed

- A filter with a misspelled field is now an error, for example `unknown field 'tcp.prot'`. It used to show no packets.
- Rust crates: `IcmpLayer` has a new field `v6`, and `IcmpDetail` a new variant `PacketTooBig`.

### Fixed

- Packets that were cut short, or whose checksum was left to the network card, are no longer reported as checksum mismatches.
- Damaged ICMP and ICMPv6 packets are now reported.
- ICMPv6 messages have the right names. Time Exceeded was shown as Destination Unreachable, and many other types as Unknown.

## [1.0.0] - 2026-12-23

The first stable release with a native Mac app. If you are coming from 0.9.0, read the entries for both release candidates too. The license and the audit results changed.

### Changed

- Live recording is labelled experimental.

### Fixed

- `fireshark case` also verifies cases exported by RC2.

## [1.0.0-rc.2] - 2026-12-23

### Added

- The Mac app decodes the packet you select. Click a layer to show its fields and highlight its bytes.
- The packet list in the app has protocol chips, an **Issues** chip, sortable columns, **Show Conversation** and **Filter by**. Captures also open by drag and drop and from **Open Recent**.
- Wi-Fi and PPP decoding, with new `wlan` filters. Encrypted Wi-Fi frames stop at the 802.11 header.
- MCP: support for the 2026-07-28 protocol. Older clients still work.
- `detail --json`.

### Changed

- The Mac app requires macOS 26. RC1 is the last version for macOS 14 and 15.
- Search in the app matches every word, so `tls 443` narrows the list. RC1 searched for the whole phrase.
- Ethernet packets without a readable IP or ARP header show their MAC addresses. These addresses also count in top endpoints and capture comparisons.
- Building from source needs Rust 1.89. The app also needs Swift 6.2.3.

### Fixed

- Server names in TLS handshakes that are split across packets are no longer missed.
- Piping output to a command that stops early, such as `head`, no longer causes a crash.
- A monitor that stopped cleanly is no longer sometimes reported as interrupted.

## [1.0.0-rc.1] - 2026-12-18

### Added

- A native Mac app for pcap and pcapng files, with a sample capture and a light and a dark theme.
- `fireshark history` reads the process details in Apple packet captures and links DNS, TLS and QUIC activity to the original packets.
- `fireshark index` searches many captures by time, app, name or connection.
- `fireshark case` exports a query with its findings and the capture's checksum, so another analyst can replay and verify it.
- `fireshark monitor` records live traffic. It is off by default and needs an explicit grant.
- `fireshark search` and `fireshark certificates`.
- QUIC decoding, and captures that mix link types.
- MCP: 15 more tools, 34 in total.

### Changed

- **The license is now the [Fireshark Noncommercial License](LICENSE)**, which does not permit commercial use. Versions up to 0.9.0 use Apache-2.0, and copies you received under it keep those terms.
- The audit reports credentials only when it sees them, for example an FTP `PASS` command. An ordinary HTTP request is LOW. 0.9.0 reported a HIGH finding for any traffic on ports such as 80 or 21.
- TCP connections that reuse the same addresses and ports get their own stream IDs, so stream numbers can change.

## [0.9.0] - 2026-03-19

### Added

- HTTP decoding of the first packet of a message, with the filter fields `http.method`, `http.uri`, `http.host`, `http.status_code` and `http.content_type`.
- `follow --payload` and `follow --http` show the contents of a stream. They need TShark.
- `fireshark diff` compares two captures.
- `--json` for `summary`, `stats`, `issues` and `audit`.
- The filter operators `contains` and `matches`.
- `audit --profile security|dns|quality`, and a new check for many failed DNS lookups.
- Checksum validation for IPv4, TCP and UDP.
- MCP: tools to compare captures, read stream contents and TLS certificates, and escalate a finding with notes.

### Changed

- Rust crates: the DNS and TLS `parse()` functions return `(Layer, Vec<DecodeIssue>)`. `AnalyzedCapture` and `AuditEngine` moved from `fireshark-mcp` to `fireshark-backend`. `CaptureComparison` has the new fields `missing_protocols` and `missing_ports`.

### Fixed

- Compressed DNS names and IPv6 extension headers are read correctly.
- TShark is stopped after five minutes instead of running without a limit.

## [0.5.1] - 2026-03-17

The first published version.

### Added

- Reading pcap and pcapng files, with decoders for Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS and TLS handshakes.
- The commands `summary`, `detail`, `stats`, `issues`, `audit` and `follow`.
- Display filters in the style of Wireshark, including `tcp.stream` and `udp.stream`.
- A local MCP server for AI assistants.
- An audit for port scans, cleartext credentials, DNS tunneling and unusual connections.
- An optional TShark backend for more protocols.

[1.0.3]: https://github.com/HendrikReh/fireshark/releases/tag/v1.0.3
[1.0.2]: https://github.com/HendrikReh/fireshark/releases/tag/v1.0.2
[1.0.1]: https://github.com/HendrikReh/fireshark/releases/tag/v1.0.1
[1.0.0]: https://github.com/HendrikReh/fireshark/releases/tag/v1.0.0
[1.0.0-rc.2]: https://github.com/HendrikReh/fireshark/releases/tag/v1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/HendrikReh/fireshark/releases/tag/v1.0.0-rc.1
[0.9.0]: https://github.com/HendrikReh/fireshark/releases/tag/v0.9.0
[0.5.1]: https://github.com/HendrikReh/fireshark/releases/tag/v0.5.1
