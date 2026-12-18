# Fireshark Roadmap

## The investigation Fireshark should make easy

**What changed on this Mac after an update, which process made the connection, and which packets support that conclusion?**

Give people and assistants the same way to answer that question. An analyst should be able to select a time window, compare an app's behavior with a previous version, examine individual connections and hand a second analyst a reproducible case. A trace from another machine may support only host-level conclusions. Show what was recorded, what was inferred and where coverage ends.

[Fireshark v1.0.0-rc.1](releases/v1.0.0-rc.1.md) is a prerelease with a [native offline viewer](../apps/Fireshark/README.md), indexed history, case verification and opt-in recording. Testing used offline fixtures. Live capture, long-duration energy measurements, sleep and wake, and the base 16 GiB Mac comparison remain open. The following releases describe intended outcomes. Beads holds live status, priorities and blocking dependencies. Use `bd show fireshark-0z9 --json` for v1.1 and `bd ready --json` for available work.

| Release | Outcome | Beads epic | Priority |
|---|---|---|---|
| v0.11 | Reproducible forensic evidence | `fireshark-tau` | P1 |
| v0.12 | Apple capture import and process attribution | `fireshark-09o` | P1 |
| v0.13 | Indexed local history and large captures | `fireshark-ipo` | P1 |
| v1.0 RC2 | Local MCP compatibility across Rust and Swift | `fireshark-loy` | P0 |
| v1.0 | Low-energy monitoring and bounded recording | `fireshark-uni` | P1 |
| v1.1 | Persistent investigations in SwiftUI | `fireshark-0z9` | P1 |
| v1.2 | Application baselines and optional on-device assistance | `fireshark-erm` | P1 |
| v1.3 | Cancellable MCP tasks and interactive evidence views | `fireshark-sra` | P2 |
| v2.0 | Private, optional AI assistance and case review | `fireshark-9pg` | P3 |

## Design commitments

- Keep typed packet facts and shared analysis in Rust. Expose analytical capabilities through CLI and MCP. The Mac app will use the same queries. TShark remains optional for broad protocol coverage, reassembly and differential tests.
- Keep acquisition privileges separate from parsing, queries and model access. Require explicit permission for live capture, payload access and export. Make local retention opt-in, visible and bounded.
- Retain source references and explain uncertainty. A shared IP can have several candidate names. Missing metadata, encrypted content, capture loss and expired bytes all limit what an investigator can conclude.
- Treat Apple silicon performance as a measurable product requirement. Use appropriate QoS, event-driven idle operation and dynamic batches while preserving order within each connection. Profile with Instruments before introducing SIMD, Metal or Core ML.

## v0.11 — Forensic correctness

The first two changes address failures reproduced in v0.10.0. The [case handoff guide](stakeholders/user.md#export-and-verify-an-offline-case) and [MCP reference](references/mcp-server.md#offline-cases) explain how to replay the same investigation in both interfaces.

| Investigation | Required behavior |
|---|---|
| Follow a connection after DNS traffic | CLI `follow`, `--payload`, `--http` and MCP `get_stream_payload` must select the same native TCP conversation. Reject ambiguous membership or conflicting endpoints. Reproduce with [mixed-streams.pcapng](../fixtures/smoke/mixed-streams.pcapng). |
| Audit a connection to port 80 | A handshake alone supplies no credential evidence. Distinguish low-severity protocol observations from authentication fields. Cite only matching packets and omit sensitive values from findings. |
| Revisit evidence after filtering or a failed decode | Preserve the original frame number, source, section, interface, record offset, timing precision and captured and wire lengths. Keep legacy API indexes stable. |
| Follow a TCP tuple used more than once | Distinguish new connections from retransmissions. Exercise incomplete traces and disagreements between decoders. |
| Hand off a case | Record original SHA-256 digests, filters, gaps, tool and rule versions, queries and frame mappings. Keep notes separate. A second analyst can verify the source, reproduce a finding offline and detect changed input. |

Stable references underpin both connection identity and case export. Export also depends on the stream and audit corrections. See the [fixture provenance](../fixtures/smoke/PROVENANCE.md) for positive and negative controls.

## v0.12 — Apple trace import

Read mixed Ethernet, loopback and raw IP interfaces incrementally. Retain the section and interface for each observation and report unsupported records. Handle [Apple's experimental pcapng process options](https://github.com/apple-oss-distributions/libpcap/blob/main/libpcap/pcap/pcap-ng.h#L287-L324) separately from raw PKTAP. Reset process references at section boundaries. Preserve process, effective process and missing identity independently of later app attribution.

Use the [offline investigation guide](stakeholders/user.md#investigate-a-process-on-macos) and [labeled trace](../fixtures/smoke/apple-history.pcapng) to test this without a system extension. Open an Apple trace, choose a process, inspect directional counts, DNS candidates, connection outcomes and visible TLS or QUIC metadata, then open the source frames. Test delegated processes, PID reuse, shared addresses and VPN duplicates. Measure both attribution coverage and errors.

## v0.13 — Indexed local history

[Index immutable capture segments](stakeholders/user.md#index-large-captures) with batched SQLite writes, bounded connection state and direct packet offsets. [Cross-segment searches](stakeholders/user.md#search-across-segments) return ordered evidence pages by time, connection, process, app and observed name. Tests compare results with direct scans and check missing sources, changed files and gaps in coverage.

The [10 GiB M4 Pro benchmark](benchmarks/index.md) measured a 35.196 s fresh import, 21.835 ms to the first provisional observation, 19.259 ms warm-query p95 and 42.55 MiB peak import RSS. The same workload still needs a base 16 GiB Mac run.

## v1.0 RC2 — One local MCP server for Rust and Swift

Keep the analysis engine, session state and permission checks in Rust. The Mac app targets macOS 26 on Apple silicon from RC2 onward. The published RC1 viewer retains its macOS 14 minimum. The CLI and MCP server work independently of Apple Foundation Models.

| RC2 acceptance criteria | Beads | Requires |
|---|---|---|
| Upgrade the [Rust SDK](https://github.com/modelcontextprotocol/rust-sdk) to 3.x. Report Fireshark's name and version on 2026-07-28 discovery and older handshakes. | `fireshark-loy.1` | Existing stdio server |
| Advertise typed output schemas and conservative side-effect hints for all 34 tools. Enforce grants independently of hints. | `fireshark-loy.2` | .1 |
| Align SwiftPM, the bundle and the executable on macOS 26. | `fireshark-loy.3` | RC1 viewer |
| Run the [Swift MCP SDK 1.0](https://github.com/modelcontextprotocol/swift-sdk/releases/tag/1.0.0) over local pipes. Check discovery, pagination, process evidence, denied access and session cleanup against a synthetic capture. | `fireshark-loy.4` | .2 and .3 |
| Check earlier case exports and both Apple silicon archives using offline fixtures. | `fireshark-loy.5` | .4 |

These checks cover interoperability and evidence preservation. The separate v1.0 recording and hardware gates below remain open.

## v1.0 — Live monitoring

The [monitoring branch](monitoring.md) isolates macOS libpcap in a helper and exposes grant-scoped CLI and MCP operations. Offline replay exercises the bounded queue, flow attribution comparison, rotation, pinning and authenticated export. [Offline trials](benchmarks/monitor.md) measure worker overhead and loss. [Repeated replay](benchmarks/monitor-ring.md) showed fewer drops and lower disk writes during rotation. The [recording profile](benchmarks/monitor-writer.md) shows lower burst loss and peak memory at all three sizes. The [paced replay update](benchmarks/monitor-pacing.md) reduced 64-byte input loss. The [stall study](benchmarks/monitor-stalls.md) found fewer input drops after buffering status writes and reusing returned queue slots. The [concurrent recording study](benchmarks/monitor-storage.md) found zero drops across 30.3 million paced frames after grouping SQLite journal writes. The [large-frame burst study](benchmarks/monitor-bursts.md) measured 8.7% more recorded frames and lower median peak memory at both large sizes. The [loaded replay study](benchmarks/monitor-load.md) found 40.1% fewer 64-byte recording losses under CPU pressure and no losses across 60 million 64-byte frames without added load. A [follow-up on recording latency](benchmarks/monitor-latency.md) reduced median peak memory from 22.56 to 17.14 MiB and stored 3.10 million more of 200 million frames. Delivery p95 improved on the external volume and worsened on the internal volume.

The [storage pressure study](benchmarks/monitor-pressure.md) measured 31.7% fewer writer drops across 20 saturated groups of four 512-byte recording workers at 2.75 and 3 Gbit/s per worker. All groups still lost frames. A [follow-up on rotation and checkpoints](benchmarks/monitor-sync.md) reduced writer drops by 68.9% across 16 paired groups at the same rates. Input drops during a forced flow checkpoint fell 92.7%. Under [simultaneous CPU and storage pressure](benchmarks/monitor-concurrency.md), compact frame metadata and earlier packet row allocation reduced writer drops by a further 4.3% over 48 pairs and median process peak by 1.30 MiB. A separate forced packet commit stall saw 23.4% fewer writer drops with 64-byte frames. Loaded replay and unpaced burst results remain variable.

[Overlapping repeated loss reports with packet preparation](benchmarks/monitor-gaps.md) reduced writer time per report from 300 to 16 µs in a sustained overload probe. Across 72 paired release trials at three rates, the update stored 608,366 more frames. Single-recorder paced replay stayed lossless and all three burst sizes stored more frames overall. Peak memory rose under sustained overload and nearly every writer still saturated.

[Reusing recording buffers and shortening packet window locks](benchmarks/monitor-overload.md) reduced median peak memory from 39.41 to 30.19 MiB and stored 799,233 more frames in 12 sustained pairs. With a 75 ms reader lock the median worst commit per worker fell from 90.38 to 82.76 ms. The longest storage syncs still stalled writers. Unpaced 64-byte recording stored 9.4% more frames, with small declines at the two larger sizes.

[Removing a redundant packet database write](benchmarks/monitor-window.md) reduced p95 window query time from 619 to 28 ms across 24 simultaneous recording groups. Storage rose by 304,528 frames in those groups and fell in separate alternating groups. Single-recorder paced replay remained lossless. Native sync outliers and higher loss publication waits remain under investigation.

Live collector behavior, eight-hour energy and sleep/wake measurements, sustained line rate and a hardware comparison remain release gates. Network Extension metadata is evaluated through optional local reports.

Offer two independent retention choices.

| Mode | What remains available | Boundaries |
|---|---|---|
| Flow history | App and destination history, outcomes and directional counters | Age and disk limits. No payload recovery from metadata alone. |
| Rolling packet recording | Selected packets before and after an incident, within the recorded window | Encrypt segments, pin evidence, expire unpinned data and show the actual retained interval. |

Separate kernel capture drops, queue loss, decode failures and expiry. Preserve pinned evidence and show gaps during overload or disk pressure. Verify recovery after rotation, restart, sleep and wake. A single Mac can report only its observation points. Other networks require authorized sensors or imported traces.

## v1.1 through v2.0 — Investigation and review

**v1.1** development builds of the [offline viewer](../apps/Fireshark/README.md) start a bundled MCP helper without recording grants and verify its identity and tools before sharing a file path (`fireshark-0z9.2`). Each selected capture stays open for paged search and frame inspection. The viewer reports progress, supports cancellation and requires explicit reopening after expiry or a helper exit (`fireshark-0z9.3`). Large files have a labeled, limited preview.

The timeline and menu bar work (`fireshark-0z9.1`) still depends on live recording validation (`fireshark-uni.4`). It will show coverage, loss and retention with keyboard navigation to original evidence.

**v1.2** compares matched windows around app updates (`fireshark-erm.1`). Show first-seen destinations, directional volume changes, failures and observable DNS, connection and TLS timings. Cite frames, coverage and competing explanations. Require scoped reads, redaction and denial tests (`fireshark-9pg.1`) before offering **Ask Fireshark** (`fireshark-erm.2`). With persistent sessions and explicit opt-in, use Apple Foundation Models on supported Macs. Treat packet strings as untrusted. Limit the assistant to approved case queries, cite evidence for every claim and separate observations from inferences. Keep ordinary queries available with the model disabled or unavailable.

**v1.3** builds on the same session and permission boundaries. Negotiate long-running tasks for indexing and audits with bounded progress, cancellation and cleanup (`fireshark-sra.1`). Offer MCP Apps packet and timeline views with local assets, escaped text and strict content policy (`fireshark-sra.2`). Preserve text and structured results for other clients.

**v2.0** extends local explanations into collaborative, replayable case review (`fireshark-9pg.2`). Preserve versioned notes and source references so a second analyst can reproduce each conclusion with inference disabled. Compare accuracy and time to answer on blinded cases.

## Release measurements

These are proposed targets. Compare a base M-series Mac with 16 GiB and an M4 Pro, recording hardware, storage, OS, power mode, workload and thermal state.

| Area | Trial and target |
|---|---|
| Evidence | Every exported finding leads to its supporting records. No wrong direct attributions on labeled tests. Publish unknowns and conflicts alongside coverage. |
| Large captures | On a mixed 10 GiB trace with many connections, first provisional result within 2 s, warm indexed app/time queries below 250 ms at p95 and peak import RSS below 1 GiB. |
| Idle cost | Under 1% of one core in idle flow mode. Compare monitoring off, flow-only and packet recording over eight hours, reporting energy impact, wakeups, memory growth and disk writes. |
| Recording | Test sustained 1 Gbit/s and short bursts at several packet sizes against known counts. Publish packets per second, loss by stage and intervals with uncertain coverage. |
| Investigation | Halve median time to a correct, reproducible answer on blinded cases without increasing false conclusions. |

## Release history

### v0.10.0 — Offline workflow

Nine CLI commands include multi-criteria search and certificate extraction. The shared backend supports native analysis, optional TShark and MCP sessions. See the [CLI and MCP comparison](references/feature-parity.md).

### v0.3 — Packet intelligence (COMPLETE)

Delivered: 10 protocol dissectors (Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP with full RFC fields), Wireshark-style display filter language (hand-written recursive descent parser), color-coded CLI summary + detail with hex dump, MCP server with 14 tools (session management, packet queries, security audit), fuzz infrastructure.

### v0.4 — Application intelligence (COMPLETE)

| Feature | Status |
|---------|--------|
| TLS ClientHello + ServerHello dissectors (SNI, cipher suites, ALPN, supported versions, signature algorithms, key share) | **Done** |
| DNS response parsing (A/AAAA answer records) | **Done** |
| Audit: cleartext credential exposure (FTP, Telnet, HTTP, POP3, IMAP port detection) | **Done** |
| Audit: DNS tunneling detection (long labels, high unique query count, TXT queries) | **Done** |
| TCP application-layer dispatch (enables TLS on any port via heuristic) | **Done** |
| Dual-surface alignment: `stats`, `issues`, `audit` CLI commands | **Done** |
| MCP display filter expression support in `list_packets` and `search_packets` | **Done** |
| Wireshark sample capture regression tests (dns.cap, ipv4frags.pcap) | **Done** |

### v0.5 — Conversation intelligence (COMPLETE)

| Feature | Status |
|---------|--------|
| TCP/UDP stream identity (`StreamTracker` with canonical 5-tuple keys) | **Done** |
| `TrackingPipeline` — stream ID assignment during iteration | **Done** |
| `tcp.stream` / `udp.stream` display filter fields | **Done** |
| `follow` CLI command — show all packets in a conversation | **Done** |
| Stream count in `stats` output | **Done** |
| `list_streams` MCP tool — paginated stream metadata | **Done** |
| `get_stream` MCP tool — all packets in a conversation | **Done** |
| `summarize_capture` MCP tool — single-call capture overview | **Done** |
| Connection anomaly audit (incomplete handshake, RST storm, half-open) | **Done** |

### v0.6.0 — tshark backend (COMPLETE)

Optional `tshark` subprocess backend for offline capture analysis. The native Rust pipeline remains the default. tshark expands protocol coverage and provides a correctness oracle for differential testing.

| Feature | Status |
|---------|--------|
| `fireshark-backend` crate — shared backend abstraction: `BackendKind`, `BackendCapture`, capability model | **Done** |
| `fireshark-tshark` crate — tshark subprocess adapter: discovery, execution, TSV parsing, normalization | **Done** |
| Native backend adapter — wraps existing pipeline into `BackendCapture` | **Done** |
| Explicit `--backend native\|tshark` CLI flag for `summary` and `stats` commands | **Done** |
| Differential tests — compare native vs tshark output for stable packet facts | **Done** |
| Capability model — `supports_streams`, `supports_decode_issues`, `supports_native_filter`, etc. | **Done** |

See the [backend reference](../crates/fireshark-backend/README.md).

### v0.6 — Security analyst platform (COMPLETE)

JSON export, checksum validation, and capture comparison delivered. Certificate parsing deferred to v0.7.

| Feature | Status |
|---------|--------|
| Capture comparison — `compare_captures` MCP tool, `diff <file1> <file2>` CLI command (new/missing hosts, protocols, ports) | **Done** |
| JSON export — `--json` flag on `summary`, `stats`, `issues`, `audit` (JSONL output, no color codes) | **Done** |
| Checksum validation — IPv4 header, TCP, UDP checksums verified; `DecodeIssueKind::ChecksumMismatch`; zero checksums (NIC offload) skipped | **Done** |
| Certificate parsing | **Deferred to v0.7** |

### v0.7 — String filters + audit profiles (COMPLETE)

| Feature | Status |
|---------|--------|
| String filter operators: `contains` (case-insensitive substring) and `matches` (regex) | **Done** |
| String-typed filter fields: `dns.qname`, `tls.sni` | **Done** |
| `regex` dependency added to `fireshark-filter` | **Done** |
| Works on any field type via string conversion | **Done** |
| Audit profiles: `--profile security\|dns\|quality` on CLI `audit` command | **Done** |
| MCP `audit_capture` accepts `profile` parameter | **Done** |
| Default (no profile) runs all heuristics | **Done** |

### v0.8 — Stream reassembly + certificate extraction (COMPLETE)

| Feature | Status |
|---------|--------|
| tshark-backed TCP stream reassembly via `follow --payload` (hex dump of reassembled payload) | **Done** |
| tshark-backed HTTP reassembly via `follow --http` (HTTP request/response) | **Done** |
| `get_stream_payload` MCP tool — reassembled TCP payload for a stream (requires tshark backend) | **Done** |
| `get_certificates` MCP tool — TLS certificate extraction: subject CN, SAN DNS names, organization (requires tshark backend) | **Done** |
| `supports_reassembly` capability in `BackendCapabilities` | **Done** |
| `follow_stream` method on backend for reassembly support | **Done** |

### v0.9 — Application intelligence (COMPLETE)

| Feature | Status |
|---------|--------|
| Native HTTP first-packet parser with ASCII signature heuristic dispatch (GET, POST, HTTP/) — extracts method, URI, host, status_code, content_type from first TCP packet without reassembly | **Done** |
| HTTP filter fields: `http.method`, `http.uri`, `http.host`, `http.status_code`, `http.content_type` (all support `contains`/`matches`) | **Done** |
| HTTP color: BrightCyan in CLI summary output | **Done** |
| `http` protocol keyword in display filter language | **Done** |
| Finding escalation: `escalate_finding` MCP tool with notes parameter | **Done** |
| `[ESCALATED]` marker in CLI audit output for escalated findings | **Done** |
| `FindingView` gains `escalated` and `notes` fields in MCP responses | **Done** |
| RFC compliance hardening from `fireshark-stf` — DNS compression pointers, IPv6 extension-header walking, IPv6 transport checksum validation, HTTP TRACE recognition, IPv6 atomic fragment checksum validation | **Done** |

See the [RFC compliance audit](references/rfc-compliance-audit.md).

## Deferred beyond v1.0

IP and TCP option parsing, DNSSEC, bitwise filter operators and MCP resources or prompts remain candidates for future investigations. Reassess them against specific analyst needs.
