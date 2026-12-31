# Architecture review of 25bf989

**30 December 2026 · Reviewed branch master · Published baseline v1.0.3**

Ship the merged offline investigation features after correcting evidence handling and establishing pre-merge checks. A user must be able to follow a claim from the Mac app, CLI or MCP to the same recorded frames. A wrong frame, a missing qualification or a silent query error can change the conclusion even when individual decoders pass their tests.

## Findings by consequence

The Beads references identify the first change or test for each observation. Reproductions used the repository fixtures. Source observations still need dedicated end-to-end coverage.

| Priority | Evidence at the reviewed commit | Consequence and remedy |
|---|---|---|
| P0 | [MCP stream follow and certificates](../../crates/fireshark-mcp/src/server.rs) use different source lifetimes. [Certificate conversion](../../crates/fireshark-tshark/src/certs.rs) subtracts one from a source frame number. [Session tests](../../crates/fireshark-mcp/tests/tools.rs) demonstrate frame 2 at decoded index 0. | A file replacement or skipped record can associate evidence with the wrong packet. Bind extraction to verified session bytes and map original frame numbers explicitly. `fireshark-zwi.1` |
| P0 | [Changes rules](../../crates/fireshark-backend/src/services/changes/rules.rs) accept a confirmed failure alongside unknowns when no success was observed. The first three attempts form the sample. The [guide](../stakeholders/user.md) promises all attempts failed. | Three inconclusive attempts followed by a refusal could hide the decisive packet. Cite a failure and qualify unresolved attempts. `fireshark-zwi.2` |
| P0 | [Stats](../../crates/fireshark-cli/src/stats.rs) substitutes zero when a backend supplies no count. Reproduced below. | An unavailable count appears measured. Preserve absence in a versioned response and document migration. `fireshark-zwi.3` |
| P0 | [Detail replay](../../crates/fireshark-backend/src/reread.rs) considers 64 earlier stream frames. [Sequential decoding](../../crates/fireshark-dissectors/src/link.rs) carries state across the capture. | A split hello with more intervening acknowledgements is a parity test hypothesis. Reproduce it before choosing persisted facts or equivalent replay. `fireshark-zwi.4` |
| P0 | [Release workflow](../../.github/workflows/release.yml) is triggered by tags, publication and manual dispatch. The [local gate](../../Justfile) omits Swift. [Differential tests](../../crates/fireshark-backend/tests/differential.rs) return early without TShark. | Require distinct PR jobs with dependency preflight. Preserve independent offline tests. `fireshark-p5b.1` and `fireshark-p5b.2` |
| P0 | [Developer guide](../stakeholders/developer.md) directs field additions to evaluate.rs. [The actual registry](../../crates/fireshark-filter/src/fields.rs) also includes `dns.answer`, missing from the guide's user-facing field table. | Correct instructions and check examples against the catalog. See [documentation migration](documentation.md). `fireshark-ac5.1` |
| P1 | [Offline session opening](../../crates/fireshark-mcp/src/tools.rs) trusts the caller to choose paths. [Monitoring](../monitoring.md) uses operator grants. | Scope offline data and sensitive disclosures separately. Exercise denial and revocation as well as approved reads. `fireshark-8v3.1` |
| P1 | [AnalyzedCapture](../../crates/fireshark-backend/src/analysis.rs) retains decoded frames. [Browser](../../crates/fireshark-backend/src/browse.rs) stores rows and groups. [Session findings](../../crates/fireshark-mcp/src/session.rs) can initialize under a shared lock. | Packet counts and page sizes alone cannot bound memory or lock duration. Account for retained bytes, stream state and concurrent operations. `fireshark-s8o.3` and `fireshark-cbw.2` |
| P1 | The [viewer](../../apps/Fireshark/Sources/FiresharkViewer/Changes.swift) searches a disclosed first page of 1,000 changes. [Rust](../../crates/fireshark-backend/src/services/changes/mod.rs) computes results before paging. | A match outside that page can be missed. Search across the comparison and return a bounded page with scope. `fireshark-e6e.3` |
| P1 | [Filter evaluation](../../crates/fireshark-filter/src/evaluate.rs) treats incompatible comparisons as false. [Swift summaries](../../apps/Fireshark/Sources/FiresharkViewer/Capture.swift) inspect English labels and field order. | Bind typed field identifiers once and distinguish recorded values from meaningful ones. `fireshark-ca7.1` and `fireshark-c72.1` |

## Reproduce the observable differences

Run from the repository root with a built CLI and TShark available. The first three commands use eleven frames. The remaining examples use synthetic data.

```sh
target/debug/fireshark stats --json fixtures/smoke/mixed-streams.pcapng
target/debug/fireshark stats --backend tshark fixtures/smoke/mixed-streams.pcapng
target/debug/fireshark stats --backend tshark --json fixtures/smoke/mixed-streams.pcapng
target/debug/fireshark summary fixtures/smoke/minimal.pcap -f 'tcp.port == 443'
target/debug/fireshark summary fixtures/smoke/minimal.pcap -f 'tcp.port == "443"'
target/debug/fireshark summary fixtures/smoke/icmp-details.pcap -f 'tcp.urgent_pointer == 5'
target/debug/fireshark detail fixtures/smoke/icmp-details.pcap 24
```

Native stats returned 3 streams. TShark text showed a dash and its JSON returned 0. The integer filter matched one frame. The quoted value returned success with no matches. The urgent pointer filter matched 23 and 24. Only frame 23 sets URG. Detail omits the pointer on 24 by design. A raw field should preserve that observation even when the interpreted field is absent.

## What to preserve and how much was verified

Keep typed layers, separate file ingestion, optional TShark, isolated recording, source references and [indexed audit parity](../../crates/fireshark-backend/tests/index.rs). These provide concrete comparison points for the [migration](engine.md).

The review ran `just check` (828 Rust tests passed, one benchmark ignored), `just viewer-test` (45 passed with Swift actor warnings), `just mcp-swift-test` (one passed) and the two Python release test suites (11 passed with mocked release operations). These counts describe one checkout. They do not establish platform coverage. The [public archive verifier](../../scripts/distribute_macos.py) checks downloaded archives after publication and passes no expected team to [signature verification](../../scripts/macos_release.py). Verify the intended publisher in that check too.

The review used source inspection for permissions and concurrency. It did not perform penetration testing, a new fuzz campaign, live recording, a signing operation or a new large-capture benchmark. The [performance specification](performance.md) identifies prior results and outstanding measurements.
