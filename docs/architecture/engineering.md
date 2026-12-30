# Engineering and release standards

**Target process · Q7, Q34, Q40–Q53, Q60.** The current [Justfile](../../Justfile) and [release workflow](../../.github/workflows/release.yml) implement part of this process. The [epic map](README.md#implementation-in-beads) tracks the remaining automation.

## Evidence required for a change

Describe the problem, affected interfaces, scope and measurable acceptance criteria in Beads. Keep a pull request independently reviewable and reversible. Include the relevant fixtures, expected observations, old and new results, handling of incomplete evidence, privacy implications, migration and rollback. Link the decision record for changes to public semantics. Update examples and documentation with the change.

Use behavior and maintenance cost to justify architectural work. Record a demonstrated benefit such as lower peak memory, a single implementation of a rule, fewer integration points or a new enforceable invariant. Investigate coverage and complexity regressions. Avoid arbitrary source length or global coverage quotas.

## Pull request verification

Run from the root with build output local to the checkout. The Swift viewer recipe builds the app and bundled decoder. The Swift MCP recipe uses the synthetic offline fixture.

```sh
just check
just viewer-test
just mcp-swift-test
python3 -B scripts/test_macos_release.py
python3 -B scripts/test_distribute_macos.py
```

| Required job | Pass evidence |
|---|---|
| Rust | Formatting, Clippy on all targets with warnings denied, locked workspace tests on stable and the verified minimum compiler. Pin release inputs and isolate build directories. |
| Native and differential | Record a native-only run. On a separate runner require TShark discovery and version, run comparisons, document intentional differences and surface every skip. |
| Mac | Build and test SwiftUI plus the official Swift MCP client. Check the synthetic investigation, denial behavior, helper restart, accessibility, actor warnings and mock packaging tests. |
| Contracts | Check CLI JSON, MCP typed results and legacy handshakes, helper negotiation and historical case replay. Compare frame identity, uncertainty, rule order and evidence across direct, indexed and interactive paths. |
| Documentation and dependencies | Check links, anchors, generated inventories, safe examples, dependency licenses and maintenance. Review automated update proposals with separate production, development and fuzz scopes. |

The advertised Rust minimum at review was 1.89. Verify the lockfile with that compiler before formally declaring the supported minimum. Use Swift 6.2.3 or later and verify a matching macOS 26 SDK and Xcode configuration. Qualify Apple silicon as the full product target. Test Linux x86-64 and ARM64 for offline CLI and MCP before claiming support. Intel Mac offline Rust is best effort. Windows is deferred. Viewer and collector remain Mac-specific.

### Protocol contribution contract

A native protocol change has a typed representation, parent and dispatch precedence, byte spans, explicit errors and privacy classification. Include positive and negative fixtures with provenance, shortened and malformed records, field and filter checks where applicable, all three presentations and versioned case replay. Compare stable facts with TShark where relevant. Include robustness coverage, measured costs, generated reference entries and an explanation of limitations. For stateful fields, compare sequential decoding with individual detail retrieval.

Property tests should preserve frame identity through filters, unique cursor traversal with tied clocks, stream membership, serialized references, presentation-independent conclusions and original case semantics. Keep synthetic regression examples permanently. Schedule bounded runs for all targets in [the fuzz manifest](../../fuzz/Cargo.toml). Record target, toolchain, input corpus version, execution status and owner. Preserve reviewed, privacy-safe regression fixtures. Run longer campaigns independently of PRs.

## Release readiness report

Produce one report per candidate with the commit, tag, artifact checksums, tested platforms and tool versions. Link each assertion to evidence. Give every applicable row a result, owner and disposition. An unmeasured platform or workflow stays explicitly unqualified.

| Area | Decision evidence |
|---|---|
| Functionality | Required job outcomes, counts including skips, known limitations and unresolved warnings |
| Forensics | Every exported finding leads to its supporting records. No unexpected parity difference or incorrect direct attribution on labeled cases. Include legacy replay and incomplete source behavior. |
| Performance | [Reference results](performance.md), adverse deltas, uncertain measurements, coverage and loss |
| Privacy | Denied and authorized operations, expiry, revocation, retention and clean cancellation |
| Compatibility | Versioned schema examples, deprecation period, nullable fields, index rebuild, CLI and helper migration, rollback |
| Distribution | Clean checkout and matching remote tag, archive rehearsal, checksums, expected signing identity, notarization and independent download verification |
| User guidance | Release notes, platform status, migration examples, experimental labels and outstanding trial requirements |

Keep signing credentials on the configured signing Mac. Use [local rehearsal and publication instructions](../stakeholders/devops.md#release-checklist) under the appropriate authorization. The hosted verifier should check the expected team for both archives, the bundled helper and standalone tools without executing downloads. A failed postpublication check needs immediate review of the affected release. Do not mark the release verified until resolved.

For 1.1, explain nullable QUIC `record_version`, required index rebuilds, differences between measured and unavailable counts, search coverage and the experimental recording boundary. A positive offline report cannot remove the live label.
