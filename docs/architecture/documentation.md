# Documentation migration

**Audience and ownership · Q48–Q50.** Keep [the existing index](../README.md) as the entry point during the migration. The locations below are intended destinations. Preserve guides until equivalent material and links have been verified.

## Find a single home for each claim

| Reader need | Existing material | Intended destination and maintainer |
|---|---|---|
| Learn the product | README quick start and sample viewer | `docs/tutorials/` for a first investigation and comparing recordings, owned by interface maintainers |
| Complete an operation | User and operations guides, monitoring instructions | `docs/guides/` for installation, analysis, recording and handoff, owned by feature maintainers |
| Look up exact syntax | MCP reference, parity matrix, field and CLI tables | `docs/reference/` generated from release inputs with maintainer-written examples and limitations |
| Understand design | Architect guide, plans and accepted decisions | `docs/architecture/` for boundaries, decisions, privacy and measurements, owned by the relevant subsystem |
| Contribute and release | Developer, tester and DevOps guides | `docs/development/` for local checks, extension guides, platform jobs and releases |
| Inspect past results | Benchmarks, reports, plans and release notes | Retain stable historical paths and label each snapshot with version, date and context |

## Correct the current contradictions first

At `25bf989` the [agent guide](../../CLAUDE.md) listed 7 commands and 21 tools. The checkout advertised 15 public CLI commands and 36 MCP tools. The [crate guide](../../crates/README.md) described a dependency-free core, while its [manifest](../../crates/fireshark-core/Cargo.toml) includes Serde and thiserror. The [developer guide](../stakeholders/developer.md) called BackendCapture a trait, though it is a struct. MCP sessions currently require the native backend. Its field extension instructions need both resolution and registration in [fields.rs](../../crates/fireshark-filter/src/fields.rs), compatibility checks and coverage of `dns.answer`.

The README badge, [tester guide](../stakeholders/tester.md) and review run reported different totals. Retire manual test counts. Distinguish tests run, skipped dependencies and ignored benchmarks. Derive the target inventory from the separate fuzz manifest. The test guide's benchmark claim also needs to reflect [existing studies](../benchmarks/index.md).

## Publication contract

| Derived content | Authoritative input |
|---|---|
| Command names, arguments, defaults | Public Clap definitions, excluding internal helper operations |
| Tool schemas, capabilities and parity | MCP discovery output, policy declarations and executable comparison tests |
| Protocols, fields, operators and validity | Typed field and protocol declarations |
| Rules, profiles, thresholds and limitations | Versioned analysis-rule declarations |
| Crate graph and version | Cargo metadata, workspace version and release tag |
| Test and platform status | CI reports tied to the exact commit |

Generate deterministically from the release checkout. A regeneration check must identify stale output and the source that owns it. Keep tutorial explanations, architectural rationale and interpretation limits human-authored. Label unreleased behavior separately. Use the same authorized discovery surface for CLI help, MCP and viewer autocomplete.

## Move without breaking links

Inventory old URLs and heading fragments before each move. Retain the old file as an index or redirect with compatible anchors. Update inbound links and check both relative repository paths and published URLs. Run examples on synthetic fixtures, including an invalid typed comparison and a case replay. Check accessibility of navigation and distinguish the current release from planned contracts. Keep historical release text intact. If a link check fails, keep the old path active while the replacement is corrected.

The first migration is complete when a new user can investigate the sample, an analyst can hand off a case, and a contributor can add a field using one maintained path each. Record unresolved work in Beads.
