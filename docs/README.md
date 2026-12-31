# Fireshark Documentation

These guides describe the checkout. For a downloaded build, see the
[v1.0.3 release notes](releases/v1.0.3.md) and
[what changed since then](../CHANGELOG.md#unreleased).

## Start with a task

| I want to… | Follow this path |
|---|---|
| Learn to read a capture | [Investigate a connection reset](tutorials/first-investigation.md) in the synthetic sample, then [compare two recordings](guides/analysis.md#see-what-changed-between-two-recordings). |
| Give another analyst reproducible results | [Export a case and verify it](guides/case-handoff.md) with the original capture. |
| Add protocol support | [Follow DNS through the decoder and views](development/contributing.md#4-how-to-add-a-new-protocol-dissector) or [start at field registration](development/contributing.md#6-how-to-add-a-new-filter-field) for an existing layer. |

## Engineering direction

Read the [architecture review and decision index](architecture/README.md) for the accepted target design, evidence, engineering standards, privacy policy and implementation epics. The [roadmap](ROADMAP.md#release-sequence) distinguishes the next offline release from the conditional recording trial. The stakeholder guides below describe earlier and current behavior while the [documentation migration](architecture/documentation.md) proceeds.

## Stakeholder Guides

| Document | Audience | Focus |
|----------|----------|-------|
| [Mac viewer](../apps/Fireshark/README.md) | Analysts | Install the app, try the sample and inspect layers |
| [Monitoring](monitoring.md) | Operators | Grant configuration, replay, flow metadata, encrypted packet retention and incident export |
| [User Guide](guides/analysis.md) | End users, analysts | Installation, CLI commands, display filters, MCP server, examples |
| [Developer Guide](development/contributing.md) | Contributors | Code conventions, project structure, adding dissectors/filters/commands, testing |
| [Architecture](architecture/system.md) | Technical leads, reviewers | Crate boundaries, data flow, design decisions, extension points |
| [Testing Guide](development/testing.md) | QA, contributors | Test architecture, fixtures, fuzz testing, coverage by crate |
| [DevOps / CI Guide](development/ci.md) | CI/CD maintainers | Build pipeline, release checklist, dependencies, tooling |
| [Operations Guide](guides/operations.md) | Operators, deployers | Deployment, runtime requirements, resource usage, troubleshooting |

## References

| Document | Contents |
|----------|----------|
| [Display filters](reference/display-filters.md) | Supported fields, operators, value types and limits |
| [MCP Server Reference](references/mcp-server.md) | Full MCP tool API with parameters and return types |
| [Reading output across versions](references/compatibility.md) | CLI and MCP migration, nullable values, case replay and index rebuilds |
| [CLI / MCP Feature Parity](references/feature-parity.md) | Side-by-side comparison of CLI and MCP capabilities |
| [RFC Compliance Audit](references/rfc-compliance-audit.md) | Protocol compliance audit summary and RFC source list |

## Other

| Directory | Contents |
|-----------|----------|
| [Artwork](assets/README.md) | Hot Current logo, banner, browser icons and GitHub social preview |
| [Release notes](releases/) | Downloads, changes and limitations by tag, including the [v1.0.0 baseline](releases/v1.0.0.md) |
| [Benchmark reports](benchmarks/) | [Regression reports](benchmarks/regressions.md), [offline baseline](benchmarks/offline.md), [index performance](benchmarks/index.md) and monitoring studies |
| [Historical plans](plans/) | Superseded designs and implementation notes |
| [ROADMAP.md](ROADMAP.md) | Project roadmap |

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
