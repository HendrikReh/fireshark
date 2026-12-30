# Fireshark Documentation

The [v1.0.3 release notes](releases/v1.0.3.md) include Apple silicon downloads, the changes since v1.0.2 and known limits. The [v1.0.0 release notes](releases/v1.0.0.md) cover the changes since v0.9.0. See the [SwiftUI viewer guide](../apps/Fireshark/README.md) for installation, the sample capture and theme controls.

## Stakeholder Guides

These guides describe the checkout. See the [unreleased changes](../CHANGELOG.md#unreleased) for differences from v1.0.3. To add a filter field, start with the [DNS walkthrough](stakeholders/developer.md#6-how-to-add-a-new-filter-field).

| Document | Audience | Focus |
|----------|----------|-------|
| [Monitoring](monitoring.md) | Operators | Grant configuration, replay, flow metadata, encrypted packet retention and incident export |
| [User Guide](stakeholders/user.md) | End users, analysts | Installation, CLI commands, display filters, MCP server, examples |
| [Developer Guide](stakeholders/developer.md) | Contributors | Code conventions, project structure, adding dissectors/filters/commands, testing |
| [Architecture](stakeholders/architect.md) | Technical leads, reviewers | Crate boundaries, data flow, design decisions, extension points |
| [Testing Guide](stakeholders/tester.md) | QA, contributors | Test architecture, fixtures, fuzz testing, coverage by crate |
| [DevOps / CI Guide](stakeholders/devops.md) | CI/CD maintainers | Build pipeline, release checklist, dependencies, tooling |
| [Operations Guide](stakeholders/ops.md) | Operators, deployers | Deployment, runtime requirements, resource usage, troubleshooting |

## References

| Document | Contents |
|----------|----------|
| [MCP Server Reference](references/mcp-server.md) | Full MCP tool API with parameters and return types |
| [Reading output across versions](references/compatibility.md) | CLI and MCP migration, nullable values, case replay and index rebuilds |
| [CLI / MCP Feature Parity](references/feature-parity.md) | Side-by-side comparison of CLI and MCP capabilities |
| [RFC Compliance Audit](references/rfc-compliance-audit.md) | Protocol compliance audit summary and RFC source list |

## Other

| Directory | Contents |
|-----------|----------|
| [Artwork](assets/README.md) | Hot Current logo, banner, browser icons and GitHub social preview |
| [plans/](plans/) | Phase design documents |
| [ROADMAP.md](ROADMAP.md) | Project roadmap |

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
