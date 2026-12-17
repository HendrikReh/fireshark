# Fireshark Documentation

## Project website

GitHub Pages publishes the [Fireshark website](https://hendrikreh.github.io/fireshark/)
from `/docs` on the `gh-pages` branch. Preview it from the repository root with
`python3 -m http.server 8000 --bind 127.0.0.1 --directory docs` and open
[localhost:8000](http://localhost:8000/). Keep asset paths relative so they also
work under `/fireshark/` on GitHub.

## Stakeholder Guides

Audience-specific guides covering the same product from different perspectives.

| Document | Audience | Focus |
|----------|----------|-------|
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
| [CLI / MCP Feature Parity](references/feature-parity.md) | Side-by-side comparison of CLI and MCP capabilities |
| [RFC Compliance Audit](references/rfc-compliance-audit.md) | Protocol compliance audit summary and RFC source list |

## Other

| Directory | Contents |
|-----------|----------|
| [Artwork](assets/README.md) | Hot Current logo, banner, browser icons and GitHub social preview |
| [plans/](plans/) | Phase design documents |
| [ROADMAP.md](ROADMAP.md) | Project roadmap |

---

**Version:** 0.10.0 | **Last updated:** 2026-03-19 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
