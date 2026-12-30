# Architecture decision records

Accepted by the project owner on 30 December 2026. Each numbered row preserves one decision from the six review rounds. The final column links the decision to implementation work through its Beads identifier. Run `bd show <id>` for details. Status belongs to Beads. Acceptance here describes design intent.

| Record | Decisions | Subject |
|---|---|---|
| ADR 001 | Q1–Q7 | [Evidence and product boundaries](001-principles.md) |
| ADR 002 | Q8–Q16 | [Investigation sessions and storage](002-investigations.md) |
| ADR 003 | Q17–Q27 | [Operator control and information disclosure](003-privacy.md) |
| ADR 004 | Q28–Q39 | [Typed fields, predicates and analysis rules](004-extensions.md) |
| ADR 005 | Q40–Q53 | [Engineering gates and documentation ownership](005-quality.md) |
| ADR 006 | Q54–Q62 | [Incremental delivery and the recording decision](006-delivery.md) |

When a decision changes, add a dated successor, link both records and identify the affected contracts and releases. Keep old IDs stable for historical case and issue references. See [the epic map](../README.md#implementation-in-beads).
