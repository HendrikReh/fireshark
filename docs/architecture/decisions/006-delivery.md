# ADR 006 — Incremental delivery and the recording decision

Accepted 30 December 2026 · [Decision index](README.md)

## Context

The branch already includes unreleased offline features. A separate three-week trial determines whether continuous application history is worth building. The existing helper proposal also predates the accepted privacy defaults.

## Alternatives considered

A complete rewrite would delay existing features. Making all offline releases wait on the trial would bind independent work to hardware availability. Release verified offline slices and keep the trial as a separate decision.

## Decision

| ID | Accepted direction | Beads |
|---|---|---|
| Q54 | Prepare v1.1 from merged offline functionality before major restructuring. | `fireshark-p5b.1`, `fireshark-e6e.1`, `fireshark-0nd.4` |
| Q55 | Prioritize evidence corrections, required checks and misleading documentation. Schedule Swift warnings, complete search, scoped MCP, typed diagnostics and baselines next. | `fireshark-zwi.1`, `fireshark-zwi.2`, `fireshark-zwi.3`, `fireshark-zwi.4`, `fireshark-p5b.1`, `fireshark-ac5.1`, `fireshark-d7l.1`, `fireshark-e6e.2`, `fireshark-e6e.3`, `fireshark-0nd.4`, `fireshark-cbw.3`, `fireshark-8v3.1` |
| Q56 | Require a demonstrated benefit from each migration before retiring existing code or extracting a crate. | `fireshark-ca7.3`, `fireshark-cbw.1`, `fireshark-cbw.2`, `fireshark-cbw.4` |
| Q57 | Gate continuous investigation on existing live validation, the three-week trial and the owner’s decision. | `fireshark-3zi` |
| Q58 | Replace the helper’s twelve-month default with 30 days of summaries when enabled. Packet samples require separate consent. | `fireshark-8v3.3`, `fireshark-8v3.4`, `fireshark-8g7` |
| Q59 | Defer speculative features. Exclude traffic blocking from the product. | `fireshark-ca7.4`, `fireshark-f0h.2` |
| Q60 | Define completion through acceptance evidence, tests, privacy, compatibility, documentation and rollback. | `fireshark-ac5.3` |
| Q61 | Use twelve Beads epics with focused child tasks and explicit dependencies. Preserve the existing recording chain. | `fireshark-kp2` |
| Q62 | Deliver the review, target design, ADRs, revised roadmap, standards, performance and privacy specifications, documentation migration and implementation backlog. Production work follows separately. | `fireshark-kp2` |

## Consequences and review

The [release sequence](../../ROADMAP.md#release-sequence) can move when measurements or the trial justify it. A negative trial result stops expansion of recording. Record any superseding decision and preserve the original evidence.
