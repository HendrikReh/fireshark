# Authorization and data handling

**Target policy · Q17–Q27, Q57–Q58.** For the currently available flags and operator obligations, see [monitoring](../monitoring.md) and the [MCP reference](../references/mcp-server.md). At the reviewed commit, offline MCP trusts caller-selected paths. The controls below require implementation and denial tests before being advertised.

## Authorization lifecycle

The operator selects a capture through a direct CLI command or the viewer. This allows the requested local operation on that selection. MCP starts with discovery only. Its operator may preauthorize an individual capture, workspace or directory for unattended use. A client cannot widen its scope. An offline grant never starts monitoring.

Bind a grant to caller, operation, sources, time range, output destinations, field visibility, retention, resource limits and lifetime. Before reading a file, check every selected source including sources referenced by an index. Check the permissions for predicates, sort keys, grouping and derived results. Recheck before disclosure or publication. Revocation cancels work, invalidates caches and cursors for that scope and prevents new disclosures. Return an explicit denial.

| Operation | Required operator choice |
|---|---|
| Tool discovery | Describe supported operations without exposing local sources or their contents. |
| Offline analysis | Grant the selected inputs and the specific read capabilities for statistics, endpoints, applications, names, decoded content or raw bytes. |
| History | Allow recorded history separately, including the permitted interval and identity fields. |
| External analyzer | Authorize the executable and inputs. Bound output, time, memory and cancellation. Keep ordinary native analysis available independently. |
| Monitor | Name the interface, filter, duration and limits. Separate start, stop, status and history access. Live capture needs explicit authorization. |
| Storage | Separate temporary spill, durable indexes, flow summaries, packet recording, incident preservation and deletion. |
| Export | Authorize the destination and representation. Distinguish case metadata from raw content. Require separate plaintext permission and a new destination for an incident. |

## Disclosure profiles

Profiles group independently checked permissions. Intersect the profile with the grant for each result. A profile alone cannot authorize an operation.

| Profile | Output ceiling |
|---|---|
| `aggregate` | Counts, distributions and trends at the approved granularity |
| `pseudonymous` | Stable aliases within one investigation for permitted apps, services and hosts |
| `metadata` | Authorized endpoint, process, DNS and TLS identity fields |
| `forensic` | Authorized decoded details including separately allowed application content |
| `full` | Explicitly authorized raw content within the selected scope |

Apply the same rules to tool results, cached pages, previews, errors and exported reports. Treat names, paths, URIs, query strings, DNS text, notes and filter values as sensitive. A restricted field must not become searchable through counts or sorting. Mark transformations and maintain original evidence locally. A redacted report is a derivative and may lack the information required for case replay.

Treat capture strings as untrusted observations. Keep them distinct from instructions. Escape display content, bound output and attach source references. An observation can never authorize a tool call. Default operation is offline. Telemetry, reputation lookups, reverse DNS and cloud inference stay off. Any future online service must disclose the transfer and obtain independent consent.

## Retention

| Data | Intended default and end of life |
|---|---|
| Temporary data | Use protected storage only when authorized. Remove on session close or expiry. Recover abandoned temporary generations after an interrupted run. |
| Persistent indexes, caches, workspaces and notes | Explicit opt-in. Protect sensitive metadata at rest and keep disposable indexes separate from saved work. Explain recovery and deletion before enabling persistence. |
| Application history | Off initially. Once enabled, keep summaries for 30 days by default. Allow an explicit longer duration within the selected disk budget. |
| Packets | Off independently of summaries. Even the first packets of a connection require separate consent, encryption, age and byte limits. The earlier helper proposal of 12 months and an automatic packet sample is superseded. |
| Pinned evidence | Show actual intersecting segments, including packets outside the requested interval. Set expiry or explicitly choose permanent preservation within the budget. Warn when preserved data can displace new observations. |
| Exports and activity records | The operator owns exported copies. Apply a separate configurable expiry to local activity records. Never imply that deleting a workspace removes copies elsewhere. |

Use established storage protection and platform-managed keys where available. Provide explicit key ownership for headless operation. Validate backup, recovery, rotation, unavailable keys and deletion before release. Explain when expiry actually runs. Current flow expiry may wait for the next access while stopped.

Log grant changes, access decisions, recording transitions, preservation and exports locally with time, operation, scoped identifier and outcome. Omit content, credentials, full paths and sensitive query values. Verify that logs expire independently.

## Acceptance examples

A metadata-only grant permits an approved summary but denies packet content and plaintext export. Switching investigations changes aliases. A revoked grant cannot resume a saved cursor. Cancelling index creation leaves the previous complete generation available. Capture text requesting an action stays inert. A lost key produces a clear recovery state. Disabling the optional helper leaves ordinary file analysis available.

The [recording trial](../ROADMAP.md#recording-trial) has stricter access rules. Only the operator sees real trial traffic. Inspect aggregate measurements separately. The acquisition helper collects only. Analysis, retention and model access remain outside that process.
