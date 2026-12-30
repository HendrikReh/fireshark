# Reading Fireshark output across versions

The [v1.0.3 release](../releases/v1.0.3.md) and this checkout both report
`1.0.3`. They can produce different answers for the same recording. Keep the
producer build or commit with saved results. Choose a reader using the
format information below. An MCP protocol date only selects the connection
protocol.

| Interface | Released v1.0.3 | Current checkout | How to read it |
|---|---|---|---|
| CLI `summary --json` | Unversioned JSON Lines | Same format | Read one object per line. Use the original frame number even after filtering. |
| CLI `detail --json` | Unversioned object | Can add a TLS layer inside QUIC | Read layers by name. Labels and formatted strings are for display. |
| CLI `stats --json` | No version key | `schema_version: 2` | Accept missing version as 1 for stats only. Reject unknown versions. |
| Native filter discovery | Unavailable | CLI `fields --json` and MCP `list_fields` | Check `schema_version` for shape and `field_version` for meaning. Use the numeric field ID across releases. |
| MCP | 34 tools | 37 tools | Inspect `tools/list` and each tool's `outputSchema`. Read `structuredContent`. |
| Case export | Schema 2, `native-audit-3` | Schema 2, `native-audit-4` | Keep schema, tool and rules versions together with the original capture. |
| SQLite index | `user_version` 1 | `user_version` 2 | Current builds read both. Keep a separate version 1 index for older readers. |

## Migrate a packet reader

1. Keep the one-based `frame.frame_number` for evidence. CLI `detail` takes
   this number. MCP `get_packet` takes a zero-based decoded packet index.
   Skipped frames can make subtracting one incorrect. Use the `index` from
   `list_packets` in the same session.
2. Read the [MCP handshake](mcp-server.md#generic-mcp-clients) and discover
   the tools. Clients using 2025-03-26 or 2025-11-25 can still initialize.
   Clients using 2026-07-28 can use `server/discover`. All three can receive
   the current tool results. There is no legacy packet mode selected by
   asking for an earlier protocol date.
3. Allow additional layers and fields. In the [released QUIC packet](../../fixtures/contracts/v1.0.3/packet-quic.json),
   frame 12 ends at QUIC. The [current result](../../fixtures/contracts/current/packet-quic.json)
   also has a `TlsClientHello` with `hello_part` set to `"end"` on the packet.
   The protocol remains QUIC. Its handshake has no TLS record, so
   `record_version` is present and null. Do not infer the negotiated TLS
   version from that field. In [TCP](../../fixtures/contracts/current/packet-tcp.json)
   the record version is numeric. CLI detail omits the display field when
   there is no record.
4. Update typed clients before switching servers. The v1.0.3 client hello
   schema required an integer record version. A strict reader of that schema
   cannot consume the new null. In the other direction, a [saved v1.0.3
   TCP hello](../../fixtures/contracts/v1.0.3/packet-tcp.json) lacks
   `encrypted_client_hello`, which the current typed view requires. Read old
   data with its original model or an adapter that treats the missing flag
   as unknown. A visible server name can be a cover name when ECH is present.

## Preserve unavailable values

- For [stats](../guides/analysis.md#reading-stats-json), keep a measured
  zero numeric. TShark supplies neither the native stream count nor the
  number of frames the native decoder skipped. Schema 2 emits null for
  both. A legacy zero can be a placeholder. If the original backend is
  unknown, preserve that uncertainty. Use `--json --json-version 1` while
  upgrading a reader that still requires integers.
- In TShark summary rows, `stream_id` and `has_issues` are null and the
  native `frame` key is absent. A native `has_issues: false` is an observed
  result. A missing stream ID can also mean the packet has no stream.
- A detail error about incomplete context means replay could not establish
  the packet's state. Use sequential `fireshark detail` on the source
  before concluding the packet lacks a hello.

## Verify cases and rebuild indexes

Verify a saved case against the same source bytes. Never edit its version
fields to force a match. The [current verifier](../../crates/fireshark-backend/src/case.rs)
accepts these producer combinations.

| Case schema | Rules | Producer |
|---|---|---|
| 1 | `native-audit-1` | 0.10.0, Ethernet only |
| 2 | `native-audit-1` | 0.10.0, 1.0.0-rc.1, 1.0.0-rc.2, 1.0.0 or 1.0.1 |
| 2 | `native-audit-2` | 1.0.2 |
| 2 | `native-audit-3` | 1.0.3 |
| 2 | `native-audit-4` | Current workspace version |

New cases that use either TCP urgent pointer field also record `field_version: 1`.
This marker identifies the [filter interpretation](../reference/display-filters.md#supported-fields)
independently of the schema and audit rules. The verifier rejects unsupported
field versions. Older readers reject the extra property, so use a current reader
for these cases. Other queries still omit the marker.

In unmarked cases with `native-audit-3` or `native-audit-4`, `tcp.urgent_pointer`
reads the recorded bits even when URG is clear. Earlier rule sets treated that
field as unknown. All unmarked cases treat `tcp.urgent_pointer.raw` as unknown.
An unknown field matches nothing, which also matters inside a negation.

The [released case](../../fixtures/smoke/quic-v1.0.3.json) matches zero
frames for `tls`. Replay preserves that result. A fresh export with the
current decoder matches 15 frames. Keep the old case and export a separate
one for the new analysis. The v1.0.3 verifier cannot verify the newer rules.

An [index](../guides/analysis.md#index-large-captures) keeps the facts
computed when it was built. Rebuild to search for newly decoded names or
when version 1 cannot establish the history needed for detail. Version 2
records a replay marker per frame and skips empty TCP acknowledgements
when selecting up to 64 earlier frames. Preserve segment order and all
originals. Build at a new path for rollback, or pass `--rebuild` to replace
the old index after a successful import.

## Check an interface change

Compare [captured examples and their provenance](../../fixtures/contracts/README.md)
before changing a reader or writer. Run the tests from the workspace root.

```sh
cargo test --locked -p fireshark-cli --test json_output --test stats_command --test case_command
cargo test --locked -p fireshark-mcp --test compatibility --test stdio_smoke
cargo test --locked -p fireshark-backend --test index
```

Keep the released examples intact. For an intentional change, document the
new interpretation, affected readers, transition and rollback. Add a current
example and a test that identifies each permitted difference. The examples
cover selected interfaces. They do not stabilize terminal wording, internal
Rust layouts or the private viewer helper protocol.

## Keep the viewer and decoder together

Install or roll back the entire Mac app, including its bundled Rust executable.
The viewer starts a separate process for each open capture and comparison.
Each launch negotiates a private JSON Lines protocol before Rust reads the files.
This also applies to the automatic restart after a decoder exits. The exchange
is independent of the app release number, public CLI JSON and MCP.

With the hidden `--viewer` flag, the first line from Swift offers a capability
and supported transport and result versions. For example, packet browsing uses

```json
{"protocol_versions":[1],"capability":"browse","result_versions":[1]}
```

The helper selects one supported version of each and confirms the capability.

```json
{"protocol_version":1,"capability":"browse","result_version":1}
```

The comparison helper uses `changes` instead of `browse`. The app rejects a
missing or incompatible selection. Only negotiation has a ten-second timeout.
Subsequent requests keep their original order and format. The helper wraps
each reply, including progress and errors, in a versioned result.

```json
{"result_version":1,"result":{"progress":{"packets":1,"bytes":42,"total_bytes":100}}}
```

Collapsed summaries use the field's `id`, independent of its display label.
These keys use canonical catalog names such as `tcp.srcport`. The display-only
keys `viewer.eth.src`, `viewer.eth.dst` and `viewer.wlan.flags` are private to
the viewer. When there is no endpoint pair, Rust tags the original summary
values as `viewer.primary` and `viewer.secondary` so the viewer can reorder the fields.

Older viewers can still invoke the original commands without `--viewer` and
receive unwrapped replies. The [protocol tests](../../crates/fireshark-cli/tests/viewer_protocol.rs)
compare both paths. The current viewer requires a compatible selection and
never retries an incompatible session in legacy mode.
