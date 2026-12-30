# Fireshark Crates

Fireshark is organized as a Cargo workspace with 10 crates. The [SwiftUI viewer](../apps/Fireshark/README.md) bundles the CLI as its offline decoder.

## Dependency Layers

The table shows direct workspace dependencies in normal builds. Read each
row from the consuming crate to the libraries it uses. Names omit `fireshark-`.

| Crate | Workspace dependencies |
|---|---|
| core, tshark, collector | None |
| file, dissectors, filter | core |
| backend | core, dissectors, file, filter, tshark |
| monitor | backend, core, dissectors, file |
| cli | backend, core, dissectors, file, filter, monitor, tshark |
| mcp | backend, core, dissectors, file, filter, monitor |

From the repository root, inspect the [workspace](../Cargo.toml) with
`cargo tree --locked --workspace --depth 1 -e normal`. Use
`cargo metadata --locked --no-deps --format-version 1` to include declared
development, platform and build dependencies. The collector runs as a
separate process. The [fuzz targets](../fuzz/Cargo.toml) have their own workspace.

## Crate Index

| Crate | Purpose | Key Exports |
|-------|---------|-------------|
| [fireshark-core](fireshark-core/) | Domain types shared by all crates | `Frame`, `Packet`, `Layer`, `Pipeline`, `StreamTracker`, `PacketSummary` |
| [fireshark-file](fireshark-file/) | pcap/pcapng file reading | `CaptureReader`, `CaptureError` |
| [fireshark-dissectors](fireshark-dissectors/) | Link and protocol decoding | `CaptureDecoder`, `decode_frame`, `decode_packet`, `DecodeError` |
| [fireshark-filter](fireshark-filter/) | Display filter language | `compile_known`, `matches`, `unknown_field_names` |
| [fireshark-tshark](fireshark-tshark/) | tshark subprocess adapter | `discover`, `open`, `follow`, `certs` |
| [fireshark-backend](fireshark-backend/) | Backend abstraction + domain logic | `BackendCapture`, `AnalyzedCapture`, `AuditEngine`, `compare` |
| [fireshark-monitor](fireshark-monitor/) | Replay, flow history and encrypted recording | Monitor worker and grant types |
| [fireshark-collector](fireshark-collector/) | Separate macOS capture helper | `fireshark-collector` binary |
| [fireshark-cli](fireshark-cli/) | CLI binary (16 commands) | `fireshark` binary |
| [fireshark-mcp](fireshark-mcp/) | MCP server (37 tools) | `fireshark-mcp` binary |

## Key Rules

- **fireshark-core** uses [Serde and thiserror](fireshark-core/Cargo.toml) for serialization and typed errors.
- **fireshark-cli** does not depend on **fireshark-mcp** — shared logic lives in **fireshark-backend**
- Keep MCP-specific views in **fireshark-mcp**. The backend and monitor also use Serde and Schemars for shared formats.
- Features are added as vertical slices touching the relevant crates, not as speculative frameworks

The [command and tool inventory](../docs/references/feature-parity.md#command-reference) describes this checkout. See the [changelog](../CHANGELOG.md#unreleased) for differences from v1.0.3.
