# Fireshark DevOps / CI Guide

## Table of Contents

- [Build Pipeline](#build-pipeline)
- [Verification Commands](#verification-commands)
- [Fuzz Testing](#fuzz-testing)
- [Release Checklist](#release-checklist)
- [Dependencies](#dependencies)
- [Tooling Requirements](#tooling-requirements)
- [Workspace Structure](#workspace-structure)

## Build Pipeline

The project uses [`just`](https://github.com/casey/just) as its task runner. The single gate command that must pass before any merge is:

```bash
just check
```

This runs three stages sequentially -- if any stage fails, the pipeline stops:

1. **Format check** -- `cargo fmt --all -- --check`
2. **Clippy lint** -- `cargo clippy --workspace --all-targets -- -D warnings`
3. **Test suite** -- `cargo test --workspace`

## Verification Commands

| Command | What it does | When to use |
|---------|-------------|-------------|
| `just fmt` | `cargo fmt --all` | Auto-format before committing |
| `just fmt-check` | `cargo fmt --all -- --check` | CI gate: fail if unformatted |
| `just clippy` | `cargo clippy --workspace --all-targets -- -D warnings` | CI gate: all warnings are errors |
| `just test` | `cargo test --workspace` | CI gate: run all 508 tests |
| `just check` | All three above in sequence | Full CI gate |

### Raw Commands (Without `just`)

If `just` is not available in the CI environment, use these directly:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Fuzz Testing

Fireshark includes a `cargo-fuzz` setup with two fuzz targets. Fuzzing requires the nightly Rust toolchain.

### Fuzz Targets

| Target | What it fuzzes | Input |
|--------|---------------|-------|
| `fuzz_decode_packet` | Full dissector chain (`decode_packet`) | Raw bytes treated as an Ethernet frame |
| `fuzz_capture_reader` | Capture file reader (`CaptureReader::open`) | Raw bytes treated as a pcap/pcapng file |

### Running Fuzz Tests Locally

```bash
cd fuzz
cargo +nightly fuzz run fuzz_decode_packet -- -max_total_time=60
cargo +nightly fuzz run fuzz_capture_reader -- -max_total_time=60
```

### CI Integration

For CI, run each fuzz target with a bounded time limit:

```bash
cd fuzz
cargo +nightly fuzz run fuzz_decode_packet -- -max_total_time=120
cargo +nightly fuzz run fuzz_capture_reader -- -max_total_time=120
```

Fuzz findings are written to `fuzz/artifacts/<target>/`. If a crash is found:

1. The artifact file in `fuzz/artifacts/` reproduces the crash
2. Copy the artifact to `fixtures/smoke/` or `fixtures/bytes/` as a regression test
3. Fix the bug and add a test that uses the artifact via `include_bytes!`

### Fuzz Dependencies

The fuzz crate (`fuzz/Cargo.toml`) depends on:

- `libfuzzer-sys` 0.4
- `fireshark-dissectors` (path dependency)
- `fireshark-file` (path dependency)
- `tempfile` 3 (for writing fuzz input to disk for the capture reader target)

## Release Checklist

### 1. Version Bump

Set the release version in the root `Cargo.toml`. All ten member crates inherit
the version and Rust edition from `[workspace.package]`.

```toml
[workspace.package]
version = "X.Y.Z"
```

Run `cargo check --workspace` and include the updated `Cargo.lock` in the
release commit. The `fuzz/` workspace has its own version. Set the numeric Mac short version, build identifier and exact `FiresharkReleaseVersion` in `apps/Fireshark/Info.plist`. Add release notes under `docs/releases/vX.Y.Z.md`, including any prerelease suffix in the filename.

### 2. Update Badges

Update the matching badge in `README.md`. Point the prerelease badge at its exact tag and keep the stable badge on the latest stable version.

Update the test count badge if the test count has changed:

```markdown
[![Tests](https://img.shields.io/badge/tests-NNN%20passing-brightgreen)]()
```

### 3. Update Footer

Update the `Last updated` date and version in the footer of:

- `README.md`
- `crates/fireshark-mcp/README.md`
- `crates/fireshark-filter/README.md`
- Any other documents with the standard footer

### 4. Verify

On Apple silicon, run the Rust and Swift checks and inspect the packaged archives.

```bash
just check
just viewer-test
bash scripts/package_macos.sh vX.Y.Z
(cd target/dist && shasum -a 256 -c SHA256SUMS)
```

To exercise the same packaging checks on a GitHub macOS runner, select the branch and pass the expected version. For example, run

```bash
gh workflow run release.yml --ref master -f tag=v1.0.0-rc.1 -f publish=false
```

Manual runs verify the selected commit by default. The tag input checks the expected version, so you can test a packaging fix that landed after a release. The smoke test reads only the bundled synthetic capture. The publication step is skipped. To publish manually, dispatch from the same existing tag as the tag input and enable `publish`.

#### Signing release downloads

Use the [shared signing setup](https://github.com/HendrikReh/Folio/blob/main/docs/DeveloperGuide.md#configure-developer-id-once)
on the release Mac. The optional GitHub step configures Folio and Fireshark.
Set the repository variable `MACOS_TEAM_ID` and use the `macos-signing`
environment restricted to release tags `v*`. The environment holds
`MACOS_P12_BASE64`, `MACOS_P12_PASSWORD`, `MACOS_APPLE_ID` and
`MACOS_APP_PASSWORD` (an app-specific password). Restrict tag creation to
trusted maintainers. Only the packaging step of a publishing run receives
these secrets. It uses a temporary keychain and deletes it on exit.

Without setup the app stays ad hoc signed. After setup the release command
signs the bundled decoder before the viewer, submits the app to Apple, staples
the ticket and checks the extracted app with Gatekeeper. It signs separate
copies of all three command-line programs and submits the tools ZIP. Standalone
binaries use online ticket lookup. Both submissions must be accepted before
the checksums are generated. For local development without submission, use
`just viewer-test` or `bash scripts/package_macos.sh vX.Y.Z --prepare`.

### 5. Tag

```bash
git tag -a vX.Y.Z -m "Release vX.Y.Z"
git push origin vX.Y.Z
```

The tag triggers the Release workflow. It checks the CLI, MCP server and app versions, verifies the application signature, reads the bundled offline sample and publishes two archives with `SHA256SUMS`. Tags with a prerelease suffix publish as GitHub prereleases and leave the latest stable release unchanged. Link prerelease downloads by tag on the `gh-pages` branch.

## Dependencies

Fireshark follows a minimal-dependency philosophy. External crates are used only when they provide substantial value over hand-written code.

### Runtime Dependencies

| Crate | Version | Used by | Purpose |
|-------|---------|---------|---------|
| `thiserror` | 2.0.17 | dissectors, file, filter, mcp | Derive macros for error types |
| `pcap-file` | 3.0.0-rc1 | fireshark-file | pcap and pcapng file parsing |
| `regex` | 1 | fireshark-filter | Regular expression matching for `matches` string operator |
| `clap` | 4.6.0 | fireshark-cli | CLI argument parsing with derive |
| `colored` | 3 | fireshark-cli | Terminal color output |
| `rmcp` | 0.16 | fireshark-mcp | MCP protocol implementation |
| `schemars` | 1 | fireshark-mcp | JSON Schema generation for MCP tool parameters |
| `serde` | 1 | fireshark-mcp | Serialization for MCP request/response types |
| `serde_json` | 1 | fireshark-mcp | JSON serialization |
| `tokio` | 1 | fireshark-mcp | Async runtime for MCP server |

### Dev / Test Dependencies

| Crate | Version | Used by | Purpose |
|-------|---------|---------|---------|
| `assert_cmd` | 2.1.1 | fireshark-cli, fireshark-mcp | CLI integration testing |
| `predicates` | 3.1.3 | fireshark-cli, fireshark-mcp | Assertion helpers for CLI output |
| `tempfile` | 3 | fireshark-cli, fuzz | Temporary file creation in tests |

### Fuzz Dependencies

| Crate | Version | Purpose |
|-------|---------|---------|
| `libfuzzer-sys` | 0.4 | libFuzzer integration for cargo-fuzz |
| `tempfile` | 3 | Write fuzz input to disk for capture reader target |

### Native build dependencies

`fireshark-core` uses Serde and thiserror. The backend builds SQLite from
the sources included with `libsqlite3-sys`. Install the platform C compiler
when building from source. Release users need no separate SQLite install.

## Tooling Requirements

| Tool | Version | Required for | Notes |
|------|---------|-------------|-------|
| Rust toolchain | 1.85+ | Everything | Edition 2024 requires 1.85 minimum |
| `cargo` | (ships with Rust) | Everything | Build, test, clippy, fmt |
| `just` | Any recent | Task running | Optional -- raw cargo commands work too |
| `cargo-fuzz` | Any recent | Fuzz testing only | Requires nightly Rust toolchain |
| Nightly Rust | Latest | Fuzz testing only | `rustup toolchain install nightly` |
| `tshark` | 3.0.0+ | tshark backend only | Optional — from Wireshark, searched in PATH and known locations |

### CI Environment Setup

```bash
# Install stable Rust (for build, test, clippy, fmt)
rustup install stable
rustup default stable

# Install nightly Rust (for fuzz testing only)
rustup install nightly

# Install just
cargo install just

# Install cargo-fuzz (optional, for fuzz CI)
cargo +nightly install cargo-fuzz
```

## Workspace Structure

```
fireshark/
  Cargo.toml              # Workspace root
  Justfile                 # Task runner recipes
  crates/
    fireshark-core/        # Shared domain types
    fireshark-dissectors/  # Protocol decoders
    fireshark-file/        # Capture file readers
    fireshark-filter/      # Display filter language
    fireshark-cli/         # CLI binary
    fireshark-mcp/         # MCP server binary
    fireshark-backend/     # Backend abstraction (native + tshark)
    fireshark-tshark/      # tshark subprocess adapter
  fixtures/
    bytes/                 # 18 handcrafted protocol binary fixtures
    smoke/                 # 3 small capture files for integration tests
  fuzz/
    fuzz_targets/          # 2 fuzz target binaries
    Cargo.toml             # Separate workspace for fuzz crate
```

---

**Version:** 1.0.0-rc.1 | **Last updated:** 2026-12-18 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
