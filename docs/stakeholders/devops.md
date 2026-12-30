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

The [pull request workflow](../../.github/workflows/ci.yml) runs four independent checks with stable Rust. To block merges on failure, select all four names as required status checks in the branch rules.

| Check | Runner | What must pass |
|-------|--------|----------------|
| Native Rust and mocked packaging | macOS | Formatting, Clippy, workspace tests without TShark and both Python packaging suites |
| Mac viewer | Apple silicon, macOS 26 | Build the app with its decoder and run the Swift viewer tests |
| Swift MCP offline investigation | Apple silicon, macOS 26 | Run the official Swift client against the local Rust server using a synthetic capture and verify monitoring is denied |
| TShark differential tests | Ubuntu 24.04 | Install TShark, log its path and version and compare native results with TShark |

The native runner must have no TShark on its search path or in the [fallback locations](../../crates/fireshark-tshark/src/version.rs). Tests that require an installed TShark skip their comparisons there. Tests with simulated TShark output still run. The two Swift jobs report separately even if one fails.

The jobs have read-only repository access. The Python suites mock signing, notarization and publication. They need no credentials. Tags, manual packaging and published archive checks use the separate [release workflow](../../.github/workflows/release.yml).

## Verification Commands

### Native Rust and Mocked Packaging

Run these commands from the repository root on a machine without TShark. Clippy and the tests use the committed `Cargo.lock`. The test log includes messages from tests that report a skip.

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace -- --show-output
python3 -B scripts/test_macos_release.py
python3 -B scripts/test_distribute_macos.py
```

### Swift Checks

On Apple silicon with macOS 26 or later, use Swift 6.2.3 or later and the matching Xcode SDK. Both recipes build their Rust dependencies with the committed lockfile. The [Swift MCP test](../../tests/SwiftMCP/) uses the committed Swift package resolution.

```bash
just viewer-test
just mcp-swift-test
```

### Required TShark Comparisons

Run the following commands with TShark on `PATH`. Stop if either preflight command fails. The [differential suite](../../crates/fireshark-backend/tests/differential.rs) also checks discovery through Fireshark. Setting `FIRESHARK_REQUIRE_TSHARK` makes missing or unsupported TShark a test failure. Leave the variable unset for optional local comparisons.

```bash
command -v tshark
tshark --version
FIRESHARK_REQUIRE_TSHARK=1 cargo test --locked -p fireshark-backend --test differential -- --show-output
FIRESHARK_REQUIRE_TSHARK=1 cargo test --locked -p fireshark-cli --test stats_command -- --show-output
```

### Local Rust Checks

For local Rust development, [`just`](https://github.com/casey/just) provides these shortcuts. They allow Cargo to update the lockfile and run optional comparisons when TShark is available.

| Command | What it does |
|---------|-------------|
| `just fmt` | `cargo fmt --all` |
| `just fmt-check` | `cargo fmt --all -- --check` |
| `just clippy` | `cargo clippy --workspace --all-targets -- -D warnings` |
| `just test` | `cargo test --workspace` |
| `just check` | Run `fmt-check`, `clippy` and `test` in sequence |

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

Confirm all four [pull request checks](#build-pipeline) passed for the release candidate. Keep the native run on a runner without TShark. On the Apple silicon packaging Mac, reproduce the Swift checks and required comparisons with TShark on `PATH`, then inspect the packaged archives.

```bash
just check
just viewer-test
just mcp-swift-test
command -v tshark
tshark --version
FIRESHARK_REQUIRE_TSHARK=1 cargo test --locked -p fireshark-backend --test differential -- --show-output
FIRESHARK_REQUIRE_TSHARK=1 cargo test --locked -p fireshark-cli --test stats_command -- --show-output
bash scripts/package_macos.sh vX.Y.Z --local
(cd target/dist && shasum -a 256 -c SHA256SUMS)
```

To exercise the same packaging checks on a GitHub macOS runner, select the branch and pass the expected version. For example, run

```bash
gh workflow run release.yml --ref master -f tag=vX.Y.Z
```

Manual runs verify the selected commit using the expected version and the
bundled synthetic capture. Both manual runs and tag pushes use `--local`.
They cannot publish and never submit an app to Apple.

### 5. Tag and publish from the signing Mac

Use the [shared signing setup](https://github.com/HendrikReh/Folio/blob/main/docs/DeveloperGuide.md#configure-developer-id-once)
once. It stores the notary profile `HendrikReh-Notary` in the login Keychain
and the Team ID in `~/.config/hendrikreh/macos-team-id`. Keep the private key
and Apple credentials on that Mac. Run from a clean checkout after review.

```bash
git tag -a vX.Y.Z -m "Release vX.Y.Z"
git push origin vX.Y.Z
bash scripts/package_macos.sh vX.Y.Z --publish
```

The command checks the remote tag, signs the bundled decoder before the
viewer, submits the app to Apple, staples the ticket and checks the extracted
app with Gatekeeper. It signs separate copies of all three command-line
programs and submits the tools ZIP. Standalone binaries use online ticket
lookup. Both submissions must be accepted before checksums are generated.
The command then stages both ZIPs and `SHA256SUMS` on GitHub and publishes
the release. A tag with a prerelease suffix leaves the latest stable release
unchanged. Link prerelease downloads by tag on the `gh-pages` branch.

GitHub Actions has read-only access. After publication it downloads both
archives, checks their hashes and verifies the signatures and notarization.
For a local rehearsal with ad hoc signing use `--local`. Omitting both flags
creates release archives on the configured Mac without publishing them.

## Dependencies

Fireshark follows a minimal-dependency philosophy. External crates are used only when they provide substantial value over hand-written code.

### Runtime Dependencies

| Crate | Version | Used by | Purpose |
|-------|---------|---------|---------|
| `thiserror` | 2.0.17 | dissectors, file, filter, mcp | Derive macros for error types |
| `pcap-file` | 3.0.0-rc1 | fireshark-file | pcap and pcapng file parsing |
| `regex` | 1 | fireshark-filter | Regular expression matching for `matches` string operator |
| `psl` | 2.1 | fireshark-backend | Main domain of a server name, from the [Public Suffix List](https://publicsuffix.org) |
| `clap` | 4.6.0 | fireshark-cli | CLI argument parsing with derive |
| `colored` | 3 | fireshark-cli | Terminal color output |
| `rmcp` | 3.16 | fireshark-mcp | MCP protocol implementation |
| `schemars` | 1 | fireshark-mcp | JSON Schema generation for MCP tool parameters |
| `serde` | 1 | fireshark-mcp | Serialization for MCP request/response types |
| `serde_json` | 1 | fireshark-mcp | JSON serialization |
| `tokio` | 1 | fireshark-mcp | Async runtime for MCP server |

`psl` contains the list as it was when that version was published. Run
`cargo update -p psl` before a release to get the current one.

[`apple_services.txt`](../../crates/fireshark-backend/src/services/changes/apple_services.txt)
holds the names of the background services of macOS, so that `fireshark changes` can
treat them as one app. Run
[`scripts/apple_services.sh`](../../scripts/apple_services.sh) on a new macOS version
to update it.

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
| Rust toolchain | 1.89+ | Workspace | Required by the locked MCP dependencies |
| Swift | 6.2.3+ | macOS 26+ viewer and MCP integration test | SwiftPM and Swift Testing |
| `cargo` | (ships with Rust) | Everything | Build, test, clippy, fmt |
| Python | 3 | Mocked release tests | Uses the standard library and `shasum` |
| `just` | Any recent | Task running | Used by both Swift checks |
| `cargo-fuzz` | Any recent | Fuzz testing only | Requires nightly Rust toolchain |
| Nightly Rust | Latest | Fuzz testing only | `rustup toolchain install nightly` |
| `tshark` | 3.0.0+ | TShark backend and differential checks | Required on PATH for the differential job and release comparisons |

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

**Version:** 1.0.3 | **Last updated:** 2026-12-26 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
