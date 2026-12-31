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
| Native Rust and mocked packaging | macOS | Formatting, Clippy, workspace tests without TShark, documentation and both Python packaging suites |
| Mac viewer | Apple silicon, macOS 26 | Build the app with its decoder and run the Swift viewer tests |
| Swift MCP offline investigation | Apple silicon, macOS 26 | Run the official Swift client against the local Rust server using a synthetic capture and verify monitoring is denied |
| TShark differential tests | Ubuntu 24.04 | Install TShark, log its path and version and compare native results with TShark |

The native runner must have no TShark on its search path or in the [fallback locations](../../crates/fireshark-tshark/src/version.rs). Tests that require an installed TShark skip their comparisons there. Tests with simulated TShark output still run. The two Swift jobs report separately even if one fails.

The jobs have read-only repository access. The Python suites mock signing, notarization and publication. They need no credentials. Tags, manual packaging and published archive checks use the separate [release workflow](../../.github/workflows/release.yml).

The separate [performance workflow](../../.github/workflows/performance.yml)
compares small workloads on relevant PRs and runs integrated offline
analysis weekly. It publishes the evidence checks, measurements and
artifact link in the job summary. See [regression reports](../benchmarks/regressions.md)
for thresholds, controlled Mac runs and retention.

## Verification Commands

### Native Rust and Mocked Packaging

Run these commands from the repository root on a machine without TShark. Clippy and the tests use the committed `Cargo.lock`. The test log includes messages from tests that report a skip.

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace -- --show-output
just docs-check
python3 -B scripts/test_macos_release.py
python3 -B scripts/test_distribute_macos.py
```

### Documentation Checks

Run `just docs-check` from the repository root with Python 3.11 or later.
On a new machine, build the locked workspace once to populate the Cargo
cache. The [checker](../../scripts/check_docs.py) works offline. CI runs
the recipe's commands in the native job after the workspace tests.

- Check relative links, images and heading fragments in tracked Markdown
  and new guides that Git does not ignore. External URLs are skipped.
  Diagnostics include the document path and line number. The
  [published guide bookmarks](../../fixtures/contracts/guide-links.txt)
  also cover links that no longer appear in this repository. Preserve an
  old target when moving material and link it to the new section.
- Compare the [command and tool tables](../references/feature-parity.md#command-reference)
  with CLI help and MCP `tools/list`, the generated [protocol, operator and field tables](../reference/display-filters.md)
  with `fireshark fields --json`,
  and the [crate graph](../../crates/README.md#dependency-layers)
  and [fuzz targets](../../fuzz/README.md#layout) with Cargo metadata. To inspect
  the generated names, run `python3 -B scripts/check_docs.py --inventory`.
  Regenerate the filter tables with `just docs-fields`. CI compares all rows
  including presence, multiplicity, aliases and operator support.
- Run shell examples whose opening fence says `sh docs-check` or
  `bash docs-check`. Put one command per line, with the input first.
  The checker passes parsed arguments directly to the local CLI. It accepts
  only reviewed synthetic inputs, commands and options. Add new examples to
  the allowlist and [tests](../../scripts/test_check_docs.py) together.
  No shell, recording permission, TShark or running MCP server is needed.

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
| `just docs-check` | Validate documentation with offline binaries and synthetic fixtures |

## Fuzz Testing

The [scheduled robustness workflow](../../.github/workflows/robustness.yml)
runs every Monday at 04:27 UTC or on manual dispatch. The workflow is separate
from the four pull request checks. It builds the standalone locked workspace
and replays the reviewed synthetic inputs of each target in
[the manifest](../../fuzz/Cargo.toml). The three targets cover Ethernet packets,
capture files and QUIC client hellos.

Use Python 3.11 or later and stable Rust to reproduce the report locally.

```bash
python3 -B scripts/test_robustness.py
python3 -B scripts/robustness.py
```

The job summary shows the compiler, seed, owning component, corpus digest
and outcome for each binary. Check the owner of any failed or skipped target.
Both outcomes fail the job. See the [replay guide](../../fuzz/README.md#scheduled-regression-replay)
for limits and regression input review. Longer interactive runs use nightly Rust
and cargo-fuzz.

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

Link to the [CI workflow](https://github.com/HendrikReh/fireshark/actions/workflows/ci.yml) and record results against the release commit. Leave test counts and pass status out of static badges.

### 3. Update Footer

Check the release baseline and checkout-specific notes in the following documents. Move shipped changes from Unreleased to the tagged section in the [changelog](../../CHANGELOG.md).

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

Check direct dependencies with `cargo tree --locked --workspace --depth 1 -e normal`. See the [crate graph](../../crates/README.md#dependency-layers) for workspace edges. [Cargo.lock](../../Cargo.lock) records resolved versions. The following table highlights shared dependencies.

| Purpose | Examples | Direct consumers |
|---|---|---|
| Domain data and errors | `serde`, `thiserror` | Both in core, backend, monitor and MCP. CLI also uses Serde. Dissectors, file, filter and TShark use thiserror. |
| Schemas and JSON | `schemars`, `serde_json` | Backend, monitor and MCP. CLI also uses serde_json. |
| Capture formats | `pcap-file` | File, backend and monitor |
| SQLCipher and digests | `rusqlite`, `sha2` | Backend and monitor. File also uses sha2. |
| Storage key access | `security-framework`, `zeroize` | Backend uses Keychain on macOS and clears temporary key buffers. |
| Packet and recording processing | `ring` | Dissectors and monitor |
| Filters and server names | `regex`, `psl` | Filter uses regex. Backend uses the [Public Suffix List](https://publicsuffix.org) through psl. |
| Interface libraries | `clap`, `colored`, `rmcp`, `tokio` | CLI uses clap and colored. MCP uses rmcp and tokio. |

Bundled SQLCipher uses CommonCrypto on macOS by default. On Linux install
the OpenSSL development headers and libcrypto, such as `libssl-dev` on
Ubuntu. To isolate durable tests from your login key, set
`FIRESHARK_STORAGE_KEY_FILE` to a disposable private 32-byte random file
outside the test databases. Use its absolute path.

`psl` contains the list as it was when that version was published. Run
`cargo update -p psl` before a release to get the current one.

[`apple_services.txt`](../../crates/fireshark-backend/src/services/changes/apple_services.txt)
holds the names of the background services of macOS, so that `fireshark changes` can
treat them as one app. Run
[`scripts/apple_services.sh`](../../scripts/apple_services.sh) on a new macOS version
to update it.

### Dev / Test Dependencies

Use `cargo tree --locked --workspace --depth 1 -e dev,build` for test and build dependencies. CLI and MCP integration tests use `assert_cmd` and `predicates`. The collector uses `cc` to build its macOS helper. `tempfile` is also a normal dependency for the backend, monitor and CLI.

### Fuzz Dependencies

The [fuzz manifest](../../fuzz/Cargo.toml) declares its own dependencies, binaries and synthetic inputs. The scheduled report builds these targets with stable Rust, independently of interactive cargo-fuzz runs.

### Native build dependencies

`fireshark-core` uses Serde and thiserror. The backend builds SQLite from
the sources included with `libsqlite3-sys`. Install the platform C compiler
when building from source. Release users need no separate SQLite install.

## Tooling Requirements

| Tool | Version | Required for | Notes |
|------|---------|-------------|-------|
| Rust toolchain | 1.89+ | Workspace | The locked `uuid` dependency declares Rust 1.89. CI checks stable Rust. |
| Swift | 6.2.3+ | macOS 26+ viewer and MCP integration test | SwiftPM and Swift Testing |
| `cargo` | (ships with Rust) | Everything | Build, test, clippy, fmt |
| Python | 3.11+ | Mocked release tests and scheduled replay (tomllib) | Uses the standard library and `shasum` |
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

# Install cargo-fuzz (optional, for interactive runs)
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
    fireshark-monitor/     # Replay, flow history and recording
    fireshark-collector/   # macOS capture helper
    fireshark-backend/     # Backend abstraction (native + tshark)
    fireshark-tshark/      # tshark subprocess adapter
  fixtures/
    bytes/                 # Handcrafted protocol binary fixtures
    smoke/                 # Captures and manifests for integration tests
  fuzz/
    fuzz_targets/          # Packet, capture reader and QUIC hello targets
    Cargo.toml             # Separate workspace for fuzz crate
```

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
