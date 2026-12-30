set shell := ["bash", "-eu", "-o", "pipefail", "-c"]

default:
    @just --list

summary file='fixtures/smoke/minimal.pcap':
    cargo run -p fireshark-cli -- summary {{file}}

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets -- -D warnings

test:
    cargo test --workspace

check: fmt-check clippy test

# Refresh the native display filter tables after changing the catalog.
docs-fields:
    cargo build --locked --offline -p fireshark-cli
    python3 -B scripts/check_docs.py --write-fields

# Uses only the locked dependency cache and local synthetic captures.
docs-check:
    cargo build --locked --offline -p fireshark-cli -p fireshark-mcp
    python3 -B scripts/test_bench_offline.py
    python3 -B scripts/test_bench_regression.py
    python3 -B scripts/test_check_docs.py
    python3 -B scripts/check_docs.py

# Build a local macOS app with the native offline decoder.
viewer:
    bash scripts/build_viewer.sh

viewer-test: viewer (_swift-test "apps/Fireshark" "target/viewer")

# Check the official Swift SDK against a local Rust server and synthetic fixtures.
mcp-swift-test: _mcp-test-server (_swift-test "tests/SwiftMCP" "target/swift-mcp")

_mcp-test-server:
    cargo build --locked --target-dir target -p fireshark-mcp

_swift-test package scratch:
    #!/usr/bin/env bash
    set -eu
    # Some Command Line Tools installations omit this directory on incremental builds.
    plugins="$(dirname "$(xcrun --find swiftc)")/../lib/swift/host/plugins/testing"
    set -- swift test --package-path "{{package}}" --scratch-path "{{scratch}}"
    if [[ -f "{{package}}/Package.resolved" ]]; then set -- "$@" --disable-automatic-resolution; fi
    if [[ -d "$plugins" ]]; then set -- "$@" -Xswiftc -plugin-path -Xswiftc "$plugins"; fi
    "$@"
