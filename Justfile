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

# Build a local macOS app with the native offline decoder.
viewer:
    bash scripts/build_viewer.sh

viewer-test: viewer
    #!/usr/bin/env bash
    set -eu
    # Some Command Line Tools installations omit this directory on incremental builds.
    plugins="$(dirname "$(xcrun --find swiftc)")/../lib/swift/host/plugins/testing"
    set -- swift test --package-path apps/Fireshark --scratch-path target/viewer
    if [[ -d "$plugins" ]]; then set -- "$@" -Xswiftc -plugin-path -Xswiftc "$plugins"; fi
    "$@"
