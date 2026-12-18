#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --release -p fireshark-cli
swift build --package-path apps/Fireshark --scratch-path target/viewer -c release
contents="target/Fireshark.app/Contents"
mkdir -p "$contents/MacOS" "$contents/Helpers" "$contents/Resources"
cp -f apps/Fireshark/Info.plist "$contents/Info.plist"
cp -f target/viewer/release/FiresharkViewer "$contents/MacOS/"
cp -f target/release/fireshark "$contents/Helpers/"
cp -f fixtures/smoke/apple-history.pcapng docs/assets/fireshark-logo.png "$contents/Resources/"
codesign --force --sign - "$contents/Helpers/fireshark"
codesign --force --sign - target/Fireshark.app
echo "Built target/Fireshark.app"
