#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --release -p fireshark-cli -p fireshark-mcp
swift build --package-path apps/Fireshark --scratch-path target/viewer --disable-automatic-resolution -c release
contents="target/Fireshark.app/Contents"
mkdir -p "$contents/MacOS" "$contents/Helpers" "$contents/Resources"
cp -f apps/Fireshark/Info.plist "$contents/Info.plist"
cp -f target/viewer/release/FiresharkViewer "$contents/MacOS/"
cp -f target/release/fireshark{,-mcp} "$contents/Helpers/"
cp -f fixtures/smoke/apple-history.pcapng docs/assets/fireshark-logo.png "$contents/Resources/"
# Generate Finder and Dock sizes from the same artwork as the viewer.
icons="$PWD/target/Fireshark.iconset"
mkdir -p "$icons"
for size in 16 32 128 256 512; do
    sips -z "$size" "$size" docs/assets/fireshark-logo.png \
        --out "$icons/icon_${size}x${size}.png" >/dev/null
    sips -z "$((size*2))" "$((size*2))" docs/assets/fireshark-logo.png \
        --out "$icons/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$icons" -o "$contents/Resources/Fireshark.icns"
cp -f LICENSE COPYRIGHT "$contents/Resources/"
codesign --force --sign - "$contents/Helpers/fireshark"
codesign --force --sign - "$contents/Helpers/fireshark-mcp"
codesign --force --sign - target/Fireshark.app
echo "Built target/Fireshark.app"
