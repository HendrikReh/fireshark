#!/bin/bash
# Build the tag's two independent downloads on an Apple silicon Mac.
set -euo pipefail
cd "$(dirname "$0")/.."
tag="${1:?expected a release tag}"
[[ "$(uname -s)-$(uname -m)" == Darwin-arm64 ]] || { echo "Expected macOS arm64" >&2; exit 1; }
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --release --workspace
[[ "$(target/release/fireshark --version)" == "fireshark ${tag#v}" ]]
[[ "$(target/release/fireshark-mcp --version)" == "fireshark-mcp ${tag#v}" ]]
bash scripts/build_viewer.sh

app="target/Fireshark.app"
[[ "$(/usr/libexec/PlistBuddy -c 'Print :FiresharkReleaseVersion' "$app/Contents/Info.plist")" == "${tag#v}" ]]
minimum=$(/usr/libexec/PlistBuddy -c 'Print :LSMinimumSystemVersion' "$app/Contents/Info.plist")
[[ "$minimum" == "26.0" ]]
[[ "$(otool -l "$app/Contents/MacOS/FiresharkViewer" | awk '$1 == "minos" {print $2}')" == "$minimum" ]]
codesign --verify --deep --strict "$app"
[[ "$("$app/Contents/Helpers/fireshark-mcp" --version)" == "fireshark-mcp ${tag#v}" ]]
for binary in "$app/Contents/MacOS/FiresharkViewer" "$app/Contents/Helpers/fireshark" "$app/Contents/Helpers/fireshark-mcp" \
    target/release/fireshark{,-mcp,-collector}; do
    lipo "$binary" -verify_arch arm64
    echo "Verified arm64 for $binary"
done
"$app/Contents/Helpers/fireshark" summary --json "$app/Contents/Resources/apple-history.pcapng" \
    | python3 -c 'import json,sys; packets=list(map(json.loads,sys.stdin)); assert len(packets)==9 and packets[0]["protocol"]=="DNS"'
echo "Verified nine packets from the bundled offline sample"

out="target/dist"
mkdir -p "$out"
viewer="Fireshark-${tag}-macOS-arm64.zip"
tools="fireshark-${tag}-aarch64-apple-darwin.zip"
ditto -c -k --norsrc --keepParent "$app" "$out/$viewer"
# Stream a fresh archive so a repeated build cannot retain obsolete entries.
zip -qj - target/release/fireshark{,-mcp,-collector} LICENSE COPYRIGHT > "$out/$tools"
cd "$out"
unzip -tq "$viewer"
unzip -tq "$tools"
shasum -a 256 "$viewer" "$tools" > SHA256SUMS
shasum -a 256 -c SHA256SUMS
