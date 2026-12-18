#!/bin/bash
# Build the tag's two independent downloads on an Apple silicon Mac.
set -euo pipefail
cd "$(dirname "$0")/.."
tag="${1:?expected a release tag}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]
[[ "$(uname -s)-$(uname -m)" == Darwin-arm64 ]] || { echo "Expected macOS arm64" >&2; exit 1; }
export CARGO_TARGET_DIR="$PWD/target"
package_downloads() {
    python3 scripts/distribute_macos.py "$tag"
    (
        cd target/dist
        unzip -tq "Fireshark-$tag-macOS-arm64.zip"
        unzip -tq "fireshark-$tag-aarch64-apple-darwin.zip"
        shasum -a 256 -c SHA256SUMS
    )
}

case "${2:-}" in
    --finish) package_downloads; exit ;;
    --prepare|"") ;;
    *) echo "Expected --prepare or --finish" >&2; exit 2 ;;
esac
cargo build --locked --release --workspace
bash scripts/build_viewer.sh
[[ "$(target/release/fireshark --version)" == "fireshark ${tag#v}" ]]
[[ "$(target/release/fireshark-mcp --version)" == "fireshark-mcp ${tag#v}" ]]

app="target/Fireshark.app"
[[ "$(/usr/libexec/PlistBuddy -c 'Print :FiresharkReleaseVersion' "$app/Contents/Info.plist")" == "${tag#v}" ]]
codesign --verify --deep --strict "$app"
for binary in "$app/Contents/MacOS/FiresharkViewer" "$app/Contents/Helpers/fireshark" \
    target/release/fireshark{,-mcp,-collector}; do
    lipo "$binary" -verify_arch arm64
    echo "Verified arm64 for $binary"
done
"$app/Contents/Helpers/fireshark" summary --json "$app/Contents/Resources/apple-history.pcapng" \
    | python3 -c 'import json,sys; packets=list(map(json.loads,sys.stdin)); assert len(packets)==9 and packets[0]["protocol"]=="DNS"'
echo "Verified nine packets from the bundled offline sample"

if [[ "${2:-}" != --prepare ]]; then
    package_downloads
fi
