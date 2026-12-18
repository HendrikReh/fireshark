# Fireshark for macOS

The v1.1 development viewer opens offline pcap and pcapng files on Apple silicon with macOS 26 or newer. It includes a synthetic capture. The viewer starts its own bundled `fireshark-mcp` over local pipes. It checks the helper name, version and tool contract before sending the selected file path. It passes no monitoring grant, starts no collector and needs no capture privileges.

## Install the published RC1 prerelease

The existing RC1 download supports macOS 14 or newer.

[Download Fireshark v1.0.0-rc.1 for Apple silicon](https://github.com/HendrikReh/fireshark/releases/download/v1.0.0-rc.1/Fireshark-v1.0.0-rc.1-macOS-arm64.zip). Unzip the file, move **Fireshark.app** to Applications and open it. The download is ad hoc signed without Apple notarization. If macOS blocks it, build locally from source. See the [release notes](../../docs/releases/v1.0.0-rc.1.md) for checksums and the separate command-line tools.

## Build and open

For the development viewer install Swift 6.2.3 or later, Rust 1.89 or later and `just`. From this checkout run

```sh
just viewer
open target/Fireshark.app
```

The build produces a locally signed app with its MCP server, CLI preview helper and sample inside. SwiftPM uses the pinned Swift MCP SDK 1.0.0. The first build may download dependencies. Rebuild the app after changing the Rust or Swift code. Use `just viewer-test` to rebuild and run the offline Swift tests. The separate `just mcp-swift-test` exercises the official Swift SDK against the Rust server. The CLI provides a bounded preview for files above the analysis session limit.

## Appearance

The first launch follows macOS. Click the **moon** to switch to dark mode or the **sun** to switch to light mode. The same action is available with **⇧⌘L**. The app remembers your choice across launches. Use **Appearance → Follow System** to resume automatic switching.

![Light appearance with moon button](../../docs/assets/fireshark-viewer-light.png)

![Dark appearance with sun button](../../docs/assets/fireshark-viewer-dark.png)

## Inspect a capture

Choose **Try Sample** to open the nine-frame Apple process fixture. Use **Open Capture** or **⌘O** for another file. Filter the table by protocol, endpoint or observed process name. Select a row to copy its endpoints. Hover over the UTC time to see the date.

The viewer shows up to 10,000 decoded summaries in file order. A footer identifies limited previews and decoder warnings. Frame numbers can skip when the decoder reports an unsupported frame. A dash in the process column means there is no observed process name. Search covers only the displayed preview. Use the CLI for complete analysis, recording windows and verified exports.
