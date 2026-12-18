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

Choose **Try Sample** to open the nine-frame Apple process fixture. Use **Open Capture** or **⌘O** for another local file. The viewer keeps one snapshot open and reads 250 summaries at a time. Use **⌘[** and **⌘]** to move between pages. Press **⌘F** and type `Resolver` to find two DNS replies in the sample. Search checks protocols, layers, endpoints and directly observed process names across the snapshot. **Cancel** or **Esc** returns to the last loaded page during a search.

Select a row to inspect and copy its UTC timestamp, endpoints, section, interface, byte offset and decoded layers. The first decode issue appears alongside the layers when available. The frame number identifies the original record in the file. Gaps can occur when the decoder skips unsupported frames. Check the footer for skipped frames and decode issues. A dash in the process column means there is no directly observed process name.

If the session expires or the helper stops, the last page stays visible. Choose **Reopen Capture** or press **⌘R** to read the current file into a fresh session. The viewer clears the previous selection and search when it reopens.

### Large captures

Above 100,000 input frames the viewer switches to a labeled **Preview** of up to 10,000 decoded summaries. Search in this mode covers only those summaries and matches protocols, endpoints and observed process names. Layer details are unavailable in preview. Use the CLI for full-file analysis, recording windows and verified exports.
