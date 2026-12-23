# Fireshark for macOS

The RC2 SwiftUI viewer opens offline pcap and pcapng files on Apple silicon with macOS 26 or newer. It includes a synthetic capture. The packaged Rust helper runs `fireshark summary --json` on the selected file and `fireshark detail --json` on the selected packet. The viewer has no recording controls and needs no capture privileges.

## Install the published RC1 prerelease

The existing RC1 download supports macOS 14 or newer.

[Download Fireshark v1.0.0-rc.1 for Apple silicon](https://github.com/HendrikReh/fireshark/releases/download/v1.0.0-rc.1/Fireshark-v1.0.0-rc.1-macOS-arm64.zip). Unzip the file, move **Fireshark.app** to Applications and open it. The app and its bundled decoder are signed with Developer ID and notarized by Apple. See the [release notes](../../docs/releases/v1.0.0-rc.1.md) for checksums and the separate command-line tools.

The prerelease has an earlier interface with a packet list and a text filter only. To get the packet details, protocol chips and conversation view described below, run `just viewer` in a checkout of the current source.

## Build and open

For RC2 install Swift 6.2.3 or later, Rust 1.89 or later and `just`. From this checkout run

```sh
just viewer
open target/Fireshark.app
```

The build produces a locally signed app with its decoder and sample inside. Rebuild the app after changing the Rust or Swift code. Use `just viewer-test` to rebuild and run the offline Swift tests. The separate `just mcp-swift-test` exercises the official Swift SDK against the Rust server. The viewer still uses the bundled CLI for packet previews.

## Appearance

The first launch follows macOS. Click the **moon** to switch to dark mode or the **sun** to switch to light mode. The same action is available with **⇧⌘L**. The app remembers your choice across launches. Use **Appearance → Follow System** to resume automatic switching.

![Light appearance with moon button](../../docs/assets/fireshark-viewer-light.png)

![Dark appearance with sun button](../../docs/assets/fireshark-viewer-dark.png)

## Version and technical details

Choose **Fireshark → About Fireshark** to see the version, Git commit, bundled decoder, processor and macOS version. **Copy Details** copies them with the full commit for a bug report. A build with uncommitted changes says **with local changes**. **License…** shows the full terms. Click **Close** or press **Esc** to close the window.

## Inspect a capture

Choose **Try Sample** to open the nine-frame Apple process fixture. To open another file, drop it on the window, use **⌘O** or pick it from **File → Open Recent**. The title bar shows the packet count, conversation count and time covered.

Select a packet to decode it in the lower pane. Each layer starts as one line, with the innermost layer open. Click a layer to see its fields and highlight its bytes. The viewer remembers which layers you open while you step through packets with the arrow keys.

### Find packets

| To see | Do this |
|---|---|
| One protocol | Click its chip above the list |
| Packets with decode issues | Click the **Issues** chip, shown when there are any |
| An address, port, protocol or process | Type in the search field (**⌘F**). Every word must match, so `tls 443` narrows the list |
| One exact address | Right-click a packet and choose **Filter by**. Without a port, as on ARP packets, it matches every port |
| One conversation | Click **Show Conversation** (**⌘J**) or right-click a packet |
| Another order | Click a column heading |
| Everything again | Click **Clear Filters** (**⌘K**) |

### Know the limits

The viewer lists up to 10,000 decoded packets in file order. Filters search only those packets, and a notice above the list says when the capture holds more. A second notice counts frames that could not be decoded, and **Show Details** gives the reasons. Frame numbers skip those frames. The process column shows a dash when the capture records no process and **Conflicting records** when it records more than one. Use the CLI for complete analysis, recording windows and verified exports.
