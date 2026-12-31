# Fireshark for macOS

The SwiftUI viewer opens offline pcap and pcapng files on Apple silicon with macOS 26 or newer. It includes a synthetic capture. For each open file, the viewer runs the packaged Rust command `fireshark browse` once. This helper reads the capture, answers searches and decodes the selected packet until you open another file or quit. To compare two files, it runs `fireshark changes`. The viewer has no recording controls and needs no capture privileges.

## Install Fireshark

[Download Fireshark v1.0.3 for Apple silicon](https://github.com/HendrikReh/fireshark/releases/download/v1.0.3/Fireshark-v1.0.3-macOS-arm64.zip). Unzip the file, move **Fireshark.app** to Applications and open it. The app and its bundled decoder are signed with Developer ID and notarized by Apple. See the [release notes](../../docs/releases/v1.0.3.md) for checksums and the separate command-line tools.

The app requires macOS 26 or newer. On macOS 14 or 15, use [RC1](https://github.com/HendrikReh/fireshark/releases/tag/v1.0.0-rc.1). It has a packet list and a text filter, without the packet details, protocol chips and conversation view described below.

## Build and open

Install Swift 6.2.3 or later, Rust 1.89 or later and `just`. From this checkout run

```sh
just viewer
open target/Fireshark.app
```

The build produces a locally signed app with its decoder and sample inside. Rebuild the app after changing the Rust or Swift code. Use `just viewer-test` to rebuild and run the offline Swift tests. The separate `just mcp-swift-test` exercises the official Swift SDK against the Rust server. The viewer uses the bundled CLI, not the MCP server.

## Appearance

The first launch follows macOS. Click the **moon** to switch to dark mode or the **sun** to switch to light mode. The same action is available with **⇧⌘L**. The app remembers your choice across launches. Use **Appearance → Follow System** to resume automatic switching.

![Light appearance with moon button](../../docs/assets/fireshark-viewer-light.png)

![Dark appearance with sun button](../../docs/assets/fireshark-viewer-dark.png)

## Version and technical details

Choose **Fireshark → About Fireshark** to see the version, Git commit, bundled decoder, processor and macOS version. **Copy Details** copies them with the full commit for a bug report. A build with uncommitted changes says **with local changes**. **License…** shows the full terms. Click **Close** or press **Esc** to close the window.

## Inspect a capture

Choose **Try Sample** to open the nine-frame Apple process fixture. To open another file, drop it on the window, use **⌘O** or pick it from **File → Open Recent**. The title bar shows the packet count, conversation count and time covered.

A large file shows its progress while Fireshark reads it. Click **Cancel** or press **Esc** to stop and keep the capture you had open. A capture with 10 million packets (2 GB) took about 20 seconds on an M4 Pro. After that, searching and sorting take less than a second.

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

### See the services

Click **Services** above the list (**⌘2**) to see which servers the capture is about. **Packets** (**⌘1**) brings back the packet list. Version 1.0.3 and older do not have this view.

Each line is one service. Open it with the arrow beside its name or the **→** key to see its connections and DNS lookups. The bars show when each was active. They share one time range, which is in the heading of the last column. A very short connection still gets a visible bar.

| To see | Do this |
|---|---|
| The first packet of a service, connection or lookup | Select its line |
| All of its packets | Double-click it, press **Return** or click **Show Packets** |
| Only what failed | Select **Failures only** |
| Apps instead of services | Click **App**, shown when the capture names processes |
| Another order | Click a column heading |

The search field and the protocol chips apply here too. A connection is listed if one of its packets matches, but its numbers always cover the whole connection.

A name in *italics* with the note **name from DNS** is a guess: a DNS answer gave this address for the name, but no connection sent it. If several names fit, the line shows the address and the note **maybe** with the names. The view uses the same rules as `fireshark services`. The [user guide](../../docs/guides/analysis.md#group-a-capture-by-service) explains them and what counts as a failure.

### See what changed

Click **Changes** above the list (**⌘3**) to see what each app does differently than in an earlier recording. Use it after an app update, or when something worked yesterday and does not today. Version 1.0.3 and older do not have this view.

In this checkout recent paths are kept only until quit or **Clear Menu**. The first launch clears the previous plaintext list.

Open the later recording first. Then click **Choose Earlier Recording…**, or pick one from the recent files below the button. **File → Compare with Earlier Recording…** does the same from any view. Fireshark reads both files and changes neither.

Each line describes one change, grouped by app. The labels include **New server**, **No longer works**, **Sends much more** and **Unencrypted**. **No longer works** means every later attempt failed. When some failed and the others have no clear outcome, the label reads **Failed and unresolved**. The first example shows a failure even if earlier attempts had no recorded reply.

| To see | Do this |
|---|---|
| The connections behind a change, before and after | Select its line |
| The packets that show it | Double-click it, press **Return** or **⌘J**, or click **Show Packets** |
| How it worked before | Right-click it and choose **Show Packets in** with the name of the earlier recording |
| The packets of one connection | Click **Show Packets** beside it in the lower pane |
| One app, process, server or kind of change | Type in the search field (**⌘F**) |
| The comparison in the other direction | Click **Swap** |
| Another earlier recording | Click **Compare with Another…** |

Search covers the whole comparison, including changes beyond the first 1,000.
Try `Chatter metrics` with the [example recordings](../../docs/guides/analysis.md#see-what-changed-between-two-recordings).
Every word must match somewhere in the same change, ignoring case. The viewer
shows up to 100 matches at a time. Use **Previous** and **Next** beside the
displayed range to move through them. A new search starts on the first page.

The viewer keeps a Rust helper for the comparison so searches can reuse the
results. If a recording changes, reopen it and compare again before following
packet numbers.

The lower pane lists up to three connections or DNS lookups for each recording and says how many more there are. **Show Packets** opens the recording that has the packets. Click **Changes** to return to the same list. The comparison stays until you open a file that is not part of it.

The first line, **About this comparison**, shows both recordings side by side and what makes the result less certain, such as recordings of different length, missing packets or missing app names. If a file does not name apps, all traffic is compared together.

The view shows the same changes as `fireshark changes`. The [user guide](../../docs/guides/analysis.md#see-what-changed-between-two-recordings) explains how to record with app names, what counts as a change and what does not.

### Know the limits

The viewer helper uses a [512 MiB analysis budget](../../docs/references/mcp-server.md#analysis-budget-and-temporary-indexes) by default. Rows, distinct connections, DNS lookups and cached grouping information count toward it. If they exceed the budget, opening stops with a resource error. The viewer never creates a disk index automatically. Use a smaller capture or a CLI index. A separate 20 million packet ceiling applies even with a larger budget. Version 1.0.3 and older list only the first 10,000.

Other notices tell you about problems with the file:

- **Frames that could not be decoded** are counted but not listed. **Show Details** gives the reasons for the first 100. Frame numbers skip those frames.
- **A damaged or incomplete file** shows the packets before the damage.
- **A file that changed** since you opened it shows an error instead of the wrong packet. Click **Read File Again** to load it as it is now.
- **If the viewer and decoder are incompatible,** reinstall the complete app. The viewer [checks the decoder](../../docs/references/compatibility.md#keep-the-viewer-and-decoder-together) whenever it starts a helper, including after a restart.
- **If the helper stops,** Fireshark starts it again once and keeps your filters and selection. If it stops a second time, the list stays and you can click **Read File Again**.

The process column shows a dash when the capture records no process and **Conflicting records** when it records more than one. Use the CLI for complete analysis, recording windows and verified exports.
