# Fireshark for macOS

This first SwiftUI viewer opens offline pcap and pcapng files on macOS 14 or newer. It includes a synthetic capture. The packaged Rust helper runs `fireshark summary --backend native --json` on the selected file. The viewer has no recording controls and needs no capture privileges.

## Build and open

Install Swift 6 with the macOS developer tools and use the repository's Rust toolchain. From the repository root, run

```sh
just viewer
open target/Fireshark.app
```

The build produces a locally signed app with its decoder and sample inside. Rebuild the app after changing the Rust or Swift code. Use `just viewer-test` to rebuild and run the offline Swift tests.

## Appearance

The first launch follows macOS. Click the **moon** to switch to dark mode or the **sun** to switch to light mode. The same action is available with **⇧⌘L**. The app remembers your choice across launches. Use **Appearance → Follow System** to resume automatic switching.

![Light appearance with moon button](../../docs/assets/fireshark-viewer-light.png)

![Dark appearance with sun button](../../docs/assets/fireshark-viewer-dark.png)

## Inspect a capture

Choose **Try Sample** to open the nine-frame Apple process fixture. Use **Open Capture** or **⌘O** for another file. Filter the table by protocol, endpoint or observed process name. Select a row to copy its endpoints. Hover over the UTC time to see the date.

The viewer shows up to 10,000 decoded summaries in file order. A footer identifies limited previews and decoder warnings. Frame numbers can skip when the decoder reports an unsupported frame. A dash in the process column means there is no observed process name. Search covers only the displayed preview. Use the CLI for complete analysis, recording windows and verified exports.
