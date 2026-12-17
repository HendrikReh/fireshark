# fireshark-file

Capture file ingestion for the fireshark packet analyzer.

## Overview

Reads pcap and pcapng capture files and yields `Frame` objects with timestamps, original wire length, and raw packet bytes. Supports both little-endian and big-endian pcap variants.

## Usage

```rust
use fireshark_file::CaptureReader;

let reader = CaptureReader::open("capture.pcap")?;
for frame in reader {
    let frame = frame?;
    println!("{} bytes at {:?}", frame.captured_len(), frame.timestamp());
}
```

## Supported Formats

- **pcap** — all four magic variants (little/big endian, microsecond/nanosecond)
- **pcapng** — Enhanced, Simple and legacy Packet Blocks

## Constraints

- Only Ethernet link type is supported; other link types are rejected at open time
- pcapng files are validated for link type across all interface descriptions before reading packets
- `Frame::origin()` preserves the filename, original record coordinates and exact clock. `Frame::timestamp()` gives a nonnegative Unix duration when representable.
- `CaptureReader::open_for_analysis` collects SHA-256, capture filters and drop reports. Consume the reader to EOF before calling `into_evidence`. Ordinary `open` skips this work.

## Dependencies

- `fireshark-core` — for `Frame` and `FrameBuilder`
- `pcap-file` and `byteorder` — pcap/pcapng parsing
- `sha2` — source digest
- `thiserror` — error types

---

**Version:** 0.9.0 | **Last updated:** 2026-03-18 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
