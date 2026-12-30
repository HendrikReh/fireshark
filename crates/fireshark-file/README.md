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

- Each interface is resolved within its own section as records arrive. Unknown link types retain their bytes and original record numbers.
- The native decoder accepts Ethernet, 802.11, PPP, Linux cooked, NULL, LOOP, RAW, IPv4 and IPv6. Malformed record boundaries terminate iteration.
- `Frame::origin()` preserves the filename, original record coordinates and exact clock. `Frame::timestamp()` gives a nonnegative Unix duration when representable.
- `CaptureReader::open_for_analysis` collects SHA-256, capture filters and drop reports. Consume the reader to EOF before calling `into_evidence`. Ordinary `open` skips this work.

## Dependencies

- `fireshark-core` — for `Frame` and `FrameBuilder`
- `pcap-file` and `byteorder` — pcap/pcapng parsing
- `sha2` — source digest
- `thiserror` — error types

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
