# fireshark-backend

Shared backend abstraction for fireshark capture analysis.

## Overview

[`BackendCapture`](src/capture.rs) is a struct supporting native Rust and TShark adapters. CLI unfiltered summaries, statistics and `diff` can use either. MCP file sessions use native `AnalyzedCapture`. The [reassembly](src/reassembly.rs) and [certificate](src/certificates.rs) modules invoke TShark on demand.

## Key Types

- **`index::Index`** builds and verifies a local SQLite index, streams audits, pages frame references and decodes selected frames on demand.
- **`index::FilterGrant`** authorizes an index and its ordered original sources for [display-filter searches](../../docs/guides/analysis.md#filter-indexed-packets).

- **`FrameReference`** links results to original capture records across filters and decode failures.
- **`case::CaseManifest`** exports a native analysis snapshot and verifies saved evidence through replay. Both interfaces use this format.

- **`services::Services`** groups connections and DNS lookups by server name or app. It reads one frame at a time and does not keep packets.
- **`changes::changes`** compares two `Recording`s by app and server. A `Recording` reads a file of any size, or an open capture.

- **`BackendKind`** -- `Native` or `Tshark`, parsed from strings
- **`BackendCapture`** -- backend-neutral analyzed capture with packets, protocol counts, endpoint counts
- **`BackendPacket`** -- single packet with summary, layers, and issues
- **`BackendCapabilities`** -- what the active backend supports (streams, filters, audit, etc.)
- **`BackendError`** -- errors from backend operations

## Usage

```rust
use fireshark_backend::{BackendCapture, BackendKind};

let capture = BackendCapture::open("capture.pcap", BackendKind::Native)?;
println!("{} packets", capture.packet_count());

// Or with tshark (requires tshark installed):
let capture = BackendCapture::open("capture.pcap", BackendKind::Tshark)?;
```

## Backends

### Native (default)
Wraps the existing Rust pipeline (`fireshark-file` + `fireshark-dissectors` + `fireshark-core`). Full feature support: streams, filters, audit, layer spans.

### Tshark (optional)
Runs `tshark -T fields` as a subprocess and normalizes the output. Provides broad protocol labels. TShark also supports TCP stream reassembly and TLS certificate extraction. Limited capabilities: no streams (native tracking), no native filter, no audit, no layer spans.

## Capability Model

Each backend declares its capabilities. Consumers check before using features:

| Capability | Native | Tshark |
|-----------|--------|--------|
| Streams | Yes | No |
| Decode issues | Yes | No |
| Native filter | Yes | No |
| Layer spans | Yes | No |
| Audit | Yes | No |
| Reassembly | No | Yes |

---

**Release baseline:** 1.0.3 | **Checkout guide updated:** 2026-12-30 | **Maintained by:** <hendrik.reh@blacksmith-consulting.ai>
