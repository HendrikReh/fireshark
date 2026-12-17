//! Captured frame metadata and builder.

use std::borrow::Cow;
use std::time::Duration;

/// Section-local capture interface. The numeric value is the file LINKTYPE.
#[derive(serde::Serialize, serde::Deserialize, Hash, Debug, Clone, PartialEq, Eq)]
pub struct CaptureInterface {
    pub link_type: u32,
    pub name: Option<std::sync::Arc<str>>,
    pub little_endian: bool,
}

/// Source coordinates assigned before decoding. Sections and interfaces are zero-based.
#[derive(serde::Serialize, serde::Deserialize, Hash, Debug, Clone, PartialEq, Eq)]
pub struct FrameOrigin {
    pub source: std::sync::Arc<str>,
    pub frame_number: u64,
    pub section_id: u32,
    pub interface_id: u32,
    pub interface: CaptureInterface,
    pub metadata: crate::PacketMetadata,
    pub record_offset: u64,
    pub clock: Option<CaptureTimestamp>,
}

/// Exact capture clock. The high bit of the resolution selects base 2 instead of 10.
#[derive(serde::Serialize, serde::Deserialize, Hash, Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureTimestamp {
    pub ticks: u64,
    pub resolution: u8,
    pub offset_seconds: i64,
}

impl CaptureTimestamp {
    /// Nonnegative Unix time at nanosecond precision for legacy displays.
    pub fn duration(self) -> Option<Duration> {
        let base: u128 = if self.resolution & 128 == 0 { 10 } else { 2 };
        let exponent = u32::from(self.resolution & 127);
        let nanos = u128::from(self.ticks) * 1_000_000_000;
        let elapsed = base.checked_pow(exponent).map_or(0, |scale| nanos / scale);
        let seconds = (elapsed / 1_000_000_000) as i128 + i128::from(self.offset_seconds);
        Some(Duration::new(
            seconds.try_into().ok()?,
            (elapsed % 1_000_000_000) as u32,
        ))
    }
}

/// Error returned when `FrameBuilder::build()` detects invalid field combinations.
#[derive(Debug, Clone, thiserror::Error)]
pub enum FrameBuildError {
    #[error("captured_len ({captured_len}) does not match data length ({data_len})")]
    CapturedLenMismatch {
        captured_len: usize,
        data_len: usize,
    },
    #[error("original_len ({original_len}) must be >= captured_len ({captured_len})")]
    OriginalLenTooSmall {
        original_len: usize,
        captured_len: usize,
    },
}

/// A single captured frame with its wire metadata and raw bytes.
///
/// The `protocol` field carries the link-layer protocol name from the capture
/// file header (e.g., `"Ethernet"`). It is used as a fallback by
/// `PacketSummary::from(&Frame)` when no decoded packet is available. In the
/// normal path, `PacketSummary::from_packet()` determines the protocol from
/// the decoded layers and ignores this field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    captured_len: usize,
    original_len: usize,
    origin: Option<FrameOrigin>,
    timestamp: Option<Duration>,
    protocol: Cow<'static, str>,
    data: Vec<u8>,
}

impl Frame {
    /// Create a new [`FrameBuilder`].
    pub fn builder() -> FrameBuilder {
        FrameBuilder {
            captured_len: None,
            original_len: None,
            origin: None,
            timestamp: None,
            protocol: Cow::Borrowed("UNKNOWN"),
            data: Vec::new(),
        }
    }

    /// Original capture location, absent for synthetic frames.
    pub fn origin(&self) -> Option<&FrameOrigin> {
        self.origin.as_ref()
    }

    /// Number of bytes actually captured.
    pub fn captured_len(&self) -> usize {
        self.captured_len
    }

    /// Original on-wire length (may exceed `captured_len` for truncated captures).
    pub fn original_len(&self) -> usize {
        self.original_len
    }

    /// Capture timestamp, if available.
    pub fn timestamp(&self) -> Option<Duration> {
        self.timestamp
    }

    /// Link-layer protocol name.
    pub fn protocol(&self) -> &str {
        &self.protocol
    }

    /// Heap capacity owned exclusively by this frame. Shared capture
    /// metadata and the frame structure itself are accounted separately.
    pub fn owned_buffer_bytes(&self) -> usize {
        self.data.capacity()
            + match &self.protocol {
                Cow::Borrowed(_) => 0,
                Cow::Owned(name) => name.capacity(),
            }
    }

    /// Raw frame bytes.
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

/// Builder for constructing [`Frame`] instances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameBuilder {
    captured_len: Option<usize>,
    original_len: Option<usize>,
    origin: Option<FrameOrigin>,
    timestamp: Option<Duration>,
    protocol: Cow<'static, str>,
    data: Vec<u8>,
}

impl FrameBuilder {
    pub fn origin(mut self, origin: FrameOrigin) -> Self {
        self.origin = Some(origin);
        self
    }

    /// Set the captured byte count.
    pub fn captured_len(mut self, captured_len: usize) -> Self {
        self.captured_len = Some(captured_len);
        self
    }

    /// Set the original on-wire byte count.
    pub fn original_len(mut self, original_len: usize) -> Self {
        self.original_len = Some(original_len);
        self
    }

    /// Set the capture timestamp.
    pub fn timestamp(mut self, timestamp: Duration) -> Self {
        self.timestamp = Some(timestamp);
        self
    }

    /// Set the link-layer protocol name.
    pub fn protocol(mut self, protocol: impl Into<String>) -> Self {
        self.protocol = Cow::Owned(protocol.into());
        self
    }

    /// Set the raw frame bytes.
    pub fn data(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.data = data.into();
        self
    }

    /// Consume the builder and produce a [`Frame`].
    ///
    /// Returns an error if `captured_len` was set explicitly and does not match
    /// the data length, or if `original_len` is less than `captured_len`.
    pub fn build(self) -> Result<Frame, FrameBuildError> {
        if !self.data.is_empty()
            && let Some(captured_len) = self.captured_len
            && captured_len != self.data.len()
        {
            return Err(FrameBuildError::CapturedLenMismatch {
                captured_len,
                data_len: self.data.len(),
            });
        }
        let captured_len = self.captured_len.unwrap_or(self.data.len());
        let original_len = self.original_len.unwrap_or(captured_len);
        if original_len < captured_len {
            return Err(FrameBuildError::OriginalLenTooSmall {
                original_len,
                captured_len,
            });
        }
        Ok(Frame {
            captured_len,
            original_len,
            origin: self.origin,
            timestamp: self.timestamp,
            protocol: self.protocol,
            data: self.data,
        })
    }
}
