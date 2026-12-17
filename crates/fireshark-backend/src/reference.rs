use fireshark_core::Frame;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Stable coordinates in the original file, independent of the decoded packet index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FrameReference {
    pub source: String,
    pub frame_number: u64,
    pub section_id: u32,
    pub interface_id: u32,
    pub interface_name: Option<String>,
    #[serde(default = "ethernet")]
    pub link_type: u32,
    pub record_offset: u64,
    pub captured_len: usize,
    pub original_len: usize,
    /// Decimal text keeps all 64 bits in JSON clients.
    pub timestamp_ticks: Option<String>,
    pub timestamp_resolution: Option<u8>,
    pub timestamp_offset_seconds: Option<i64>,
}

// v0.11 manifests accepted Ethernet exclusively.
fn ethernet() -> u32 {
    1
}

impl FrameReference {
    pub fn from_frame(frame: &Frame) -> Option<Self> {
        let origin = frame.origin()?;
        Some(Self {
            source: origin.source.to_string(),
            frame_number: origin.frame_number,
            section_id: origin.section_id,
            interface_id: origin.interface_id,
            interface_name: origin.interface.name.as_deref().map(str::to_owned),
            link_type: origin.interface.link_type,
            record_offset: origin.record_offset,
            captured_len: frame.captured_len(),
            original_len: frame.original_len(),
            timestamp_ticks: origin.clock.map(|c| c.ticks.to_string()),
            timestamp_resolution: origin.clock.map(|c| c.resolution),
            timestamp_offset_seconds: origin.clock.map(|c| c.offset_seconds),
        })
    }
}
