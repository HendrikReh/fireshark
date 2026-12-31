use fireshark_core::Frame;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Fast local identity check for reopening a frame with saved observations.
pub(crate) fn stamp(meta: &std::fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        format!(
            "{}:{}:{}:{}:{}:{}:{}",
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec()
        )
    }
    #[cfg(not(unix))]
    {
        format!("{}:{:?}", meta.len(), meta.modified())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProcessIdentity {
    #[default]
    Missing,
    Invalid {
        index: Option<u32>,
    },
    Conflicting {
        indices: [u32; 2],
    },
    Unresolved {
        index: u32,
    },
    Observed {
        index: u32,
        record_offset: u64,
        pid: u32,
        name: Option<String>,
        path: Option<String>,
        uuid: Option<String>,
    },
}

impl From<&fireshark_core::ProcessReference> for ProcessIdentity {
    fn from(reference: &fireshark_core::ProcessReference) -> Self {
        use fireshark_core::ProcessReference::*;
        match reference {
            Missing => Self::Missing,
            Invalid(i) => Self::Invalid { index: *i },
            Conflicting(a, b) => Self::Conflicting { indices: [*a, *b] },
            Unresolved(i) => Self::Unresolved { index: *i },
            Observed { index, info } => Self::Observed {
                index: *index,
                record_offset: info.record_offset,
                pid: info.pid,
                name: info.name.clone(),
                path: info.path.clone(),
                uuid: info.uuid.map(|uuid| {
                    let s = format!("{:032x}", u128::from_be_bytes(uuid));
                    format!(
                        "{}-{}-{}-{}-{}",
                        &s[..8],
                        &s[8..12],
                        &s[12..16],
                        &s[16..20],
                        &s[20..]
                    )
                }),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DirectionView {
    #[default]
    Unknown,
    Inbound,
    Outbound,
}
impl From<fireshark_core::PacketDirection> for DirectionView {
    fn from(d: fireshark_core::PacketDirection) -> Self {
        use fireshark_core::PacketDirection::*;
        match d {
            Unknown => Self::Unknown,
            Inbound => Self::Inbound,
            Outbound => Self::Outbound,
        }
    }
}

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
    #[serde(default)]
    pub process: ProcessIdentity,
    #[serde(default)]
    pub effective_process: ProcessIdentity,
    #[serde(default)]
    pub direction: DirectionView,
    pub flow_id: Option<u32>,
    pub service_class: Option<u32>,
    pub metadata_flags: Option<u32>,
    pub trace_tag: Option<u16>,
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
        Some(Self::from_origin(
            origin,
            frame.captured_len(),
            frame.original_len(),
        ))
    }

    pub(crate) fn from_origin(
        origin: &fireshark_core::FrameOrigin,
        captured_len: usize,
        original_len: usize,
    ) -> Self {
        Self {
            source: origin.source.to_string(),
            frame_number: origin.frame_number,
            section_id: origin.section_id,
            interface_id: origin.interface_id,
            interface_name: origin.interface.name.as_deref().map(str::to_owned),
            link_type: origin.interface.link_type,
            process: (&origin.metadata.process).into(),
            effective_process: (&origin.metadata.effective_process).into(),
            direction: origin.metadata.direction.into(),
            flow_id: origin.metadata.flow_id,
            service_class: origin.metadata.service_class,
            metadata_flags: origin.metadata.metadata_flags,
            trace_tag: origin.metadata.trace_tag,
            record_offset: origin.record_offset,
            captured_len,
            original_len,
            timestamp_ticks: origin.clock.map(|c| c.ticks.to_string()),
            timestamp_resolution: origin.clock.map(|c| c.resolution),
            timestamp_offset_seconds: origin.clock.map(|c| c.offset_seconds),
        }
    }
}
