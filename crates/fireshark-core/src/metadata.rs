//! Observations recorded by a capture producer, independent of application inference.
use std::sync::Arc;

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProcessInfo {
    pub record_offset: u64,
    pub pid: u32,
    pub name: Option<String>,
    pub path: Option<String>,
    pub uuid: Option<[u8; 16]>,
}

/// A PID alone is not a process instance. Indexes are local to a pcapng section.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum ProcessReference {
    #[default]
    Missing,
    Invalid(Option<u32>),
    Unresolved(u32),
    Conflicting(u32, u32),
    Observed {
        index: u32,
        info: Arc<ProcessInfo>,
    },
}

#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq, Hash,
)]
pub enum PacketDirection {
    #[default]
    Unknown,
    Inbound,
    Outbound,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PacketMetadata {
    pub process: ProcessReference,
    pub effective_process: ProcessReference,
    pub direction: PacketDirection,
    pub flow_id: Option<u32>,
    pub trace_tag: Option<u16>,
    pub service_class: Option<u32>,
    pub metadata_flags: Option<u32>,
}
