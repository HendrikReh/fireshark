//! Serializable types for `--json` JSONL output.

use serde::Serialize;

#[derive(Serialize)]
pub struct PacketJson {
    pub index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<fireshark_backend::FrameReference>,
    pub timestamp: Option<String>,
    pub protocol: String,
    pub source: String,
    pub destination: String,
    pub length: usize,
    pub stream_id: Option<u32>,
    /// Null when the backend does not report decode issues.
    pub has_issues: Option<bool>,
}

#[derive(Serialize)]
pub struct PacketDetailJson {
    pub index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<fireshark_backend::FrameReference>,
    pub timestamp: Option<String>,
    pub protocol: String,
    pub source: String,
    pub destination: String,
    pub length: usize,
    pub original_length: usize,
    pub stream_id: Option<u32>,
    pub layers: Vec<LayerJson>,
    pub issues: Vec<IssueLocationJson>,
    /// Captured bytes as contiguous lowercase hex.
    pub bytes: String,
}

/// A decoded layer and its byte range within the captured frame.
#[derive(Serialize)]
pub struct LayerJson {
    pub name: &'static str,
    pub offset: Option<usize>,
    pub length: Option<usize>,
    pub fields: Vec<crate::fields::Field>,
}

#[derive(Serialize)]
pub struct IssueLocationJson {
    pub kind: String,
    pub offset: usize,
}

#[derive(Serialize)]
pub struct StatsJson {
    /// Omitted for the unversioned v1.0.3 representation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<u8>,
    pub skipped_frames: Option<usize>,
    pub packet_count: usize,
    pub stream_count: Option<usize>,
    pub duration_seconds: Option<f64>,
    pub first_timestamp: Option<String>,
    pub last_timestamp: Option<String>,
    pub protocols: Vec<ProtocolJson>,
    pub top_endpoints: Vec<EndpointJson>,
}

#[derive(Serialize)]
pub struct ProtocolJson {
    pub name: String,
    pub count: usize,
    pub percent: f64,
}

#[derive(Serialize)]
pub struct EndpointJson {
    pub endpoint: String,
    pub count: usize,
}

#[derive(Serialize)]
pub struct IssueJson {
    pub packet_index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<fireshark_backend::FrameReference>,
    pub kind: String,
    pub offset: usize,
}

#[derive(Serialize)]
pub struct FindingJson {
    pub id: String,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub evidence_count: usize,
    pub frame_numbers: Vec<u64>,
    pub escalated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Serialize)]
pub struct DiffJson {
    pub file_a: DiffFileJson,
    pub file_b: DiffFileJson,
    pub new_hosts: Vec<HostDiffJson>,
    pub missing_hosts: Vec<HostDiffJson>,
    pub new_protocols: Vec<ProtocolDiffJson>,
    pub missing_protocols: Vec<ProtocolDiffJson>,
    pub new_ports: Vec<PortDiffJson>,
    pub missing_ports: Vec<PortDiffJson>,
}

#[derive(Serialize)]
pub struct DiffFileJson {
    pub path: String,
    pub packet_count: usize,
    pub stream_count: usize,
}

#[derive(Serialize)]
pub struct HostDiffJson {
    pub host: String,
    pub count: usize,
}

#[derive(Serialize)]
pub struct ProtocolDiffJson {
    pub name: String,
    pub count: usize,
}

#[derive(Serialize)]
pub struct PortDiffJson {
    pub port: u16,
    pub count: usize,
}
