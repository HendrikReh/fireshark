//! Backend abstraction for fireshark capture analysis.
//!
//! Provides `BackendKind` selection (native or tshark) and a unified
//! `BackendCapture` type that both CLI and MCP can consume. Also hosts
//! the domain-level `AnalyzedCapture` and `AuditEngine` so that both
//! CLI and MCP can share analysis logic without the CLI depending on
//! MCP internals.

mod reference;
pub use reference::{DirectionView, FrameReference, ProcessIdentity};
pub mod analysis;
pub mod audit;
mod backend;
pub mod browse;
pub mod budget;
mod capture;
pub mod case;
pub mod certificates;
pub mod compare;
mod error;
pub mod filter_catalog;
pub mod history;
pub mod index;
mod native;
pub mod reassembly;
mod reread;
mod resolutions;
mod search;
pub mod services;
pub mod storage;
mod tshark;

pub use analysis::{AnalysisError, AnalyzedCapture, DEFAULT_MAX_PACKETS};
pub use audit::{AuditEngine, Finding, FindingEvidence, VALID_PROFILES};
pub use backend::{BackendCapabilities, BackendKind};
pub use capture::{
    BackendCapture, BackendError, BackendIssue, BackendLayer, BackendPacket, BackendSummary,
};
pub use compare::{CaptureComparison, compare};
pub use error::describe;
pub use reassembly::{
    Direction, FollowMode, HttpExchange, StreamPayload, StreamSegment, TlsCertInfo,
};
pub use search::TextSearch;
pub use services::changes;
