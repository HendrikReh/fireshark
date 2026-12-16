use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::{Mutex, Semaphore};

use thiserror::Error;

use crate::filter::matches_filter;
use crate::model::{
    CaptureComparisonView, CaptureDescriptionView, CaptureSummaryView, CloseCaptureResponse,
    DecodeIssueEntryView, EndpointCountView, FindingView, HostDiffView, OpenCaptureResponse,
    PacketDetailView, PacketSummaryView, PortDiffView, ProtocolCountView, ProtocolDiffView,
    StreamView,
};
use crate::query::{
    PacketSearch, format_timestamp, get_packet, get_stream, list_decode_issues, list_packets,
    list_streams, search_packets, summarize_protocols, top_endpoints,
};
use crate::session::{CaptureSession, SessionError, SessionManager};
use fireshark_backend::{AnalyzedCapture, AuditEngine, DEFAULT_MAX_PACKETS, VALID_PROFILES};

const DEFAULT_MAX_SESSIONS: usize = 8;
const MAX_BLOCKING_JOBS: usize = 2;

/// Lightweight snapshot of session metadata for reassembly operations.
pub struct SessionSnapshot {
    path: Option<PathBuf>,
}

impl SessionSnapshot {
    /// The capture file path, if available.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("expected a readable, regular capture file")]
    InvalidFile,

    #[error("analysis worker failed: {0}")]
    Worker(#[from] tokio::task::JoinError),

    #[error(transparent)]
    Tshark(#[from] fireshark_tshark::TsharkError),

    #[error(transparent)]
    Session(#[from] SessionError),

    #[error("packet {index} was not found in session {session_id}")]
    PacketNotFound { session_id: String, index: usize },

    #[error("finding {finding_id} was not found in session {session_id}")]
    FindingNotFound {
        session_id: String,
        finding_id: String,
    },

    #[error("stream {stream_id} was not found in session {session_id}")]
    StreamNotFound { session_id: String, stream_id: u32 },

    #[error("unknown audit profile '{profile}'; valid profiles: {valid}")]
    InvalidProfile { profile: String, valid: String },
}

#[derive(Clone)]
pub struct ToolService {
    sessions: Arc<Mutex<SessionManager>>,
    workers: Arc<Semaphore>,
}

impl ToolService {
    pub fn new_default() -> Self {
        Self::new(SessionManager::new(DEFAULT_MAX_SESSIONS))
    }

    pub fn new(sessions: SessionManager) -> Self {
        Self {
            sessions: Arc::new(Mutex::new(sessions)),
            workers: Arc::new(Semaphore::new(MAX_BLOCKING_JOBS)),
        }
    }

    // Limit expensive capture reads, audits and subprocesses independently of
    // the session lock. A cancelled request keeps its permit until work ends.
    async fn run_blocking<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> Result<T, ToolError> + Send + 'static,
    ) -> Result<T, ToolError> {
        let permit = self
            .workers
            .clone()
            .acquire_owned()
            .await
            .expect("private semaphore is never closed");
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        })
        .await?
    }

    async fn acquire_capture(&self, session_id: &str) -> Result<Arc<AnalyzedCapture>, ToolError> {
        let mut sessions = self.sessions.lock().await;
        Ok(require_session(&mut sessions, session_id)?.capture_arc())
    }

    async fn snapshot(&self, session_id: &str) -> Result<CaptureSession, ToolError> {
        let mut sessions = self.sessions.lock().await;
        Ok(require_session(&mut sessions, session_id)?.clone())
    }

    // ── open / close ─────────────────────────────────────────────────

    /// Open a capture file and create a new analysis session.
    ///
    /// The caller selects a trusted local file. Resolve symlinks once so that
    /// subsequent reassembly uses the same path even if a link is redirected.
    pub async fn open_capture(
        &self,
        path: impl AsRef<Path>,
        max_packets: Option<usize>,
    ) -> Result<OpenCaptureResponse, ToolError> {
        let limit = max_packets.unwrap_or(DEFAULT_MAX_PACKETS).min(1_000_000);
        let capture_path = path.as_ref().to_path_buf();

        {
            let mut sessions = self.sessions.lock().await;
            sessions.expire_idle();
            sessions.check_limit()?;
        }
        let (capture, capture_path) = self
            .run_blocking(move || {
                let path = capture_path
                    .canonicalize()
                    .map_err(|_| ToolError::InvalidFile)?;
                if !path.is_file() {
                    return Err(ToolError::InvalidFile);
                }
                let capture = AnalyzedCapture::open_with_limit(&path, limit)
                    .map_err(SessionError::Analysis)?;
                Ok((capture, path))
            })
            .await?;

        // Another open may have filled the last slot while the file was read.
        let mut sessions = self.sessions.lock().await;
        sessions.expire_idle();
        sessions.check_limit()?;
        let session_id = sessions.insert_with_path(capture, capture_path);

        let session = sessions
            .get(&session_id)
            .ok_or_else(|| SessionError::NotFound(session_id.clone()))?;
        Ok(open_capture_response(session.capture(), &session.id))
    }

    pub async fn close_capture(&self, session_id: &str) -> Result<CloseCaptureResponse, ToolError> {
        let mut sessions = self.sessions.lock().await;
        sessions.close(session_id)?;

        Ok(CloseCaptureResponse {
            session_id: session_id.to_string(),
            closed: true,
        })
    }

    /// Acquire the session path for reassembly operations (tshark follow, certs).
    pub async fn acquire_capture_for_reassembly(
        &self,
        session_id: &str,
    ) -> Result<SessionSnapshot, ToolError> {
        let mut sessions = self.sessions.lock().await;
        let session = require_session(&mut sessions, session_id)?;
        Ok(SessionSnapshot {
            path: session.path().map(|p| p.to_path_buf()),
        })
    }

    pub(crate) async fn with_tshark<T: Send + 'static>(
        &self,
        session_id: &str,
        job: impl FnOnce(&Path, &Path) -> Result<T, fireshark_tshark::TsharkError> + Send + 'static,
    ) -> Result<T, ToolError> {
        let snapshot = self.acquire_capture_for_reassembly(session_id).await?;
        self.run_blocking(move || {
            let path = snapshot
                .path()
                .filter(|p| p.is_file())
                .ok_or(ToolError::InvalidFile)?;
            let (binary, _) = fireshark_tshark::discover()?;
            Ok(job(&binary, path)?)
        })
        .await
    }

    // ── read-only tools (use Arc, release lock early) ────────────────

    pub async fn describe_capture(
        &self,
        session_id: &str,
    ) -> Result<CaptureDescriptionView, ToolError> {
        let capture = self.acquire_capture(session_id).await?;

        Ok(CaptureDescriptionView {
            session_id: session_id.to_string(),
            packet_count: capture.packet_count(),
            decode_issue_count: capture.stats().decode_issue_count,
            protocol_counts: summarize_protocols(&capture),
            top_endpoints: top_endpoints(&capture, 10),
        })
    }

    pub async fn list_packets(
        &self,
        session_id: &str,
        offset: usize,
        limit: usize,
        protocol: Option<&str>,
        has_issues: Option<bool>,
        filter: Option<&fireshark_filter::CompiledFilter>,
    ) -> Result<Vec<PacketSummaryView>, ToolError> {
        let capture = self.acquire_capture(session_id).await?;

        Ok(list_packets(
            &capture, offset, limit, protocol, has_issues, filter,
        ))
    }

    pub async fn get_packet(
        &self,
        session_id: &str,
        index: usize,
    ) -> Result<PacketDetailView, ToolError> {
        let capture = self.acquire_capture(session_id).await?;

        get_packet(&capture, index).ok_or_else(|| ToolError::PacketNotFound {
            session_id: session_id.to_string(),
            index,
        })
    }

    pub async fn list_decode_issues(
        &self,
        session_id: &str,
        kind: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<DecodeIssueEntryView>, ToolError> {
        let capture = self.acquire_capture(session_id).await?;

        Ok(list_decode_issues(&capture, kind, offset, limit))
    }

    pub async fn summarize_protocols(
        &self,
        session_id: &str,
    ) -> Result<Vec<ProtocolCountView>, ToolError> {
        let capture = self.acquire_capture(session_id).await?;

        Ok(summarize_protocols(&capture))
    }

    pub async fn top_endpoints(
        &self,
        session_id: &str,
        limit: usize,
    ) -> Result<Vec<EndpointCountView>, ToolError> {
        let capture = self.acquire_capture(session_id).await?;

        Ok(top_endpoints(&capture, limit))
    }

    pub async fn search_packets(
        &self,
        session_id: &str,
        search: &PacketSearch<'_>,
        offset: usize,
        limit: usize,
        filter: Option<&fireshark_filter::CompiledFilter>,
    ) -> Result<Vec<PacketSummaryView>, ToolError> {
        let capture = self.acquire_capture(session_id).await?;

        Ok(search_packets(&capture, search, offset, limit, filter))
    }

    pub async fn list_streams(
        &self,
        session_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<StreamView>, ToolError> {
        let capture = self.acquire_capture(session_id).await?;

        Ok(list_streams(&capture, offset, limit))
    }

    pub async fn get_stream(
        &self,
        session_id: &str,
        stream_id: u32,
    ) -> Result<(StreamView, Vec<PacketSummaryView>), ToolError> {
        let capture = self.acquire_capture(session_id).await?;

        get_stream(&capture, stream_id).ok_or_else(|| ToolError::StreamNotFound {
            session_id: session_id.to_string(),
            stream_id,
        })
    }

    // ── findings ─────────────────────────────────────────────────────

    pub async fn audit_capture(
        &self,
        session_id: &str,
        profile: Option<&str>,
    ) -> Result<Vec<FindingView>, ToolError> {
        if let Some(p) = profile
            && !VALID_PROFILES.contains(&p)
        {
            return Err(ToolError::InvalidProfile {
                profile: p.to_string(),
                valid: VALID_PROFILES.join(", "),
            });
        }

        let Some(profile) = profile else {
            return self.list_findings(session_id, None, None).await;
        };
        let session = self.snapshot(session_id).await?;
        let profile = profile.to_owned();
        self.run_blocking(move || {
            Ok(
                AuditEngine::audit_with_profile(session.capture(), Some(&profile))
                    .into_iter()
                    .map(|finding| session.with_notes(finding.into()))
                    .collect(),
            )
        })
        .await
    }

    pub async fn list_findings(
        &self,
        session_id: &str,
        severity: Option<&str>,
        category: Option<&str>,
    ) -> Result<Vec<FindingView>, ToolError> {
        let session = self.snapshot(session_id).await?;
        let severity = severity.map(str::to_owned);
        let category = category.map(str::to_owned);
        self.run_blocking(move || {
            Ok(session
                .findings()
                .iter()
                .filter(|f| matches_filter(&f.severity, severity.as_deref()))
                .filter(|f| matches_filter(&f.category, category.as_deref()))
                .map(|f| session.with_notes(f.clone()))
                .collect())
        })
        .await
    }

    pub async fn explain_finding(
        &self,
        session_id: &str,
        finding_id: &str,
    ) -> Result<FindingView, ToolError> {
        let session = self.snapshot(session_id).await?;
        let finding_id = finding_id.to_owned();
        self.run_blocking(move || {
            session
                .findings()
                .iter()
                .find(|f| f.id == finding_id)
                .map(|f| session.with_notes(f.clone()))
                .ok_or_else(|| ToolError::FindingNotFound {
                    session_id: session.id.clone(),
                    finding_id,
                })
        })
        .await
    }

    pub async fn escalate_finding(
        &self,
        session_id: &str,
        finding_id: &str,
        notes: &str,
    ) -> Result<FindingView, ToolError> {
        let finding = self.explain_finding(session_id, finding_id).await?;
        let mut sessions = self.sessions.lock().await;
        let session = require_session(&mut sessions, session_id)?;
        session.escalate(finding_id.to_string(), notes.to_string());

        Ok(session.with_notes(finding))
    }

    // ── composite tools ──────────────────────────────────────────────

    pub async fn compare_captures(
        &self,
        session_id_a: &str,
        session_id_b: &str,
    ) -> Result<CaptureComparisonView, ToolError> {
        let cap_a = self.acquire_capture(session_id_a).await?;
        let cap_b = self.acquire_capture(session_id_b).await?;

        Ok(fireshark_backend::compare_stats(cap_a.stats(), cap_b.stats()).into())
    }

    pub async fn summarize_capture(
        &self,
        session_id: &str,
    ) -> Result<CaptureSummaryView, ToolError> {
        let session = self.snapshot(session_id).await?;
        let capture = session.capture();
        let protocols = summarize_protocols(capture);
        let top_eps = top_endpoints(capture, 10);

        let first_timestamp = capture.stats().first_ts;
        let last_timestamp = capture.stats().last_ts;

        let duration_ms = match (first_timestamp, last_timestamp) {
            (Some(first), Some(last)) => Some(last.saturating_sub(first).as_millis() as u64),
            _ => None,
        };

        Ok(CaptureSummaryView {
            packet_count: capture.packet_count(),
            stream_count: capture.tracker().stream_count(),
            first_timestamp: first_timestamp.map(format_timestamp),
            last_timestamp: last_timestamp.map(format_timestamp),
            duration_ms,
            protocols,
            top_endpoints: top_eps,
            finding_count: self
                .run_blocking(move || Ok(session.findings().len()))
                .await?,
        })
    }
}

fn require_session<'a>(
    sessions: &'a mut SessionManager,
    session_id: &str,
) -> Result<&'a mut crate::session::CaptureSession, ToolError> {
    sessions.expire_idle();
    let session = sessions
        .get_mut(session_id)
        .ok_or_else(|| SessionError::NotFound(session_id.to_string()))?;
    session.touch();
    Ok(session)
}

fn open_capture_response(capture: &AnalyzedCapture, session_id: &str) -> OpenCaptureResponse {
    OpenCaptureResponse {
        session_id: session_id.to_string(),
        backend: "native".to_string(),
        packet_count: capture.packet_count(),
        decode_issue_count: capture.stats().decode_issue_count,
        protocol_counts: summarize_protocols(capture),
    }
}

impl From<fireshark_backend::CaptureComparison> for CaptureComparisonView {
    fn from(diff: fireshark_backend::CaptureComparison) -> Self {
        let host = |(host, count)| HostDiffView { host, count };
        let protocol = |(name, count)| ProtocolDiffView { name, count };
        let port = |(port, count)| PortDiffView { port, count };
        Self {
            a_packet_count: diff.a_packet_count,
            b_packet_count: diff.b_packet_count,
            a_stream_count: diff.a_stream_count,
            b_stream_count: diff.b_stream_count,
            new_hosts: diff.new_hosts.into_iter().map(host).collect(),
            missing_hosts: diff.missing_hosts.into_iter().map(host).collect(),
            new_protocols: diff.new_protocols.into_iter().map(protocol).collect(),
            missing_protocols: diff.missing_protocols.into_iter().map(protocol).collect(),
            new_ports: diff.new_ports.into_iter().map(port).collect(),
            missing_ports: diff.missing_ports.into_iter().map(port).collect(),
        }
    }
}
