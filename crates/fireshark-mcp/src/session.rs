use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::model::FindingView;
use fireshark_backend::{AnalysisError, AnalyzedCapture, AuditEngine};

const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone)]
pub struct EscalationNote {
    pub finding_id: String,
    pub notes: String,
    pub escalated_at: String,
}

#[derive(Debug, Error)]
pub enum SessionError {
    #[error(transparent)]
    Analysis(#[from] AnalysisError),

    #[error("session not found: {0}")]
    NotFound(String),

    #[error("session limit reached: {max_sessions}")]
    LimitReached { max_sessions: usize },
}

#[derive(Debug, Clone)]
pub struct CaptureSession {
    pub id: String,
    capture: Arc<AnalyzedCapture>,
    pub last_accessed: Instant,
    findings: Arc<OnceLock<Vec<FindingView>>>,
    path: Option<PathBuf>,
    escalations: Arc<BTreeMap<String, EscalationNote>>,
}

impl CaptureSession {
    fn new(id: String, capture: AnalyzedCapture, path: Option<PathBuf>) -> Self {
        Self {
            id,
            capture: Arc::new(capture),
            last_accessed: Instant::now(),
            findings: Arc::default(),
            path,
            escalations: Arc::default(),
        }
    }

    pub fn touch(&mut self) {
        self.last_accessed = Instant::now();
    }

    /// Borrow the capture through the `Arc`.
    pub fn capture(&self) -> &AnalyzedCapture {
        &self.capture
    }

    /// Clone the `Arc` so the caller can work with the capture after releasing
    /// any lock that guards this session.
    pub fn capture_arc(&self) -> Arc<AnalyzedCapture> {
        Arc::clone(&self.capture)
    }

    pub fn findings(&self) -> &[FindingView] {
        self.findings
            .get_or_init(|| {
                AuditEngine::audit(&self.capture)
                    .into_iter()
                    .map(FindingView::from)
                    .collect()
            })
            .as_slice()
    }

    /// The capture file path, if stored at session creation time.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Record an escalation note for a finding.
    pub fn escalate(&mut self, finding_id: String, notes: String) {
        let note = EscalationNote {
            finding_id: finding_id.clone(),
            notes,
            escalated_at: format_epoch_now(),
        };
        Arc::make_mut(&mut self.escalations).insert(finding_id, note);
    }

    pub fn get_escalation(&self, finding_id: &str) -> Option<&EscalationNote> {
        self.escalations.get(finding_id)
    }

    pub(crate) fn with_notes(&self, mut finding: FindingView) -> FindingView {
        if let Some(note) = self.get_escalation(&finding.id) {
            finding.escalated = true;
            finding.notes = Some(note.notes.clone());
        }
        finding
    }
}

#[derive(Debug)]
pub struct SessionManager {
    max_sessions: usize,
    idle_timeout: Duration,
    sessions: BTreeMap<String, CaptureSession>,
}

impl SessionManager {
    pub fn new(max_sessions: usize) -> Self {
        Self::with_idle_timeout(max_sessions, DEFAULT_IDLE_TIMEOUT)
    }

    pub fn with_idle_timeout(max_sessions: usize, idle_timeout: Duration) -> Self {
        Self {
            max_sessions,
            idle_timeout,
            sessions: BTreeMap::new(),
        }
    }

    /// Open a capture file, parse it, and insert the session in one step.
    ///
    /// This is the original all-in-one helper kept for convenience in tests and
    /// simple call-sites that do not need to release the lock during I/O.
    pub fn open_path(&mut self, path: impl AsRef<Path>) -> Result<String, SessionError> {
        self.expire_idle();
        self.check_limit()?;
        let path = path.as_ref();
        Ok(self.insert_with_path(AnalyzedCapture::open(path)?, path.to_path_buf()))
    }

    /// Check whether there is room for another session without performing any
    /// I/O. Returns `Ok(())` when the limit has not been reached.
    pub fn check_limit(&self) -> Result<(), SessionError> {
        if self.sessions.len() >= self.max_sessions {
            return Err(SessionError::LimitReached {
                max_sessions: self.max_sessions,
            });
        }
        Ok(())
    }

    /// Insert a pre-built `AnalyzedCapture` into the manager and return the
    /// new session id. The caller is responsible for having called
    /// [`Self::check_limit`] before performing the expensive I/O that produced
    /// `capture`.
    pub fn insert(&mut self, capture: AnalyzedCapture) -> String {
        self.insert_capture(capture, None)
    }

    /// Insert a pre-built capture after checking capacity.
    pub fn insert_with_path(&mut self, capture: AnalyzedCapture, path: PathBuf) -> String {
        self.insert_capture(capture, Some(path))
    }

    fn insert_capture(&mut self, capture: AnalyzedCapture, path: Option<PathBuf>) -> String {
        self.expire_idle();
        let id = format!("s-{}", uuid::Uuid::new_v4());
        self.sessions
            .insert(id.clone(), CaptureSession::new(id.clone(), capture, path));
        id
    }

    pub fn get(&self, id: &str) -> Option<&CaptureSession> {
        self.sessions.get(id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut CaptureSession> {
        self.sessions.get_mut(id)
    }

    pub fn close(&mut self, id: &str) -> Result<(), SessionError> {
        self.sessions
            .remove(id)
            .map(|_| ())
            .ok_or_else(|| SessionError::NotFound(id.to_string()))
    }

    pub fn expire_idle(&mut self) {
        let idle_timeout = self.idle_timeout;
        self.sessions
            .retain(|_, session| session.last_accessed.elapsed() < idle_timeout);
    }
}

/// Format the current wall-clock time as a simple epoch-seconds string.
/// Avoids pulling in `chrono` for a single formatting operation.
fn format_epoch_now() -> String {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs().to_string(),
        Err(_) => String::from("0"),
    }
}
