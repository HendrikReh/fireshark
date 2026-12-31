use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::model::FindingView;
use fireshark_backend::budget::{AnalysisBudget, BudgetError, Reservation};
use fireshark_backend::index::{Index, IndexError};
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
    Budget(#[from] BudgetError),
    #[error(transparent)]
    Index(#[from] IndexError),
    #[error(
        "temporary session requires index tools. Pass the temporary_index handle as index and use segment 0"
    )]
    Indexed,
    #[error("open worker interrupted")]
    Interrupted,
    #[error("{0}. Temporary indexing requires workspace permission")]
    NoSpill(BudgetError),

    #[error(transparent)]
    Analysis(#[from] AnalysisError),

    #[error("session not found: {0}")]
    NotFound(String),

    #[error("session limit reached: {max_sessions}")]
    LimitReached { max_sessions: usize },
}

#[derive(Debug)]
pub struct CaptureSession {
    budget: AnalysisBudget,
    cache: Option<Reservation>,
    notes: Option<Reservation>,
    pub id: String,
    capture: Arc<AnalyzedCapture>,
    pub last_accessed: Instant,
    findings: Option<Vec<FindingView>>,
    path: Option<PathBuf>,
    escalations: Vec<EscalationNote>,
}

impl CaptureSession {
    fn new(
        id: String,
        capture: AnalyzedCapture,
        path: Option<PathBuf>,
        budget: AnalysisBudget,
    ) -> Self {
        Self {
            budget,
            cache: None,
            notes: None,
            id,
            capture: Arc::new(capture),
            last_accessed: Instant::now(),
            findings: None,
            path,
            escalations: Vec::new(),
        }
    }

    pub(crate) fn audit_work(&self) -> Result<Reservation, SessionError> {
        Ok(self.budget.reserve(
            65536 + 128 * self.capture.packet_count() + 512 * self.capture.streams().len(),
        )?)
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

    pub fn findings(&mut self) -> Result<&[FindingView], SessionError> {
        if self.findings.is_none() {
            let mut work = self.audit_work()?;
            let findings: Vec<_> = AuditEngine::audit(&self.capture)
                .into_iter()
                .map(|finding| FindingView::from_capture(finding, &self.capture))
                .collect();
            let bytes = findings.capacity() * size_of::<FindingView>()
                + findings
                    .iter()
                    .map(|f| {
                        f.id.capacity()
                            + f.severity.capacity()
                            + f.category.capacity()
                            + f.title.capacity()
                            + f.summary.capacity()
                            + f.notes.as_ref().map_or(0, String::capacity)
                            + f.evidence.capacity() * size_of::<crate::model::FindingEvidenceView>()
                            + f.evidence
                                .iter()
                                .map(|e| {
                                    e.description.capacity()
                                        + e.packet_indexes.capacity() * size_of::<usize>()
                                        + e.frame_numbers.capacity() * size_of::<u64>()
                                })
                                .sum::<usize>()
                    })
                    .sum::<usize>();
            work.grow(bytes.saturating_sub(work.bytes()))?;
            work.shrink_to(bytes);
            self.cache = Some(work);
            self.findings = Some(findings);
        }
        Ok(self.findings.as_deref().unwrap_or_default())
    }

    /// The capture file path, if stored at session creation time.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Record an escalation note for a finding.
    pub fn escalate(&mut self, finding_id: String, notes: String) -> Result<(), SessionError> {
        let prior = self
            .get_escalation(&finding_id)
            .map(|note| note.notes.capacity());
        let bytes = notes.capacity();
        let charge = match &mut self.notes {
            Some(charge) => charge,
            None => self.notes.insert(self.budget.reserve(0)?),
        };
        if let Some(old) = prior {
            charge.grow(bytes.saturating_sub(old))?;
            charge.shrink_to(charge.bytes() - old.saturating_sub(bytes));
        } else {
            charge.grow(bytes + finding_id.capacity() + 2 * size_of::<EscalationNote>() + 32)?;
        }
        let escalated_at = format_epoch_now();
        // Replace existing escalation for the same finding, if any.
        self.escalations.retain(|e| e.finding_id != finding_id);
        self.escalations.push(EscalationNote {
            finding_id,
            notes,
            escalated_at,
        });
        Ok(())
    }

    /// Add the analyst's note to a finding that was escalated.
    pub fn with_escalation(&self, mut finding: FindingView) -> FindingView {
        if let Some(escalation) = self.get_escalation(&finding.id) {
            finding.escalated = true;
            finding.notes = Some(escalation.notes.clone());
        }
        finding
    }

    /// Look up the escalation note for a given finding id.
    pub fn get_escalation(&self, finding_id: &str) -> Option<&EscalationNote> {
        self.escalations.iter().find(|e| e.finding_id == finding_id)
    }
}

pub(crate) type TemporaryIndex = Arc<std::sync::Mutex<Index>>;

pub struct SessionManager {
    pub(crate) budget: AnalysisBudget,
    temporary: BTreeMap<String, (Instant, TemporaryIndex)>,
    next_id: u64,
    max_sessions: usize,
    idle_timeout: Duration,
    sessions: BTreeMap<String, CaptureSession>,
}

impl SessionManager {
    pub fn new(max_sessions: usize) -> Self {
        Self::with_idle_timeout(max_sessions, DEFAULT_IDLE_TIMEOUT)
    }

    pub fn with_idle_timeout(max_sessions: usize, idle_timeout: Duration) -> Self {
        Self::with_budget(max_sessions, idle_timeout, AnalysisBudget::shared().clone())
    }

    pub fn with_budget(
        max_sessions: usize,
        idle_timeout: Duration,
        budget: AnalysisBudget,
    ) -> Self {
        Self {
            budget,
            temporary: BTreeMap::new(),
            next_id: 1,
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
        let capture = AnalyzedCapture::open_budgeted(
            &path,
            fireshark_backend::DEFAULT_MAX_PACKETS,
            &self.budget,
            || false,
        )?;
        Ok(self.insert_with_path(capture, path.as_ref().to_owned()))
    }

    pub(crate) fn insert_temporary(&mut self, index: Index) -> String {
        let id = generate_session_id(self.next_id);
        self.next_id += 1;
        self.temporary.insert(
            id.clone(),
            (Instant::now(), Arc::new(std::sync::Mutex::new(index))),
        );
        id
    }

    pub(crate) fn temporary(&mut self, id: &str) -> Option<TemporaryIndex> {
        self.expire_idle();
        let (last, index) = self.temporary.get_mut(id)?;
        *last = Instant::now();
        Some(index.clone())
    }

    pub(crate) fn clear(&mut self) {
        self.sessions.clear();
        self.temporary.clear();
    }

    pub(crate) fn access(&mut self, id: &str) -> Result<&mut CaptureSession, SessionError> {
        self.expire_idle();
        if self.temporary.contains_key(id) {
            return Err(SessionError::Indexed);
        }
        let session = self
            .get_mut(id)
            .ok_or_else(|| SessionError::NotFound(id.to_string()))?;
        session.touch();
        Ok(session)
    }

    /// Check whether there is room for another session without performing any
    /// I/O. Returns `Ok(())` when the limit has not been reached.
    pub fn check_limit(&self) -> Result<(), SessionError> {
        if self.sessions.len() + self.temporary.len() >= self.max_sessions {
            return Err(SessionError::LimitReached {
                max_sessions: self.max_sessions,
            });
        }
        Ok(())
    }

    /// Insert a pre-built `AnalyzedCapture` into the manager and return the
    /// new session id. The caller is responsible for having called
    /// [`check_limit`] before performing the expensive I/O that produced
    /// `capture`.
    pub fn insert(&mut self, capture: AnalyzedCapture) -> String {
        self.expire_idle();

        let id = generate_session_id(self.next_id);
        self.next_id += 1;

        let session = CaptureSession::new(id.clone(), capture, None, self.budget.clone());
        self.sessions.insert(id.clone(), session);

        id
    }

    /// Insert a pre-built `AnalyzedCapture` with a known file path.
    pub fn insert_with_path(&mut self, capture: AnalyzedCapture, path: PathBuf) -> String {
        self.expire_idle();

        let id = generate_session_id(self.next_id);
        self.next_id += 1;

        let session = CaptureSession::new(id.clone(), capture, Some(path), self.budget.clone());
        self.sessions.insert(id.clone(), session);

        id
    }

    pub fn get(&self, id: &str) -> Option<&CaptureSession> {
        self.sessions.get(id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut CaptureSession> {
        self.sessions.get_mut(id)
    }

    pub fn close(&mut self, id: &str) -> Result<(), SessionError> {
        if self.temporary.remove(id).is_some() {
            return Ok(());
        }
        self.sessions
            .remove(id)
            .map(|_| ())
            .ok_or_else(|| SessionError::NotFound(id.to_string()))
    }

    pub fn expire_idle(&mut self) {
        let idle_timeout = self.idle_timeout;
        self.temporary
            .retain(|_, (last, _)| last.elapsed() < idle_timeout);
        self.sessions
            .retain(|_, session| session.last_accessed.elapsed() < idle_timeout);
    }
}

/// Generate a session ID that is hard to guess.
///
/// Combines a monotonic counter with the current timestamp to produce a
/// hex string like `s-1-660abc12`. Not cryptographically random, but
/// unpredictable enough to prevent casual session-ID guessing over stdio.
fn generate_session_id(counter: u64) -> String {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    // Mix counter and timestamp into a single value
    let mixed = counter.wrapping_mul(6364136223846793005).wrapping_add(ts);
    format!("s-{counter}-{mixed:08x}")
}

/// Format the current wall-clock time as a simple epoch-seconds string.
/// Avoids pulling in `chrono` for a single formatting operation.
fn format_epoch_now() -> String {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs().to_string(),
        Err(_) => String::from("0"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_temporary_sessions_release_the_connection_after_the_last_reader() {
        let pool = AnalysisBudget::new(32 << 20);
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/smoke/minimal.pcap")
            .canonicalize()
            .unwrap();
        let (index, _) = Index::temporary(&source, 1, 1 << 20, &pool, || Ok(())).unwrap();
        let mut sessions = SessionManager::with_budget(1, DEFAULT_IDLE_TIMEOUT, pool.clone());
        let id = sessions.insert_temporary(index);
        assert!(sessions.check_limit().is_err());
        let query = sessions.temporary(&id).unwrap();
        sessions.idle_timeout = Duration::ZERO;
        assert!(sessions.temporary(&id).is_none());
        assert!(sessions.check_limit().is_ok());
        assert!(pool.used() > 0);
        drop(query);
        assert_eq!(pool.used(), 0);
    }
}
