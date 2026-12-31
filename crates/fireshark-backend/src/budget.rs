//! Shared admission for offline analysis. A reservation follows the allocation
//! (including snapshots held after session close), not the requesting task.
//! Charges are conservative working-set estimates, not allocator or RSS counters.
use fireshark_core::{DecodedFrame, FrameOrigin, ProcessReference};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicUsize, Ordering},
};

pub const DEFAULT_BYTES: usize = 512 << 20;
/// Reader, decoder and stream assembly workspace, released after import.
pub(crate) const IMPORT_BYTES: usize = 8 << 20;
/// Active tuple, metadata, hash table slack and per-flow summary.
pub(crate) const FLOW_BYTES: usize = 1024;
/// Page cache plus prepared statements and segment directory.
pub(crate) const INDEX_BYTES: usize = 18 << 20;

#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
#[error(
    "analysis byte budget exhausted (limit {limit}, requested {requested}). Close sessions, use a streaming command or select an authorized index"
)]
pub struct BudgetError {
    pub limit: usize,
    pub requested: usize,
}

#[derive(Debug)]
struct Pool {
    limit: usize,
    used: AtomicUsize,
}

#[derive(Debug, Clone)]
pub struct AnalysisBudget(Arc<Pool>);

impl AnalysisBudget {
    pub fn new(limit: usize) -> Self {
        Self(Arc::new(Pool {
            limit,
            used: AtomicUsize::new(0),
        }))
    }

    /// All default open paths in this process share one pool. Malformed
    /// configuration fails closed instead of silently increasing the limit.
    pub fn shared() -> &'static Self {
        static POOL: OnceLock<AnalysisBudget> = OnceLock::new();
        POOL.get_or_init(|| {
            Self::new(
                std::env::var_os("FIRESHARK_ANALYSIS_BYTES").map_or(DEFAULT_BYTES, |s| {
                    s.to_str().and_then(|v| v.parse().ok()).unwrap_or(0)
                }),
            )
        })
    }

    pub fn used(&self) -> usize {
        self.0.used.load(Ordering::Relaxed)
    }

    pub fn limit(&self) -> usize {
        self.0.limit
    }

    pub fn reserve(&self, bytes: usize) -> Result<Reservation, BudgetError> {
        let mut charge = Reservation {
            budget: self.clone(),
            bytes: 0,
        };
        charge.grow(bytes)?;
        Ok(charge)
    }
}

/// A non-clonable charge. Use Arc around the owning value to share it.
#[derive(Debug)]
#[must_use]
pub struct Reservation {
    budget: AnalysisBudget,
    bytes: usize,
}

impl Reservation {
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn grow(&mut self, additional: usize) -> Result<(), BudgetError> {
        let pool = &self.budget.0;
        #[allow(deprecated)] // try_update is newer than the Rust 1.89 minimum.
        pool.used
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_add(additional).filter(|&v| v <= pool.limit)
            })
            .map_err(|_| BudgetError {
                limit: pool.limit,
                requested: additional,
            })?;
        self.bytes += additional;
        Ok(())
    }

    pub fn shrink_to(&mut self, retained: usize) {
        let released = self.bytes.saturating_sub(retained);
        self.bytes -= released;
        self.budget.0.used.fetch_sub(released, Ordering::Relaxed);
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.shrink_to(0);
    }
}

// Charging shared metadata per reference is intentionally conservative. This
// also covers owned copies in failure references and service descriptions.
pub(crate) fn metadata_bytes(origin: &FrameOrigin) -> usize {
    let process = |p: &ProcessReference| match p {
        ProcessReference::Observed { info, .. } => {
            128 + info.name.as_ref().map_or(0, String::capacity)
                + info.path.as_ref().map_or(0, String::capacity)
        }
        _ => 0,
    };
    origin.source.len()
        + origin.interface.name.as_ref().map_or(0, |n| n.len())
        + process(&origin.metadata.process)
        + process(&origin.metadata.effective_process)
}

pub(crate) fn retained_bytes(d: &DecodedFrame) -> usize {
    // Allow geometric growth of the packet vector and endpoint/protocol map nodes.
    2 * size_of::<DecodedFrame>()
        + 384
        + d.frame().captured_len()
        + d.frame().origin().map_or(0, metadata_bytes)
        + d.packet().buffer_bytes()
}
