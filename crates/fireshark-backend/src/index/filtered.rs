//! Capability for display filters, which can inspect any byte of any source.
use super::*;
use fireshark_filter::{
    CompiledFilter,
    ast::{CmpOp, Expr, Value},
    catalog::FieldId,
    compile_known, matches,
};

/// An operator-selected index generation and the exact list of captures it may read.
/// Select every segment in build order, even when a query narrows the candidate set.
pub struct FilterGrant {
    requested: PathBuf,
    index: PathBuf,
    generation: String,
    sources: Vec<PathBuf>,
}

impl FilterGrant {
    pub fn new(index: &Path, sources: &[PathBuf]) -> Result<Self> {
        let requested = index.to_owned();
        let index = index.canonicalize()?;
        let generation = stamp(&index.metadata()?);
        let db = Index::open(&index)?;
        if sources.len() != db.segments.len() {
            return Err(IndexError::Invalid(
                "authorize every indexed source in build order",
            ));
        }
        let sources = sources
            .iter()
            .map(|p| p.canonicalize())
            .collect::<io::Result<_>>()?;
        let grant = Self {
            requested,
            index,
            generation,
            sources,
        };
        grant.check(&db)?;
        Ok(grant)
    }

    fn check(&self, db: &Index) -> Result<()> {
        self.check_generation()?;
        // Never consult a path supplied by the database before matching it
        // against the independently selected paths.
        if self.sources.len() != db.segments.len()
            || self
                .sources
                .iter()
                .zip(&db.segments)
                .any(|(path, s)| *path != s.path)
        {
            return Err(IndexError::Invalid(
                "filter sources do not match index in build order",
            ));
        }
        for (path, s) in self.sources.iter().zip(&db.segments) {
            open_source(path, s)?;
        }
        Ok(())
    }

    fn check_generation(&self) -> Result<()> {
        if stamp(&self.index.metadata()?) != self.generation {
            return Err(IndexError::Invalid(
                "index changed; authorize the new index",
            ));
        }
        Ok(())
    }

    /// Check the entire grant before compiling, planning or reading any frame.
    pub fn query(&self, index: &Path, selectors: &IndexQuery, filter: &str) -> Result<SearchPage> {
        if index != self.requested {
            return Err(IndexError::Invalid(
                "index not authorized for display filters",
            ));
        }
        self.check_generation()?;
        let db = Index::open(&self.index)?;
        self.check(&db)?;
        let predicate = Predicate {
            filter: compile_known(filter)?,
            text: filter,
            grant: self,
            current: None,
        };
        let page = db.search(selectors, Some(predicate))?;
        self.check(&db)?;
        Ok(page)
    }
}

fn open_source(path: &Path, s: &Segment) -> Result<File> {
    let stale = || IndexError::Stale(s.segment);
    if !path.is_file() {
        return Err(stale());
    }
    let file = File::open(path)?;
    if stamp(&file.metadata()?) != s.stamp {
        return Err(stale());
    }
    Ok(file)
}

pub(super) struct Predicate<'a> {
    filter: CompiledFilter,
    text: &'a str,
    grant: &'a FilterGrant,
    // At most one open source between rows, regardless of segment count.
    current: Option<(u32, File)>,
}

impl Predicate<'_> {
    pub(super) fn bind_cursor(&self, hash: &mut Sha256) -> Result<()> {
        hash.update(serde_json::to_vec(&(&self.grant.generation, self.text))?);
        Ok(())
    }

    pub(super) fn matches(&mut self, db: &Index, s: &Segment, number: u64) -> Result<bool> {
        let file = match &mut self.current {
            Some((id, file)) if *id == s.segment => file,
            _ => {
                let file = open_source(&self.grant.sources[s.segment as usize], s)?;
                &mut self.current.insert((s.segment, file)).1
            }
        };
        let (_, packet) = db.decode_file(s, number, file)?;
        Ok(matches(&self.filter, &packet))
    }

    pub(super) fn constraint(&self) -> Option<(String, i64)> {
        candidate(self.filter.expression())
    }
}

// One necessary comparison keeps SQL bounded even for very large expressions.
// A stream number alone can match either transport. Never narrow under OR or NOT.
fn candidate(expr: &Expr<Option<FieldId>>) -> Option<(String, i64)> {
    match expr {
        Expr::And(a, b) => candidate(a).or_else(|| candidate(b)),
        Expr::Compare(Some(id), op, Value::Integer(n)) => {
            let column = match id {
                FieldId::FrameLen => "wire",
                FieldId::FrameCapLen => "cap",
                FieldId::TcpStream | FieldId::UdpStream => "stream",
                _ => return None,
            };
            let operator = match op {
                CmpOp::Eq => "=",
                CmpOp::Neq => "!=",
                CmpOp::Gt => ">",
                CmpOp::Gte => ">=",
                CmpOp::Lt => "<",
                CmpOp::Lte => "<=",
                _ => return None,
            };
            Some((format!("f.{column}{operator}?"), i64::try_from(*n).ok()?))
        }
        _ => None,
    }
}
