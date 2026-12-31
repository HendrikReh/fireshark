//! Operator authority for one stdio connection. Never deserialize this from tool arguments.
use crate::visibility::{Policy, Visibility};
use fireshark_backend::index::{Index, IndexError, Result};
use serde::Deserialize;
use std::fs::{self, Metadata};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const DENIED: &str = "offline operation not authorized by the server operator";
const REVOKED: &str = "offline workspace revoked or expired; restart with an authorized workspace";

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Workspace {
    visibility: Visibility,
    allow_content: bool,
    captures: Vec<PathBuf>,
    directories: Vec<PathBuf>,
    indexes: Vec<PathBuf>,
    create_indexes: Vec<PathBuf>,
    temporary_index_bytes: Option<u64>,
    allow_history: bool,
    allow_case_export: bool,
    expires_at: Option<u64>,
}

// Retain both spellings so a grant under /var on macOS also matches /private/var
// in a segment directory. Never resolve a client-supplied path outside the grant.
struct Selection {
    requested: PathBuf,
    resolved: PathBuf,
}

impl Selection {
    fn new(requested: PathBuf) -> Result<Self> {
        let requested = std::path::absolute(requested)?;
        let resolved = requested.canonicalize()?;
        Ok(Self {
            requested,
            resolved,
        })
    }

    fn index(root: &Path, path: PathBuf) -> Result<Self> {
        // The authorized destination need not exist yet. Pin its parent.
        if path.file_name().is_none() {
            return Err(IndexError::Invalid("invalid index path"));
        }
        let requested = std::path::absolute(root.join(path))?;
        let name = requested
            .file_name()
            .ok_or(IndexError::Invalid("invalid index path"))?;
        let resolved = requested.with_file_name("").canonicalize()?.join(name);
        Ok(Self {
            requested,
            resolved,
        })
    }

    fn matches(&self, path: &Path) -> bool {
        path == self.requested || path == self.resolved
    }
}

struct Lease {
    path: PathBuf,
    original: Metadata,
    expires_at: Option<u64>,
    revoked: AtomicBool,
}

impl Lease {
    fn active(&self) -> bool {
        if self.revoked.load(Ordering::Acquire) {
            return false;
        }
        let current = self.path.metadata().is_ok_and(|now| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let old = &self.original;
                (old.dev(), old.ino(), old.ctime(), old.ctime_nsec())
                    == (now.dev(), now.ino(), now.ctime(), now.ctime_nsec())
            }
            #[cfg(not(unix))]
            {
                self.original.len() == now.len()
                    && self
                        .original
                        .modified()
                        .is_ok_and(|t| now.modified().ok() == Some(t))
            }
        });
        let unexpired = self.expires_at.is_none_or(|deadline| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .is_ok_and(|now| now.as_secs() < deadline)
        });
        if !current || !unexpired {
            self.revoked.store(true, Ordering::Release);
        }
        !self.revoked.load(Ordering::Acquire)
    }
}

/// A fixed launch policy. The default grants discovery only.
#[derive(Default)]
pub struct OfflineGrant {
    pub(crate) policy: Policy,
    captures: Vec<Selection>,
    directories: Vec<Selection>,
    indexes: Vec<Selection>,
    create_indexes: Vec<Selection>,
    pub(crate) temporary_index_bytes: Option<u64>,
    allow_history: bool,
    allow_case_export: bool,
    lease: Option<Lease>,
}

impl OfflineGrant {
    pub fn selected(
        captures: Vec<PathBuf>,
        directories: Vec<PathBuf>,
        allow_history: bool,
        allow_case_export: bool,
    ) -> Result<Self> {
        Self::with_visibility(
            captures,
            directories,
            allow_history,
            allow_case_export,
            Visibility::Full,
            false,
        )
    }

    /// The visibility ceiling only narrows operator-selected sources and operations.
    pub fn with_visibility(
        captures: Vec<PathBuf>,
        directories: Vec<PathBuf>,
        allow_history: bool,
        allow_case_export: bool,
        visibility: Visibility,
        allow_content: bool,
    ) -> Result<Self> {
        Self::resolve(
            Workspace {
                visibility,
                allow_content,
                captures,
                directories,
                allow_history,
                allow_case_export,
                ..Workspace::default()
            },
            Path::new(""),
            None,
        )
    }

    /// Relative workspace entries are resolved beside the policy file.
    pub fn load(path: &Path) -> Result<Self> {
        let path = std::path::absolute(path)?;
        let file = fs::File::open(&path)?;
        let original = file.metadata()?;
        if !original.is_file() || original.len() > 1024 * 1024 {
            return Err(IndexError::Invalid("expected a workspace file up to 1 MiB"));
        }
        let policy: Workspace = serde_json::from_reader(std::io::BufReader::new(file))?;
        let lease = Lease {
            path: path.clone(),
            original,
            expires_at: policy.expires_at,
            revoked: AtomicBool::new(false),
        };
        let grant = Self::resolve(policy, &path.with_file_name(""), Some(lease))?;
        grant.check()?;
        Ok(grant)
    }

    fn resolve(policy: Workspace, root: &Path, lease: Option<Lease>) -> Result<Self> {
        let select = |paths: Vec<PathBuf>, directory: bool| {
            paths
                .into_iter()
                .map(|p| {
                    if p.as_os_str().is_empty() {
                        return Err(IndexError::Invalid("empty workspace path"));
                    }
                    let entry = Selection::new(root.join(p))?;
                    let valid = if directory {
                        entry.resolved.is_dir()
                    } else {
                        entry.resolved.is_file()
                    };
                    if !valid {
                        return Err(IndexError::Invalid("invalid capture or directory grant"));
                    }
                    Ok(entry)
                })
                .collect::<Result<Vec<_>>>()
        };
        let indexes = |paths: Vec<PathBuf>| {
            paths
                .into_iter()
                .map(|p| Selection::index(root, p))
                .collect::<Result<Vec<_>>>()
        };
        Ok(Self {
            policy: Policy::new(policy.visibility, policy.allow_content)?,
            captures: select(policy.captures, false)?,
            directories: select(policy.directories, true)?,
            indexes: indexes(policy.indexes)?,
            create_indexes: indexes(policy.create_indexes)?,
            temporary_index_bytes: policy.temporary_index_bytes.filter(|&n| n != 0),
            allow_history: policy.allow_history,
            allow_case_export: policy.allow_case_export,
            lease,
        })
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.lease.as_ref().is_some_and(|lease| !lease.active()) {
            return Err(IndexError::Invalid(REVOKED));
        }
        Ok(())
    }

    pub(crate) fn authorize(&self, tool: &str) -> Result<()> {
        match tool {
            "process_history" if !self.allow_history => {
                Err(IndexError::Invalid("process history not authorized"))
            }
            "export_case" if !self.allow_case_export => {
                Err(IndexError::Invalid("case export not authorized"))
            }
            // Only the dedicated filter grant can authorize a filtered query.
            "query_index" => Ok(()),
            _ if self.captures.is_empty() && self.directories.is_empty() => {
                Err(IndexError::Invalid(DENIED))
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn capture(&self, path: &Path) -> Result<PathBuf> {
        let path = std::path::absolute(path).map_err(|_| IndexError::Invalid(DENIED))?;
        let selected = self
            .captures
            .iter()
            .find(|f| f.matches(&path))
            .map(|f| f.resolved.clone())
            .or_else(|| {
                self.directories.iter().find_map(|dir| {
                    let relative = path
                        .strip_prefix(&dir.requested)
                        .or_else(|_| path.strip_prefix(&dir.resolved))
                        .ok()?;
                    if relative
                        .components()
                        .any(|c| !matches!(c, Component::Normal(_)))
                    {
                        return None;
                    }
                    Some(dir.resolved.join(relative))
                })
            })
            .ok_or(IndexError::Invalid(DENIED))?;
        checked_file(&selected)?;
        Ok(selected)
    }

    pub(crate) fn open_index(&self, path: &Path) -> Result<Index> {
        self.check()?;
        let path = selected_index(&self.indexes, path)?;
        checked_file(path)?;
        let db = Index::open(path)?;
        // Index contents cannot introduce additional authority. Backend reads
        // use the stored paths, so require an exact canonical spelling.
        for source in db.source_paths() {
            if self.capture(source)? != source {
                return Err(IndexError::Invalid(DENIED));
            }
        }
        Ok(db)
    }

    pub(crate) fn build_index(&self, path: &Path, sources: &[PathBuf]) -> Result<Index> {
        let path = selected_index(&self.create_indexes, path)?;
        let sources = sources
            .iter()
            .map(|p| self.capture(p))
            .collect::<Result<Vec<_>>>()?;
        let parent = path.parent().ok_or(IndexError::Invalid(DENIED))?;
        Index::build_authorized(path, &sources, || {
            self.check()?;
            if !parent.canonicalize().is_ok_and(|p| p == parent) {
                return Err(IndexError::Invalid(DENIED));
            }
            Ok(())
        })
    }
}

fn selected_index<'a>(grants: &'a [Selection], path: &Path) -> Result<&'a Path> {
    let path = std::path::absolute(path).map_err(|_| IndexError::Invalid(DENIED))?;
    grants
        .iter()
        .find(|g| g.matches(&path))
        .map(|g| g.resolved.as_path())
        .ok_or(IndexError::Invalid(DENIED))
}

fn checked_file(path: &Path) -> Result<()> {
    if path.canonicalize().is_ok_and(|p| p == path) && path.is_file() {
        Ok(())
    } else {
        Err(IndexError::Invalid(DENIED))
    }
}
