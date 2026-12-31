//! Only reclaim an abandoned build for this exact destination. Neither a
//! matching filename nor a process id proves ownership of an import.
use super::Result;
use crate::storage::{owner_only, private_file};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::{Builder, NamedTempFile};

struct Directory(PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        // Never recursively delete an unexpected file someone added.
        let _ = fs::remove_dir(&self.0);
    }
}

pub(super) struct Stage {
    pub file: NamedTempFile,
    _owner: NamedTempFile,
    _dir: Directory,
}

impl Stage {
    pub fn new(parent: &Path, destination: &Path) -> Result<Self> {
        let target = destination
            .file_name()
            .ok_or_else(|| io::Error::other("missing index name"))?;
        let prefix = format!(
            ".fireshark-build-{:x}-",
            Sha256::digest(target.as_encoded_bytes())
        );
        for entry in fs::read_dir(parent)?.flatten() {
            if let Some(suffix) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_prefix(&prefix))
                && suffix.len() == 16
                && suffix.bytes().all(|c| c.is_ascii_alphanumeric())
            {
                let _ = recover(&entry.path());
            }
        }
        let mut builder = Builder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let dir = Directory(
            builder
                .prefix(&prefix)
                .rand_bytes(16)
                .tempdir_in(parent)?
                .keep(),
        );
        let mut owner = Builder::new()
            .prefix("owner")
            .rand_bytes(0)
            .tempfile_in(&dir.0)?;
        owner.as_file().try_lock().map_err(io::Error::other)?;
        let file = Builder::new()
            .prefix("pages")
            .rand_bytes(0)
            .tempfile_in(&dir.0)?;
        owner.write_all(identity(&dir.0, file.as_file(), owner.as_file())?.as_bytes())?;
        owner.as_file().sync_all()?;
        Ok(Self {
            file,
            _owner: owner,
            _dir: dir,
        })
    }
}

fn identity(dir: &Path, file: &File, owner: &File) -> io::Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = dir.symlink_metadata()?;
        let f = file.metadata()?;
        let o = owner.metadata()?;
        Ok(format!(
            "Fireshark import v1 {:?} {} {} {} {}",
            dir.file_name(),
            m.dev(),
            m.ino(),
            f.ino(),
            o.ino()
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, file, owner);
        Err(io::Error::other("private import requires Unix"))
    }
}

fn recover(dir: &Path) -> io::Result<()> {
    let m = dir.symlink_metadata()?;
    if !m.is_dir() || !owner_only(&m) {
        return Ok(());
    }
    let marker = dir.join("owner");
    let pages = dir.join("pages");
    let owner = private_file(&marker)?;
    if owner.try_lock().is_err() || owner.metadata()?.len() > 512 {
        return Ok(());
    }
    let file = private_file(&pages)?;
    let mut stamp = String::new();
    (&owner).take(513).read_to_string(&mut stamp)?;
    if stamp != identity(dir, &file, &owner)?
        || fs::read_dir(dir)?.count() != 2
        || stamp != identity(dir, &private_file(&pages)?, &private_file(&marker)?)?
    {
        return Ok(());
    }
    fs::remove_file(pages)?;
    fs::remove_file(marker)?;
    fs::remove_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_matching_abandoned_generation_can_be_removed() {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("db");
        let active = Stage::new(root.path(), &db).unwrap();
        let dir = active._dir.0.clone();
        let next = Stage::new(root.path(), &db).unwrap();
        assert!(active.file.path().exists());
        drop(next);
        // Simulate process exit without running the removal guards.
        let (pages, _) = active.file.keep().unwrap();
        let (owner, _) = active._owner.keep().unwrap();
        drop((pages, owner));
        drop(active._dir);
        drop(Stage::new(root.path(), &root.path().join("other")).unwrap());
        assert!(dir.is_dir());
        let note = dir.join("note");
        fs::write(&note, b"keep").unwrap();
        drop(Stage::new(root.path(), &db).unwrap());
        assert!(note.exists() && dir.join("pages").exists());
        fs::remove_file(note).unwrap();
        let replacement = tempfile::NamedTempFile::new_in(&dir).unwrap();
        replacement.persist(dir.join("pages")).unwrap();
        drop(Stage::new(root.path(), &db).unwrap());
        assert!(dir.join("pages").exists());
    }
}
