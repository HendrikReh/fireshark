//! A generation describes the interpretation of a complete, ordered set of
//! segments. Opening it must not consult any path named inside the database.
use super::{CACHE, IndexError, MAGIC, MAX_SEGMENTS, Result, VERSION};
use crate::audit::RULES_VERSION;
use fireshark_dissectors::DECODER_VERSION;
use fireshark_filter::{FILTER_VERSION, catalog::FIELD_VERSION};
use rusqlite::{Connection, OpenFlags, params};
use schemars::JsonSchema;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

/// Change when the set of facts produced by import changes independently of
/// decoder, field, filter or audit semantics.
const FACTS: &str = "frames,flows,processes,dns,tls,quic,hello-detail,audit";

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Generation {
    pub id: String,
    pub schema_version: i64,
    pub decoder_version: u32,
    pub field_version: u32,
    pub filter_version: u32,
    pub rules_version: &'static str,
    pub facts: &'static str,
}

impl Generation {
    pub(super) fn write(db: &Connection) -> Result<()> {
        // Each publication gets its own identity, even with identical inputs.
        let id: String = db.query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))?;
        let checksum = directory_checksum(db, &id)?;
        db.execute(
            "INSERT INTO generation(id,decoder_version,field_version,filter_version,rules_version,facts,checksum)
             VALUES(?,?,?,?,?,?,?)",
            params![id, DECODER_VERSION, FIELD_VERSION, FILTER_VERSION, RULES_VERSION, FACTS, checksum],
        )?;
        Ok(())
    }

    pub(super) fn read(db: &Connection) -> Result<Self> {
        let (id, checksum): (String, Vec<u8>) = db
            .query_row(
                "SELECT id,checksum FROM generation WHERE length(id)=32 AND length(checksum)=32
                 AND decoder_version=? AND field_version=? AND filter_version=? AND rules_version=?
                 AND facts=? AND NOT EXISTS (SELECT 1 FROM generation LIMIT 1 OFFSET 1)",
                params![
                    DECODER_VERSION,
                    FIELD_VERSION,
                    FILTER_VERSION,
                    RULES_VERSION,
                    FACTS
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| IndexError::Rebuild)?;
        if directory_checksum(db, &id)? != checksum {
            return Err(IndexError::Rebuild);
        }
        Ok(Self {
            id,
            schema_version: VERSION,
            decoder_version: DECODER_VERSION,
            field_version: FIELD_VERSION,
            filter_version: FILTER_VERSION,
            rules_version: RULES_VERSION,
            facts: FACTS,
        })
    }
}

// Detect incomplete or misplaced segment directories. This is a consistency
// check, not an attestation. Only index verify hashes the originals again.
fn directory_checksum(db: &Connection, id: &str) -> Result<Vec<u8>> {
    let mut hash = Sha256::new();
    hash.update(serde_json::to_vec(&(
        id,
        VERSION,
        DECODER_VERSION,
        FIELD_VERSION,
        FILTER_VERSION,
        RULES_VERSION,
        FACTS,
    ))?);
    let mut statement =
        db.prepare("SELECT segment,sha,bytes,stamp FROM segments ORDER BY segment LIMIT ?")?;
    let mut rows = statement.query([MAX_SEGMENTS + 1])?;
    while let Some(row) = rows.next()? {
        let sha: String = row.get(1)?;
        if sha.len() != 64 || !sha.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(IndexError::Rebuild);
        }
        hash.update(row.get::<_, u32>(0)?.to_le_bytes());
        hash.update(sha.as_bytes());
        hash.update(row.get::<_, u64>(2)?.to_le_bytes());
        let stamp: String = row.get(3)?;
        hash.update((stamp.len() as u64).to_le_bytes());
        hash.update(stamp.as_bytes());
    }
    Ok(hash.finalize().to_vec())
}

pub(super) fn legacy(path: &Path) -> Result<bool> {
    use std::io::Read;
    let mut header = [0; 16];
    crate::storage::private_file(path)?.read_exact(&mut header)?;
    Ok(&header == b"SQLite format 3\0")
}

pub(super) fn database(path: &Path, flags: OpenFlags) -> Result<Connection> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or(IndexError::Invalid("missing index name"))?;
    Ok(Connection::open_with_flags(
        parent.canonicalize()?.join(name),
        flags | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?)
}

pub(super) fn open(path: &Path, rebuilding: bool) -> Result<(Connection, i64)> {
    let db = database(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    if legacy(path)? {
        if !rebuilding {
            return Err(IndexError::Rebuild);
        }
    } else {
        crate::storage::Key::operator(false)?.unlock(&db)?;
    }
    db.execute_batch(CACHE)?;
    let magic: i64 = db.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    let version = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if magic != MAGIC {
        return Err(IndexError::Invalid("unrecognized index"));
    }
    Ok((db, version))
}

/// Unlike a reader, a rebuild can recognize a historical index without
/// interpreting its data. Reject unrelated or augmented databases, including
/// those containing extra tables or columns with user-owned notes.
pub(super) fn replaceable(path: &Path, staging: &Connection) -> Result<bool> {
    let (db, version) = open(path, true)?;
    if !(1..=VERSION).contains(&version) {
        return Ok(false);
    }
    // Derive the expected columns from the actual staging schema. Historical
    // releases have the same tables except for the three additions below.
    let layout = "SELECT t.name, c.name, c.type, c.pk, c.hidden
                  FROM sqlite_schema t LEFT JOIN pragma_table_xinfo(t.name) c ON t.type='table'
                  WHERE t.name NOT GLOB 'sqlite_*' AND t.type!='index'
                  ORDER BY t.name, c.cid";
    let mut current = staging.prepare(layout)?;
    let mut previous = db.prepare(layout)?;
    let mut expected = current.query([])?;
    let mut actual = previous.query([])?;
    while let Some(column) = expected.next()? {
        let since = match (
            column.get::<_, String>(0)?.as_str(),
            column.get::<_, String>(1)?.as_str(),
        ) {
            ("generation", _) => 4,
            ("frames", "hello") => 3,
            ("frames", "replay") => 2,
            _ => 1,
        };
        if version < since {
            continue;
        }
        let Some(old) = actual.next()? else {
            return Ok(false);
        };
        for i in 0..column.as_ref().column_count() {
            if old.get_ref(i)? != column.get_ref(i)? {
                return Ok(false);
            }
        }
    }
    Ok(actual.next()?.is_none())
}
