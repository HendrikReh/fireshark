//! Schema 3 stores one bounded, payload-free observation on the frame it
//! describes. The checksum detects damage and misplaced facts, not forgery.
use super::{Index, IndexError, Result, Segment};
use crate::reread::{HelloFact, Replay};
use fireshark_core::{DecodedFrame, Frame};
use rusqlite::params;
use sha2::{Digest, Sha256};

// The decoder joins at most 16 KiB plus a TLS header. Leave room for
// JSON punctuation, escaped characters, and decimal lists of identifiers.
const MAX_FACT: usize = 256 * 1024;
const CHECKSUM: usize = 32;

fn checksum(
    segment: u32,
    stamp: &str,
    frame: &Frame,
    role: Replay,
    fact: &[u8],
) -> Result<[u8; CHECKSUM]> {
    let origin = frame.origin().ok_or(IndexError::IncompleteContext)?;
    let mut hash = Sha256::new();
    hash.update(segment.to_le_bytes());
    hash.update(stamp.as_bytes());
    hash.update(origin.frame_number.to_le_bytes());
    hash.update(origin.record_offset.to_le_bytes());
    hash.update([role as u8]);
    hash.update((frame.captured_len() as u64).to_le_bytes());
    hash.update(frame.data());
    hash.update(fact);
    Ok(hash.finalize().into())
}

pub(super) fn encode(
    segment: u32,
    stamp: &str,
    decoded: &DecodedFrame,
    role: Replay,
) -> Result<Option<Vec<u8>>> {
    if !role.needs_fact() {
        return Ok(None);
    }
    let fact = HelloFact::capture(decoded.packet(), role).ok_or(IndexError::IncompleteContext)?;
    let mut bytes = serde_json::to_vec(&fact)?;
    if bytes.len() > MAX_FACT {
        return Err(IndexError::IncompleteContext);
    }
    let check = checksum(segment, stamp, decoded.frame(), role, &bytes)?;
    bytes.extend_from_slice(&check);
    Ok(Some(bytes))
}

impl Index {
    pub(super) fn hello_fact(
        &self,
        source: &Segment,
        number: u64,
        frame: &Frame,
    ) -> Result<(Replay, Option<HelloFact>)> {
        // Enforce the bound in SQLite before copying a blob out of an
        // untrusted database. A non-blob or oversized fact is never absent.
        let (code, bytes) = self
            .db
            .prepare_cached(
                "SELECT replay, CASE WHEN hello IS NULL THEN NULL
                WHEN typeof(hello)='blob' AND length(hello)<=? THEN hello ELSE X'' END
             FROM frames WHERE seg=? AND number=?",
            )?
            .query_row(
                params![MAX_FACT + CHECKSUM, source.segment, number],
                |row| Ok((row.get::<_, u8>(0).ok(), row.get::<_, Option<Vec<u8>>>(1)?)),
            )?;
        let role = code
            .and_then(Replay::from_code)
            .ok_or(IndexError::IncompleteContext)?;
        let fact = if let Some(bytes) = bytes {
            let at = bytes
                .len()
                .checked_sub(CHECKSUM)
                .ok_or(IndexError::IncompleteContext)?;
            let (fact, check) = bytes.split_at(at);
            if checksum(source.segment, &source.stamp, frame, role, fact)? != check {
                return Err(IndexError::IncompleteContext);
            }
            Some(serde_json::from_slice(fact).map_err(|_| IndexError::IncompleteContext)?)
        } else {
            None
        };
        Ok((role, fact))
    }
}
