//! Evaluate the same rules over indexed facts, with SQLite handling large groups.
use super::*;
use crate::index::{Index, IndexError, Result};
use rusqlite::params;

impl Index {
    pub fn frame_numbers(&self, segment: u32, packets: &[usize]) -> Result<Vec<u64>> {
        let s = self.checked_segment(segment)?;
        let mut stmt = self
            .db
            .prepare_cached("SELECT number FROM frames WHERE seg=? AND packet=?")?;
        let numbers = packets
            .iter()
            .map(|p| Ok(stmt.query_row(params![segment, p], |r| r.get(0))?))
            .collect::<Result<Vec<_>>>()?;
        s.check()?;
        Ok(numbers)
    }

    /// The callback can stop a page without materializing later findings.
    pub fn visit_findings(
        &self,
        segment: u32,
        profile: Option<&str>,
        mut visit: impl FnMut(Finding) -> Result<bool>,
    ) -> Result<()> {
        if profile.is_some_and(|p| !VALID_PROFILES.contains(&p)) {
            return Err(IndexError::Invalid("invalid audit profile"));
        }
        let s = self.checked_segment(segment)?;
        let db = &self.db;
        let evidence = |sql: &str, key: &dyn rusqlite::ToSql| -> Result<Vec<usize>> {
            let mut stmt = db.prepare_cached(sql)?;
            Ok(stmt
                .query_map(params![segment, key, MAX_EVIDENCE_PACKETS], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?)
        };
        macro_rules! emit {
            ($finding:expr) => {
                s.check()?;
                if !visit($finding)? {
                    s.check()?;
                    return Ok(());
                }
            };
        }
        if matches!(profile, None | Some("quality")) {
            let (issues, unknown): (usize, usize) = db.query_row(
                "SELECT coalesce(sum(issue),0),coalesce(sum(unknown),0) FROM frames WHERE seg=?",
                [segment],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let indexes = evidence(
                "SELECT packet FROM frames WHERE seg=? AND issue=? ORDER BY number LIMIT ?",
                &1,
            )?;
            if let Some(f) = decode_finding(s.decoded as usize, issues, indexes) {
                emit!(f);
            }
            let indexes = evidence(
                "SELECT packet FROM frames WHERE seg=? AND unknown=? ORDER BY number LIMIT ?",
                &1,
            )?;
            if let Some(f) = unknown_finding(s.decoded as usize, unknown, indexes) {
                emit!(f);
            }
        }
        if matches!(profile, None | Some("security")) {
            let mut groups = db.prepare(
                "SELECT src,count(DISTINCT dst) FROM frames
                 WHERE seg=? AND src IS NOT NULL AND dst IS NOT NULL
                 GROUP BY src HAVING count(DISTINCT dst)>=? ORDER BY src",
            )?;
            let mut rows = groups.query(params![segment, SCAN_FAN_OUT_THRESHOLD])?;
            while let Some(row) = rows.next()? {
                let src: String = row.get(0)?;
                let indexes = evidence(
                    "SELECT packet FROM
                    (SELECT packet,dst,row_number() OVER (PARTITION BY dst ORDER BY number) AS rank
                    FROM frames WHERE seg=? AND src=? AND dst IS NOT NULL)
                    ORDER BY rank>1,dst,packet LIMIT ?",
                    &src,
                )?;
                if let Some(f) = scan_finding(src, row.get(1)?, indexes) {
                    emit!(f);
                }
            }
            for port in SUSPICIOUS_PORTS {
                let indexes = evidence(
                    "SELECT packet FROM frames WHERE seg=? AND port=? ORDER BY number LIMIT ?",
                    &port,
                )?;
                if !indexes.is_empty() {
                    emit!(port_finding(port, indexes));
                }
            }
            let mut groups = BTreeMap::new();
            let mut stmt = db.prepare(
                "SELECT packet,clear FROM frames WHERE seg=? AND clear IS NOT NULL ORDER BY number",
            )?;
            let mut rows = stmt.query([segment])?;
            while let Some(row) = rows.next()? {
                let observation: fireshark_core::CleartextObservation = serde_json::from_str(
                    row.get_ref(1)?
                        .as_str()
                        .map_err(|_| IndexError::Invalid("invalid observation"))?,
                )?;
                let indexes = groups.entry(observation).or_insert_with(Vec::new);
                if indexes.len() < MAX_EVIDENCE_PACKETS {
                    indexes.push(row.get(0)?);
                }
            }
            for (observation, indexes) in groups {
                emit!(clear_finding(observation, indexes));
            }
            let mut stmt = db.prepare("SELECT summary FROM flows WHERE seg=? ORDER BY stream")?;
            let mut rows = stmt.query([segment])?;
            while let Some(row) = rows.next()? {
                let meta: fireshark_core::StreamMetadata =
                    serde_json::from_str(&row.get::<_, String>(0)?)?;
                let mut findings = Vec::new();
                connection_findings(&meta, RuleSet::Current, Vec::new, &mut findings);
                if !findings.is_empty() {
                    let indexes = evidence(
                        "SELECT packet FROM frames WHERE seg=? AND stream=? ORDER BY number LIMIT ?",
                        &meta.id,
                    )?;
                    for mut f in findings {
                        for e in &mut f.evidence {
                            e.packet_indexes.clone_from(&indexes);
                        }
                        emit!(f);
                    }
                }
            }
        }
        if matches!(profile, None | Some("dns")) {
            let mut stmt = db.prepare(
                "SELECT src,count(DISTINCT dns),sum(long_label),sum(txt) FROM frames
                 WHERE seg=? AND long_label IS NOT NULL AND src IS NOT NULL
                 GROUP BY src ORDER BY src",
            )?;
            let mut rows = stmt.query([segment])?;
            while let Some(row) = rows.next()? {
                let src: String = row.get(0)?;
                let indexes = evidence(
                    "SELECT packet FROM frames WHERE seg=? AND src=? AND long_label IS NOT NULL ORDER BY number LIMIT ?",
                    &src,
                )?;
                if let Some(f) = dns_finding(src, row.get(1)?, row.get(2)?, row.get(3)?, indexes) {
                    emit!(f);
                }
            }
            let count = db.query_row(
                "SELECT coalesce(sum(nx),0) FROM frames WHERE seg=?",
                [segment],
                |r| r.get(0),
            )?;
            let indexes = evidence(
                "SELECT packet FROM frames WHERE seg=? AND nx=? ORDER BY number LIMIT ?",
                &1,
            )?;
            if let Some(f) = nx_finding(count, indexes) {
                emit!(f);
            }
        }
        s.check()
    }
}
