//! Ordered frame searches over immutable segments. An observed name belongs
//! only to the frame that carried it. DNS correlations belong to history.
use super::{filtered::Predicate, *};
use fireshark_core::{Layer, ProcessReference, StreamMetadata};
use rusqlite::{params, params_from_iter, types::Value};
use serde::Deserialize;

#[derive(Default, Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct IndexQuery {
    /// Decimal Unix nanoseconds, inclusive.
    pub start_ns: Option<String>,
    /// Decimal Unix nanoseconds, exclusive.
    pub end_ns: Option<String>,
    pub segment: Option<u32>,
    /// Native stream number within the selected segment.
    pub stream: Option<u32>,
    pub app: Option<String>,
    pub process: Option<String>,
    pub pid: Option<u32>,
    /// Exact DNS question, answer owner or TLS SNI (ASCII case insensitive).
    pub name: Option<String>,
    /// Continuation from next_cursor with the same selectors and sources.
    pub after: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct SearchPage {
    pub hits: Vec<Hit>,
    pub next_cursor: Option<String>,
    pub unavailable: Vec<Unavailable>,
    /// Open intervals between observed ranges, not proof of packet loss.
    pub gaps: Vec<Gap>,
    pub segments: Vec<Segment>,
}

#[derive(Debug, Serialize, JsonSchema, PartialEq)]
pub struct Unavailable {
    pub segment: u32,
    pub reason: String,
}
#[derive(Debug, Serialize, JsonSchema)]
pub struct Gap {
    pub after_ns: String,
    pub before_ns: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct Hit {
    pub segment: u32,
    pub sha256: String,
    pub frame: crate::FrameReference,
    pub time_ns: Option<String>,
    pub packet_index: Option<usize>,
    pub stream_id: Option<u32>,
    pub connection: Option<ConnectionSummary>,
    pub decode_error: Option<String>,
    pub names: Vec<String>,
    pub names_truncated: bool,
    pub app_candidate: Option<String>,
    pub effective_app_candidate: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ConnectionSummary {
    pub transport: String,
    pub endpoint_a: String,
    pub endpoint_b: String,
    pub packets: usize,
    pub captured_bytes: usize,
}

pub(super) fn record_tags(
    db: &Connection,
    seg: u32,
    d: &DecodedFrame,
    origin: &FrameOrigin,
    time: Option<i64>,
) -> Result<()> {
    let m = &origin.metadata;
    let mut statement = db.prepare_cached(
        "INSERT INTO tags VALUES(?,?,?,?,?,?)
        ON CONFLICT(kind,value,time_key,seg,number) DO UPDATE SET roles=roles | excluded.roles",
    )?;
    let mut add = |kind: &str, value: &str, role: i32| -> Result<()> {
        statement.execute(params![
            kind,
            value,
            time.unwrap_or(-1),
            seg,
            origin.frame_number,
            role
        ])?;
        Ok(())
    };
    for (role, reference) in [(1, &m.process), (2, &m.effective_process)] {
        if let ProcessReference::Observed { info, .. } = reference {
            add("pid", &info.pid.to_string(), role)?;
            if let Some(name) = &info.name {
                add("process", name, role)?;
            }
            if let Some(app) = crate::history::app_candidate(reference) {
                add("app", app, role)?;
            }
        }
    }
    match d.packet().layers().last() {
        Some(Layer::Dns(dns)) => {
            for name in dns
                .query_name
                .iter()
                .chain(dns.answers.iter().map(|a| &a.name))
            {
                add("name", &normalize(name), 3)?;
            }
        }
        Some(Layer::TlsClientHello(hello)) => {
            if let Some(name) = &hello.sni {
                add("name", &normalize(name), 3)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn timestamp(value: Option<&str>) -> Result<Option<i64>> {
    value
        .map(|s| {
            s.parse::<i64>()
                .ok()
                .filter(|n| *n >= 0)
                .ok_or(IndexError::Invalid("expected nonnegative Unix nanoseconds"))
        })
        .transpose()
}

fn gaps(segments: &[Segment], missing: &[Unavailable]) -> Result<Vec<Gap>> {
    let mut windows = Vec::new();
    for s in segments {
        if missing.iter().any(|u| u.segment == s.segment) {
            continue;
        }
        if let (Some(a), Some(b)) = (
            timestamp(s.first_ns.as_deref())?,
            timestamp(s.last_ns.as_deref())?,
        ) {
            windows.push((a, b));
        }
    }
    windows.sort_unstable();
    let mut end = None::<i64>;
    let mut gaps = Vec::new();
    for (a, b) in windows {
        if let Some(last) = end
            && last < a
        {
            gaps.push(Gap {
                after_ns: last.to_string(),
                before_ns: a.to_string(),
            });
        }
        end = Some(end.map_or(b, |t| t.max(b)));
    }
    Ok(gaps)
}

#[derive(Debug)]
struct Search {
    sql: String,
    params: Vec<Value>,
    token: String,
    limit: usize,
}

impl Search {
    fn new(
        index: &Index,
        q: &IndexQuery,
        missing: &[Unavailable],
        predicate: Option<&Predicate<'_>>,
    ) -> Result<Self> {
        let limit = q.limit.unwrap_or(100);
        if !(1..=1000).contains(&limit) {
            return Err(IndexError::Invalid("limit must be 1 to 1000"));
        }
        if q.stream.is_some() && q.segment.is_none() {
            return Err(IndexError::Invalid("stream requires a segment"));
        }
        if q.segment
            .is_some_and(|id| id as usize >= index.segments.len())
        {
            return Err(IndexError::Invalid("unknown segment"));
        }
        let start = timestamp(q.start_ns.as_deref())?;
        let end = timestamp(q.end_ns.as_deref())?;
        if start.zip(end).is_some_and(|(a, b)| a >= b) {
            return Err(IndexError::Invalid("empty time range"));
        }
        let selectors = IndexQuery {
            after: None,
            limit: None,
            ..q.clone()
        };
        let mut hash = Sha256::new();
        hash.update(index.segments[0].generation.id.as_bytes());
        hash.update(serde_json::to_vec(&selectors)?);
        for s in &index.segments {
            hash.update(s.sha256.as_bytes());
            hash.update(s.stamp.as_bytes());
        }
        hash.update(serde_json::to_vec(missing)?);
        if let Some(predicate) = predicate {
            predicate.bind_cursor(&mut hash)?;
        }
        let token = format!("{:x}", hash.finalize());
        let tags = [
            ("name", q.name.as_deref().map(normalize)),
            ("app", q.app.clone()),
            ("process", q.process.clone()),
            ("pid", q.pid.map(|v| v.to_string())),
        ];
        let mut filters = Vec::new();
        let mut params = Vec::new();
        let mut roles = Vec::new();
        let mut from = String::new();
        for (i, (kind, value)) in tags
            .into_iter()
            .filter_map(|(k, v)| v.map(|v| (k, v)))
            .enumerate()
        {
            if value.is_empty() {
                return Err(IndexError::Invalid("empty selector"));
            }
            let alias = format!("t{i}");
            if i == 0 {
                from.push_str("tags t0 CROSS JOIN frames f ON f.seg=t0.seg AND f.number=t0.number");
            } else {
                from.push_str(&format!(
                    " CROSS JOIN tags {alias} ON {alias}.seg=f.seg AND {alias}.number=f.number"
                ));
            }
            filters.push(format!("{alias}.kind=? AND {alias}.value=?"));
            params.push(Value::Text(kind.into()));
            params.push(Value::Text(value));
            roles.push(format!("{alias}.roles"));
        }
        let (order, clock) = if from.is_empty() {
            from.push_str("frames f");
            ("coalesce(f.ts,-1),f.seg,f.number", "coalesce(f.ts,-1)")
        } else {
            // A direct process and its delegate must never satisfy different
            // selectors on one another's behalf.
            filters.push(format!("({}) != 0", roles.join(" & ")));
            ("t0.time_key,t0.seg,t0.number", "t0.time_key")
        };
        if let Some(v) = start {
            filters.push(format!("{clock}>=?"));
            params.push(v.into());
        }
        if let Some(v) = end {
            filters.push(format!("{clock}>=0 AND {clock}<?"));
            params.push(v.into());
        }
        if let Some(v) = q.segment {
            filters.push("f.seg=?".into());
            params.push(v.into());
        }
        if let Some(v) = q.stream {
            filters.push("f.stream=?".into());
            params.push(v.into());
        }
        if let Some(predicate) = predicate {
            // The direct evaluator only receives successfully decoded frames.
            filters.push("f.packet IS NOT NULL".into());
            if let Some((sql, value)) = predicate.constraint() {
                filters.push(sql);
                params.push(value.into());
            }
        }
        if !missing.is_empty() {
            let ids = missing
                .iter()
                .map(|m| m.segment.to_string())
                .collect::<Vec<_>>()
                .join(",");
            filters.push(format!("f.seg NOT IN ({ids})"));
        }
        if let Some(after) = &q.after {
            let invalid = || IndexError::Invalid("invalid cursor or sources or selectors changed");
            let mut parts = after.split(':');
            if parts.next() != Some(token.as_str()) {
                return Err(invalid());
            }
            filters.push(format!("({order})>(?,?,?)"));
            for _ in 0..3 {
                params.push(
                    parts
                        .next()
                        .and_then(|s| s.parse::<i64>().ok())
                        .ok_or_else(invalid)?
                        .into(),
                );
            }
            if parts.next().is_some() {
                return Err(invalid());
            }
        }
        let conditions = if filters.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", filters.join(" AND "))
        };
        let sql=format!("SELECT f.seg,f.number,f.packet,f.stream,f.ts,f.record,f.cap,f.wire,f.ticks,f.error,c.origin
            FROM {from} CROSS JOIN contexts c ON c.id=f.context {conditions} ORDER BY {order} LIMIT ?");
        // Stream candidates until the extra *matching* row proves another page.
        let row_limit = if predicate.is_some() {
            -1
        } else {
            (limit + 1) as i64
        };
        params.push(row_limit.into());
        Ok(Self {
            sql,
            params,
            limit,
            token,
        })
    }
}

impl Index {
    fn unavailable(&self) -> Vec<Unavailable> {
        self.segments
            .iter()
            .filter_map(|s| {
                let reason = match std::fs::metadata(&s.path) {
                    Ok(meta) if stamp(&meta) == s.stamp => return None,
                    Ok(_) => "changed",
                    Err(e) if e.kind() == io::ErrorKind::NotFound => "missing",
                    Err(_) => "unreadable",
                };
                Some(Unavailable {
                    segment: s.segment,
                    reason: reason.into(),
                })
            })
            .collect()
    }

    pub fn query(&self, q: &IndexQuery) -> Result<SearchPage> {
        self.search(q, None)
    }

    pub(super) fn search(
        &self,
        q: &IndexQuery,
        mut predicate: Option<Predicate<'_>>,
    ) -> Result<SearchPage> {
        let unavailable = self.unavailable();
        if predicate.is_some()
            && let Some(s) = unavailable.first()
        {
            return Err(IndexError::Stale(s.segment));
        }
        let search = Search::new(self, q, &unavailable, predicate.as_ref())?;
        let mut stmt = self.db.prepare_cached(&search.sql)?;
        let mut rows = stmt.query(params_from_iter(search.params))?;
        let mut hits = Vec::new();
        let mut cursor = None;
        let mut more = false;
        while let Some(row) = rows.next()? {
            let segment: u32 = row.get(0)?;
            let s = self
                .segments
                .get(segment as usize)
                .ok_or(IndexError::Invalid("invalid segment"))?;
            let number: u64 = row.get(1)?;
            if let Some(predicate) = &mut predicate
                && !predicate.matches(self, s, number)?
            {
                continue;
            }
            if hits.len() == search.limit {
                more = true;
                break;
            }
            let ts: Option<i64> = row.get(4)?;
            let mut o: FrameOrigin = serde_json::from_str(&row.get::<_, String>(10)?)?;
            o.frame_number = number;
            o.record_offset = row.get(5)?;
            if let Some(clock) = &mut o.clock {
                clock.ticks = row.get::<_, i64>(8)? as u64;
            }
            let stream_id: Option<u32> = row.get(3)?;
            let connection = stream_id
                .map(|id| self.connection(segment, id))
                .transpose()?;
            let mut names=self.db.prepare_cached("SELECT value FROM tags WHERE seg=? AND number=? AND kind='name' ORDER BY value LIMIT 33")?
                .query_map(params![segment,number],|r|r.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
            let names_truncated = names.len() > 32;
            names.truncate(32);
            hits.push(Hit {
                segment,
                sha256: s.sha256.clone(),
                frame: crate::FrameReference::from_origin(&o, row.get(6)?, row.get(7)?),
                time_ns: ts.map(|v| v.to_string()),
                packet_index: row.get(2)?,
                stream_id,
                connection,
                decode_error: row.get(9)?,
                names,
                names_truncated,
                app_candidate: crate::history::app_candidate(&o.metadata.process).map(String::from),
                effective_app_candidate: crate::history::app_candidate(
                    &o.metadata.effective_process,
                )
                .map(String::from),
            });
            cursor = Some(format!(
                "{}:{}:{}:{}",
                search.token,
                ts.unwrap_or(-1),
                segment,
                number
            ));
        }
        if !more {
            cursor = None;
        }
        let gaps = gaps(&self.segments, &unavailable)?;
        if self.unavailable() != unavailable {
            return Err(IndexError::Invalid(
                "segment availability changed during search",
            ));
        }
        Ok(SearchPage {
            hits,
            next_cursor: cursor,
            unavailable,
            gaps,
            segments: self.segments.clone(),
        })
    }

    fn connection(&self, seg: u32, id: u32) -> Result<ConnectionSummary> {
        let encoded: String = self
            .db
            .prepare_cached("SELECT summary FROM flows WHERE seg=? AND stream=?")?
            .query_row([seg, id], |r| r.get(0))?;
        let m: StreamMetadata = serde_json::from_str(&encoded)?;
        Ok(ConnectionSummary {
            transport: m.key.protocol_name().into(),
            endpoint_a: std::net::SocketAddr::new(m.key.addr_lo, m.key.port_lo).to_string(),
            endpoint_b: std::net::SocketAddr::new(m.key.addr_hi, m.key.port_hi).to_string(),
            packets: m.packet_count,
            captured_bytes: m.byte_count,
        })
    }
}
