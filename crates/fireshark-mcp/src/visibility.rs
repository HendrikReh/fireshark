//! Operator-selected disclosure ceiling for a single MCP client.
//! Apply projections to owned views, before rmcp creates its JSON and text copies.
//! Neither a query nor a cached session can change this policy.
use crate::model::{
    DecodeIssueEntryView, EndpointCountView, LayerView, PacketDetailView, PacketSummaryView,
};
use fireshark_backend::{
    AnalyzedCapture, FrameReference, ProcessIdentity,
    history::History,
    index::{IndexError, SearchPage},
    services::{GroupKind, ServiceList, ServiceQuery, SortBy},
};
use fireshark_filter::{
    CompiledFilter,
    ast::Expr,
    catalog::{FieldId, Privacy},
};
use ring::{hmac, rand::SystemRandom};
use rmcp::{
    ErrorData,
    model::{CallToolResponse, MetaObject},
};
use serde::{Deserialize, Serialize};

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    Aggregate,
    Pseudonymous,
    Metadata,
    Forensic,
    // Preserve the interface of existing explicit grants. This gives no grants.
    #[default]
    Full,
}

#[derive(Default)]
pub(crate) struct Policy {
    profile: Visibility,
    content: bool,
    alias_key: Option<hmac::Key>,
}

pub(crate) const RESOURCE_LIMIT: rmcp::model::ErrorCode = rmcp::model::ErrorCode(-32001);

fn denied() -> ErrorData {
    ErrorData::invalid_params("operation not authorized by visibility profile", None)
}

impl Policy {
    pub fn new(profile: Visibility, content: bool) -> Result<Self, IndexError> {
        if content && profile != Visibility::Forensic {
            return Err(IndexError::Invalid(
                "allow_content requires forensic visibility",
            ));
        }
        let alias_key = if profile == Visibility::Pseudonymous {
            Some(
                hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
                    .map_err(|_| IndexError::Invalid("could not initialize aliases"))?,
            )
        } else {
            None
        };
        Ok(Self {
            profile,
            content,
            alias_key,
        })
    }

    pub fn full(&self) -> bool {
        self.profile == Visibility::Full
    }

    /// Restricted clients must opt in here for each new tool. A tool whose
    /// entire contract cannot be projected safely is denied before dispatch,
    /// including the audit cache, case replay, writes and monitor controls.
    pub fn authorize(&self, tool: &str) -> Result<(), ErrorData> {
        use Visibility::*;
        let allowed = match tool {
            "list_fields"
            | "open_capture"
            | "close_capture"
            | "describe_capture"
            | "summarize_protocols" => true,
            "top_endpoints" | "list_services" => self.profile != Aggregate,
            "list_packets" | "search_packets" | "list_streams" | "get_stream"
            | "list_decode_issues" | "process_history" | "query_index" => {
                matches!(self.profile, Metadata | Forensic | Full)
            }
            "get_packet" | "index_packet" => matches!(self.profile, Forensic | Full),
            _ => self.full(),
        };
        allowed.then_some(()).ok_or_else(denied)
    }

    /// Check every branch, even if a different condition would short-circuit.
    /// No string comparisons against capture-derived aliases or raw bytes.
    fn allows(&self, expr: &Expr<Option<FieldId>>) -> bool {
        use Expr::*;
        match expr {
            And(a, b) | Or(a, b) => self.allows(a) && self.allows(b),
            Not(a) => self.allows(a),
            FrameBytes { .. } => self.full(),
            HasProtocol(_) => true,
            Shorthand(_) => matches!(
                self.profile,
                Visibility::Metadata | Visibility::Forensic | Visibility::Full
            ),
            BareField(field) | Compare(field, ..) | Masked(field, ..) => {
                let Some(id) = field else {
                    return false;
                };
                match id.definition().privacy {
                    Privacy::Content => self.content || self.full(),
                    Privacy::Metadata | Privacy::Address | Privacy::Name | Privacy::Identifier => {
                        matches!(
                            self.profile,
                            Visibility::Metadata | Visibility::Forensic | Visibility::Full
                        )
                    }
                }
            }
        }
    }

    pub fn predicate(&self, text: &str) -> Result<CompiledFilter, ErrorData> {
        let filter = fireshark_filter::compile_known(text)
            .map_err(|e| ErrorData::invalid_params(format!("invalid filter: {e}"), None))?;
        if !self.full() && !self.allows(filter.expression()) {
            return Err(denied());
        }
        Ok(filter)
    }

    pub fn check_search(&self, text: Option<&str>) -> Result<(), ErrorData> {
        // Free text spans multiple fields outside the typed predicate catalog.
        if text.is_some() && !self.full() {
            return Err(denied());
        }
        Ok(())
    }

    pub fn check_services(&self, query: &mut ServiceQuery) -> Result<(), ErrorData> {
        if self.profile == Visibility::Pseudonymous {
            if query.name.is_some() || query.sort == Some(SortBy::Name) {
                return Err(denied());
            }
            // Only group totals are disclosed. Never render hidden rows.
            query.entry_offset = Some(usize::MAX);
        }
        Ok(())
    }

    /// Session IDs distinguish separate opens, even in one stdio process.
    /// Domain separation prevents a name in one class linking to another.
    fn alias(&self, session: &str, class: &str, value: &str) -> Result<String, ErrorData> {
        let key = self.alias_key.as_ref().ok_or_else(denied)?;
        let mut mac = hmac::Context::with_key(key);
        for part in [session, class, value] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part.as_bytes());
        }
        let digest = mac.sign();
        let mut id = [0; 16];
        id.copy_from_slice(&digest.as_ref()[..16]);
        Ok(format!("{class}-{:032x}", u128::from_be_bytes(id)))
    }

    pub fn endpoints(
        &self,
        session: &str,
        capture: &AnalyzedCapture,
        limit: usize,
    ) -> Result<Vec<EndpointCountView>, ErrorData> {
        match self.profile {
            Visibility::Aggregate => Ok(Vec::new()),
            Visibility::Pseudonymous => {
                // Use the alias for ties *before* pagination, never the address.
                let mut endpoints = capture
                    .endpoint_counts()
                    .iter()
                    .map(|(value, count)| {
                        Ok(EndpointCountView {
                            endpoint: self.alias(session, "host", value)?,
                            packet_count: *count,
                        })
                    })
                    .collect::<Result<Vec<_>, ErrorData>>()?;
                endpoints.sort_by(|a, b| {
                    b.packet_count
                        .cmp(&a.packet_count)
                        .then_with(|| a.endpoint.cmp(&b.endpoint))
                });
                endpoints.truncate(limit.min(crate::query::MAX_PAGE_SIZE));
                Ok(endpoints)
            }
            _ => Ok(crate::query::top_endpoints(capture, limit)),
        }
    }

    pub fn services(&self, session: &str, mut list: ServiceList) -> Result<ServiceList, ErrorData> {
        if self.full() || self.content {
            return Ok(list);
        }
        for group in &mut list.groups {
            if self.profile == Visibility::Pseudonymous {
                let domain = match group.kind {
                    GroupKind::App | GroupKind::UnknownApp => "app",
                    GroupKind::Address => "host",
                    _ => "service",
                };
                group.name = self.alias(session, domain, &group.name)?;
                group.candidates.clear();
                group.candidates_truncated = false;
                group.entries.clear();
                group.first_seen = None;
                group.last_seen = None;
            } else {
                for entry in &mut group.entries {
                    entry.requests.clear();
                    entry.total_requests = 0;
                    entry.lookup = None;
                }
            }
        }
        Ok(list)
    }

    pub fn packets(&self, packets: &mut [PacketSummaryView]) {
        if !self.full() {
            for packet in packets {
                if let Some(frame) = &mut packet.frame {
                    project_frame(frame);
                }
            }
        }
    }

    pub fn issues(&self, issues: &mut [DecodeIssueEntryView]) {
        if !self.full() {
            for issue in issues {
                if let Some(frame) = &mut issue.frame {
                    project_frame(frame);
                }
            }
        }
    }

    pub fn detail(&self, mut detail: PacketDetailView, segment: Option<u32>) -> PacketDetailView {
        if self.full() {
            return detail;
        }
        if let Some(frame) = &mut detail.frame {
            project_frame(frame);
            if let Some(segment) = segment {
                frame.source = format!("segment-{segment}");
            }
        }
        if !self.content {
            for layer in &mut detail.layers {
                match layer {
                    LayerView::Http { uri, reason, .. } => {
                        *uri = None;
                        *reason = None;
                    }
                    LayerView::Dns { answers, .. } => {
                        for answer in answers {
                            answer.data = "[withheld]".into();
                        }
                    }
                    _ => {}
                }
            }
        }
        detail
    }

    pub fn history(&self, mut history: History) -> History {
        if !self.full() {
            for row in &mut history.connections {
                project_identity(&mut row.process);
                project_identity(&mut row.effective_process);
            }
        }
        history
    }

    pub fn page(&self, mut page: SearchPage) -> SearchPage {
        if !self.full() {
            for segment in &mut page.segments {
                segment.source = format!("segment-{}", segment.segment);
            }
            for hit in &mut page.hits {
                project_frame(&mut hit.frame);
                hit.frame.source = format!("segment-{}", hit.segment);
                if let Some(error) = &mut hit.decode_error {
                    *error = "decode failed".into();
                }
            }
        }
        page
    }

    pub fn disclose(
        &self,
        response: Result<CallToolResponse, ErrorData>,
        page: Option<&mut fireshark_backend::budget::Reservation>,
    ) -> Result<CallToolResponse, ErrorData> {
        // Even parser/serde diagnostics can contain literals, paths or names.
        let mut response = if self.full() {
            response?
        } else {
            response.map_err(|e| if e.code == RESOURCE_LIMIT {
                ErrorData::new(RESOURCE_LIMIT, "analysis resource limit reached. Close sessions or ask the operator about storage limits", None)
            } else { denied() })?
        };
        let CallToolResponse::Complete(result) = &mut response else {
            return Err(denied());
        };
        if !self.full() && result.is_error == Some(true) {
            return Err(denied());
        }
        let meta = result.meta.get_or_insert_with(MetaObject::new);
        meta.0.insert(
            "fireshark/visibility".into(),
            serde_json::json!(self.profile),
        );
        meta.0.insert(
            "fireshark/applicationContent".into(),
            serde_json::json!(self.content || self.full()),
        );
        // Count the actual envelope, including the escaped JSON copy in the
        // text fallback. Stop at the limit without allocating a third copy.
        let limit = if self.full() { 64 << 20 } else { 8 << 20 };
        let mut remaining = DisclosureBudget(limit);
        if serde_json::to_writer(&mut remaining, result).is_err() {
            return Err(ErrorData::invalid_params(
                "result too large for disclosure",
                None,
            ));
        }
        if let Some(page) = page {
            let bytes = limit - remaining.0;
            page.grow(bytes.saturating_sub(page.bytes())).map_err(|_| {
                ErrorData::new(
                    RESOURCE_LIMIT,
                    "analysis byte budget exhausted. Request a smaller page",
                    None,
                )
            })?;
        }
        Ok(response)
    }
}

struct DisclosureBudget(usize);

impl std::io::Write for DisclosureBudget {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or_else(|| std::io::Error::other("disclosure limit reached"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn project_identity(identity: &mut ProcessIdentity) {
    if let ProcessIdentity::Observed { path, uuid, .. } = identity {
        *path = None;
        *uuid = None;
    }
}

fn project_frame(frame: &mut FrameReference) {
    frame.source = "capture".into();
    project_identity(&mut frame.process);
    project_identity(&mut frame.effective_process);
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::model::CallToolResult;

    #[test]
    fn oversized_results_are_denied_without_echoing_or_truncating_data() {
        let policy = Policy::new(Visibility::Metadata, false).unwrap();
        // Both copies separately fit the 8 MiB limit, together they do not.
        let data = serde_json::json!({"value":"private!".repeat(1 << 19)});
        let response = CallToolResult::structured(data);
        let err = policy.disclose(Ok(response.into()), None).unwrap_err();
        assert_eq!(err.message, "result too large for disclosure");
        assert!(err.data.is_none());
    }
}
