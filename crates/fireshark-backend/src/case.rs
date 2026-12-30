//! Deterministic, offline case handoff. No paths or commands are read from a case.
mod attestation;
pub use attestation::{
    AttestationInput, CaseAttestation, EvidenceReport, PublisherKey, ReplayStatus, SignatureStatus,
};

use std::borrow::Cow;
use std::collections::HashMap;

use fireshark_core::{
    DecodeIssueKind, DecodedFrame, Frame, FrameDecoder, Layer, Packet, StreamTracker,
};
use fireshark_dissectors::{CaptureDecodeError, CaptureDecoder};
use fireshark_filter::{CompiledFilter, FilterError, IPV6_PREFIX_VERSION, catalog::FIELD_VERSION};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::audit::RuleSet;
use crate::{AnalyzedCapture, AuditEngine, FrameReference, VALID_PROFILES};

const SCHEMA_VERSION: u32 = 2;
const ETHERNET_SCHEMA: u32 = 1;
// Keep new decode semantics independent of audit changes. Earlier rule
// generations also select the historical checksum, length and QUIC profiles.
const TCP_DNS_VERSION: u32 = 1;
const RULES_VERSION: &str = "native-audit-4";
/// Up to v1.0.1 and in v1.0.2. See [`RuleSet`]. These versions also read some
/// lengths differently, see [`CaptureDecoder::with_v1_0_2_lengths`], and filters,
/// see [`fireshark_filter::compile_v1_0_2`].
const RULES_V1: &str = "native-audit-1";
const RULES_V2: &str = "native-audit-2";
/// In v1.0.3, with the rules of today. See [`CaptureDecoder::with_v1_0_3_quic`].
const RULES_V3: &str = "native-audit-3";
// Both the original Ethernet exporter and the first schema 2 builds
// carried this workspace version.
const PRE_RC_TOOL: &str = "0.10.0";
const RC1_TOOL: &str = "1.0.0-rc.1";
const RC2_TOOL: &str = "1.0.0-rc.2";
const V1_0_TOOL: &str = "1.0.0";
const V1_0_1_TOOL: &str = "1.0.1";
const V1_0_2_TOOL: &str = "1.0.2";
const V1_0_3_TOOL: &str = "1.0.3";
const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Versions that also reported checksums of cut and offloaded packets, and
/// never those of ICMP.
const OLD_CHECKSUM_TOOLS: [&str; 4] = [PRE_RC_TOOL, RC1_TOOL, RC2_TOOL, V1_0_TOOL];

#[derive(Debug, Error)]
pub enum CaseError {
    #[error("case requires an original capture read to EOF")]
    MissingSource,
    #[error("invalid audit profile {0}")]
    Profile(String),
    #[error(transparent)]
    Filter(#[from] fireshark_filter::FilterError),
    #[error("unsupported case schema, tool or rule version")]
    Version,
    #[error("source SHA-256 mismatch")]
    SourceChanged,
    #[error("case replay differs from saved frame map, coverage, rules or findings")]
    Replay,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaseQuery {
    /// Audit profile over the entire capture, or all profiles when omitted.
    pub profile: Option<String>,
    /// Independent packet display filter, applied after analysis.
    pub filter: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaseManifest {
    pub schema_version: u32,
    pub tool_version: String,
    pub rules_version: String,
    /// Present only when the capture includes packet-local DNS over TCP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoder_version: Option<u32>,
    /// Present only when the query needs versioned filter field semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_version: Option<u32>,
    /// Present only when the filter grammar requires IPv6 prefixes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_version: Option<u32>,
    pub rules: Vec<String>,
    pub source_sha256: String,
    pub source_bytes: u64,
    pub query: CaseQuery,
    pub frames: Vec<CaseFrame>,
    pub capture_filters: Vec<CaptureFilter>,
    /// Null means no loss counters were reported. Counts may overlap.
    pub drop_reports: Option<Vec<DropReport>>,
    pub findings: Vec<CaseFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaptureFilter {
    pub section_id: u32,
    pub interface_id: u32,
    pub record_offset: u64,
    /// Original if_filter bytes, including the encoding discriminator.
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DropReport {
    pub section_id: u32,
    pub interface_id: u32,
    pub record_offset: u64,
    pub kind: String,
    pub count: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaseFrame {
    pub frame: FrameReference,
    pub packet_index: Option<usize>,
    pub stream_id: Option<u32>,
    pub matches_filter: bool,
    pub truncated: bool,
    pub decode_error: Option<String>,
    pub issues: Vec<CaseIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaseIssue {
    pub kind: String,
    pub offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaseFinding {
    pub id: String,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub summary: String,
    pub evidence: Vec<CaseEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaseEvidence {
    pub description: String,
    pub frame_numbers: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaseVerification {
    /// Whether replay succeeded, independent of any publisher attestation.
    pub verified: bool,
    pub source_sha256: String,
    pub frame_count: usize,
    pub findings: Vec<CaseFinding>,
    /// Opt in to the evidence report without changing legacy JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<EvidenceReport>,
}

fn has_tcp_dns(packet: &Packet) -> bool {
    matches!(packet.layers(), [.., Layer::Tcp(_), Layer::Dns(_)])
}

/// Rebuild the old analysis from retained bytes, before interface scoping, QUIC
/// dissection, joined TLS hellos and the current checksum and length rules. Always leave the
/// active analysis intact, including for a long-lived MCP session.
fn legacy_input(capture: &AnalyzedCapture) -> Result<AnalyzedCapture, CaseError> {
    let mut tracker = StreamTracker::new();
    let mut packets = Vec::with_capacity(capture.packet_count());
    for decoded in capture.packets() {
        let frame = decoded.frame();
        if frame.origin().is_none_or(|o| o.interface.link_type != 1) {
            return Err(CaseError::Replay);
        }
        let packet = fireshark_dissectors::decode_legacy_ethernet(frame.data())
            .map_err(|_| CaseError::Replay)?;
        let legacy = DecodedFrame::new(frame.clone(), packet);
        let id = tracker.assign_legacy(&legacy);
        packets.push(legacy.with_stream_id(id));
    }
    let mut result = AnalyzedCapture::from_packets_with_tracker(packets, tracker);
    result.source.clone_from(&capture.source);
    result.decode_failures.clone_from(&capture.decode_failures);
    Ok(result)
}

/// Decode the retained packets again, keeping their stream IDs.
fn redecode(
    capture: &AnalyzedCapture,
    mut decode: impl FnMut(&Frame) -> Result<Packet, CaptureDecodeError>,
) -> Result<AnalyzedCapture, CaseError> {
    let packets = capture
        .packets()
        .iter()
        .map(|decoded| {
            let packet = decode(decoded.frame()).map_err(|_| CaseError::Replay)?;
            Ok(DecodedFrame::new(decoded.frame().clone(), packet)
                .with_stream_id(decoded.stream_id()))
        })
        .collect::<Result<_, CaseError>>()?;
    let mut result = AnalyzedCapture::from_packets_with_tracker(packets, capture.tracker().clone());
    result.source.clone_from(&capture.source);
    result.decode_failures.clone_from(&capture.decode_failures);
    Ok(result)
}

/// Whether a manifest reports other checksum mismatches than this analysis.
fn checksums_differ(capture: &AnalyzedCapture, frames: &[CaseFrame]) -> bool {
    let kind = DecodeIssueKind::ChecksumMismatch;
    let label = kind.to_string();
    let current: HashMap<_, _> = capture
        .packets()
        .iter()
        .filter_map(|p| {
            let issues = p.packet().issues().iter();
            let count = issues.filter(|i| *i.kind() == kind).count();
            Some((p.frame().origin()?.frame_number, count))
        })
        .collect();
    frames.iter().any(|row| {
        let saved = row.issues.iter().filter(|i| i.kind == label).count();
        current
            .get(&row.frame.frame_number)
            .is_some_and(|&count| count != saved)
    })
}

/// Reproduce the analysis of schema 2 builds that decoded each segment on its
/// own, for a manifest that reports the start of a split TLS hello as truncated.
fn before_joined_hellos<'a>(
    capture: &'a AnalyzedCapture,
    frames: &[CaseFrame],
    decoder: &CaptureDecoder,
) -> Result<Cow<'a, AnalyzedCapture>, CaseError> {
    let split: HashMap<_, _> = capture
        .packets()
        .iter()
        .filter(|p| p.packet().hello_part().is_some())
        .filter_map(|p| Some((p.frame().origin()?.frame_number, p.packet().issues().len())))
        .collect();
    if !frames.iter().any(|row| {
        split
            .get(&row.frame.frame_number)
            .is_some_and(|&issues| row.issues.len() > issues)
    }) {
        return Ok(Cow::Borrowed(capture));
    }
    redecode(capture, |frame| decoder.decode_alone(frame)).map(Cow::Owned)
}

/// Link types that schema 2 builds recorded as unsupported before Wi-Fi, PPP
/// and Linux cooked headers were decoded.
const ADDED_LINKS: [u32; 6] = [9, 50, 105, 113, 127, 276];

/// Reproduce that analysis for a manifest that says it skipped these records.
fn before_added_links<'a>(
    capture: &'a AnalyzedCapture,
    frames: &[CaseFrame],
) -> Result<Cow<'a, AnalyzedCapture>, CaseError> {
    let error = |link| CaptureDecodeError::UnsupportedLinkType(link).to_string();
    // Not all of them were added in the same version.
    let skipped: Vec<_> = ADDED_LINKS
        .into_iter()
        .filter(|&link| {
            let error = error(link);
            frames
                .iter()
                .any(|row| row.frame.link_type == link && row.decode_error.as_ref() == Some(&error))
        })
        .collect();
    if skipped.is_empty() {
        return Ok(Cow::Borrowed(capture));
    }
    let unsupported = |frame: &FrameReference| {
        skipped
            .contains(&frame.link_type)
            .then(|| error(frame.link_type))
    };
    let mut failures = capture.decode_failures.clone();
    for (frame, error) in &mut failures {
        if let Some(old) = unsupported(frame) {
            *error = old;
        }
    }
    let mut tracker = StreamTracker::new();
    let mut packets = Vec::with_capacity(capture.packet_count());
    for decoded in capture.packets() {
        let frame = FrameReference::from_frame(decoded.frame()).ok_or(CaseError::MissingSource)?;
        if let Some(old) = unsupported(&frame) {
            failures.push((frame, old));
            continue;
        }
        let id = tracker.assign(decoded);
        packets.push(decoded.clone().with_stream_id(id));
    }
    let mut result = AnalyzedCapture::from_packets_with_tracker(packets, tracker);
    result.source.clone_from(&capture.source);
    result.decode_failures = failures;
    Ok(Cow::Owned(result))
}

/// Keep the compiled predicate paired with the exact query saved in the case.
pub struct PreparedCaseQuery {
    query: CaseQuery,
    filter: Option<CompiledFilter>,
}

impl CaseQuery {
    /// Validate a new query before reading any packets.
    pub fn prepare(self) -> Result<PreparedCaseQuery, CaseError> {
        self.prepare_with(fireshark_filter::compile_known)
    }

    fn prepare_with(
        self,
        compile: fn(&str) -> Result<CompiledFilter, FilterError>,
    ) -> Result<PreparedCaseQuery, CaseError> {
        if let Some(profile) = &self.profile
            && !VALID_PROFILES.contains(&profile.as_str())
        {
            return Err(CaseError::Profile(profile.clone()));
        }
        let filter = self.filter.as_deref().map(compile).transpose()?;
        Ok(PreparedCaseQuery {
            query: self,
            filter,
        })
    }
}

impl PreparedCaseQuery {
    pub fn export(self, capture: &AnalyzedCapture) -> Result<CaseManifest, CaseError> {
        CaseManifest::build(capture, self, RULES_VERSION)
    }
}

impl CaseManifest {
    pub fn export(capture: &AnalyzedCapture, query: CaseQuery) -> Result<Self, CaseError> {
        query.prepare()?.export(capture)
    }

    fn build(
        capture: &AnalyzedCapture,
        PreparedCaseQuery { query, filter }: PreparedCaseQuery,
        rules_version: &str,
    ) -> Result<Self, CaseError> {
        let source = capture.source.as_ref().ok_or(CaseError::MissingSource)?;
        let rule_set = match rules_version {
            RULES_V1 => RuleSet::V1,
            RULES_V2 => RuleSet::V2,
            _ => RuleSet::Current,
        };
        let mut frames = Vec::with_capacity(capture.packet_count() + capture.decode_failures.len());
        let mut decoder_version = None;
        for (index, packet) in capture.packets().iter().enumerate() {
            let frame =
                FrameReference::from_frame(packet.frame()).ok_or(CaseError::MissingSource)?;
            if has_tcp_dns(packet.packet()) {
                decoder_version = Some(TCP_DNS_VERSION);
            }
            frames.push(CaseFrame {
                truncated: frame.captured_len < frame.original_len,
                frame,
                packet_index: Some(index),
                stream_id: packet.stream_id(),
                matches_filter: filter
                    .as_ref()
                    .is_none_or(|expr| fireshark_filter::matches(expr, packet)),
                decode_error: None,
                issues: packet
                    .packet()
                    .issues()
                    .iter()
                    .map(|issue| CaseIssue {
                        kind: issue.kind().to_string(),
                        offset: issue.offset(),
                    })
                    .collect(),
            });
        }
        for (frame, error) in &capture.decode_failures {
            frames.push(CaseFrame {
                truncated: frame.captured_len < frame.original_len,
                frame: frame.clone(),
                packet_index: None,
                stream_id: None,
                matches_filter: false,
                decode_error: Some(error.clone()),
                issues: Vec::new(),
            });
        }
        if !capture.decode_failures.is_empty() {
            frames.sort_unstable_by_key(|row| row.frame.frame_number);
        }
        let (findings, rules) =
            AuditEngine::run_with_rules(capture, query.profile.as_deref(), rule_set);
        let findings = findings
            .into_iter()
            .map(|finding| CaseFinding {
                id: finding.id,
                severity: finding.severity,
                category: finding.category,
                title: finding.title,
                summary: finding.summary,
                evidence: finding
                    .evidence
                    .into_iter()
                    .map(|e| CaseEvidence {
                        description: e.description,
                        frame_numbers: capture.frame_numbers(&e.packet_indexes),
                    })
                    .collect(),
            })
            .collect();
        let capture_filters = source
            .reports
            .filters
            .iter()
            .map(|r| CaptureFilter {
                section_id: r.section_id,
                interface_id: r.interface_id,
                record_offset: r.record_offset,
                bytes: r.value.clone(),
            })
            .collect();
        let drop_reports = source
            .reports
            .drops
            .iter()
            .map(|r| DropReport {
                section_id: r.section_id,
                interface_id: r.interface_id,
                record_offset: r.record_offset,
                kind: r.value.0.into(),
                count: r.value.1.to_string(),
            })
            .collect::<Vec<_>>();
        Ok(Self {
            schema_version: SCHEMA_VERSION,
            tool_version: TOOL_VERSION.into(),
            rules_version: rules_version.into(),
            decoder_version,
            // Recompute the marker during replay, rather than copying an
            // unexpected version into the manifest we compare against.
            field_version: filter
                .as_ref()
                .and_then(fireshark_filter::required_field_version),
            filter_version: filter
                .as_ref()
                .and_then(fireshark_filter::required_filter_version),
            rules: rules.into_iter().map(String::from).collect(),
            source_sha256: source.sha256.clone(),
            source_bytes: source.bytes,
            query,
            frames,
            findings,
            capture_filters,
            drop_reports: (!drop_reports.is_empty()).then_some(drop_reports),
        })
    }

    pub fn verify(&self, capture: &AnalyzedCapture) -> Result<CaseVerification, CaseError> {
        let tool = self.tool_version.as_str();
        let old_checksums = OLD_CHECKSUM_TOOLS.contains(&tool);
        let supported = match (self.schema_version, self.rules_version.as_str()) {
            (ETHERNET_SCHEMA, RULES_V1) => tool == PRE_RC_TOOL,
            (SCHEMA_VERSION, RULES_V1) => old_checksums || tool == V1_0_1_TOOL,
            (SCHEMA_VERSION, RULES_V2) => tool == V1_0_2_TOOL,
            (SCHEMA_VERSION, RULES_V3) => tool == V1_0_3_TOOL,
            (SCHEMA_VERSION, RULES_VERSION) => tool == TOOL_VERSION,
            _ => false,
        };
        let supported_fields = match self.field_version {
            None => true,
            Some(FIELD_VERSION) => self.rules_version == RULES_VERSION,
            Some(_) => false,
        };
        let supported_decoder = match self.decoder_version {
            None => true,
            Some(TCP_DNS_VERSION) => self.rules_version == RULES_VERSION,
            Some(_) => false,
        };
        let supported_filter = match self.filter_version {
            None => true,
            Some(IPV6_PREFIX_VERSION) => self.rules_version == RULES_VERSION,
            Some(_) => false,
        };
        if !supported || !supported_fields || !supported_decoder || !supported_filter {
            return Err(CaseError::Version);
        }
        let source = capture.source.as_ref().ok_or(CaseError::MissingSource)?;
        if source.sha256 != self.source_sha256 || source.bytes != self.source_bytes {
            return Err(CaseError::SourceChanged);
        }
        // Old cases may contain predicates that new exports reject. Keep
        // their original type and field handling, including under negation.
        let query = self
            .query
            .clone()
            .prepare_with(match self.rules_version.as_str() {
                RULES_V1 | RULES_V2 => fireshark_filter::compile_v1_0_2,
                _ if self.filter_version.is_some() => fireshark_filter::compile_known,
                _ if self.field_version.is_none() => fireshark_filter::compile_v1_0_3,
                _ => fireshark_filter::compile_field_v1,
            })?;
        let (lengths, checksums, separate);
        let input = if self.schema_version == ETHERNET_SCHEMA {
            Cow::Owned(legacy_input(capture)?)
        } else {
            let mut decoder = CaptureDecoder::default();
            // An unmarked case could have been exported before DNS over TCP.
            // Avoid re-decoding unaffected captures or altering an open session.
            let historical = match self.rules_version.as_str() {
                RULES_VERSION
                    if self.decoder_version.is_some()
                        || !capture.packets().iter().any(|d| has_tcp_dns(d.packet())) =>
                {
                    None
                }
                RULES_VERSION => Some(CaptureDecoder::with_udp_dns_only()),
                RULES_V3 => Some(CaptureDecoder::with_v1_0_3_quic()),
                _ => Some(CaptureDecoder::with_v1_0_2_lengths()),
            };
            lengths = if let Some(previous) = historical {
                decoder = previous;
                Cow::Owned(redecode(capture, |frame| decoder.decode(frame))?)
            } else {
                Cow::Borrowed(capture)
            };
            checksums = if old_checksums && checksums_differ(&lengths, &self.frames) {
                decoder = CaptureDecoder::with_v1_0_checksums();
                Cow::Owned(redecode(capture, |frame| decoder.decode(frame))?)
            } else {
                Cow::Borrowed(&*lengths)
            };
            separate = before_joined_hellos(&checksums, &self.frames, &decoder)?;
            before_added_links(&separate, &self.frames)?
        };
        let mut replay = Self::build(&input, query, &self.rules_version)?;
        // Compare with the validated producer label while recomputing
        // all evidence, including the original rule set and source digest.
        replay.tool_version.clone_from(&self.tool_version);
        // Project the fresh result onto the evidence actually saved by v0.11.
        // Leave the supplied manifest untouched. A changed coordinate, query
        // result, stream assignment, rule or finding must still fail comparison.
        if self.schema_version == ETHERNET_SCHEMA {
            replay.schema_version = ETHERNET_SCHEMA;
            for row in &mut replay.frames {
                let frame = &mut row.frame;
                if frame.link_type != 1 {
                    return Err(CaseError::Replay);
                }
                frame.interface_name = None;
                frame.process = Default::default();
                frame.effective_process = Default::default();
                frame.direction = Default::default();
                frame.flow_id = None;
                frame.service_class = None;
                frame.metadata_flags = None;
                frame.trace_tag = None;
            }
        }
        // The digest identifies a source even if the recipient renamed the file.
        // Keep the original display label consistent across every exported record.
        if let Some(first) = self.frames.first() {
            if first.frame.source.len() > 1024 {
                return Err(CaseError::Replay);
            }
            for row in &mut replay.frames {
                row.frame.source.clone_from(&first.frame.source);
            }
        }
        if &replay != self {
            return Err(CaseError::Replay);
        }
        Ok(CaseVerification {
            verified: true,
            source_sha256: replay.source_sha256,
            frame_count: replay.frames.len(),
            findings: replay.findings,
            report: None,
        })
    }
}
