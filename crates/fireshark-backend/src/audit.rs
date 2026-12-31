mod indexed;

/// Shared by saved cases and derived indexes.
pub(crate) const RULES_VERSION: &str = "native-audit-4";

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::SocketAddr;

use fireshark_core::{DecodeIssueKind, DecodedFrame, Layer};

use crate::analysis::AnalyzedCapture;

/// A security audit finding with evidence.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct Finding {
    pub id: String,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub summary: String,
    pub evidence: Vec<FindingEvidence>,
    pub escalated: bool,
    pub notes: Option<String>,
}

/// Evidence supporting a finding.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct FindingEvidence {
    pub packet_indexes: Vec<usize>,
    pub description: String,
}

const ISSUE_RATIO_THRESHOLD: f64 = 0.5;
const UNKNOWN_RATIO_THRESHOLD: f64 = 0.5;
const SCAN_FAN_OUT_THRESHOLD: usize = 5;
const MAX_EVIDENCE_PACKETS: usize = 100;
const SUSPICIOUS_PORTS: [u16; 5] = [23, 445, 2323, 3389, 5900];

pub(crate) const DNS_TUNNEL_LONG_LABEL_LEN: usize = 50;
const DNS_TUNNEL_UNIQUE_NAMES_THRESHOLD: usize = 50;
const DNS_TUNNEL_TXT_QUERY_THRESHOLD: usize = 10;
pub(crate) const NXDOMAIN_RCODE: u8 = 3;
const NXDOMAIN_THRESHOLD: usize = 20;

const RST_STORM_THRESHOLD: u16 = 3;
const HALF_OPEN_PACKET_THRESHOLD: usize = 10;
const SYN_FLAG: u8 = 0x02;
const ACK_FLAG: u8 = 0x10;
const FIN_FLAG: u8 = 0x01;
const RST_FLAG: u8 = 0x04;
const SYN_ACK_FLAGS: u8 = SYN_FLAG | ACK_FLAG;

/// Valid profile names that can be passed to `audit_with_profile`.
pub const VALID_PROFILES: &[&str] = &["security", "dns", "quality"];

pub struct AuditEngine;

impl AuditEngine {
    pub fn audit(capture: &AnalyzedCapture) -> Vec<Finding> {
        Self::audit_with_profile(capture, None)
    }

    pub fn audit_with_profile(capture: &AnalyzedCapture, profile: Option<&str>) -> Vec<Finding> {
        Self::run_with_rules(capture, profile, RuleSet::Current).0
    }

    pub(crate) fn run_with_rules(
        capture: &AnalyzedCapture,
        profile: Option<&str>,
        version: RuleSet,
    ) -> (Vec<Finding>, Vec<&'static str>) {
        let mut findings = Vec::new();
        let mut rules = Vec::new();

        let run_all = profile.is_none();
        let p = profile.unwrap_or("");

        // Quality profile: decode issues, unknown traffic
        if run_all || p == "quality" {
            rules.extend(["decode-issues", "unknown-traffic"]);
            if let Some(finding) = audit_decode_issues(capture, version) {
                findings.push(finding);
            }
            if let Some(finding) = audit_unknown_traffic(capture) {
                findings.push(finding);
            }
        }

        // Security profile: scan activity, suspicious ports, cleartext, connection anomalies
        if run_all || p == "security" {
            rules.extend([
                "scan-activity",
                "suspicious-ports",
                "cleartext",
                "connection-anomalies",
            ]);
            findings.extend(audit_scan_activity(capture));
            findings.extend(audit_suspicious_ports(capture));
            findings.extend(audit_cleartext(capture));
            findings.extend(audit_connection_anomalies(capture, version));
        }

        // DNS profile: DNS tunneling, NXDOMAIN storms
        if run_all || p == "dns" {
            rules.extend(["dns-tunneling", "nxdomain-storm"]);
            findings.extend(audit_dns_tunneling(capture, version));
            if let Some(finding) = audit_nxdomain_storm(capture, version) {
                findings.push(finding);
            }
        }

        (findings, rules)
    }
}

/// Rules of released versions, oldest first. Each one includes the differences
/// of those after it. The old ones are used only when verifying cases.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RuleSet {
    /// Up to v1.0.1 packets shortened by the recording counted as decode issues.
    V1,
    /// Up to v1.0.2 DNS answers counted as tunneling queries, the NXDOMAIN total
    /// ended at the evidence limit, a SYN and an ACK in separate packets counted
    /// as a completed handshake, and IPv6 addresses had no brackets before a port.
    V2,
    Current,
}

impl RuleSet {
    /// Whether a packet counts as a decode issue. Missing bytes are expected
    /// when the recording shortened the packet, but not other issues.
    pub(crate) fn has_issue(self, decoded: &DecodedFrame) -> bool {
        let frame = decoded.frame();
        let shortened = frame.captured_len() < frame.original_len();
        let mut issues = decoded.packet().issues().iter();
        issues.any(|issue| {
            self == Self::V1 || !shortened || *issue.kind() != DecodeIssueKind::Truncated
        })
    }
}

fn audit_decode_issues(capture: &AnalyzedCapture, version: RuleSet) -> Option<Finding> {
    let all_affected = capture
        .packets()
        .iter()
        .enumerate()
        .filter_map(|(index, packet)| version.has_issue(packet).then_some(index));

    let affected_count = all_affected.clone().count();

    let packet_indexes = all_affected.take(MAX_EVIDENCE_PACKETS).collect::<Vec<_>>();

    decode_finding(capture.packet_count(), affected_count, packet_indexes)
}

fn decode_finding(
    count: usize,
    affected_count: usize,
    packet_indexes: Vec<usize>,
) -> Option<Finding> {
    finding_for_ratio(
        RatioFindingSpec {
            id: "decode-issues",
            category: "decode_issues",
            severity: "high",
            title: "Decode issues affect a large share of packets",
            summary: "Packets contain malformed or truncated decode results that may indicate capture corruption or evasive traffic.",
            threshold: ISSUE_RATIO_THRESHOLD,
        },
        count,
        affected_count,
        packet_indexes,
    )
}

fn audit_unknown_traffic(capture: &AnalyzedCapture) -> Option<Finding> {
    let all_affected = capture
        .packets()
        .iter()
        .enumerate()
        .filter_map(|(index, packet)| {
            (packet.summary().protocol.eq_ignore_ascii_case("unknown")).then_some(index)
        });

    let affected_count = all_affected.clone().count();

    let packet_indexes = all_affected.take(MAX_EVIDENCE_PACKETS).collect::<Vec<_>>();

    unknown_finding(capture.packet_count(), affected_count, packet_indexes)
}

fn unknown_finding(
    count: usize,
    affected_count: usize,
    packet_indexes: Vec<usize>,
) -> Option<Finding> {
    finding_for_ratio(
        RatioFindingSpec {
            id: "unknown-traffic",
            category: "unknown_traffic",
            severity: "medium",
            title: "Unknown traffic dominates the capture",
            summary: "A large portion of packets could not be classified beyond the link layer, which reduces audit confidence.",
            threshold: UNKNOWN_RATIO_THRESHOLD,
        },
        count,
        affected_count,
        packet_indexes,
    )
}

fn audit_scan_activity(capture: &AnalyzedCapture) -> Vec<Finding> {
    let mut source_targets = BTreeMap::<String, BTreeMap<String, Vec<usize>>>::new();

    for (index, packet) in capture.packets().iter().enumerate() {
        let Some(source) = source_host(packet.packet().layers()) else {
            continue;
        };
        let Some(destination) = destination_host(packet.packet().layers()) else {
            continue;
        };

        let dest_indexes = source_targets
            .entry(source)
            .or_default()
            .entry(destination)
            .or_default();
        if dest_indexes.len() < MAX_EVIDENCE_PACKETS {
            dest_indexes.push(index);
        }
    }

    source_targets
        .into_iter()
        .filter_map(|(source, targets)| {
            if targets.len() < SCAN_FAN_OUT_THRESHOLD {
                return None;
            }

            let packet_indexes = scan_activity_evidence(&targets);

            scan_finding(source, targets.len(), packet_indexes)
        })
        .collect()
}

fn scan_finding(source: String, total: usize, packet_indexes: Vec<usize>) -> Option<Finding> {
    Some(Finding {
        id: format!("scan-activity-{source}"),
        severity: String::from("high"),
        category: String::from("scan_activity"),
        title: format!("Endpoint fan-out from {source} looks scan-like"),
        summary: format!(
            "{source} contacted {} distinct destinations in a single capture.",
            total
        ),
        evidence: vec![FindingEvidence {
            packet_indexes,
            description: format!("Observed fan-out to {} unique destination hosts.", total),
        }],
        escalated: false,
        notes: None,
    })
}

fn scan_activity_evidence(targets: &BTreeMap<String, Vec<usize>>) -> Vec<usize> {
    let mut packet_indexes = targets
        .values()
        .filter_map(|indexes| indexes.first().copied())
        .take(MAX_EVIDENCE_PACKETS)
        .collect::<Vec<_>>();

    if packet_indexes.len() == MAX_EVIDENCE_PACKETS {
        return packet_indexes;
    }

    packet_indexes.extend(
        targets
            .values()
            .flat_map(|indexes| indexes.iter().skip(1).copied())
            .take(MAX_EVIDENCE_PACKETS - packet_indexes.len()),
    );

    packet_indexes
}

fn audit_suspicious_ports(capture: &AnalyzedCapture) -> Vec<Finding> {
    let suspicious_ports = BTreeSet::from(SUSPICIOUS_PORTS);
    let mut ports = BTreeMap::<u16, Vec<usize>>::new();

    for (index, packet) in capture.packets().iter().enumerate() {
        let Some((_, destination_port)) = packet.packet().transport_ports() else {
            continue;
        };

        if suspicious_ports.contains(&destination_port) {
            let indexes = ports.entry(destination_port).or_default();
            if indexes.len() < MAX_EVIDENCE_PACKETS {
                indexes.push(index);
            }
        }
    }

    ports
        .into_iter()
        .map(|(port, packet_indexes)| port_finding(port, packet_indexes))
        .collect()
}

fn port_finding(port: u16, packet_indexes: Vec<usize>) -> Finding {
    Finding {
        id: format!("suspicious-port-{port}"),
        severity: String::from("medium"),
        category: String::from("suspicious_ports"),
        title: format!("Traffic observed on suspicious destination port {port}"),
        summary: format!(
            "The capture includes packets targeting destination port {port}, which commonly appears in audit findings."
        ),
        evidence: vec![FindingEvidence {
            packet_indexes,
            description: format!("Packets targeted destination port {port}."),
        }],
        escalated: false,
        notes: None,
    }
}

fn audit_cleartext(capture: &AnalyzedCapture) -> Vec<Finding> {
    let mut groups = BTreeMap::new();
    for (index, packet) in capture.packets().iter().enumerate() {
        if let Some(observation) = packet.packet().cleartext() {
            let indexes = groups.entry(observation).or_insert_with(Vec::new);
            if indexes.len() < MAX_EVIDENCE_PACKETS {
                indexes.push(index);
            }
        }
    }

    groups
        .into_iter()
        .map(|(observation, packet_indexes)| clear_finding(observation, packet_indexes))
        .collect()
}

fn clear_finding(
    observation: fireshark_core::CleartextObservation,
    packet_indexes: Vec<usize>,
) -> Finding {
    use fireshark_core::CleartextObservation::*;

    let (name, description, sensitive) = match observation {
        HttpRequest => ("http", "HTTP request", false),
        HttpAuthorization => ("http", "HTTP Basic or Bearer authorization header", true),
        FtpPass => ("ftp", "FTP PASS command", true),
        Pop3Pass => ("pop3", "POP3 PASS command", true),
        ImapLogin => ("imap", "IMAP LOGIN command", true),
        TelnetNegotiation => ("telnet", "Telnet option negotiation", false),
    };
    let (id, severity, category, summary) = if sensitive {
        (
            format!("cleartext-{name}"),
            "high",
            "cleartext_credentials",
            "An authentication field was visible in the capture. Its value is omitted and its validity is unknown.",
        )
    } else {
        (
            format!("cleartext-protocol-{name}"),
            "low",
            "cleartext_protocol",
            "The protocol was visible in the capture. This observation alone does not establish credential exposure.",
        )
    };
    Finding {
        id,
        severity: severity.into(),
        category: category.into(),
        title: format!("{description} observed in cleartext"),
        summary: summary.into(),
        evidence: vec![FindingEvidence {
            packet_indexes,
            description: description.into(),
        }],
        escalated: false,
        notes: None,
    }
}

fn audit_dns_tunneling(capture: &AnalyzedCapture, version: RuleSet) -> Vec<Finding> {
    struct SourceStats {
        unique_names: HashSet<String>,
        long_label_count: usize,
        txt_query_count: usize,
        packet_indexes: Vec<usize>,
    }

    let mut sources: BTreeMap<String, SourceStats> = BTreeMap::new();

    for (index, packet) in capture.packets().iter().enumerate() {
        // An answer repeats the name that the client chose.
        let has_query = packet.packet().layers().iter().any(
            |l| matches!(l, Layer::Dns(dns) if !dns.is_response || version < RuleSet::Current),
        );
        if !has_query {
            continue;
        }

        let Some(source) = source_host(packet.packet().layers()) else {
            continue;
        };

        let stats = sources.entry(source).or_insert_with(|| SourceStats {
            unique_names: HashSet::new(),
            long_label_count: 0,
            txt_query_count: 0,
            packet_indexes: Vec::new(),
        });

        if stats.packet_indexes.len() < MAX_EVIDENCE_PACKETS {
            stats.packet_indexes.push(index);
        }

        for layer in packet.packet().layers() {
            if let Layer::Dns(dns) = layer {
                if let Some(ref name) = dns.query_name {
                    stats.unique_names.insert(name.clone());
                    if name
                        .split('.')
                        .any(|segment| segment.len() > DNS_TUNNEL_LONG_LABEL_LEN)
                    {
                        stats.long_label_count += 1;
                    }
                }
                if dns.query_type == Some(16) {
                    stats.txt_query_count += 1;
                }
            }
        }
    }

    sources
        .into_iter()
        .filter_map(|(source, stats)| {
            dns_finding(
                source,
                stats.unique_names.len(),
                stats.long_label_count,
                stats.txt_query_count,
                stats.packet_indexes,
            )
        })
        .collect()
}

fn dns_finding(
    source: String,
    unique_names: usize,
    long_label_count: usize,
    txt_query_count: usize,
    packet_indexes: Vec<usize>,
) -> Option<Finding> {
    let mut indicators = Vec::new();

    if unique_names > DNS_TUNNEL_UNIQUE_NAMES_THRESHOLD {
        indicators.push(format!(
            "{} unique query names (threshold: {})",
            unique_names, DNS_TUNNEL_UNIQUE_NAMES_THRESHOLD
        ));
    }
    if long_label_count > 0 {
        indicators.push(format!(
            "{} queries with labels longer than {} characters",
            long_label_count, DNS_TUNNEL_LONG_LABEL_LEN
        ));
    }
    if txt_query_count > DNS_TUNNEL_TXT_QUERY_THRESHOLD {
        indicators.push(format!(
            "{} TXT queries (threshold: {})",
            txt_query_count, DNS_TUNNEL_TXT_QUERY_THRESHOLD
        ));
    }

    if indicators.is_empty() {
        return None;
    }

    Some(Finding {
        id: format!("dns-tunneling-{source}"),
        severity: String::from("high"),
        category: String::from("dns_tunneling"),
        title: format!("Possible DNS tunneling activity from {source}"),
        summary: format!(
            "DNS traffic from {source} exhibits indicators of tunneling: {}.",
            indicators.join("; ")
        ),
        evidence: vec![FindingEvidence {
            packet_indexes,
            description: format!("DNS queries from {source} with tunneling indicators."),
        }],
        escalated: false,
        notes: None,
    })
}

fn audit_nxdomain_storm(capture: &AnalyzedCapture, version: RuleSet) -> Option<Finding> {
    let mut packet_indexes: Vec<usize> = capture
        .packets()
        .iter()
        .enumerate()
        .filter_map(|(index, packet)| {
            let dns = packet.packet().layers().iter().find_map(|l| match l {
                Layer::Dns(d) => Some(d),
                _ => None,
            })?;
            (dns.is_response && dns.rcode == NXDOMAIN_RCODE).then_some(index)
        })
        .collect();
    let total = packet_indexes.len();
    packet_indexes.truncate(MAX_EVIDENCE_PACKETS);
    let count = match version {
        RuleSet::Current => total,
        _ => packet_indexes.len(),
    };

    nx_finding(count, packet_indexes)
}

fn nx_finding(nxdomain_count: usize, packet_indexes: Vec<usize>) -> Option<Finding> {
    if nxdomain_count < NXDOMAIN_THRESHOLD {
        return None;
    }

    Some(Finding {
        id: String::from("nxdomain-storm"),
        severity: String::from("high"),
        category: String::from("dns_anomaly"),
        title: format!(
            "High NXDOMAIN rate: {} responses with RCODE 3 (possible DGA/malware)",
            nxdomain_count
        ),
        summary: format!(
            "The capture contains {} DNS responses with RCODE NXDOMAIN, \
             which may indicate domain generation algorithm (DGA) activity, \
             malware beaconing to non-existent domains, or DNS enumeration.",
            nxdomain_count
        ),
        evidence: vec![FindingEvidence {
            packet_indexes,
            description: format!("{nxdomain_count} NXDOMAIN responses observed."),
        }],
        escalated: false,
        notes: None,
    })
}

fn audit_connection_anomalies(capture: &AnalyzedCapture, version: RuleSet) -> Vec<Finding> {
    let mut findings = Vec::new();

    for meta in capture.streams() {
        connection_findings(
            meta,
            version,
            || stream_evidence_indexes(capture, meta.id),
            &mut findings,
        );
    }

    findings
}

fn connection_findings(
    meta: &fireshark_core::StreamMetadata,
    version: RuleSet,
    evidence: impl Fn() -> Vec<usize>,
    findings: &mut Vec<Finding>,
) {
    // Only inspect TCP streams (protocol 6).
    if meta.key.protocol != 6 {
        return;
    }

    let id = meta.id;
    let endpoint = |addr, port| match version {
        RuleSet::Current => SocketAddr::new(addr, port).to_string(),
        _ => format!("{addr}:{port}"),
    };
    let endpoint_a = endpoint(meta.key.addr_lo, meta.key.port_lo);
    let endpoint_b = endpoint(meta.key.addr_hi, meta.key.port_hi);

    // Incomplete handshake: SYN seen but no SYN+ACK packet observed.
    if meta.tcp_flags_seen & SYN_FLAG != 0 && !meta.syn_ack_seen {
        let packet_indexes = evidence();
        findings.push(Finding {
            id: format!("incomplete-handshake-{id}"),
            severity: String::from("medium"),
            category: String::from("connection_anomaly"),
            title: format!(
                "Incomplete TCP handshake on stream {id} ({endpoint_a} \u{2194} {endpoint_b})"
            ),
            summary: format!(
                "Stream {id} contains a SYN but no SYN+ACK was observed, \
                     indicating an incomplete TCP handshake."
            ),
            evidence: vec![FindingEvidence {
                packet_indexes,
                description: format!("Packets from stream {id} with incomplete handshake."),
            }],
            escalated: false,
            notes: None,
        });
    }

    // RST storm: many RST packets on the same stream.
    if meta.rst_count >= RST_STORM_THRESHOLD {
        let packet_indexes = evidence();
        findings.push(Finding {
            id: format!("rst-storm-{id}"),
            severity: String::from("medium"),
            category: String::from("connection_anomaly"),
            title: format!("RST storm on stream {id} ({} RST packets)", meta.rst_count),
            summary: format!(
                "Stream {id} contains {} RST packets, which may indicate \
                     a connection teardown storm or port scanning.",
                meta.rst_count
            ),
            evidence: vec![FindingEvidence {
                packet_indexes,
                description: format!("Packets from stream {id} exhibiting RST storm behavior."),
            }],
            escalated: false,
            notes: None,
        });
    }

    // Half-open: handshake completed (SYN+ACK seen) but no FIN or RST,
    // with a significant number of packets.
    let handshake = match version {
        RuleSet::Current => meta.syn_ack_seen,
        _ => meta.tcp_flags_seen & SYN_ACK_FLAGS == SYN_ACK_FLAGS,
    };
    if handshake
        && meta.tcp_flags_seen & FIN_FLAG == 0
        && meta.tcp_flags_seen & RST_FLAG == 0
        && meta.packet_count >= HALF_OPEN_PACKET_THRESHOLD
    {
        let packet_indexes = evidence();
        findings.push(Finding {
            id: format!("half-open-{id}"),
            severity: String::from("low"),
            category: String::from("connection_anomaly"),
            title: format!(
                "Half-open connection on stream {id} ({} packets, no FIN/RST)",
                meta.packet_count
            ),
            summary: format!(
                "Stream {id} exchanged {} packets after the handshake \
                     but was never closed with FIN or RST.",
                meta.packet_count
            ),
            evidence: vec![FindingEvidence {
                packet_indexes,
                description: format!("Packets from stream {id} with no connection teardown."),
            }],
            escalated: false,
            notes: None,
        });
    }
}

fn stream_evidence_indexes(capture: &AnalyzedCapture, stream_id: u32) -> Vec<usize> {
    capture
        .packets()
        .iter()
        .enumerate()
        .filter(|(_, pkt)| pkt.stream_id() == Some(stream_id))
        .map(|(i, _)| i)
        .take(MAX_EVIDENCE_PACKETS)
        .collect()
}

struct RatioFindingSpec {
    id: &'static str,
    category: &'static str,
    severity: &'static str,
    title: &'static str,
    summary: &'static str,
    threshold: f64,
}

fn finding_for_ratio(
    spec: RatioFindingSpec,
    packet_count: usize,
    affected_count: usize,
    packet_indexes: Vec<usize>,
) -> Option<Finding> {
    if packet_count == 0 {
        return None;
    }

    let ratio = affected_count as f64 / packet_count as f64;
    if ratio < spec.threshold {
        return None;
    }

    Some(Finding {
        id: spec.id.to_string(),
        severity: spec.severity.to_string(),
        category: spec.category.to_string(),
        title: spec.title.to_string(),
        summary: spec.summary.to_string(),
        evidence: vec![FindingEvidence {
            packet_indexes,
            description: format!(
                "{} affected {:.0}% of packets in the capture.",
                spec.category,
                ratio * 100.0
            ),
        }],
        escalated: false,
        notes: None,
    })
}

pub(crate) fn source_host(layers: &[Layer]) -> Option<String> {
    layers.iter().find_map(|layer| match layer {
        Layer::Ipv4(layer) => Some(layer.source.to_string()),
        Layer::Ipv6(layer) => Some(layer.source.to_string()),
        _ => None,
    })
}

pub(crate) fn destination_host(layers: &[Layer]) -> Option<String> {
    layers.iter().find_map(|layer| match layer {
        Layer::Ipv4(layer) => Some(layer.destination.to_string()),
        Layer::Ipv6(layer) => Some(layer.destination.to_string()),
        _ => None,
    })
}
