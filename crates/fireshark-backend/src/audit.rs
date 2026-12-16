use std::collections::{BTreeMap, HashMap, HashSet};

use fireshark_core::Layer;

use crate::analysis::AnalyzedCapture;

/// A security audit finding with evidence.
#[derive(Debug, Clone)]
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
#[derive(Debug, Clone)]
pub struct FindingEvidence {
    pub packet_indexes: Vec<usize>,
    pub description: String,
}

const ISSUE_RATIO_THRESHOLD: f64 = 0.5;
const UNKNOWN_RATIO_THRESHOLD: f64 = 0.5;
const SCAN_FAN_OUT_THRESHOLD: usize = 5;
const MAX_EVIDENCE_PACKETS: usize = 100;
const SUSPICIOUS_PORTS: [u16; 5] = [23, 445, 2323, 3389, 5900];

const CLEARTEXT_PORTS: [(u16, &str); 5] = [
    (21, "FTP"),
    (23, "Telnet"),
    (80, "HTTP"),
    (110, "POP3"),
    (143, "IMAP"),
];

const DNS_TUNNEL_LONG_LABEL_LEN: usize = 50;
const DNS_TUNNEL_UNIQUE_NAMES_THRESHOLD: usize = 50;
const DNS_TUNNEL_TXT_QUERY_THRESHOLD: usize = 10;
const NXDOMAIN_RCODE: u8 = 3;
const NXDOMAIN_THRESHOLD: usize = 20;

const RST_STORM_THRESHOLD: u16 = 3;
const HALF_OPEN_PACKET_THRESHOLD: usize = 10;
const SYN_FLAG: u8 = 0x02;
const FIN_FLAG: u8 = 0x01;
const RST_FLAG: u8 = 0x04;

/// Valid profile names that can be passed to `audit_with_profile`.
pub const VALID_PROFILES: &[&str] = &["security", "dns", "quality"];

pub struct AuditEngine;

impl AuditEngine {
    pub fn audit(capture: &AnalyzedCapture) -> Vec<Finding> {
        Self::audit_with_profile(capture, None)
    }

    pub fn audit_with_profile(capture: &AnalyzedCapture, profile: Option<&str>) -> Vec<Finding> {
        let mut findings = Vec::new();

        let run_all = profile.is_none();
        let p = profile.unwrap_or("");

        // Quality profile: decode issues, unknown traffic
        if run_all || p == "quality" {
            if let Some(finding) = audit_decode_issues(capture) {
                findings.push(finding);
            }
            if let Some(finding) = audit_unknown_traffic(capture) {
                findings.push(finding);
            }
        }

        // Security profile: scan activity, suspicious ports, cleartext, connection anomalies
        if run_all || p == "security" {
            findings.extend(audit_scan_activity(capture));
            let ports = port_evidence(capture);
            findings.extend(audit_suspicious_ports(&ports));
            findings.extend(audit_cleartext_credentials(&ports));
            findings.extend(audit_connection_anomalies(capture));
        }

        // DNS profile: DNS tunneling, NXDOMAIN storms
        if run_all || p == "dns" {
            findings.extend(audit_dns_tunneling(capture));
            if let Some(finding) = audit_nxdomain_storm(capture) {
                findings.push(finding);
            }
        }

        findings
    }
}

/// Keep the total accurate even after the evidence sample is full.
fn count_with_evidence(indexes: impl Iterator<Item = usize>) -> (usize, Vec<usize>) {
    let mut sample = Vec::new();
    let count = indexes
        .inspect(|&i| {
            if sample.len() < MAX_EVIDENCE_PACKETS {
                sample.push(i);
            }
        })
        .count();
    (count, sample)
}

fn audit_decode_issues(capture: &AnalyzedCapture) -> Option<Finding> {
    let all_affected = capture
        .packets()
        .iter()
        .enumerate()
        .filter_map(|(index, packet)| (!packet.packet().issues().is_empty()).then_some(index));

    let (affected_count, packet_indexes) = count_with_evidence(all_affected);

    finding_for_ratio(
        RatioFindingSpec {
            id: "decode-issues",
            category: "decode_issues",
            severity: "high",
            title: "Decode issues affect a large share of packets",
            summary: "Packets contain malformed or truncated decode results that may indicate capture corruption or evasive traffic.",
            threshold: ISSUE_RATIO_THRESHOLD,
        },
        capture.packet_count(),
        affected_count,
        packet_indexes,
    )
}

fn audit_unknown_traffic(capture: &AnalyzedCapture) -> Option<Finding> {
    let all_affected = capture
        .packets()
        .iter()
        .enumerate()
        .filter_map(|(index, packet)| (packet.packet().protocol() == "Unknown").then_some(index));

    let (affected_count, packet_indexes) = count_with_evidence(all_affected);

    finding_for_ratio(
        RatioFindingSpec {
            id: "unknown-traffic",
            category: "unknown_traffic",
            severity: "medium",
            title: "Unknown traffic dominates the capture",
            summary: "A large portion of packets could not be classified beyond the link layer, which reduces audit confidence.",
            threshold: UNKNOWN_RATIO_THRESHOLD,
        },
        capture.packet_count(),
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

            Some(Finding {
                id: format!("scan-activity-{source}"),
                severity: String::from("high"),
                category: String::from("scan_activity"),
                title: format!("Endpoint fan-out from {source} looks scan-like"),
                summary: format!(
                    "{source} contacted {} distinct destinations in a single capture.",
                    targets.len()
                ),
                evidence: vec![FindingEvidence {
                    packet_indexes,
                    description: format!(
                        "Observed fan-out to {} unique destination hosts.",
                        targets.len()
                    ),
                }],
                escalated: false,
                notes: None,
            })
        })
        .collect()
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

fn port_evidence(capture: &AnalyzedCapture) -> BTreeMap<u16, Vec<usize>> {
    let mut ports = BTreeMap::<u16, Vec<usize>>::new();

    for (index, packet) in capture.packets().iter().enumerate() {
        let Some((_, destination_port)) = packet.packet().transport_ports() else {
            continue;
        };

        if SUSPICIOUS_PORTS.contains(&destination_port)
            || CLEARTEXT_PORTS.iter().any(|&(p, _)| p == destination_port)
        {
            let indexes = ports.entry(destination_port).or_default();
            if indexes.len() < MAX_EVIDENCE_PACKETS {
                indexes.push(index);
            }
        }
    }

    ports
}

fn audit_suspicious_ports(ports: &BTreeMap<u16, Vec<usize>>) -> Vec<Finding> {
    ports.iter()
        .filter(|(port, _)| SUSPICIOUS_PORTS.contains(port))
        .map(|(port, packet_indexes)| Finding {
            id: format!("suspicious-port-{port}"),
            severity: String::from("medium"),
            category: String::from("suspicious_ports"),
            title: format!("Traffic observed on suspicious destination port {port}"),
            summary: format!(
                "The capture includes packets targeting destination port {port}, which commonly appears in audit findings."
            ),
            evidence: vec![FindingEvidence {
                packet_indexes: packet_indexes.clone(),
                description: format!("Packets targeted destination port {port}."),
            }],
            escalated: false,
            notes: None,
        })
        .collect()
}

fn audit_cleartext_credentials(ports: &BTreeMap<u16, Vec<usize>>) -> Vec<Finding> {
    CLEARTEXT_PORTS
        .into_iter()
        .filter_map(|(port, name)| ports.get(&port).map(|indexes| (port, name, indexes)))
        .map(|(port, name, packet_indexes)| {
            let lower_name = name.to_lowercase();
            Finding {
                id: format!("cleartext-{lower_name}"),
                severity: String::from("high"),
                category: String::from("cleartext_credentials"),
                title: format!("{name} traffic on port {port} may expose credentials in cleartext"),
                summary: format!(
                    "{name} transmits data without encryption. Credentials, session tokens, \
                     and other sensitive information sent over port {port} can be intercepted \
                     by anyone with network access."
                ),
                evidence: vec![FindingEvidence {
                    packet_indexes: packet_indexes.clone(),
                    description: format!("Packets targeted {name} destination port {port}."),
                }],
                escalated: false,
                notes: None,
            }
        })
        .collect()
}

fn audit_dns_tunneling(capture: &AnalyzedCapture) -> Vec<Finding> {
    #[derive(Default)]
    struct SourceStats<'a> {
        unique_names: HashSet<&'a str>,
        long_label_count: usize,
        txt_query_count: usize,
        packet_indexes: Vec<usize>,
    }

    let mut sources: BTreeMap<String, SourceStats> = BTreeMap::new();

    for (index, packet) in capture.packets().iter().enumerate() {
        let Some(dns) = packet
            .packet()
            .layers()
            .iter()
            .find_map(|layer| match layer {
                Layer::Dns(dns) if !dns.is_response => Some(dns),
                _ => None,
            })
        else {
            continue;
        };
        let Some(source) = source_host(packet.packet().layers()) else {
            continue;
        };
        let stats = sources.entry(source).or_default();
        if stats.packet_indexes.len() < MAX_EVIDENCE_PACKETS {
            stats.packet_indexes.push(index);
        }
        if let Some(name) = dns.query_name.as_deref() {
            stats.unique_names.insert(name);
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

    sources
        .into_iter()
        .filter_map(|(source, stats)| {
            let mut indicators = Vec::new();

            if stats.unique_names.len() > DNS_TUNNEL_UNIQUE_NAMES_THRESHOLD {
                indicators.push(format!(
                    "{} unique query names (threshold: {})",
                    stats.unique_names.len(),
                    DNS_TUNNEL_UNIQUE_NAMES_THRESHOLD
                ));
            }
            if stats.long_label_count > 0 {
                indicators.push(format!(
                    "{} queries with labels longer than {} characters",
                    stats.long_label_count, DNS_TUNNEL_LONG_LABEL_LEN
                ));
            }
            if stats.txt_query_count > DNS_TUNNEL_TXT_QUERY_THRESHOLD {
                indicators.push(format!(
                    "{} TXT queries (threshold: {})",
                    stats.txt_query_count, DNS_TUNNEL_TXT_QUERY_THRESHOLD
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
                    packet_indexes: stats.packet_indexes,
                    description: format!("DNS queries from {source} with tunneling indicators."),
                }],
                escalated: false,
                notes: None,
            })
        })
        .collect()
}

fn audit_nxdomain_storm(capture: &AnalyzedCapture) -> Option<Finding> {
    let responses = capture
        .packets()
        .iter()
        .enumerate()
        .filter_map(|(index, packet)| {
            packet.packet().layers().iter().any(|layer| {
            matches!(layer, Layer::Dns(dns) if dns.is_response && dns.rcode == NXDOMAIN_RCODE)
        }).then_some(index)
        });
    let (nxdomain_count, packet_indexes) = count_with_evidence(responses);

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

fn audit_connection_anomalies(capture: &AnalyzedCapture) -> Vec<Finding> {
    let mut findings = Vec::new();

    let mut ranges = HashMap::new();
    for meta in capture.streams() {
        // Only inspect TCP streams (protocol 6).
        if meta.key.protocol != 6 {
            continue;
        }

        let id = meta.id;
        let start = findings.len();

        // Incomplete handshake: SYN seen but no SYN+ACK packet observed.
        if meta.tcp_flags_seen & SYN_FLAG != 0 && !meta.syn_ack_seen {
            let endpoint_a = std::net::SocketAddr::new(meta.key.addr_lo, meta.key.port_lo);
            let endpoint_b = std::net::SocketAddr::new(meta.key.addr_hi, meta.key.port_hi);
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
                    packet_indexes: Vec::new(),
                    description: format!("Packets from stream {id} with incomplete handshake."),
                }],
                escalated: false,
                notes: None,
            });
        }

        // RST storm: many RST packets on the same stream.
        if meta.rst_count >= RST_STORM_THRESHOLD {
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
                    packet_indexes: Vec::new(),
                    description: format!("Packets from stream {id} exhibiting RST storm behavior."),
                }],
                escalated: false,
                notes: None,
            });
        }

        // Half-open: handshake completed (SYN+ACK seen) but no FIN or RST,
        // with a significant number of packets.
        if meta.syn_ack_seen
            && meta.tcp_flags_seen & FIN_FLAG == 0
            && meta.tcp_flags_seen & RST_FLAG == 0
            && meta.packet_count >= HALF_OPEN_PACKET_THRESHOLD
        {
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
                    packet_indexes: Vec::new(),
                    description: format!("Packets from stream {id} with no connection teardown."),
                }],
                escalated: false,
                notes: None,
            });
        }
        if findings.len() > start {
            ranges.insert(id, start..findings.len());
        }
    }

    // Findings for a stream are contiguous. Fill their samples in a single pass.
    if !ranges.is_empty() {
        for (index, packet) in capture.packets().iter().enumerate() {
            let Some(range) = packet.stream_id().and_then(|id| ranges.get(&id)) else {
                continue;
            };
            for finding in &mut findings[range.clone()] {
                for evidence in &mut finding.evidence {
                    if evidence.packet_indexes.len() < MAX_EVIDENCE_PACKETS {
                        evidence.packet_indexes.push(index);
                    }
                }
            }
        }
    }
    findings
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

fn source_host(layers: &[Layer]) -> Option<String> {
    layers.iter().find_map(|layer| match layer {
        Layer::Ipv4(layer) => Some(layer.source.to_string()),
        Layer::Ipv6(layer) => Some(layer.source.to_string()),
        _ => None,
    })
}

fn destination_host(layers: &[Layer]) -> Option<String> {
    layers.iter().find_map(|layer| match layer {
        Layer::Ipv4(layer) => Some(layer.destination.to_string()),
        Layer::Ipv6(layer) => Some(layer.destination.to_string()),
        _ => None,
    })
}
