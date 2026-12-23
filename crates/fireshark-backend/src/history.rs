//! Offline process history over one immutable capture snapshot.
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::Duration;

use fireshark_core::{
    DecodedFrame, DnsAnswerData, FrameOrigin, HelloPart, Layer, PacketDirection, ProcessReference,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{AnalyzedCapture, ProcessIdentity};

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct HistoryQuery {
    /// Exact captured name. All identity selectors must match the same role.
    pub process: Option<String>,
    pub pid: Option<u32>,
    /// Candidate inferred from a captured .app path, without the .app suffix.
    pub app: Option<String>,
    /// direct, effective or either (default).
    pub role: Option<String>,
    pub section: Option<u32>,
    pub process_index: Option<u32>,
    pub offset: Option<usize>,
    /// Maximum connection rows, default 100 and maximum 1000.
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct History {
    pub source_sha256: String,
    pub coverage: Coverage,
    pub total_connections: usize,
    pub connections: Vec<Connection>,
}

#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
pub struct Coverage {
    pub decoded_frames: usize,
    pub skipped_frames: usize,
    pub direct_observed: usize,
    pub effective_observed: usize,
    pub either_observed: usize,
    pub missing_both: usize,
    pub ambiguous_frames: usize,
    pub unknown_direction: usize,
}

#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
pub struct Traffic {
    pub packets: usize,
    pub captured_bytes: u64,
    pub wire_bytes: u64,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Connection {
    pub section_id: u32,
    pub interface_id: u32,
    pub interface_name: Option<String>,
    pub stream_id: Option<u32>,
    pub flow_id: Option<u32>,
    pub transport: String,
    pub first_source: String,
    pub first_destination: String,
    pub process: ProcessIdentity,
    pub effective_process: ProcessIdentity,
    pub app_candidate: Option<String>,
    pub effective_app_candidate: Option<String>,
    pub inbound: Traffic,
    pub outbound: Traffic,
    pub unknown_direction: Traffic,
    pub first_seen_ns: Option<String>,
    pub last_seen_ns: Option<String>,
    pub duration_ns: Option<String>,
    pub outcome: &'static str,
    pub dns_candidates: Vec<DnsCandidate>,
    pub dns_candidates_truncated: bool,
    pub tls: Vec<TlsObservation>,
    pub quic: Vec<QuicObservation>,
    pub frame_numbers: Vec<u64>,
    pub packet_indexes: Vec<usize>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct DnsCandidate {
    pub name: String,
    pub address: String,
    pub ttl_seconds: u32,
    pub frame_number: u64,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct TlsObservation {
    pub frame_number: u64,
    pub hello: &'static str,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub versions: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct QuicObservation {
    pub frame_number: u64,
    pub version: u32,
    pub packet_type: &'static str,
    pub source_id: String,
    pub destination_id: String,
}

pub(crate) fn app_candidate(reference: &ProcessReference) -> Option<&str> {
    let ProcessReference::Observed { info, .. } = reference else {
        return None;
    };
    // An executable path suggests a containing bundle. No lookup of today's
    // process table or filesystem can establish historical ownership.
    let path = info.path.as_deref()?.strip_prefix('/')?;
    let (parent, _) = path.split_once(".app/")?;
    parent.rsplit('/').next().filter(|name| !name.is_empty())
}

impl HistoryQuery {
    fn matches_role(&self, reference: &ProcessReference) -> bool {
        let ProcessReference::Observed { index, info } = reference else {
            return false;
        };
        self.process
            .as_ref()
            .is_none_or(|n| info.name.as_ref() == Some(n))
            && self.pid.is_none_or(|pid| info.pid == pid)
            && self
                .app
                .as_deref()
                .is_none_or(|app| app_candidate(reference) == Some(app))
            && self.process_index.is_none_or(|i| *index == i)
    }

    fn matches(&self, o: &FrameOrigin) -> bool {
        if self.section.is_some_and(|s| o.section_id != s) {
            return false;
        }
        let m = &o.metadata;
        match self.role.as_deref() {
            Some("direct") => self.matches_role(&m.process),
            Some("effective") => self.matches_role(&m.effective_process),
            _ => {
                (self.process.is_none()
                    && self.pid.is_none()
                    && self.app.is_none()
                    && self.process_index.is_none())
                    || self.matches_role(&m.process)
                    || self.matches_role(&m.effective_process)
            }
        }
    }
}

impl Coverage {
    fn observe(&mut self, o: &FrameOrigin) {
        use ProcessReference::*;
        let m = &o.metadata;
        let direct = matches!(m.process, Observed { .. });
        let effective = matches!(m.effective_process, Observed { .. });
        self.direct_observed += usize::from(direct);
        self.effective_observed += usize::from(effective);
        self.either_observed += usize::from(direct || effective);
        self.missing_both += usize::from(m.process == Missing && m.effective_process == Missing);
        self.ambiguous_frames += usize::from(
            [&m.process, &m.effective_process]
                .iter()
                .any(|r| matches!(r, Invalid(_) | Unresolved(_) | Conflicting(..))),
        );
        self.unknown_direction += usize::from(m.direction == PacketDirection::Unknown);
    }
}

const MAX_CANDIDATES: usize = 32;

struct Resolution {
    time: Duration,
    candidate: DnsCandidate,
}

// Direction in the key is client -> answer address, independent of the resolver.
// The table never supplies process identities.
type DnsKey = (u32, u32, IpAddr, IpAddr);
#[derive(Default)]
struct DnsHistory(HashMap<DnsKey, BTreeMap<String, Resolution>>);

impl DnsHistory {
    fn observe(&mut self, frame: &DecodedFrame, o: &FrameOrigin) {
        let Some((_, client, 17)) = frame.packet().transport_endpoints() else {
            return;
        };
        let Some(Layer::Dns(dns)) = frame.packet().layers().last() else {
            return;
        };
        let Some(time) = frame.frame().timestamp() else {
            return;
        };
        if !dns.is_response || dns.rcode != 0 || o.metadata.direction == PacketDirection::Outbound {
            return;
        }
        for answer in &dns.answers {
            let address = match answer.data {
                DnsAnswerData::A(v) => IpAddr::V4(v),
                DnsAnswerData::Aaaa(v) => IpAddr::V6(v),
                _ => continue,
            };
            let names = self
                .0
                .entry((o.section_id, o.interface_id, client.ip(), address))
                .or_default();
            names.insert(
                answer.name.clone(),
                Resolution {
                    time,
                    candidate: DnsCandidate {
                        name: answer.name.clone(),
                        address: address.to_string(),
                        ttl_seconds: answer.ttl,
                        frame_number: o.frame_number,
                    },
                },
            );
        }
    }

    fn candidates(&self, frame: &DecodedFrame, o: &FrameOrigin) -> Vec<DnsCandidate> {
        let Some((src, dst, _)) = frame.packet().transport_endpoints() else {
            return vec![];
        };
        let Some(now) = frame.frame().timestamp() else {
            return vec![];
        };
        let (client, peer) = match o.metadata.direction {
            PacketDirection::Inbound => (dst, src),
            PacketDirection::Outbound => (src, dst),
            PacketDirection::Unknown => return vec![],
        };
        let key = (o.section_id, o.interface_id, client.ip(), peer.ip());
        self.0
            .get(&key)
            .into_iter()
            .flat_map(|names| names.values())
            .filter(|r| {
                now.checked_sub(r.time)
                    .is_some_and(|age| age.as_secs() < u64::from(r.candidate.ttl_seconds))
            })
            .take(MAX_CANDIDATES + 1)
            .map(|r| r.candidate.clone())
            .collect()
    }
}

struct Group {
    row: Connection,
    /// Rows for client and server hellos that continue in a later packet.
    started: [Option<usize>; 2],
    start: Option<Duration>,
    end: Option<Duration>,
}

impl Group {
    fn new(frame: &DecodedFrame, o: &FrameOrigin, dns: &DnsHistory) -> Self {
        let m = &o.metadata;
        let summary = frame.summary();
        let transport = match frame.packet().transport_endpoints() {
            Some((_, _, 6)) => "TCP".to_owned(),
            Some((_, _, 17)) => "UDP".to_owned(),
            _ => summary.protocol,
        };
        let mut dns_candidates = dns.candidates(frame, o);
        let dns_candidates_truncated = dns_candidates.len() > MAX_CANDIDATES;
        dns_candidates.truncate(MAX_CANDIDATES);
        let row = Connection {
            section_id: o.section_id,
            interface_id: o.interface_id,
            interface_name: o.interface.name.as_deref().map(str::to_owned),
            stream_id: frame.stream_id(),
            flow_id: m.flow_id,
            transport,
            first_source: summary.source,
            first_destination: summary.destination,
            process: (&m.process).into(),
            effective_process: (&m.effective_process).into(),
            app_candidate: app_candidate(&m.process).map(str::to_owned),
            effective_app_candidate: app_candidate(&m.effective_process).map(str::to_owned),
            inbound: Traffic::default(),
            outbound: Traffic::default(),
            unknown_direction: Traffic::default(),
            first_seen_ns: None,
            last_seen_ns: None,
            duration_ns: None,
            outcome: "traffic_observed",
            dns_candidates,
            dns_candidates_truncated,
            tls: vec![],
            quic: vec![],
            frame_numbers: vec![],
            packet_indexes: vec![],
        };
        Self {
            row,
            started: [None; 2],
            start: None,
            end: None,
        }
    }

    fn observe(&mut self, frame: &DecodedFrame, o: &FrameOrigin, index: usize) {
        let row = &mut self.row;
        let traffic = match o.metadata.direction {
            PacketDirection::Inbound => &mut row.inbound,
            PacketDirection::Outbound => &mut row.outbound,
            PacketDirection::Unknown => &mut row.unknown_direction,
        };
        traffic.packets += 1;
        traffic.wire_bytes += frame.frame().original_len() as u64;
        traffic.captured_bytes += frame.frame().captured_len() as u64;
        if let Some(ts) = frame.frame().timestamp() {
            self.start = Some(self.start.map_or(ts, |t| t.min(ts)));
            self.end = Some(self.end.map_or(ts, |t| t.max(ts)));
        }
        let frame_number = o.frame_number;
        row.frame_numbers.push(frame_number);
        row.packet_indexes.push(index);
        let mut tls = None;
        for layer in frame.packet().layers() {
            match layer {
                Layer::Tcp(tcp) => {
                    // A missing reply or a FIN is not proof of failure or full closure.
                    row.outcome = match (&tcp.flags, row.outcome) {
                        (_, "reset_observed") => "reset_observed",
                        (flags, _) if flags.rst => "reset_observed",
                        (_, "fin_observed") => "fin_observed",
                        (flags, _) if flags.fin => "fin_observed",
                        (flags, _) if flags.syn && flags.ack => "syn_ack_observed",
                        (flags, "traffic_observed") if flags.syn => "syn_observed",
                        (_, previous) => previous,
                    }
                }
                Layer::TlsClientHello(t) => {
                    tls = Some(TlsObservation {
                        frame_number,
                        hello: "client",
                        sni: t.sni.clone(),
                        alpn: t.alpn.clone(),
                        versions: if t.supported_versions.is_empty() {
                            vec![t.client_version]
                        } else {
                            t.supported_versions.clone()
                        },
                    })
                }
                Layer::TlsServerHello(t) => {
                    tls = Some(TlsObservation {
                        frame_number,
                        hello: "server",
                        sni: None,
                        alpn: t.alpn.iter().cloned().collect(),
                        versions: vec![t.selected_version.unwrap_or(t.server_version)],
                    })
                }
                Layer::Quic(q) => row.quic.push(QuicObservation {
                    frame_number,
                    version: q.version,
                    packet_type: q.packet_type,
                    source_id: q.source_id.clone(),
                    destination_id: q.destination_id.clone(),
                }),
                _ => {}
            }
        }
        let Some(tls) = tls else {
            return;
        };
        // List a split hello once, replacing its start with the joined one.
        let started = &mut self.started[usize::from(tls.hello == "server")];
        let part = frame.packet().hello_part();
        if part == Some(HelloPart::End)
            && let Some(i) = started.take()
        {
            row.tls[i] = tls;
            return;
        }
        if part == Some(HelloPart::Start) {
            *started = Some(row.tls.len());
        }
        row.tls.push(tls);
    }

    fn finish(mut self) -> Connection {
        if let (Some(first), Some(last)) = (self.start, self.end) {
            self.row.first_seen_ns = Some(first.as_nanos().to_string());
            self.row.last_seen_ns = Some(last.as_nanos().to_string());
            self.row.duration_ns = Some((last - first).as_nanos().to_string());
        }
        self.row
    }
}

/// Always compute coverage on the entire source. Filters select evidence rows,
/// so a DNS observation from a different process can remain a candidate.
pub fn history(capture: &AnalyzedCapture, query: &HistoryQuery) -> Result<History, &'static str> {
    if !matches!(
        query.role.as_deref(),
        None | Some("direct" | "effective" | "either")
    ) {
        return Err("role must be direct, effective or either");
    }
    let source = capture
        .source
        .as_ref()
        .ok_or("history requires a file-backed capture")?;
    let mut coverage = Coverage {
        decoded_frames: capture.packet_count(),
        skipped_frames: capture.skipped_frames(),
        ..Default::default()
    };
    let offset = query.offset.unwrap_or_default();
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    let mut dns = DnsHistory::default();
    let mut groups = Vec::new();
    let mut positions = HashMap::new();
    let mut total_connections = 0;
    for (index, frame) in capture.packets().iter().enumerate() {
        let o = frame.frame().origin().ok_or("missing capture reference")?;
        coverage.observe(o);
        if query.matches(o) {
            let m = &o.metadata;
            // Do not fill in missing process roles from adjacent packets. Even
            // identical tuples and PIDs may belong to separate observations.
            let key = (
                o.section_id,
                o.interface_id,
                frame.stream_id(),
                frame.stream_id().is_none().then_some(index),
                m.flow_id,
                &m.process,
                &m.effective_process,
            );
            let position = positions.entry(key).or_insert_with(|| {
                let selected = total_connections >= offset && groups.len() < limit;
                total_connections += 1;
                selected.then(|| {
                    groups.push(Group::new(frame, o, &dns));
                    groups.len() - 1
                })
            });
            if let Some(i) = *position {
                groups[i].observe(frame, o, index);
            }
        }
        dns.observe(frame, o);
    }
    Ok(History {
        source_sha256: source.sha256.clone(),
        coverage,
        total_connections,
        connections: groups.into_iter().map(Group::finish).collect(),
    })
}
