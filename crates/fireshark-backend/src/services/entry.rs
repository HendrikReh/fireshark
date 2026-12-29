//! What is known about one connection, DNS lookup or other protocol.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use fireshark_core::{
    DecodedFrame, DnsLayer, FrameOrigin, HttpLayer, Layer, PacketDirection, ProcessInfo,
    ProcessReference, TcpLayer,
};

use super::app_of;
use super::list::{HttpExchange, NameSource};
use crate::resolutions::Resolutions;

pub(super) enum Kind {
    Connection(Box<Connection>),
    Lookup(Box<Lookup>),
    /// Packets without ports, by protocol.
    Other(&'static str),
}

pub(super) struct App {
    pub name: String,
    /// Another process did the work for this app.
    pub effective: bool,
    pub process: Arc<ProcessInfo>,
}

pub(super) struct Entry {
    pub kind: Kind,
    pub packets: usize,
    pub wire_bytes: u64,
    pub first: Option<Duration>,
    pub last: Option<Duration>,
    pub first_frame: u64,
    pub first_index: usize,
    /// The first recorded app.
    pub app: Option<App>,
}

impl Entry {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            packets: 0,
            wire_bytes: 0,
            first: None,
            last: None,
            first_frame: 0,
            first_index: 0,
            app: None,
        }
    }

    pub fn count(&mut self, frame: &DecodedFrame, origin: Option<&FrameOrigin>, index: usize) {
        if self.packets == 0 {
            self.first_index = index;
            self.first_frame = origin.map_or(index as u64 + 1, |o| o.frame_number);
        }
        self.packets += 1;
        self.wire_bytes += frame.frame().original_len() as u64;
        // Packets are not always stored in the order of their times.
        if let Some(at) = frame.frame().timestamp() {
            self.first = Some(self.first.map_or(at, |first| first.min(at)));
            self.last = Some(self.last.map_or(at, |last| last.max(at)));
        }
        // A packet may name only the helper. One that names the app is better.
        let better = |o: &&FrameOrigin| match &self.app {
            None => true,
            Some(app) => {
                !app.effective
                    && matches!(
                        o.metadata.effective_process,
                        ProcessReference::Observed { .. }
                    )
            }
        };
        if let Some(app) = origin.filter(better).and_then(app_of) {
            self.app = Some(app);
        }
    }

    /// An ICMP error said that packets do not reach `end`.
    pub fn unreachable(&mut self, end: SocketAddr) {
        match &mut self.kind {
            Kind::Connection(c) => c.unreachable[c.side(end)] = true,
            // A client that no longer waits rejects a late response.
            Kind::Lookup(l) => l.unreachable |= end == l.server,
            Kind::Other(_) => {}
        }
    }
}

pub(super) struct Connection {
    pub protocol: u8,
    pub stream: u32,
    /// Source and destination of the first packet. Other fields use the
    /// position in this list to tell the sides apart.
    pub ends: [SocketAddr; 2],
    seen: [bool; 2],
    /// Payload bytes, without the headers and acknowledgements that a download
    /// causes in the other direction.
    sent: [u64; 2],
    /// The side of this Mac, if the capture tells the direction of packets.
    local: Option<usize>,
    /// The side that opened the TCP connection.
    opener: Option<usize>,
    /// That side went on after the SYN, so it got a reply, recorded or not.
    /// Some captures hold only one direction.
    accepted: bool,
    /// The side that sent a request or a client hello.
    speaker: Option<usize>,
    pub refused: bool,
    /// Reset after a reply, which is common and not a failure.
    pub reset: bool,
    unreachable: [bool; 2],
    pub tls: Option<u16>,
    hello: bool,
    quic: bool,
    name: Option<(String, NameSource)>,
    /// Names from DNS for the other side, if this side is the client.
    candidates: [Vec<String>; 2],
    pub requests: Vec<HttpExchange>,
    /// Times of the requests that have no response yet, and their positions.
    asked: std::collections::VecDeque<(usize, Option<Duration>)>,
    /// End of the newest HTTP message from each side, to skip repeated packets.
    spoken: [Option<u32>; 2],
}

impl Connection {
    pub fn new(ends: [SocketAddr; 2], protocol: u8, stream: u32) -> Self {
        Self {
            protocol,
            stream,
            ends,
            seen: [false; 2],
            sent: [0; 2],
            local: None,
            opener: None,
            accepted: false,
            speaker: None,
            refused: false,
            reset: false,
            unreachable: [false; 2],
            tls: None,
            hello: false,
            quic: false,
            name: None,
            candidates: Default::default(),
            requests: Vec::new(),
            asked: Default::default(),
            spoken: [None; 2],
        }
    }

    fn side(&self, end: SocketAddr) -> usize {
        usize::from(end != self.ends[0])
    }

    /// Look up both sides, because the client can be unknown until later.
    pub fn find_names(&mut self, names: &Resolutions, origin: &FrameOrigin, now: Duration) {
        for client in 0..2 {
            let [client_ip, address] = [client, 1 - client].map(|i| self.ends[i].ip());
            self.candidates[client] = names
                .candidates(origin, client_ip, address, now)
                .into_iter()
                .map(|candidate| candidate.name)
                .collect();
        }
    }

    pub fn observe(&mut self, frame: &DecodedFrame, source: SocketAddr) {
        let side = self.side(source);
        let mut tcp = None;
        for layer in frame.packet().layers() {
            match layer {
                Layer::Tcp(layer) => {
                    self.observe_flags(layer, side);
                    tcp = Some(layer);
                }
                Layer::TlsClientHello(hello) => {
                    self.hello = true;
                    self.speaker.get_or_insert(side);
                    if let Some(sni) = &hello.sni {
                        self.read_name(sni, NameSource::Tls);
                    }
                }
                Layer::TlsServerHello(hello) => {
                    self.speaker.get_or_insert(1 - side);
                    self.tls = Some(hello.selected_version.unwrap_or(hello.server_version));
                }
                Layer::Http(http) => {
                    if let Some(tcp) = tcp {
                        self.observe_http(http, side, tcp.seq, frame.frame().timestamp());
                    }
                }
                Layer::Quic(_) => self.quic = true,
                _ => {}
            }
        }
        self.seen[side] = true;
        self.sent[side] += payload_len(frame);
        if self.local.is_none() {
            self.local = match frame.frame().origin().map(|o| o.metadata.direction) {
                Some(PacketDirection::Outbound) => Some(side),
                Some(PacketDirection::Inbound) => Some(1 - side),
                _ => None,
            };
        }
    }

    fn observe_flags(&mut self, tcp: &TcpLayer, side: usize) {
        if tcp.flags.syn {
            let opener = if tcp.flags.ack { 1 - side } else { side };
            self.opener.get_or_insert(opener);
        } else if !tcp.flags.rst {
            self.accepted |= self.opener == Some(side);
        }
        if tcp.flags.rst {
            if self.opener == Some(1 - side) && !self.seen[side] && !self.accepted {
                self.refused = true;
            } else {
                self.reset = true;
            }
        }
    }

    fn observe_http(&mut self, http: &HttpLayer, side: usize, seq: u32, now: Option<Duration>) {
        // Some other protocols have commands that look like an HTTP method.
        if !http.version.starts_with("HTTP/") {
            return;
        }
        // Sequence numbers wrap around, so compare their distance.
        if self.spoken[side].is_some_and(|last| seq.wrapping_sub(last) as i32 <= 0) {
            return;
        }
        self.spoken[side] = Some(seq);
        if http.is_request {
            self.speaker.get_or_insert(side);
            if let Some(host) = &http.host {
                self.read_name(host_name(host), NameSource::Http);
            }
            self.asked.push_back((self.requests.len(), now));
            self.requests.push(HttpExchange {
                method: http.method.clone(),
                host: http.host.clone(),
                uri: http.uri.clone(),
                status: None,
                response_ms: None,
            });
            return;
        }
        self.speaker.get_or_insert(1 - side);
        // Interim responses such as 100 announce the real one.
        if matches!(http.status_code, None | Some(100 | 102..=199)) {
            return;
        }
        // Responses come in the order of the requests.
        if let Some((at, asked)) = self.asked.pop_front() {
            self.requests[at].status = http.status_code;
            self.requests[at].response_ms = super::list::elapsed_ms(asked, now);
        } else {
            self.requests.push(HttpExchange {
                method: None,
                host: None,
                uri: None,
                status: http.status_code,
                response_ms: None,
            });
        }
    }

    /// The first name that the client sent decides.
    fn read_name(&mut self, name: &str, source: NameSource) {
        let name = normalize(name);
        if self.name.is_none() && !name.is_empty() && name.parse::<IpAddr>().is_err() {
            self.name = Some((name, source));
        }
    }

    fn client(&self) -> usize {
        self.opener.or(self.speaker).unwrap_or_else(|| {
            // Without a clear sign, the server has the better known port. If
            // both are alike, the side that spoke first is the client.
            let rank = |end: SocketAddr| match end.port() {
                0..1024 => 0,
                1024..32768 => 1,
                _ => 2,
            };
            let [first, second] = self.ends;
            usize::from(rank(first) < rank(second) && !second.ip().is_multicast())
        })
    }

    /// The client and the server.
    pub fn roles(&self) -> (SocketAddr, SocketAddr) {
        let client = self.client();
        (self.ends[client], self.ends[1 - client])
    }

    /// Names that DNS gave the client for the server.
    pub fn candidates(&self) -> &[String] {
        &self.candidates[self.client()]
    }

    /// The name of the service, if there is only one that fits.
    pub fn title(&self) -> Option<(&str, NameSource)> {
        match (&self.name, self.candidates()) {
            (Some((name, source)), _) => Some((name, *source)),
            (None, [name]) => Some((name, NameSource::Dns)),
            _ => None,
        }
    }

    /// The first SYN has no recorded reply and nothing else shows that there
    /// was one.
    pub fn no_reply(&self) -> bool {
        self.opener.is_some_and(|opener| !self.seen[1 - opener])
            && !self.accepted
            && !self.unreachable()
    }

    /// The server sent something other than a refusal.
    pub fn answered(&self) -> bool {
        !self.refused && (self.accepted || self.seen[1 - self.client()])
    }

    /// Both ends are on this Mac.
    pub fn stays_here(&self) -> bool {
        let [a, b] = self.ends.map(|end| end.ip());
        a == b || (a.is_loopback() && b.is_loopback())
    }

    /// This Mac opened the connection to a single device elsewhere, as far as the
    /// capture tells.
    pub fn to_server(&self) -> bool {
        let client = self.client();
        let inbound = self.local == Some(1 - client);
        let group = match self.ends[1 - client].ip() {
            // The last address of a local network usually is its broadcast address.
            IpAddr::V4(ip) => {
                ip.is_multicast()
                    || ip.is_broadcast()
                    || ((ip.is_private() || ip.is_link_local()) && ip.octets()[3] == 255)
            }
            IpAddr::V6(ip) => ip.is_multicast(),
        };
        !inbound && !group && !self.stays_here()
    }

    /// Payload bytes that this Mac sent. Without directions, the client is
    /// taken for this Mac.
    pub fn uploaded(&self) -> u64 {
        self.sent[self.local.unwrap_or_else(|| self.client())]
    }

    pub fn unreachable(&self) -> bool {
        self.unreachable[1 - self.client()]
    }

    pub fn label(&self) -> &'static str {
        // The hello of a QUIC connection is TLS, too.
        if self.quic {
            return "QUIC";
        }
        if self.hello || self.tls.is_some() {
            return match self.tls.map(fireshark_core::tls_version_name) {
                None | Some("Unknown") => "TLS",
                Some(version) => version,
            };
        }
        if !self.requests.is_empty() {
            "HTTP"
        } else if self.protocol == 6 {
            "TCP"
        } else {
            "UDP"
        }
    }
}

pub(super) struct Lookup {
    pub client: SocketAddr,
    pub server: SocketAddr,
    pub name: Option<String>,
    pub record_type: Option<u16>,
    pub rcode: Option<u8>,
    pub answers: Vec<String>,
    asked: bool,
    pub asked_at: Option<Duration>,
    pub answered_at: Option<Duration>,
    pub unreachable: bool,
}

impl Lookup {
    pub fn new(client: SocketAddr, server: SocketAddr, dns: &DnsLayer) -> Self {
        Self {
            client,
            server,
            name: dns.query_name.as_deref().map(normalize),
            record_type: dns.query_type,
            rcode: None,
            answers: Vec::new(),
            asked: false,
            asked_at: None,
            answered_at: None,
            unreachable: false,
        }
    }

    pub fn answered(&self) -> bool {
        self.rcode.is_some()
    }

    pub fn asks(&self, dns: &DnsLayer) -> bool {
        self.name == dns.query_name.as_deref().map(normalize) && self.record_type == dns.query_type
    }

    pub fn observe(&mut self, dns: &DnsLayer, now: Option<Duration>) {
        if !dns.is_response {
            // The time to the response counts from the first try.
            if !self.asked {
                self.asked_at = now;
            }
            self.asked = true;
        } else if self.rcode.is_none() {
            self.rcode = Some(dns.rcode);
            self.answered_at = now;
            self.answers = dns.answers.iter().map(|a| a.data.to_string()).collect();
        }
    }

    pub fn no_reply(&self) -> bool {
        self.asked && !self.answered() && !self.unreachable
    }
}

/// The payload on the wire, which can be longer than the recorded part.
fn payload_len(frame: &DecodedFrame) -> u64 {
    let (packet, frame) = (frame.packet(), frame.frame());
    let length = match packet.tcp_payload() {
        Some(span) if frame.captured_len() < frame.original_len() => {
            frame.original_len().saturating_sub(span.offset)
        }
        Some(span) => span.len,
        None => packet
            .layers()
            .iter()
            .find_map(|layer| match layer {
                Layer::Udp(udp) => Some(usize::from(udp.length).saturating_sub(8)),
                _ => None,
            })
            .unwrap_or_default(),
    };
    length as u64
}

/// Names compare without case and without the dot at the end.
pub(super) fn normalize(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// The host without its port.
fn host_name(host: &str) -> &str {
    if let Some(address) = host.strip_prefix('[') {
        return address.split(']').next().unwrap_or_default();
    }
    match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    }
}
