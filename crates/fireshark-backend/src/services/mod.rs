//! Groups the packets of a capture by service: who talked to what, and what
//! failed.
//!
//! [`Services::observe`] takes the packets in file order and assigns each to
//! one entry: a connection, a DNS lookup or a protocol without connections.
//! [`Services::list`] returns pages of groups, and [`Services::arrange`] returns
//! all groups with the positions of their entries. No packet is kept, so a caller
//! can stream a capture of any size.

mod entry;
mod list;

use std::collections::HashMap;
use std::time::Duration;

use fireshark_core::{
    DecodedFrame, DnsLayer, FrameOrigin, IcmpLayer, Layer, ProcessReference, QuotedPacket,
    StreamKey,
};
use fireshark_filter::CompiledFilter;

use crate::AnalyzedCapture;
use crate::history::app_candidate;
use crate::resolutions::Resolutions;
use entry::{Connection, Entry, Kind, Lookup, normalize};

pub use list::{
    ArrangedGroup, EntryKind, Failure, FailureKind, GroupBy, GroupKind, HttpExchange, LookupResult,
    NameSource, ServiceEntry, ServiceGroup, ServiceList, ServiceQuery, SortBy,
};

type Scope = (u32, u32);
/// Client, server and transaction ID.
type LookupKey = (Scope, std::net::SocketAddr, std::net::SocketAddr, u16);

#[derive(Default)]
pub struct Services {
    /// Frames that the caller could not decode, repeated in the list.
    pub skipped_frames: usize,
    packets: usize,
    entries: Vec<Entry>,
    streams: HashMap<u32, usize>,
    /// The newest lookup for each key. Resolvers reuse transaction IDs.
    lookups: HashMap<LookupKey, usize>,
    /// The newest entry between two ends, for the packets that ICMP errors quote.
    ends: HashMap<(Scope, StreamKey), usize>,
    /// By protocol and app, so that the traffic of two apps is not mixed.
    other: HashMap<(&'static str, Option<String>), usize>,
    /// By the name that the client asked for. An answer can carry another name
    /// if the first is an alias.
    names: Resolutions,
}

impl Services {
    /// How many entries there are.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Times of the first and the last packet of an entry.
    pub(crate) fn time(&self, position: usize) -> Option<(Duration, Duration)> {
        let entry = self.entries.get(position)?;
        Some((entry.first?, entry.last?))
    }

    /// Free what only [`Self::observe`] needs, after the last packet.
    pub(crate) fn finish(&mut self) {
        let mut entries = std::mem::take(&mut self.entries);
        entries.shrink_to_fit();
        *self = Self {
            skipped_frames: self.skipped_frames,
            packets: self.packets,
            entries,
            ..Self::default()
        };
    }

    /// Assign the packet to an entry and return the position of that entry.
    /// Connections need the stream ID of the packet.
    pub fn observe(&mut self, frame: &DecodedFrame) -> usize {
        let origin = frame.frame().origin();
        let scope = origin.map_or((0, 0), |o| (o.section_id, o.interface_id));
        let at = self.find(frame, origin, scope);
        self.entries[at].count(frame, origin, self.packets);
        self.packets += 1;
        if let Some(origin) = origin {
            self.names.observe(frame, origin, |dns, answer| {
                normalize(dns.query_name.as_deref().unwrap_or(&answer.name))
            });
        }
        at
    }

    fn find(&mut self, frame: &DecodedFrame, origin: Option<&FrameOrigin>, scope: Scope) -> usize {
        let packet = frame.packet();
        if let Some(Layer::Icmp(icmp)) = packet.layers().last()
            && let Some(at) = self.quoted(icmp, scope)
        {
            return at;
        }
        if let Some((source, destination, protocol)) = packet.transport_endpoints() {
            let key = StreamKey::new(
                source.ip(),
                source.port(),
                destination.ip(),
                destination.port(),
                protocol,
            );
            if let (17, Some(Layer::Dns(dns))) = (protocol, packet.layers().last()) {
                let at = if dns.is_response {
                    self.response(dns, (scope, destination, source, dns.transaction_id))
                } else {
                    self.query(dns, (scope, source, destination, dns.transaction_id))
                };
                let time = frame.frame().timestamp();
                if let Kind::Lookup(lookup) = &mut self.entries[at].kind {
                    lookup.observe(dns, time);
                }
                self.ends.insert((scope, key), at);
                return at;
            }
            if let Some(stream) = frame.stream_id() {
                let at = match self.streams.get(&stream) {
                    Some(&at) => at,
                    None => {
                        let mut connection =
                            Connection::new([source, destination], protocol, stream);
                        if let (Some(o), Some(now)) = (origin, frame.frame().timestamp()) {
                            connection.find_names(&self.names, o, now);
                        }
                        let at = self.add(Kind::Connection(Box::new(connection)));
                        self.streams.insert(stream, at);
                        self.ends.insert((scope, key), at);
                        at
                    }
                };
                if let Kind::Connection(connection) = &mut self.entries[at].kind {
                    connection.observe(frame, source);
                }
                return at;
            }
        }
        let protocol = protocol(packet.layers());
        let app = origin.and_then(app_of).map(|(_, app)| app);
        if let Some(&at) = self.other.get(&(protocol, app.clone())) {
            return at;
        }
        let at = self.add(Kind::Other(protocol));
        self.other.insert((protocol, app), at);
        at
    }

    fn add(&mut self, kind: Kind) -> usize {
        self.entries.push(Entry::new(kind));
        self.entries.len() - 1
    }

    /// The entry of the packet that an ICMP error is about.
    fn quoted(&mut self, icmp: &IcmpLayer, scope: Scope) -> Option<usize> {
        let QuotedPacket {
            source,
            destination,
            protocol,
            ports: Some((from, to)),
        } = icmp.quoted?
        else {
            return None;
        };
        let key = StreamKey::new(source, from, destination, to, protocol);
        let at = *self.ends.get(&(scope, key))?;
        // Code 4 asks an IPv4 sender for smaller packets.
        if matches!((icmp.v6, icmp.type_), (true, 1))
            || (!icmp.v6 && icmp.type_ == 3 && icmp.code != 4)
        {
            self.entries[at].unreachable((destination, to).into());
        }
        Some(at)
    }

    /// A query starts a lookup, unless it repeats one without a response.
    fn query(&mut self, dns: &DnsLayer, key: LookupKey) -> usize {
        if let Some(&at) = self.lookups.get(&key)
            && let Kind::Lookup(lookup) = &self.entries[at].kind
            && !lookup.answered()
            && lookup.asks(dns)
        {
            return at;
        }
        self.start_lookup(dns, key)
    }

    fn response(&mut self, dns: &DnsLayer, key: LookupKey) -> usize {
        if let Some(&at) = self.lookups.get(&key)
            && let Kind::Lookup(lookup) = &self.entries[at].kind
            // Some errors do not repeat the question.
            && (dns.query_name.is_none() || lookup.asks(dns))
        {
            return at;
        }
        self.start_lookup(dns, key)
    }

    fn start_lookup(&mut self, dns: &DnsLayer, key: LookupKey) -> usize {
        let (_, client, server, _) = key;
        let at = self.add(Kind::Lookup(Box::new(Lookup::new(client, server, dns))));
        self.lookups.insert(key, at);
        at
    }
}

/// The name in the protocol column of a packet list.
fn protocol(layers: &[Layer]) -> &'static str {
    layers
        .iter()
        .rev()
        .find(|layer| !matches!(layer, Layer::Unknown | Layer::Ethernet(_) | Layer::Sll(_)))
        .map_or("Unknown", Layer::name)
}

/// The app that caused the packet, and whether another process did the work for
/// it. The path gives the app's name if it was recorded.
fn app_of(origin: &FrameOrigin) -> Option<(bool, String)> {
    let label = |reference: &ProcessReference| match reference {
        ProcessReference::Observed { info, .. } => Some(
            app_candidate(reference)
                .map(str::to_owned)
                .or_else(|| info.name.clone())
                .unwrap_or_else(|| format!("PID {}", info.pid)),
        ),
        _ => None,
    };
    let m = &origin.metadata;
    label(&m.effective_process)
        .map(|app| (true, app))
        .or_else(|| label(&m.process).map(|app| (false, app)))
}

/// Group the packets of an open capture. With a filter, entries need one
/// matching packet, but their numbers cover all of their packets.
pub fn services(
    capture: &AnalyzedCapture,
    query: &ServiceQuery,
    filter: Option<&CompiledFilter>,
) -> ServiceList {
    let mut services = Services {
        skipped_frames: capture.skipped_frames(),
        ..Services::default()
    };
    let mut selection = Selection::new(filter);
    for frame in capture.packets() {
        let at = services.observe(frame);
        selection.observe(frame, at);
    }
    services.list(query, selection.entries())
}

/// The entries with a packet that matches a filter.
pub struct Selection<'a> {
    filter: Option<&'a CompiledFilter>,
    entries: Vec<bool>,
}

impl<'a> Selection<'a> {
    pub fn new(filter: Option<&'a CompiledFilter>) -> Self {
        Self {
            filter,
            entries: Vec::new(),
        }
    }

    /// `entry` is what [`Services::observe`] returned for the packet.
    pub fn observe(&mut self, frame: &DecodedFrame, entry: usize) {
        let Some(filter) = self.filter else {
            return;
        };
        if self.entries.len() <= entry {
            self.entries.resize(entry + 1, false);
        }
        self.entries[entry] = self.entries[entry] || fireshark_filter::matches(filter, frame);
    }

    /// `None` without a filter.
    pub fn entries(&self) -> Option<&[bool]> {
        self.filter.map(|_| self.entries.as_slice())
    }
}
