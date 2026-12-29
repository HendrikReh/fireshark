//! Which names earlier DNS responses gave for an address.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::Duration;

use fireshark_core::{DecodedFrame, DnsAnswer, DnsAnswerData, DnsLayer, FrameOrigin, Layer};

use crate::history::DnsCandidate;

/// More names than this for one address say nothing about a connection.
pub(crate) const MAX_CANDIDATES: usize = 32;

/// Section, interface, client and address. The resolver does not matter.
type Key = (u32, u32, IpAddr, IpAddr);

struct Resolution {
    time: Duration,
    candidate: DnsCandidate,
}

/// The table never supplies process identities.
#[derive(Default)]
pub(crate) struct Resolutions(HashMap<Key, BTreeMap<String, Resolution>>);

impl Resolutions {
    /// Remember the addresses in a DNS response under the name that `name` picks.
    pub fn observe(
        &mut self,
        frame: &DecodedFrame,
        o: &FrameOrigin,
        name: impl Fn(&DnsLayer, &DnsAnswer) -> String,
    ) {
        let Some((_, client, 17)) = frame.packet().transport_endpoints() else {
            return;
        };
        let Some(Layer::Dns(dns)) = frame.packet().layers().last() else {
            return;
        };
        let Some(time) = frame.frame().timestamp() else {
            return;
        };
        if !dns.is_response || dns.rcode != 0 {
            return;
        }
        for answer in &dns.answers {
            let address = match answer.data {
                DnsAnswerData::A(v) => IpAddr::V4(v),
                DnsAnswerData::Aaaa(v) => IpAddr::V6(v),
                _ => continue,
            };
            let name = name(dns, answer);
            let names = self
                .0
                .entry((o.section_id, o.interface_id, client.ip(), address))
                .or_default();
            names.insert(
                name.clone(),
                Resolution {
                    time,
                    candidate: DnsCandidate {
                        name,
                        address: address.to_string(),
                        ttl_seconds: answer.ttl,
                        frame_number: o.frame_number,
                    },
                },
            );
        }
    }

    /// Names whose answers were still valid for the client at that time. One
    /// more than [`MAX_CANDIDATES`] shows that there are others.
    pub fn candidates(
        &self,
        o: &FrameOrigin,
        client: IpAddr,
        address: IpAddr,
        now: Duration,
    ) -> Vec<DnsCandidate> {
        self.0
            .get(&(o.section_id, o.interface_id, client, address))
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
