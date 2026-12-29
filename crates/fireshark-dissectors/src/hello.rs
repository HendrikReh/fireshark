//! Join TLS hellos that continue in later TCP segments.
//!
//! Post-quantum key shares push many ClientHellos past one segment, and the
//! server name is often in the second. Only the start of a hello is kept, per
//! direction, until its last byte arrives. Everything else is left to TShark.

use std::net::SocketAddr;

use fireshark_core::{Frame, Layer, LayerSpan, Packet};

use crate::recent::{Recent, Size};
use crate::{DecodeProfile, tls};

const MAX_EARLY_PARTS: usize = 64;

/// One direction of a connection as seen on one capture interface.
type Key = (u32, u32, SocketAddr, SocketAddr);

struct Flow {
    /// Sequence number of the first byte.
    start: u32,
    /// Length of the hello, or `None` after a SYN while its start is missing.
    need: Option<usize>,
    joined: Vec<u8>,
    /// Segments that arrived before the bytes in front of them.
    early: Vec<(usize, Vec<u8>)>,
}

impl Size for Flow {
    fn bytes(&self) -> usize {
        self.joined.len() + self.early.iter().map(|(_, part)| part.len()).sum::<usize>()
    }
}

impl Flow {
    /// Bytes that were seen first win over a retransmission.
    fn add(&mut self, offset: usize, bytes: &[u8]) {
        if offset > self.joined.len() {
            let known = |(o, part): &(usize, Vec<u8>)| *o == offset && part.len() >= bytes.len();
            if self.early.len() < MAX_EARLY_PARTS && !self.early.iter().any(known) {
                self.early.push((offset, bytes.to_vec()));
            }
            return;
        }
        let mut next = Some((offset, bytes.to_vec()));
        while let Some((offset, part)) = next {
            if let Some(new) = part.get(self.joined.len() - offset..) {
                self.joined.extend_from_slice(new);
            }
            let end = self.joined.len();
            let position = self.early.iter().position(|(o, _)| *o <= end);
            next = position.map(|i| self.early.swap_remove(i));
        }
    }
}

#[derive(Default)]
pub(crate) struct HelloJoiner {
    flows: Recent<Key, Flow>,
}

impl HelloJoiner {
    /// Give the packet that completes a split hello the whole decoded hello.
    /// The packet that starts it keeps the fields it carries.
    pub(crate) fn observe(&mut self, frame: &Frame, packet: &mut Packet, profile: DecodeProfile) {
        let Some(tcp) = packet.layers().iter().rev().find_map(|layer| match layer {
            Layer::Tcp(tcp) => Some(tcp),
            _ => None,
        }) else {
            return;
        };
        let (syn, rst) = (tcp.flags.syn, tcp.flags.rst);
        let first = tcp.seq.wrapping_add(u32::from(syn));
        let span = packet.tcp_payload();
        let bytes = span
            .and_then(|s| frame.data().get(s.offset..s.offset.checked_add(s.len)?))
            .unwrap_or_default();
        let starts_hello = matches!(
            packet.layers().last(),
            Some(Layer::TlsClientHello(_) | Layer::TlsServerHello(_))
        );
        if !syn && !starts_hello && self.flows.is_empty() {
            return;
        }
        let Some((source, destination, _)) = packet.transport_endpoints() else {
            return;
        };
        let (section, interface) = frame
            .origin()
            .map(|o| (o.section_id, o.interface_id))
            .unwrap_or_default();
        let key = (section, interface, source, destination);
        if syn || rst {
            self.flows.remove(&key);
        }
        if syn {
            self.insert(key, first, None);
        }
        let Some(span) = span.filter(|_| !bytes.is_empty()) else {
            return;
        };

        if starts_hello && let Some(need) = tls::split_hello_len(bytes) {
            // A frame that the recording cut short really is truncated.
            if frame.captured_len() < frame.original_len() || !packet.start_split_hello() {
                self.flows.remove(&key);
                return;
            }
            if self.flows.get(&key).is_some_and(|f| f.start == first) {
                self.flows.update(&key, |flow| flow.need = Some(need));
            } else {
                self.insert(key, first, Some(need));
            }
        }

        let Some(flow) = self.flows.get(&key) else {
            return;
        };
        // Data from before the start wraps around to a large offset.
        let offset = first.wrapping_sub(flow.start) as usize;
        match flow.need {
            // The connection starts with something else.
            None if offset == 0 => {
                self.flows.remove(&key);
                return;
            }
            _ if offset >= flow.need.unwrap_or(tls::MAX_HELLO_LEN) => return,
            _ => {}
        }
        let part = &bytes[..bytes.len().min(tls::MAX_HELLO_LEN - offset)];
        let joined = self.flows.update(&key, |flow| {
            flow.add(offset, part);
            let need = flow.need?;
            let hello = flow.joined.get(..need)?;
            Some((need, tls::parse(hello, 0, profile)))
        });
        if let Some((need, hello)) = joined.flatten() {
            if let Ok((layer, _)) = hello {
                let len = span.len.min(need - offset);
                packet.finish_split_hello(layer, LayerSpan { len, ..span });
            }
            self.flows.remove(&key);
        }
    }

    fn insert(&mut self, key: Key, start: u32, need: Option<usize>) {
        let flow = Flow {
            start,
            need,
            joined: Vec::new(),
            early: Vec::new(),
        };
        self.flows.insert(key, flow);
    }
}

/// Internal state that decoded frames cannot show.
#[cfg(test)]
mod tests {
    use super::*;

    fn flow() -> Flow {
        Flow {
            start: 0,
            need: None,
            joined: Vec::new(),
            early: Vec::new(),
        }
    }

    #[test]
    fn parts_join_in_any_order_and_the_first_copy_wins() {
        let mut f = flow();
        f.add(6, b"gh");
        f.add(3, b"def");
        f.add(3, b"XX");
        assert!(f.joined.is_empty());
        f.add(0, b"abcd");
        assert_eq!(f.joined, b"abcdefgh");
        f.add(2, b"ZZZZZZi");
        assert_eq!(f.joined, b"abcdefghi");
        assert!(f.early.is_empty());
    }

    #[test]
    fn early_parts_of_a_hello_are_limited() {
        let mut f = flow();
        for i in 0..1000 {
            f.add(1 + i, b"x");
        }
        assert_eq!(f.early.len(), MAX_EARLY_PARTS);
    }
}
