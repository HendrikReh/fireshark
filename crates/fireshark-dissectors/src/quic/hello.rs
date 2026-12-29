//! Read the TLS hello in the first QUIC packets of a client.
//!
//! The hello holds the server name. It can be split over several packets, which
//! can arrive in any order. Some browsers do so on purpose.

use std::net::SocketAddr;
use std::ops::Range;

use fireshark_core::{Frame, Layer, LayerSpan, Packet};

use super::keys::Keys;
use super::{ConnectionId, Header, crypto_frames, header};
use crate::recent::{Recent, Size};
use crate::tls;

/// The largest hello, without the header of a TLS record.
const MAX_LEN: usize = tls::MAX_HELLO_LEN - 5;
/// Pieces of a hello with gaps between them.
const MAX_PIECES: usize = 256;
/// The first packet of a client has at least such a long destination ID (RFC 9000
/// section 7.2). Many packets of servers have a shorter one.
const MIN_FIRST_ID: usize = 8;

/// One client on one capture interface. A client that opens several connections
/// from one port gives each its own ID, which it keeps. The ID of the server can
/// change.
type Key = (u32, u32, SocketAddr, SocketAddr, ConnectionId);

struct Client {
    /// The destination ID that gave the keys.
    first_id: ConnectionId,
    keys: Keys,
    /// `None` after the hello was complete.
    hello: Option<Parts>,
}

impl Size for Client {
    fn bytes(&self) -> usize {
        let hello = self.hello.as_ref();
        hello.map_or(0, |h| h.bytes.len() + size_of_val(&h.known[..]))
    }
}

/// What a packet adds to a hello.
enum Step {
    /// The first part, but not all of it.
    Started,
    Complete {
        hello: Layer,
        joined: bool,
    },
}

impl Client {
    fn add(&mut self, content: &[u8]) -> Option<Step> {
        let parts = self.hello.as_mut()?;
        let first = parts.known.is_empty();
        let _ = crypto_frames(content, |offset, part| parts.add(offset, part));
        if let Some(message) = parts.whole() {
            let hello = tls::parse_quic_hello(message);
            self.hello = None;
            return hello.map(|hello| Step::Complete {
                hello,
                joined: !first,
            });
        }
        (first && !parts.known.is_empty()).then_some(Step::Started)
    }
}

/// The received parts of a hello.
#[derive(Default)]
struct Parts {
    bytes: Vec<u8>,
    /// Without overlaps, in any order.
    known: Vec<Range<usize>>,
}

impl Parts {
    fn add(&mut self, offset: usize, part: &[u8]) {
        let end = offset.saturating_add(part.len()).min(MAX_LEN);
        if offset >= end || self.known.len() >= MAX_PIECES {
            return;
        }
        if self.bytes.len() < end {
            self.bytes.resize(end, 0);
        }
        self.bytes[offset..end].copy_from_slice(&part[..end - offset]);
        let mut joined = offset..end;
        self.known.retain(|piece| {
            let apart = piece.end < joined.start || joined.end < piece.start;
            if !apart {
                joined = piece.start.min(joined.start)..piece.end.max(joined.end);
            }
            apart
        });
        self.known.push(joined);
    }

    /// The hello if all of it is here.
    fn whole(&self) -> Option<&[u8]> {
        let start = self.known.iter().find(|piece| piece.start == 0)?;
        let [_, length @ ..] = self.bytes.get(..start.end)?.first_chunk::<4>()?;
        let [a, b, c] = *length;
        let need = 4 + u32::from_be_bytes([0, a, b, c]) as usize;
        self.bytes.get(..need).filter(|_| need <= start.end)
    }
}

#[derive(Default)]
pub(crate) struct QuicReader {
    clients: Recent<Key, Client>,
    /// Reused for each decrypted packet.
    buffer: Vec<u8>,
}

impl QuicReader {
    /// Give the packet that completes a hello the decoded hello.
    pub(crate) fn observe(&mut self, frame: &Frame, packet: &mut Packet) {
        let (Some(Layer::Quic(_)), Some(&span)) = (packet.layers().last(), packet.spans().last())
        else {
            return;
        };
        let datagram = frame.data().get(span.offset..);
        let Some(datagram) = datagram.and_then(|bytes| bytes.get(..span.len)) else {
            return;
        };
        let Some((source, destination, _)) = packet.transport_endpoints() else {
            return;
        };
        let (section, interface) = frame
            .origin()
            .map(|o| (o.section_id, o.interface_id))
            .unwrap_or_default();

        // A datagram can hold several packets of one connection.
        let mut offset = 0;
        let mut connection = None;
        while let Some(bytes) = datagram.get(offset..)
            && super::candidate(bytes)
            && let Ok(header) = header(bytes, 0)
        {
            if *connection.get_or_insert(header.destination_id) != header.destination_id {
                return;
            }
            if header.packet_type == "initial" {
                let client = header.source_id;
                let key = (section, interface, source, destination, client);
                match self.read(key, bytes, &header) {
                    None => return,
                    Some(None) => {}
                    Some(Some(Step::Started)) => packet.start_quic_hello(),
                    Some(Some(Step::Complete { hello, joined })) => {
                        let encrypted = LayerSpan {
                            offset: span.offset + offset + header.number_at,
                            len: header.end - header.number_at,
                        };
                        // The start can be in this datagram, too.
                        let joined = joined && packet.hello_part().is_none();
                        packet.finish_quic_hello(hello, encrypted, joined);
                        return;
                    }
                }
            }
            offset += header.end;
        }
    }

    /// Decrypt a packet and add its part of the hello. The outer `None` means
    /// that the packet cannot be read.
    fn read(&mut self, key: Key, bytes: &[u8], header: &Header) -> Option<Option<Step>> {
        let id = header.destination_id;
        let known = self.clients.get(&key);
        let same_id = known.is_some_and(|client| client.first_id == id);
        let mut content = known.and_then(|c| c.keys.open(bytes, header, &mut self.buffer));
        if content.is_none() {
            if same_id || (known.is_none() && id.bytes().len() < MIN_FIRST_ID) {
                return None;
            }
            // A new connection, or a new start after a Retry packet.
            let keys = Keys::of_client(header.version, id.bytes())?;
            content = Some(keys.open(bytes, header, &mut self.buffer)?);
            let client = Client {
                first_id: id,
                keys,
                hello: Some(Parts::default()),
            };
            self.clients.insert(key, client);
        }
        let content = self.buffer.get(content?)?;
        self.clients.update(&key, |client| client.add(content))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message with a length of 996 bytes after its four first ones.
    fn message() -> Vec<u8> {
        let mut message = vec![0; 1_000];
        message[2..4].copy_from_slice(&996_u16.to_be_bytes());
        message
    }

    #[test]
    fn parts_join_in_any_order_and_with_overlaps() {
        let message = message();
        let ranges = [900..1_000, 0..2, 100..500, 1..101, 450..460, 480..901];
        let mut parts = Parts::default();
        for (i, range) in ranges.into_iter().enumerate() {
            assert_eq!(parts.whole(), None, "before part {i}");
            parts.add(range.start, &message[range]);
        }
        assert_eq!(parts.known.len(), 1);
        assert_eq!(parts.whole(), Some(&message[..]));
    }

    #[test]
    fn what_a_client_can_store_is_limited() {
        let mut parts = Parts::default();
        parts.add(usize::MAX, &[1, 2]);
        parts.add(MAX_LEN, &[1]);
        assert_eq!((parts.bytes.len(), parts.known.len()), (0, 0));
        for i in 0..MAX_PIECES + 10 {
            parts.add(2 * i, &[0]);
        }
        assert_eq!(parts.known.len(), MAX_PIECES);

        // The message says that it is larger than any hello.
        let mut parts = Parts::default();
        parts.add(0, &[1, 255, 255, 255]);
        parts.add(4, &vec![0; 2 * MAX_LEN]);
        assert_eq!(parts.bytes.len(), MAX_LEN);
        assert_eq!(parts.whole(), None);
    }
}
