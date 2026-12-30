//! Visible long headers (RFC 9000 §17.2 and RFC 9369 §3) and the frames of the
//! first packets, which carry the TLS hello.

mod hello;
mod keys;

use fireshark_core::{Layer, QuicLayer};

use crate::DecodeError;
pub(crate) use hello::QuicReader;

const V1: u32 = 1;
const V2: u32 = 0x6b33_43cf;
pub(super) const VERSION_PREFIX_LEN: usize = 5;
const HEADER_LEN: usize = 7;
const MAX_ID_LEN: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ConnectionId {
    len: u8,
    bytes: [u8; MAX_ID_LEN],
}

impl ConnectionId {
    fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    fn to_hex(self) -> String {
        use std::fmt::Write;
        let mut text = String::with_capacity(self.bytes().len() * 2);
        for b in self.bytes() {
            let _ = write!(text, "{b:02x}");
        }
        text
    }
}

/// The visible part of a packet with a long header.
struct Header {
    version: u32,
    packet_type: &'static str,
    destination_id: ConnectionId,
    source_id: ConnectionId,
    /// Position of the protected packet number. A Retry has none.
    number_at: usize,
    /// End of the packet. Another one can follow in the same datagram.
    end: usize,
}

pub fn candidate(bytes: &[u8]) -> bool {
    bytes.len() >= VERSION_PREFIX_LEN
        && bytes[0] & 0xc0 == 0xc0
        && matches!(
            u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]),
            V1 | V2
        )
}

fn varint(bytes: &mut &[u8]) -> Option<usize> {
    let first = *bytes.first()?;
    let width = 1usize << (first >> 6);
    let mut value = u64::from(first & 63);
    for b in bytes.get(1..width)? {
        value = (value << 8) | u64::from(*b);
    }
    *bytes = &bytes[width..];
    value.try_into().ok()
}

fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (taken, rest) = bytes.split_at_checked(len)?;
    *bytes = rest;
    Some(taken)
}

fn connection_id(bytes: &mut &[u8], end: usize) -> Result<ConnectionId, DecodeError> {
    let short = || DecodeError::Truncated {
        layer: "QUIC",
        offset: end,
    };
    let len = take(bytes, 1).ok_or_else(short)?[0];
    let mut id = ConnectionId {
        len,
        bytes: [0; MAX_ID_LEN],
    };
    let Some(space) = id.bytes.get_mut(..usize::from(len)) else {
        return Err(DecodeError::Malformed(
            "QUIC connection ID exceeds 20 bytes",
        ));
    };
    space.copy_from_slice(take(bytes, usize::from(len)).ok_or_else(short)?);
    Ok(id)
}

fn header(bytes: &[u8], offset: usize) -> Result<Header, DecodeError> {
    let end = offset + bytes.len();
    let short = || DecodeError::Truncated {
        layer: "QUIC",
        offset: end,
    };
    if bytes.len() < HEADER_LEN {
        return Err(short());
    }
    let version = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    let types = if version == V2 {
        ["retry", "initial", "0-rtt", "handshake"]
    } else {
        ["initial", "0-rtt", "handshake", "retry"]
    };
    let packet_type = types[usize::from((bytes[0] >> 4) & 3)];
    let mut rest = &bytes[5..];
    let mut header = Header {
        version,
        packet_type,
        destination_id: connection_id(&mut rest, end)?,
        source_id: connection_id(&mut rest, end)?,
        number_at: bytes.len(),
        end: bytes.len(),
    };
    if packet_type == "retry" {
        if rest.len() <= 16 {
            return Err(short());
        }
        return Ok(header);
    }
    if packet_type == "initial" {
        let token_len = varint(&mut rest).ok_or_else(short)?;
        take(&mut rest, token_len).ok_or_else(short)?;
    }
    let length = varint(&mut rest).ok_or_else(short)?;
    if length < 17 {
        return Err(DecodeError::Malformed("invalid QUIC protected length"));
    }
    if rest.len() < length {
        return Err(short());
    }
    header.number_at = bytes.len() - rest.len();
    header.end = header.number_at + length;
    Ok(header)
}

pub fn parse(bytes: &[u8], offset: usize) -> Result<Layer, DecodeError> {
    let header = header(bytes, offset)?;
    Ok(Layer::Quic(QuicLayer {
        version: header.version,
        packet_type: header.packet_type,
        source_id: header.source_id.to_hex(),
        destination_id: header.destination_id.to_hex(),
    }))
}

/// Pass on the parts of the TLS messages in a decrypted packet, with their
/// offsets. Stops with `None` at a frame that a first packet cannot have
/// (RFC 9000 §12.4 and §19).
fn crypto_frames(mut bytes: &[u8], mut each: impl FnMut(usize, &[u8])) -> Option<()> {
    while let Some((&kind, rest)) = bytes.split_first() {
        bytes = rest;
        match kind {
            // Padding and ping.
            0x00 | 0x01 => {}
            // Acknowledgement: largest number, delay, ranges and ECN counts.
            0x02 | 0x03 => {
                varint(&mut bytes)?;
                varint(&mut bytes)?;
                let ranges = varint(&mut bytes)?;
                varint(&mut bytes)?;
                for _ in 0..ranges {
                    varint(&mut bytes)?;
                    varint(&mut bytes)?;
                }
                for _ in 0..if kind == 0x03 { 3 } else { 0 } {
                    varint(&mut bytes)?;
                }
            }
            0x06 => {
                let offset = varint(&mut bytes)?;
                let len = varint(&mut bytes)?;
                each(offset, take(&mut bytes, len)?);
            }
            // Close: error, frame type and reason.
            0x1c => {
                varint(&mut bytes)?;
                varint(&mut bytes)?;
                let len = varint(&mut bytes)?;
                take(&mut bytes, len)?;
            }
            _ => return None,
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frames(bytes: &[u8]) -> (Vec<(usize, Vec<u8>)>, bool) {
        let mut parts = Vec::new();
        let complete = crypto_frames(bytes, |offset, part| parts.push((offset, part.into())));
        (parts, complete.is_some())
    }

    #[test]
    fn hello_parts_are_found_between_other_frames() {
        let ack = [2, 9, 0, 1, 0, 0, 0];
        let ack_with_ecn = [3, 9, 0, 0, 0, 1, 2, 3];
        let close = [0x1c, 1, 6, 2, b'n', b'o'];
        let part = |offset, byte| [6, 0x40, offset, 1, byte];
        let bytes = [
            &[0, 0, 1][..],
            &part(1, 7),
            &ack,
            &part(2, 8),
            &ack_with_ecn,
            &close,
            &part(3, 9),
        ]
        .concat();
        let parts = vec![(1, vec![7]), (2, vec![8]), (3, vec![9])];
        assert_eq!(frames(&bytes), (parts, true));
    }

    #[test]
    fn damaged_and_unexpected_frames_end_the_search() {
        let good = [6, 0, 1, 7];
        for bad in [
            &[6][..],
            &[6, 0, 2, 7],
            &[6, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 7],
            // More ranges than bytes.
            &[2, 9, 0, 0xbf, 0xff, 0xff, 0xff, 0, 0, 0],
            // A stream is only possible in later packets.
            &[8, 0, 6, 0, 1, 9],
        ] {
            let bytes = [&good, bad].concat();
            assert_eq!(frames(&bytes), (vec![(0, vec![7])], false), "{bad:?}");
        }
    }
}
