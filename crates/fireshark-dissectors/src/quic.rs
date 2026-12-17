//! Visible long headers only (RFC 9000 §17.2 and RFC 9369 §3).
use crate::DecodeError;
use fireshark_core::{Layer, QuicLayer};

const V1: u32 = 1;
const V2: u32 = 0x6b33_43cf;
const HEADER_LEN: usize = 7;

pub fn candidate(bytes: &[u8]) -> bool {
    bytes.len() >= 5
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

fn connection_id(bytes: &mut &[u8], end: usize) -> Result<String, DecodeError> {
    let short = || DecodeError::Truncated {
        layer: "QUIC",
        offset: end,
    };
    let (&len, rest) = bytes.split_first().ok_or_else(short)?;
    if len > 20 {
        return Err(DecodeError::Malformed(
            "QUIC connection ID exceeds 20 bytes",
        ));
    }
    let id = rest.get(..usize::from(len)).ok_or_else(short)?;
    *bytes = &rest[id.len()..];
    use std::fmt::Write;
    let mut text = String::with_capacity(id.len() * 2);
    for b in id {
        let _ = write!(text, "{b:02x}");
    }
    Ok(text)
}

pub fn parse(bytes: &[u8], offset: usize) -> Result<Layer, DecodeError> {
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
    let destination_id = connection_id(&mut rest, end)?;
    let source_id = connection_id(&mut rest, end)?;
    if packet_type == "retry" {
        if rest.len() <= 16 {
            return Err(short());
        }
    } else {
        if packet_type == "initial" {
            let token_len = varint(&mut rest).ok_or_else(short)?;
            rest = rest.get(token_len..).ok_or_else(short)?;
        }
        let length = varint(&mut rest).ok_or_else(short)?;
        if length < 17 {
            return Err(DecodeError::Malformed("invalid QUIC protected length"));
        }
        if rest.len() < length {
            return Err(short());
        }
    }
    Ok(Layer::Quic(QuicLayer {
        version,
        packet_type,
        source_id,
        destination_id,
    }))
}
