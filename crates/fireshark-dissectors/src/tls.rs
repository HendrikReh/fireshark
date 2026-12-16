use fireshark_core::{DecodeIssue, Layer, TlsClientHelloLayer, TlsServerHelloLayer};

use crate::DecodeError;

/// Minimum bytes needed: 5 (TLS record header) + 4 (handshake header) = 9.
const MIN_RECORD_LEN: usize = 9;

/// Minimum bytes for a complete ClientHello/ServerHello through cipher suites.
/// Record header (5) + handshake header (4) + version (2) + random (32) +
/// session_id_len (1) = 44. If we have fewer, the handshake is truncated.
const MIN_HELLO_LEN: usize = 44;

/// Maximum number of cipher suites to parse.
const MAX_CIPHER_SUITES: usize = 200;

/// Maximum number of extensions to parse.
const MAX_EXTENSIONS: usize = 50;

pub fn is_hello(bytes: &[u8]) -> bool {
    bytes.len() >= MIN_RECORD_LEN && matches!(bytes, [0x16, 0x03, 0..=3, _, _, 1 | 2, ..])
}

/// Parse a TLS ClientHello or ServerHello from a TCP payload.
///
/// `bytes` is the application payload (starting at the TLS record header).
/// `offset` is the absolute byte offset within the frame for error reporting.
///
/// Returns the layer plus any decode issues. A truncated handshake still
/// produces a partial layer (with zeroed/empty fields beyond the truncation
/// point) alongside a `DecodeIssue::Truncated`.
pub fn parse(bytes: &[u8], offset: usize) -> Result<(Layer, Vec<DecodeIssue>), DecodeError> {
    if bytes.len() < MIN_RECORD_LEN {
        return Err(DecodeError::Truncated {
            layer: "TLS",
            offset: offset + bytes.len(),
        });
    }

    let record_version = u16::from_be_bytes([bytes[1], bytes[2]]);
    let handshake_type = bytes[5];

    // Determine declared handshake length from the 3-byte length field at
    // offset 6..9. Total expected = 5 (record header) + 4 (handshake header)
    // + handshake_length.
    let handshake_length =
        ((bytes[6] as usize) << 16) | ((bytes[7] as usize) << 8) | (bytes[8] as usize);
    let expected_len = 9 + handshake_length;
    // A TCP segment can contain several records and several handshakes.
    let record_end = 5 + usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
    if record_end < MIN_RECORD_LEN {
        return Err(DecodeError::Malformed("short TLS record"));
    }
    let bytes = &bytes[..bytes.len().min(record_end).min(expected_len)];
    let truncated = bytes.len() < expected_len || bytes.len() < MIN_HELLO_LEN;

    let mut issues = Vec::new();
    if truncated {
        issues.push(DecodeIssue::truncated(offset + bytes.len()));
    }

    match handshake_type {
        0x01 => Ok((
            Layer::TlsClientHello(parse_client_hello(bytes, record_version)),
            issues,
        )),
        0x02 => Ok((
            Layer::TlsServerHello(parse_server_hello(bytes, record_version)),
            issues,
        )),
        _ => Err(DecodeError::Malformed("unsupported TLS handshake type")),
    }
}

fn parse_client_hello(bytes: &[u8], record_version: u16) -> TlsClientHelloLayer {
    let mut layer = TlsClientHelloLayer {
        record_version,
        client_version: 0,
        cipher_suites: Vec::new(),
        compression_methods: Vec::new(),
        sni: None,
        alpn: Vec::new(),
        supported_versions: Vec::new(),
        signature_algorithms: Vec::new(),
        key_share_groups: Vec::new(),
    };

    let Some(mut body) = hello_body(bytes, &mut layer.client_version) else {
        return layer;
    };
    let Some(suites) = vector16(&mut body) else {
        return layer;
    };
    layer.cipher_suites = words(suites).take(MAX_CIPHER_SUITES).collect();
    let Some(compression) = vector8(&mut body) else {
        return layer;
    };
    layer.compression_methods = compression.to_vec();
    for (kind, mut data) in extensions(body) {
        match kind {
            0x0000 => layer.sni = parse_sni(data),
            0x0010 => layer.alpn = protocols(data).collect(),
            0x002b => {
                layer.supported_versions = words(vector8(&mut data).unwrap_or_default()).collect()
            }
            0x000d => {
                layer.signature_algorithms =
                    words(vector16(&mut data).unwrap_or_default()).collect()
            }
            0x0033 => {
                let mut entries = vector16(&mut data).unwrap_or_default();
                layer.key_share_groups = std::iter::from_fn(|| {
                    let group = read_u16(&mut entries)?;
                    vector16(&mut entries)?;
                    Some(group)
                })
                .collect();
            }
            _ => {}
        }
    }
    layer
}

fn parse_server_hello(bytes: &[u8], record_version: u16) -> TlsServerHelloLayer {
    let mut layer = TlsServerHelloLayer {
        record_version,
        server_version: 0,
        cipher_suite: 0,
        compression_method: 0,
        selected_version: None,
        alpn: None,
        key_share_group: None,
    };

    let Some(mut body) = hello_body(bytes, &mut layer.server_version) else {
        return layer;
    };
    let Some(suite) = read_u16(&mut body) else {
        return layer;
    };
    layer.cipher_suite = suite;
    let Some((&compression, body)) = body.split_first() else {
        return layer;
    };
    layer.compression_method = compression;
    for (kind, mut data) in extensions(body) {
        match kind {
            0x0010 => layer.alpn = protocols(data).next(),
            0x002b => layer.selected_version = read_u16(&mut data),
            0x0033 if data.len() >= 4 => layer.key_share_group = read_u16(&mut data),
            _ => {}
        }
    }
    layer
}

// Each length-prefixed vector consumes only the bytes available in its parent.
fn read_u16(input: &mut &[u8]) -> Option<u16> {
    let (word, rest) = input.split_first_chunk::<2>()?;
    *input = rest;
    Some(u16::from_be_bytes(*word))
}

fn vector8<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (&len, rest) = input.split_first()?;
    let (value, rest) = rest.split_at_checked(usize::from(len))?;
    *input = rest;
    Some(value)
}

fn vector16<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::from(read_u16(input)?);
    let (value, rest) = input.split_at_checked(len)?;
    *input = rest;
    Some(value)
}

fn words(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_be_bytes)
}

fn hello_body<'a>(bytes: &'a [u8], version: &mut u16) -> Option<&'a [u8]> {
    let mut body = bytes.get(MIN_RECORD_LEN..)?;
    *version = read_u16(&mut body)?;
    body = body.get(32..)?; // random
    vector8(&mut body)?; // session ID
    Some(body)
}

fn extensions(mut body: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    // A truncated handshake can still contain complete leading extensions.
    let len = usize::from(read_u16(&mut body).unwrap_or_default());
    let mut entries = &body[..body.len().min(len)];
    std::iter::from_fn(move || Some((read_u16(&mut entries)?, vector16(&mut entries)?)))
        .take(MAX_EXTENSIONS)
}

fn protocols(mut data: &[u8]) -> impl Iterator<Item = String> + '_ {
    let mut names = vector16(&mut data).unwrap_or_default();
    std::iter::from_fn(move || {
        let protocol = vector8(&mut names)?;
        if protocol.is_empty() {
            return None;
        }
        Some(String::from_utf8_lossy(protocol).into_owned())
    })
}

fn parse_sni(mut data: &[u8]) -> Option<String> {
    let mut names = vector16(&mut data)?;
    while let Some((&kind, rest)) = names.split_first() {
        names = rest;
        let name = vector16(&mut names)?;
        if kind == 0 {
            return Some(String::from_utf8_lossy(name).into_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_vectors_cannot_consume_trailing_data() {
        assert_eq!(parse_sni(&[0, 3, 0, 0, 1, b'x']), None);
        assert_eq!(
            protocols(&[0, 3, 2, b'h', b'2', 1, b'x']).collect::<Vec<_>>(),
            ["h2"]
        );
        assert_eq!(extensions(&[0, 5, 0, 1, 0, 2, 1, 2]).count(), 0);
    }
}
