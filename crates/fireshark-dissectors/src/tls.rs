use fireshark_core::{DecodeIssue, Layer, TlsClientHelloLayer, TlsServerHelloLayer};

use crate::{DecodeError, DecodeProfile};

/// Minimum bytes needed: 5 (TLS record header) + 4 (handshake header) = 9.
pub(super) const MIN_RECORD_LEN: usize = 9;

/// Minimum bytes for a complete ClientHello/ServerHello through cipher suites.
/// Record header (5) + handshake header (4) + version (2) + random (32) +
/// session_id_len (1) = 44. If we have fewer, the handshake is truncated.
const MIN_HELLO_LEN: usize = 44;

/// Maximum number of cipher suites to parse.
const MAX_CIPHER_SUITES: usize = 200;

/// Maximum number of extensions to parse.
const MAX_EXTENSIONS: usize = 50;

/// A record header and the largest plaintext record (RFC 8446 section 5.1).
pub(crate) const MAX_HELLO_LEN: usize = 5 + (1 << 14);

/// A complete record and handshake header is enough to dispatch. The
/// message itself may continue in another segment.
pub(crate) fn is_hello(bytes: &[u8]) -> bool {
    bytes.first_chunk::<MIN_RECORD_LEN>().is_some_and(|header| {
        header[0] == 0x16
            && header[1] == 0x03
            && header[2] <= 0x03
            && matches!(header[5], 0x01 | 0x02)
    })
}

/// Length of a hello in a single record that continues past `bytes`.
pub(crate) fn split_hello_len(bytes: &[u8]) -> Option<usize> {
    let header = bytes.first_chunk::<MIN_RECORD_LEN>()?;
    let record = 5 + usize::from(u16::from_be_bytes([header[3], header[4]]));
    let need = 9 + u32::from_be_bytes([0, header[6], header[7], header[8]]) as usize;
    (bytes.len() < need && need <= record.min(MAX_HELLO_LEN)).then_some(need)
}

/// Parse a TLS ClientHello or ServerHello from a TCP payload.
///
/// `bytes` is the application payload (starting at the TLS record header).
/// `offset` is the absolute byte offset within the frame for error reporting.
///
/// Returns the layer plus any decode issues. A truncated handshake still
/// produces a partial layer (with zeroed/empty fields beyond the truncation
/// point) alongside a `DecodeIssue::Truncated`. A handshake that continues in
/// the next record counts as truncated.
pub(crate) fn parse(
    mut bytes: &[u8],
    offset: usize,
    profile: DecodeProfile,
) -> Result<(Layer, Vec<DecodeIssue>), DecodeError> {
    // A segment can hold more records and handshake messages after the hello.
    let bounded = profile > DecodeProfile::OldLengths;
    if bounded && let Some(header) = bytes.first_chunk::<5>() {
        let record = 5 + usize::from(u16::from_be_bytes([header[3], header[4]]));
        bytes = &bytes[..bytes.len().min(record)];
    }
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
    if bounded {
        bytes = &bytes[..bytes.len().min(expected_len)];
    }
    let truncated = bytes.len() < expected_len || bytes.len() < MIN_HELLO_LEN;

    let mut issues = Vec::new();
    if truncated {
        issues.push(DecodeIssue::truncated(offset + bytes.len()));
    }

    match handshake_type {
        0x01 => Ok((
            Layer::TlsClientHello(parse_client_hello(
                &bytes[5..],
                Some(record_version),
                bounded,
            )),
            issues,
        )),
        0x02 => Ok((
            Layer::TlsServerHello(parse_server_hello(bytes, record_version, bounded)),
            issues,
        )),
        _ => Err(DecodeError::Malformed("unsupported TLS handshake type")),
    }
}

/// Parse a whole ClientHello from QUIC, which puts no records around it.
pub(crate) fn parse_quic_hello(message: &[u8]) -> Option<Layer> {
    let whole = message.first() == Some(&0x01) && message.len() >= MIN_HELLO_LEN - 5;
    whole.then(|| Layer::TlsClientHello(parse_client_hello(message, None, true)))
}

/// `bytes` starts at the handshake header.
fn parse_client_hello(
    bytes: &[u8],
    record_version: Option<u16>,
    bounded: bool,
) -> TlsClientHelloLayer {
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
        encrypted_client_hello: false,
    };

    // Client version at offset 4 (2 bytes)
    if bytes.len() < 6 {
        return layer;
    }
    layer.client_version = u16::from_be_bytes([bytes[4], bytes[5]]);

    // Random: 32 bytes at offset 6, skip to offset 38
    // Session ID length at offset 38
    if bytes.len() < 39 {
        return layer;
    }
    let session_id_len = bytes[38] as usize;
    let mut pos = 39 + session_id_len;

    if pos > bytes.len() {
        return layer;
    }

    // Cipher suites: 2-byte length, then 2-byte entries
    if pos + 2 > bytes.len() {
        return layer;
    }
    let cs_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
    pos += 2;
    let cs_end = pos + cs_len;
    if cs_end > bytes.len() {
        return layer;
    }
    let cs_count = cs_len / 2;
    let cs_limit = cs_count.min(MAX_CIPHER_SUITES);
    layer.cipher_suites.reserve(cs_limit);
    for i in 0..cs_limit {
        let idx = pos + i * 2;
        layer
            .cipher_suites
            .push(u16::from_be_bytes([bytes[idx], bytes[idx + 1]]));
    }
    pos = cs_end;

    // Compression methods: 1-byte length, then 1-byte entries
    if pos + 1 > bytes.len() {
        return layer;
    }
    let cm_len = bytes[pos] as usize;
    pos += 1;
    let cm_end = pos + cm_len;
    if cm_end > bytes.len() {
        return layer;
    }
    layer.compression_methods = bytes[pos..cm_end].to_vec();
    pos = cm_end;

    // Extensions: 2-byte length, then extension entries
    if pos + 2 > bytes.len() {
        return layer;
    }
    let ext_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(bytes.len());

    parse_extensions_client(bytes, pos, ext_end, bounded, &mut layer);
    layer
}

fn parse_server_hello(bytes: &[u8], record_version: u16, bounded: bool) -> TlsServerHelloLayer {
    let mut layer = TlsServerHelloLayer {
        record_version,
        server_version: 0,
        cipher_suite: 0,
        compression_method: 0,
        selected_version: None,
        alpn: None,
        key_share_group: None,
    };

    // Server version at offset 9 (2 bytes)
    if bytes.len() < 11 {
        return layer;
    }
    layer.server_version = u16::from_be_bytes([bytes[9], bytes[10]]);

    // Random: 32 bytes at offset 11, skip to offset 43
    // Session ID length at offset 43
    if bytes.len() < 44 {
        return layer;
    }
    let session_id_len = bytes[43] as usize;
    let mut pos = 44 + session_id_len;

    if pos > bytes.len() {
        return layer;
    }

    // Cipher suite: single 2-byte value
    if pos + 2 > bytes.len() {
        return layer;
    }
    layer.cipher_suite = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
    pos += 2;

    // Compression method: single 1-byte value
    if pos + 1 > bytes.len() {
        return layer;
    }
    layer.compression_method = bytes[pos];
    pos += 1;

    // Extensions: 2-byte length, then extension entries
    if pos + 2 > bytes.len() {
        return layer;
    }
    let ext_len = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(bytes.len());

    parse_extensions_server(bytes, pos, ext_end, bounded, &mut layer);
    layer
}

fn parse_extensions_client(
    bytes: &[u8],
    start: usize,
    end: usize,
    bounded: bool,
    layer: &mut TlsClientHelloLayer,
) {
    let mut pos = start;
    let mut count = 0;

    while pos + 4 <= end && count < MAX_EXTENSIONS {
        let ext_type = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let ext_len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        pos += 4;
        let ext_end = pos + ext_len;
        if ext_end > end {
            break;
        }

        match ext_type {
            0x0000 => {
                // SNI
                layer.sni = parse_sni(bytes, pos, list_end(bytes, pos, ext_end, bounded));
            }
            0x0010 => {
                // ALPN
                layer.alpn = parse_alpn_client(bytes, pos, list_end(bytes, pos, ext_end, bounded));
            }
            0x002B => {
                // Supported versions (ClientHello)
                layer.supported_versions = parse_supported_versions_client(bytes, pos, ext_end);
            }
            0x000D => {
                // Signature algorithms
                layer.signature_algorithms = parse_sig_algs(bytes, pos, ext_end);
            }
            0x0033 => {
                // Key share (ClientHello)
                layer.key_share_groups =
                    parse_key_share_client(bytes, pos, list_end(bytes, pos, ext_end, bounded));
            }
            0xFE0D => layer.encrypted_client_hello = true,
            _ => {}
        }

        pos = ext_end;
        count += 1;
    }
}

fn parse_extensions_server(
    bytes: &[u8],
    start: usize,
    end: usize,
    bounded: bool,
    layer: &mut TlsServerHelloLayer,
) {
    let mut pos = start;
    let mut count = 0;

    while pos + 4 <= end && count < MAX_EXTENSIONS {
        let ext_type = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let ext_len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        pos += 4;
        let ext_end = pos + ext_len;
        if ext_end > end {
            break;
        }

        match ext_type {
            0x0010 => {
                // ALPN
                layer.alpn = parse_alpn_server(bytes, pos, list_end(bytes, pos, ext_end, bounded));
            }
            0x002B => {
                // Supported versions (ServerHello) — single 2-byte value, no length prefix
                if pos + 2 <= ext_end {
                    layer.selected_version = Some(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
                }
            }
            0x0033 => {
                // Key share (ServerHello) — single entry
                if pos + 4 <= ext_end {
                    layer.key_share_group = Some(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
                }
            }
            _ => {}
        }

        pos = ext_end;
        count += 1;
    }
}

/// End of the list that starts with a 2-byte length at `start`. Without
/// `bounded` it reaches to the end of its extension, as up to v1.0.2.
fn list_end(bytes: &[u8], start: usize, end: usize, bounded: bool) -> usize {
    match bytes[start..end].first_chunk::<2>() {
        Some(len) if bounded => end.min(start + 2 + usize::from(u16::from_be_bytes(*len))),
        _ => end,
    }
}

/// Parse the SNI extension data.
fn parse_sni(bytes: &[u8], start: usize, end: usize) -> Option<String> {
    // 2 bytes: server_name_list_length
    if start + 2 > end {
        return None;
    }
    let mut pos = start + 2; // skip list length

    // Iterate entries looking for name_type 0x00 (hostname)
    while pos + 3 <= end {
        let name_type = bytes[pos];
        let name_len = u16::from_be_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > end {
            break;
        }
        if name_type == 0x00 {
            return Some(String::from_utf8_lossy(&bytes[pos..pos + name_len]).into_owned());
        }
        pos += name_len;
    }
    None
}

/// Parse ALPN extension for ClientHello: list of protocol names.
fn parse_alpn_client(bytes: &[u8], start: usize, end: usize) -> Vec<String> {
    let mut result = Vec::new();
    if start + 2 > end {
        return result;
    }
    let mut pos = start + 2; // skip protocol_name_list_length

    while pos < end {
        let proto_len = bytes[pos] as usize;
        pos += 1;
        if pos + proto_len > end {
            break;
        }
        result.push(String::from_utf8_lossy(&bytes[pos..pos + proto_len]).into_owned());
        pos += proto_len;
    }
    result
}

/// Parse ALPN extension for ServerHello: single selected protocol.
fn parse_alpn_server(bytes: &[u8], start: usize, end: usize) -> Option<String> {
    if start + 2 > end {
        return None;
    }
    let mut pos = start + 2; // skip protocol_name_list_length

    if pos + 1 > end {
        return None;
    }
    let proto_len = bytes[pos] as usize;
    pos += 1;
    if pos + proto_len > end {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes[pos..pos + proto_len]).into_owned())
}

/// Parse supported_versions extension for ClientHello.
fn parse_supported_versions_client(bytes: &[u8], start: usize, end: usize) -> Vec<u16> {
    let mut result = Vec::new();
    if start + 1 > end {
        return result;
    }
    let list_len = bytes[start] as usize;
    let mut pos = start + 1;
    let list_end = (pos + list_len).min(end);

    while pos + 2 <= list_end {
        result.push(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
        pos += 2;
    }
    result
}

/// Parse signature_algorithms extension.
fn parse_sig_algs(bytes: &[u8], start: usize, end: usize) -> Vec<u16> {
    let mut result = Vec::new();
    if start + 2 > end {
        return result;
    }
    let alg_len = u16::from_be_bytes([bytes[start], bytes[start + 1]]) as usize;
    let mut pos = start + 2;
    let alg_end = (pos + alg_len).min(end);

    while pos + 2 <= alg_end {
        result.push(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
        pos += 2;
    }
    result
}

/// Parse key_share extension for ClientHello.
fn parse_key_share_client(bytes: &[u8], start: usize, end: usize) -> Vec<u16> {
    let mut result = Vec::new();
    if start + 2 > end {
        return result;
    }
    let mut pos = start + 2; // skip client_shares length

    while pos + 4 <= end {
        let group = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let key_len = u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        pos += 4;
        if pos + key_len > end {
            break;
        }
        result.push(group);
        pos += key_len;
    }
    result
}
