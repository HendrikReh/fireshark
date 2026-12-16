use fireshark_core::{HttpLayer, Layer};

use crate::DecodeError;

const MIN_PAYLOAD_LEN: usize = 4;

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"PATCH ",
    b"OPTIONS ",
    b"CONNECT ",
    b"TRACE ",
];

/// Check whether the first bytes of `bytes` look like an HTTP request or
/// response.  Exported so the orchestrator can gate dispatch.
pub fn is_http_signature(bytes: &[u8]) -> bool {
    if bytes.len() < MIN_PAYLOAD_LEN {
        return false;
    }
    if bytes.starts_with(b"HTTP/") {
        return true;
    }
    HTTP_METHODS.iter().any(|m| bytes.starts_with(m))
}

pub fn parse(bytes: &[u8], offset: usize) -> Result<Layer, DecodeError> {
    if bytes.len() < MIN_PAYLOAD_LEN {
        return Err(DecodeError::Truncated {
            layer: "HTTP",
            offset: offset + bytes.len(),
        });
    }

    // Stop reading at the first blank line. The body may contain arbitrary binary data.
    let mut lines = bytes
        .split(|&byte| byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let first = lines.next().unwrap_or_default();
    let mut parts = first.splitn(3, |&byte| byte == b' ');
    let is_request = !first.starts_with(b"HTTP/");
    let (method, uri, version, status_code, reason) = if is_request {
        (
            parts.next().map(lossy_ascii),
            parts.next().map(lossy_ascii),
            parts.next().map(lossy_ascii),
            None,
            None,
        )
    } else {
        let version = parts.next().map(lossy_ascii);
        let status = parts.next().and_then(parse_number);
        (None, None, version, status, parts.next().map(lossy_ascii))
    };

    let mut layer = HttpLayer {
        is_request,
        method,
        uri,
        version: version.unwrap_or_else(|| "HTTP/1.0".into()),
        status_code,
        reason,
        host: None,
        content_type: None,
        content_length: None,
    };
    for line in lines.take_while(|line| !line.is_empty()) {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = line[..colon].trim_ascii();
        let value = line[colon + 1..].trim_ascii();
        if name.eq_ignore_ascii_case(b"host") {
            layer.host = Some(lossy_ascii(value));
        } else if name.eq_ignore_ascii_case(b"content-type") {
            layer.content_type = Some(lossy_ascii(value));
        } else if name.eq_ignore_ascii_case(b"content-length") {
            layer.content_length = parse_number(value);
        }
    }
    Ok(Layer::Http(layer))
}

fn parse_number<T: std::str::FromStr>(bytes: &[u8]) -> Option<T> {
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

fn lossy_ascii(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| if b.is_ascii() { b as char } else { '?' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_http_get_request() {
        let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/html\r\n\r\n";
        let layer = parse(payload, 0).unwrap();
        match layer {
            Layer::Http(http) => {
                assert!(http.is_request);
                assert_eq!(http.method.as_deref(), Some("GET"));
                assert_eq!(http.uri.as_deref(), Some("/"));
                assert_eq!(http.version, "HTTP/1.1");
                assert_eq!(http.status_code, None);
                assert_eq!(http.host.as_deref(), Some("example.com"));
                assert_eq!(http.content_type.as_deref(), Some("text/html"));
            }
            other => panic!("expected Http layer, got: {other:?}"),
        }
    }

    #[test]
    fn http_response_parses_status() {
        let payload = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1234\r\n\r\n";
        let layer = parse(payload, 0).unwrap();
        match layer {
            Layer::Http(http) => {
                assert!(!http.is_request);
                assert_eq!(http.method, None);
                assert_eq!(http.uri, None);
                assert_eq!(http.version, "HTTP/1.1");
                assert_eq!(http.status_code, Some(200));
                assert_eq!(http.reason.as_deref(), Some("OK"));
                assert_eq!(http.content_type.as_deref(), Some("text/html"));
                assert_eq!(http.content_length, Some(1234));
            }
            other => panic!("expected Http layer, got: {other:?}"),
        }
    }

    #[test]
    fn is_http_signature_detects_methods() {
        assert!(is_http_signature(b"GET / HTTP/1.1\r\n"));
        assert!(is_http_signature(b"POST /submit HTTP/1.1\r\n"));
        assert!(is_http_signature(b"HTTP/1.1 200 OK\r\n"));
        assert!(is_http_signature(b"DELETE /item HTTP/1.1\r\n"));
        assert!(is_http_signature(b"OPTIONS * HTTP/1.1\r\n"));
    }

    #[test]
    fn is_http_signature_rejects_non_http() {
        assert!(!is_http_signature(b"\x16\x03\x01")); // TLS
        assert!(!is_http_signature(b"abc"));
        assert!(!is_http_signature(b""));
        assert!(!is_http_signature(b"\x00\x01\x02\x03\x04\x05"));
    }

    #[test]
    fn truncated_payload_returns_error() {
        let result = parse(b"GE", 10);
        assert!(matches!(result, Err(DecodeError::Truncated { .. })));
    }

    #[test]
    fn post_request_with_content_length() {
        let payload = b"POST /api/data HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 42\r\n\r\n";
        let layer = parse(payload, 0).unwrap();
        match layer {
            Layer::Http(http) => {
                assert!(http.is_request);
                assert_eq!(http.method.as_deref(), Some("POST"));
                assert_eq!(http.uri.as_deref(), Some("/api/data"));
                assert_eq!(http.host.as_deref(), Some("api.example.com"));
                assert_eq!(http.content_type.as_deref(), Some("application/json"));
                assert_eq!(http.content_length, Some(42));
            }
            other => panic!("expected Http layer, got: {other:?}"),
        }
    }

    #[test]
    fn headers_case_insensitive() {
        let payload = b"GET / HTTP/1.1\r\nhOsT: Mixed.Case.Com\r\nCONTENT-TYPE: text/plain\r\ncontent-length: 99\r\n\r\n";
        let layer = parse(payload, 0).unwrap();
        match layer {
            Layer::Http(http) => {
                assert_eq!(http.host.as_deref(), Some("Mixed.Case.Com"));
                assert_eq!(http.content_type.as_deref(), Some("text/plain"));
                assert_eq!(http.content_length, Some(99));
            }
            other => panic!("expected Http layer, got: {other:?}"),
        }
    }

    #[test]
    fn ignores_headers_in_the_body() {
        let Layer::Http(http) =
            parse(b"GET / HTTP/1.1\r\nHost: test\r\n\r\nHost: other\n\xff", 0).unwrap()
        else {
            panic!()
        };
        assert_eq!(http.host.as_deref(), Some("test"));
    }
}
