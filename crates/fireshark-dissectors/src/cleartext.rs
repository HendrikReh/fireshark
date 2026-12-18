//! Recognize bounded, single-segment evidence without retaining field values.
use fireshark_core::{CleartextObservation as Observation, Layer};

pub(super) fn observe(layer: &Layer, port: u16, bytes: &[u8]) -> Option<Observation> {
    match layer {
        Layer::Http(http) if http.is_request => http_request(bytes),
        Layer::Tcp(_) if port == 23 && matches!(bytes, [0xff, 0xfb..=0xfe, _, ..]) => {
            Some(Observation::TelnetNegotiation)
        }
        Layer::Tcp(_) if matches!(port, 21 | 110 | 143) => {
            let (line, _) = next_line(bytes)?;
            let mut fields = line.split_ascii_whitespace();
            let first = fields.next()?;
            if port == 143 {
                if !fields.next()?.eq_ignore_ascii_case("LOGIN") {
                    return None;
                }
                let _user = fields.next()?;
                let _password = fields.next()?;
                return Some(Observation::ImapLogin);
            }
            if !first.eq_ignore_ascii_case("PASS") || fields.next().is_none() {
                return None;
            }
            Some(if port == 21 {
                Observation::FtpPass
            } else {
                Observation::Pop3Pass
            })
        }
        _ => None,
    }
}

// Require a complete line. A partial header or command may span TCP segments.
fn next_line(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let end = bytes.iter().position(|&b| b == b'\n')?;
    let line = std::str::from_utf8(&bytes[..end]).ok()?;
    Some((line.trim_end_matches('\r'), &bytes[end + 1..]))
}

fn http_request(bytes: &[u8]) -> Option<Observation> {
    let (request, mut rest) = next_line(bytes)?;
    let mut fields = request.split_ascii_whitespace();
    let _method = fields.next()?;
    let _target = fields.next()?;
    if !matches!(fields.next()?, "HTTP/1.0" | "HTTP/1.1") || fields.next().is_some() {
        return None;
    }
    while let Some((line, remaining)) = next_line(rest) {
        if line.is_empty() {
            break; // The body can contain arbitrary header-like text.
        }
        rest = remaining;
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("Authorization")
            || name.eq_ignore_ascii_case("Proxy-Authorization")
        {
            let mut parts = value.split_ascii_whitespace();
            if let (Some(scheme), Some(_), None) = (parts.next(), parts.next(), parts.next())
                && (scheme.eq_ignore_ascii_case("Basic") || scheme.eq_ignore_ascii_case("Bearer"))
            {
                return Some(Observation::HttpAuthorization);
            }
        }
    }
    Some(Observation::HttpRequest)
}
