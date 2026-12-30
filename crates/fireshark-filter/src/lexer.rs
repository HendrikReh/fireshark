use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::FilterError;
use crate::ast::Protocol;

/// A single token produced by the lexer.
#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    // Boolean operators
    And,
    Or,
    Not,
    Protocol(Protocol),
    // Shorthand keywords
    Port,
    Src,
    Dst,
    Host,
    // Comparison operators
    Eq,
    Neq,
    Gt,
    Lt,
    Gte,
    Lte,
    // String operators
    Contains,
    Matches,
    // Literals
    Integer(u64),
    IpV4Addr(Ipv4Addr),
    IpV6Addr(Ipv6Addr),
    Cidr4(Ipv4Addr, u8),
    Cidr6(Ipv6Addr, u8),
    Bool(bool),
    Str(String),
    /// Bytes to compare with a slice, as in `0a:0d:0d:0a`.
    Bytes(Vec<u8>),
    // Structure
    Ident(String),
    /// `frame[offset:length]`
    FrameSlice {
        offset: usize,
        length: usize,
    },
    BitAnd,
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SpannedToken {
    pub(crate) token: Token,
    pub(crate) position: usize,
}

/// Tokenize a display filter expression string.
#[cfg(test)]
pub(crate) fn tokenize(input: &str) -> Result<Vec<Token>, FilterError> {
    Ok(tokenize_spanned(input)?
        .into_iter()
        .map(|token| token.token)
        .collect())
}

pub(crate) fn tokenize_spanned(input: &str) -> Result<Vec<SpannedToken>, FilterError> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut pos = 0;

    while pos < bytes.len() {
        // Skip whitespace
        if bytes[pos].is_ascii_whitespace() {
            pos += 1;
            continue;
        }

        let start = pos;

        if after_slice_comparison(&tokens) {
            tokens.push(SpannedToken {
                token: scan_bytes(input, &mut pos)?,
                position: start,
            });
            continue;
        }

        match bytes[pos] {
            b'(' => {
                tokens.push(SpannedToken {
                    token: Token::LParen,
                    position: start,
                });
                pos += 1;
            }
            b')' => {
                tokens.push(SpannedToken {
                    token: Token::RParen,
                    position: start,
                });
                pos += 1;
            }
            b'{' | b'}' | b',' => {
                tokens.push(SpannedToken {
                    token: match bytes[pos] {
                        b'{' => Token::LBrace,
                        b'}' => Token::RBrace,
                        _ => Token::Comma,
                    },
                    position: start,
                });
                pos += 1;
            }
            b'&' if bytes.get(pos + 1) == Some(&b'&') => {
                return Err(FilterError::new("unexpected '&&': use 'and'", start));
            }
            b'&' => {
                tokens.push(SpannedToken {
                    token: Token::BitAnd,
                    position: start,
                });
                pos += 1;
            }
            b'!' if pos + 1 < bytes.len() && bytes[pos + 1] == b'=' => {
                tokens.push(SpannedToken {
                    token: Token::Neq,
                    position: start,
                });
                pos += 2;
            }
            b'!' => {
                return Err(FilterError::new(
                    "unexpected '!': use 'not' for negation or '!=' for inequality",
                    start,
                ));
            }
            b'=' if pos + 1 < bytes.len() && bytes[pos + 1] == b'=' => {
                tokens.push(SpannedToken {
                    token: Token::Eq,
                    position: start,
                });
                pos += 2;
            }
            b'>' if pos + 1 < bytes.len() && bytes[pos + 1] == b'=' => {
                tokens.push(SpannedToken {
                    token: Token::Gte,
                    position: start,
                });
                pos += 2;
            }
            b'<' if pos + 1 < bytes.len() && bytes[pos + 1] == b'=' => {
                tokens.push(SpannedToken {
                    token: Token::Lte,
                    position: start,
                });
                pos += 2;
            }
            b'>' => {
                tokens.push(SpannedToken {
                    token: Token::Gt,
                    position: start,
                });
                pos += 1;
            }
            b'<' => {
                tokens.push(SpannedToken {
                    token: Token::Lt,
                    position: start,
                });
                pos += 1;
            }
            b'"' => {
                let token = scan_string(input, &mut pos)?;
                tokens.push(SpannedToken {
                    token,
                    position: start,
                });
            }
            b if b.is_ascii_digit() || b == b':' => {
                let token = scan_number(input, &mut pos)?;
                tokens.push(SpannedToken {
                    token,
                    position: start,
                });
            }
            b if b.is_ascii_alphabetic() || b == b'_' => {
                let token = scan_identifier(input, &mut pos)?;
                tokens.push(SpannedToken {
                    token,
                    position: start,
                });
            }
            _ => {
                let ch = input[start..].chars().next().unwrap_or('?');
                return Err(FilterError::new(
                    format!("unexpected character '{ch}'"),
                    start,
                ));
            }
        }
    }

    Ok(tokens)
}

/// Scan a numeric token starting at `pos`. Could be an integer, IPv4 address,
/// CIDR, or IPv6 address.
///
/// Advances `pos` past the consumed characters.
fn scan_number(input: &str, pos: &mut usize) -> Result<Token, FilterError> {
    let start = *pos;
    let bytes = input.as_bytes();

    // Collect the full numeric-like token: digits, dots, colons, hex letters, slash
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b.is_ascii_alphanumeric() || b == b'.' || b == b':' || b == b'/' {
            *pos += 1;
        } else {
            break;
        }
    }

    let text = &input[start..*pos];

    // Split before classifying colon addresses, including ::ffff:192.0.2.0/120.
    if let Some((addr_str, prefix_str)) = text.split_once('/') {
        let addr = addr_str
            .parse::<IpAddr>()
            .map_err(|_| FilterError::new(format!("invalid CIDR address '{text}'"), start))?;
        let prefix = prefix_str
            .parse::<u8>()
            .map_err(|_| FilterError::new(format!("invalid CIDR prefix '{text}'"), start))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(FilterError::new(
                format!("CIDR prefix {prefix} exceeds maximum {max}"),
                start,
            ));
        }
        return Ok(match addr {
            IpAddr::V4(addr) => Token::Cidr4(addr, prefix),
            IpAddr::V6(addr) => Token::Cidr6(addr, prefix),
        });
    }

    if text.contains(':') {
        return colon_address(text, start);
    }

    // Try IPv4 (contains dots)
    if text.contains('.') {
        return text
            .parse::<Ipv4Addr>()
            .map(Token::IpV4Addr)
            .map_err(|_| FilterError::new(format!("invalid IPv4 address '{text}'"), start));
    }

    // Hex integer (0x prefix)
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16)
            .map(Token::Integer)
            .map_err(|_| FilterError::new(format!("invalid hex integer '{text}'"), start));
    }

    // Plain integer
    text.parse::<u64>()
        .map(Token::Integer)
        .map_err(|_| FilterError::new(format!("invalid integer '{text}'"), start))
}

pub(crate) fn is_mac(text: &str) -> bool {
    text.len() == 17
        && text
            .split(':')
            .all(|g| g.len() == 2 && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Read an address that contains colons. Six two-digit groups are a MAC
/// address, which can never be valid IPv6, and compare as text.
fn colon_address(text: &str, start: usize) -> Result<Token, FilterError> {
    if is_mac(text) {
        return Ok(Token::Str(text.to_string()));
    }
    text.parse::<Ipv6Addr>()
        .map(Token::IpV6Addr)
        .map_err(|_| FilterError::new(format!("invalid IPv6 address '{text}'"), start))
}

/// Whether the last tokens are a slice and the operator that compares it. Bytes
/// must follow, which would otherwise read as numbers, names or addresses.
fn after_slice_comparison(tokens: &[SpannedToken]) -> bool {
    let [.., slice, operator] = tokens else {
        return false;
    };
    matches!(slice.token, Token::FrameSlice { .. })
        && matches!(
            operator.token,
            Token::Eq | Token::Neq | Token::Gt | Token::Lt | Token::Gte | Token::Lte
        )
}

/// Scan `[offset:length]` or `[offset]`, which selects one byte. Advances `pos`
/// past the closing bracket.
fn scan_slice(input: &str, pos: &mut usize) -> Result<Token, FilterError> {
    let start = *pos;
    let error = || {
        FilterError::new(
            "expected '[offset:length]' with a length of at least 1",
            start,
        )
    };
    let (inside, _) = input[start + 1..].split_once(']').ok_or_else(error)?;
    let (offset, length) = inside.split_once(':').unwrap_or((inside, "1"));
    let number = |text: &str| text.trim().parse::<u32>().ok().map(|n| n as usize);
    match (number(offset), number(length)) {
        (Some(offset), Some(length)) if length > 0 => {
            *pos = start + inside.len() + 2;
            Ok(Token::FrameSlice { offset, length })
        }
        _ => Err(error()),
    }
}

/// Scan two-digit hexadecimal bytes separated by colons. Advances `pos` past
/// the last one.
fn scan_bytes(input: &str, pos: &mut usize) -> Result<Token, FilterError> {
    let start = *pos;
    let rest = &input[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_alphanumeric() && c != ':')
        .unwrap_or(rest.len());
    *pos += end;
    rest[..end]
        .split(':')
        .map(|byte| match byte.len() {
            2 => u8::from_str_radix(byte, 16).ok(),
            _ => None,
        })
        .collect::<Option<_>>()
        .map(Token::Bytes)
        .ok_or_else(|| FilterError::new("expected bytes such as '0a:0d:0d:0a'", start))
}

/// Scan a double-quoted string literal starting at `pos` (which points at the
/// opening `"`). Supports `\"` for a literal quote and `\\` for a literal
/// backslash. Advances `pos` past the closing `"`.
fn scan_string(input: &str, pos: &mut usize) -> Result<Token, FilterError> {
    let start = *pos;
    debug_assert_eq!(input.as_bytes()[*pos], b'"');
    *pos += 1; // skip opening quote

    let mut value = String::new();
    let mut chars = input[*pos..].chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                None => return Err(FilterError::new("unterminated string escape", start)),
                Some(escaped @ ('"' | '\\')) => value.push(escaped),
                // Pass through unknown escapes literally (e.g. \. for regex)
                Some(other) => value.extend(['\\', other]),
            },
            '"' => {
                *pos = input.len() - chars.as_str().len(); // skip closing quote
                return Ok(Token::Str(value));
            }
            c => value.push(c),
        }
    }
    Err(FilterError::new("unterminated string literal", start))
}

/// Scan an identifier starting at `pos`. Identifiers may contain letters,
/// digits, dots, and underscores. After scanning, check if the identifier
/// is a keyword and return the appropriate token.
///
/// Advances `pos` past the consumed characters.
fn scan_identifier(input: &str, pos: &mut usize) -> Result<Token, FilterError> {
    let start = *pos;
    let bytes = input.as_bytes();

    // First, scan alphanumeric + dots + underscores (normal identifier)
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b.is_ascii_alphanumeric() || b == b'.' || b == b'_' {
            *pos += 1;
        } else {
            break;
        }
    }

    // Check if this is actually an IPv6 address (hex chars followed by colon)
    // Examples: fe80::1, ff02::1, dead::beef
    // Only hex-letter-starting addresses reach here (digit-starting go to scan_number)
    if *pos < bytes.len() && bytes[*pos] == b':' {
        let prefix = &input[start..*pos];
        if prefix.chars().all(|c| c.is_ascii_hexdigit()) {
            // Re-scan as IPv6: consume hex digits, colons, an embedded IPv4 address
            while *pos < bytes.len() {
                let b = bytes[*pos];
                if b.is_ascii_hexdigit() || b == b':' || b == b'.' {
                    *pos += 1;
                } else {
                    break;
                }
            }
            if bytes.get(*pos) == Some(&b'/') {
                *pos = start;
                return scan_number(input, pos);
            }
            return colon_address(&input[start..*pos], start);
        }
    }

    let text = &input[start..*pos];

    if bytes.get(*pos) == Some(&b'[') {
        return if text == "frame" {
            scan_slice(input, pos)
        } else {
            Err(FilterError::new(
                format!("'{text}' has no bytes to select, use 'frame[offset:length]'"),
                start,
            ))
        };
    }

    Ok(match text {
        "and" => Token::And,
        "or" => Token::Or,
        "not" => Token::Not,
        "port" => Token::Port,
        "src" => Token::Src,
        "dst" => Token::Dst,
        "host" => Token::Host,
        "contains" => Token::Contains,
        "matches" => Token::Matches,
        "true" => Token::Bool(true),
        "false" => Token::Bool(false),
        _ => Protocol::from_keyword(text)
            .map(Token::Protocol)
            .unwrap_or_else(|| Token::Ident(text.to_string())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn tokenize_tcp_and_port() {
        let tokens = tokenize("tcp and port 443").unwrap();
        assert_eq!(
            tokens,
            vec![
                Token::Protocol(Protocol::Tcp),
                Token::And,
                Token::Port,
                Token::Integer(443)
            ]
        );
    }

    #[test]
    fn tokenize_field_comparison() {
        let tokens = tokenize("ip.ttl > 64").unwrap();
        assert_eq!(
            tokens,
            vec![
                Token::Ident("ip.ttl".to_string()),
                Token::Gt,
                Token::Integer(64),
            ]
        );
    }

    #[test]
    fn tokenize_cidr() {
        let tokens = tokenize("src 10.0.0.0/8").unwrap();
        assert_eq!(
            tokens,
            vec![Token::Src, Token::Cidr4(Ipv4Addr::new(10, 0, 0, 0), 8),]
        );
    }

    #[test]
    fn tokenize_not_with_parens() {
        let tokens = tokenize("not (tcp or udp)").unwrap();
        assert_eq!(
            tokens,
            vec![
                Token::Not,
                Token::LParen,
                Token::Protocol(Protocol::Tcp),
                Token::Or,
                Token::Protocol(Protocol::Udp),
                Token::RParen,
            ]
        );
    }

    #[test]
    fn tokenize_comparison_operators() {
        let tokens = tokenize("ip.ttl == 128").unwrap();
        assert_eq!(
            tokens,
            vec![
                Token::Ident("ip.ttl".to_string()),
                Token::Eq,
                Token::Integer(128),
            ]
        );

        let tokens = tokenize("ip.ttl != 0").unwrap();
        assert_eq!(
            tokens,
            vec![
                Token::Ident("ip.ttl".to_string()),
                Token::Neq,
                Token::Integer(0),
            ]
        );

        let tokens = tokenize("tcp.srcport >= 1024").unwrap();
        assert_eq!(
            tokens,
            vec![
                Token::Ident("tcp.srcport".to_string()),
                Token::Gte,
                Token::Integer(1024),
            ]
        );

        let tokens = tokenize("ip.ttl <= 1").unwrap();
        assert_eq!(
            tokens,
            vec![
                Token::Ident("ip.ttl".to_string()),
                Token::Lte,
                Token::Integer(1),
            ]
        );
    }

    #[test]
    fn tokenize_ipv4_address() {
        let tokens = tokenize("dst 192.168.1.1").unwrap();
        assert_eq!(
            tokens,
            vec![Token::Dst, Token::IpV4Addr(Ipv4Addr::new(192, 168, 1, 1)),]
        );
    }

    #[test]
    fn tokenize_ipv6_address() {
        let tokens = tokenize("src 2001:db8::1").unwrap();
        assert_eq!(
            tokens,
            vec![Token::Src, Token::IpV6Addr("2001:db8::1".parse().unwrap())]
        );
    }

    #[test]
    fn tokenize_ipv6_address_with_leading_colons_or_embedded_ipv4() {
        for address in ["::", "::1", "::ffff:192.0.2.1", "fe80::192.0.2.1"] {
            assert_eq!(
                tokenize(&format!("ip.src == {address}")).unwrap(),
                vec![
                    Token::Ident("ip.src".to_string()),
                    Token::Eq,
                    Token::IpV6Addr(address.parse().unwrap()),
                ]
            );
        }
        let err = tokenize("ip.src == :1").unwrap_err();
        assert!(err.message.contains("invalid IPv6 address ':1'"));
    }

    #[test]
    fn tokenize_boolean_literal() {
        let tokens = tokenize("tcp.flags.syn == true").unwrap();
        assert_eq!(
            tokens,
            vec![
                Token::Ident("tcp.flags.syn".to_string()),
                Token::Eq,
                Token::Bool(true),
            ]
        );
    }

    #[test]
    fn tokenize_bare_field() {
        let tokens = tokenize("tcp.flags.syn").unwrap();
        assert_eq!(tokens, vec![Token::Ident("tcp.flags.syn".to_string())]);
    }

    #[test]
    fn tokenize_ethernet_keyword() {
        let tokens = tokenize("eth").unwrap();
        assert_eq!(tokens, vec![Token::Protocol(Protocol::Ethernet)]);

        let tokens = tokenize("ethernet").unwrap();
        assert_eq!(tokens, vec![Token::Protocol(Protocol::Ethernet)]);
    }

    #[test]
    fn tokenize_empty_input() {
        let tokens = tokenize("").unwrap();
        assert!(tokens.is_empty());
    }

    #[test]
    fn tokenize_error_invalid_char() {
        let err = tokenize("tcp $ udp").unwrap_err();
        assert_eq!(err.position, 4);
        assert!(err.message.contains("unexpected character"));
    }

    #[test]
    fn tokenize_error_invalid_cidr_prefix() {
        let err = tokenize("src 10.0.0.0/33").unwrap_err();
        assert!(err.message.contains("CIDR prefix"));
    }

    #[test]
    fn tokenize_ip_keyword_is_ipv4() {
        let tokens = tokenize("ip").unwrap();
        assert_eq!(tokens, vec![Token::Protocol(Protocol::Ipv4)]);
    }

    #[test]
    fn tokenize_less_than() {
        let tokens = tokenize("ip.ttl < 10").unwrap();
        assert_eq!(
            tokens,
            vec![
                Token::Ident("ip.ttl".to_string()),
                Token::Lt,
                Token::Integer(10),
            ]
        );
    }

    #[test]
    fn tokenize_ip_dst_eq_ipv4() {
        let tokens = tokenize("ip.dst == 192.168.1.1").unwrap();
        assert_eq!(
            tokens,
            vec![
                Token::Ident("ip.dst".to_string()),
                Token::Eq,
                Token::IpV4Addr(Ipv4Addr::new(192, 168, 1, 1)),
            ]
        );
    }

    #[test]
    fn tokenize_true_literal() {
        let tokens = tokenize("true").unwrap();
        assert_eq!(tokens, vec![Token::Bool(true)]);
    }

    #[test]
    fn tokenize_error_bare_bang() {
        let err = tokenize("!").unwrap_err();
        assert!(err.message.contains("unexpected '!'"));
        assert!(err.message.contains("use 'not' for negation"));
    }

    #[test]
    fn tokenize_error_dollar_signs() {
        let err = tokenize("$$$").unwrap_err();
        assert!(err.message.contains("unexpected character"));
    }

    #[test]
    fn tokenize_dns_keyword() {
        let tokens = tokenize("dns").unwrap();
        assert_eq!(tokens, vec![Token::Protocol(Protocol::Dns)]);
    }

    #[test]
    fn tokenize_http_keyword() {
        let tokens = tokenize("http").unwrap();
        assert_eq!(tokens, vec![Token::Protocol(Protocol::Http)]);
    }

    #[test]
    fn tokenize_http_field_is_ident() {
        let tokens = tokenize("http.method").unwrap();
        assert_eq!(tokens, vec![Token::Ident("http.method".to_string())]);
    }

    #[test]
    fn tokenize_dns_field_is_ident() {
        let tokens = tokenize("dns.id").unwrap();
        assert_eq!(tokens, vec![Token::Ident("dns.id".to_string())]);
    }

    #[test]
    fn tokenize_hex_integer() {
        let tokens = tokenize("dns.id == 0x1234").unwrap();
        assert_eq!(
            tokens,
            vec![
                Token::Ident("dns.id".to_string()),
                Token::Eq,
                Token::Integer(0x1234),
            ]
        );
    }

    #[test]
    fn tokenize_string_literal() {
        let tokens = tokenize(r#""hello""#).unwrap();
        assert_eq!(tokens, vec![Token::Str("hello".to_string())]);
    }

    #[test]
    fn tokenize_string_keeps_text_beyond_ascii() {
        let tokens = tokenize(r#""münchen\東京\.example""#).unwrap();
        assert_eq!(
            tokens,
            vec![Token::Str(r"münchen\東京\.example".to_string())]
        );
    }

    #[test]
    fn tokenize_contains_keyword() {
        let tokens = tokenize("contains").unwrap();
        assert_eq!(tokens, vec![Token::Contains]);
    }

    #[test]
    fn tokenize_matches_keyword() {
        let tokens = tokenize("matches").unwrap();
        assert_eq!(tokens, vec![Token::Matches]);
    }

    #[test]
    fn tokenize_escaped_string() {
        let tokens = tokenize(r#""say \"hi\"""#).unwrap();
        assert_eq!(tokens, vec![Token::Str("say \"hi\"".to_string())]);
    }

    #[test]
    fn tokenize_escaped_backslash_in_string() {
        let tokens = tokenize(r#""a\\b""#).unwrap();
        assert_eq!(tokens, vec![Token::Str("a\\b".to_string())]);
    }

    #[test]
    fn tokenize_contains_with_string() {
        let tokens = tokenize(r#"dns.qname contains "example""#).unwrap();
        assert_eq!(
            tokens,
            vec![
                Token::Ident("dns.qname".to_string()),
                Token::Contains,
                Token::Str("example".to_string()),
            ]
        );
    }

    #[test]
    fn tokenize_error_unterminated_string() {
        let err = tokenize(r#""hello"#).unwrap_err();
        assert!(err.message.contains("unterminated string"));
    }
}
