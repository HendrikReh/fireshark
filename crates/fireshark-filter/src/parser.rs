use crate::FilterError;
use crate::ast::{AddrValue, CmpOp, Expr, Protocol, RegexPattern, ShorthandKind, Value};
use crate::lexer::{SpannedToken, Token, tokenize_spanned};

/// Maximum nesting depth for parenthesized and unary expressions.
const MAX_DEPTH: usize = 128;

/// Maximum number of terms in one filter. Releases up to 1.0.2 had no limit but
/// overflowed the stack above roughly 30,000 terms in a chain, so every filter
/// in a saved case fits.
const MAX_TERMS: usize = 1 << 16;

/// Parse a display filter expression string into an AST.
pub fn parse(input: &str) -> Result<Expr, FilterError> {
    if input.trim().is_empty() {
        return Err(FilterError::new("empty filter expression", 0));
    }
    let tokens = tokenize_spanned(input)?;
    let mut cursor = Cursor::new(&tokens, input.len());
    let expr = parse_expr(&mut cursor)?;
    if cursor.pos < tokens.len() {
        return Err(FilterError::new(
            format!("unexpected token {:?}", tokens[cursor.pos].token),
            tokens[cursor.pos].position,
        ));
    }
    Ok(expr)
}

struct Cursor<'a> {
    tokens: &'a [SpannedToken],
    pos: usize,
    input_len: usize,
    depth: usize,
    terms: usize,
}

impl<'a> Cursor<'a> {
    fn new(tokens: &'a [SpannedToken], input_len: usize) -> Self {
        Self {
            tokens,
            pos: 0,
            input_len,
            depth: 0,
            terms: 0,
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos).map(|token| &token.token)
    }

    fn advance(&mut self) -> Option<&SpannedToken> {
        let token = self.tokens.get(self.pos);
        if token.is_some() {
            self.pos += 1;
        }
        token
    }

    fn current_position(&self) -> usize {
        self.tokens
            .get(self.pos)
            .map_or(self.input_len, |token| token.position)
    }

    fn count_term(&mut self) -> Result<(), FilterError> {
        self.terms += 1;
        if self.terms > MAX_TERMS {
            return Err(FilterError::new(
                format!("filter has more than {MAX_TERMS} terms"),
                self.current_position(),
            ));
        }
        Ok(())
    }

    fn expect_advance(&mut self, context: &str) -> Result<&SpannedToken, FilterError> {
        if self.pos >= self.tokens.len() {
            return Err(FilterError::new(
                format!("unexpected end of expression, expected {context}"),
                self.input_len,
            ));
        }
        let token = &self.tokens[self.pos];
        self.pos += 1;
        Ok(token)
    }
}

fn parse_expr(cursor: &mut Cursor<'_>) -> Result<Expr, FilterError> {
    parse_or(cursor)
}

fn parse_or(cursor: &mut Cursor<'_>) -> Result<Expr, FilterError> {
    let first = parse_and(cursor)?;
    let mut rest = Vec::new();
    while cursor.peek() == Some(&Token::Or) {
        cursor.advance();
        rest.push(parse_and(cursor)?);
    }
    Ok(join(first, rest, Expr::Or))
}

fn parse_and(cursor: &mut Cursor<'_>) -> Result<Expr, FilterError> {
    let first = parse_unary(cursor)?;
    let mut rest = Vec::new();
    while cursor.peek() == Some(&Token::And) {
        cursor.advance();
        rest.push(parse_unary(cursor)?);
    }
    Ok(join(first, rest, Expr::And))
}

/// Join a chain of terms, in order, as a balanced tree. Evaluating, cloning and
/// dropping an `Expr` recurse, so a one-sided tree would exhaust the stack.
fn join(mut first: Expr, mut rest: Vec<Expr>, op: fn(Box<Expr>, Box<Expr>) -> Expr) -> Expr {
    while !rest.is_empty() {
        let mut terms = rest.into_iter();
        if let Some(second) = terms.next() {
            first = op(Box::new(first), Box::new(second));
        }
        rest = Vec::with_capacity(terms.len().div_ceil(2));
        while let Some(left) = terms.next() {
            rest.push(match terms.next() {
                Some(right) => op(Box::new(left), Box::new(right)),
                None => left,
            });
        }
    }
    first
}

fn parse_unary(cursor: &mut Cursor<'_>) -> Result<Expr, FilterError> {
    if cursor.peek() == Some(&Token::Not) {
        cursor.depth += 1;
        if cursor.depth > MAX_DEPTH {
            return Err(FilterError::new(
                "expression exceeds maximum nesting depth",
                cursor.current_position(),
            ));
        }
        cursor.advance();
        let inner = parse_unary(cursor)?;
        cursor.depth -= 1;
        return Ok(Expr::Not(Box::new(inner)));
    }
    parse_atom(cursor)
}

fn parse_atom(cursor: &mut Cursor<'_>) -> Result<Expr, FilterError> {
    if cursor.peek() != Some(&Token::LParen) {
        cursor.count_term()?;
    }
    let token = cursor.peek().ok_or_else(|| {
        FilterError::new("unexpected end of expression", cursor.current_position())
    })?;

    match token {
        // Parenthesized expression
        Token::LParen => {
            cursor.depth += 1;
            if cursor.depth > MAX_DEPTH {
                return Err(FilterError::new(
                    "expression exceeds maximum nesting depth",
                    cursor.current_position(),
                ));
            }
            cursor.advance();
            let expr = parse_expr(cursor)?;
            cursor.depth -= 1;
            match cursor.peek() {
                Some(Token::RParen) => {
                    cursor.advance();
                    Ok(expr)
                }
                _ => Err(FilterError::new(
                    "expected closing ')'",
                    cursor.current_position(),
                )),
            }
        }

        // Protocol keywords
        Token::Tcp => {
            cursor.advance();
            Ok(Expr::HasProtocol(Protocol::Tcp))
        }
        Token::Udp => {
            cursor.advance();
            Ok(Expr::HasProtocol(Protocol::Udp))
        }
        Token::Arp => {
            cursor.advance();
            Ok(Expr::HasProtocol(Protocol::Arp))
        }
        Token::Icmp => {
            cursor.advance();
            Ok(Expr::HasProtocol(Protocol::Icmp))
        }
        Token::Ipv4 => {
            cursor.advance();
            Ok(Expr::HasProtocol(Protocol::Ipv4))
        }
        Token::Ipv6 => {
            cursor.advance();
            Ok(Expr::HasProtocol(Protocol::Ipv6))
        }
        Token::Ethernet => {
            cursor.advance();
            Ok(Expr::HasProtocol(Protocol::Ethernet))
        }
        Token::Wifi => {
            cursor.advance();
            Ok(Expr::HasProtocol(Protocol::Wifi))
        }
        Token::Sll => {
            cursor.advance();
            Ok(Expr::HasProtocol(Protocol::Sll))
        }
        Token::Dns => {
            cursor.advance();
            Ok(Expr::HasProtocol(Protocol::Dns))
        }
        Token::Tls => {
            cursor.advance();
            Ok(Expr::HasProtocol(Protocol::Tls))
        }
        Token::Quic => {
            cursor.advance();
            Ok(Expr::HasProtocol(Protocol::Quic))
        }
        Token::Http => {
            cursor.advance();
            Ok(Expr::HasProtocol(Protocol::Http))
        }

        // Shorthand: port N
        Token::Port => {
            cursor.advance();
            let port = parse_port_value(cursor)?;
            Ok(Expr::Shorthand(ShorthandKind::Port(port)))
        }

        // Shorthand: src ADDR
        Token::Src => {
            cursor.advance();
            let addr = parse_addr_value(cursor)?;
            Ok(Expr::Shorthand(ShorthandKind::Src(addr)))
        }

        // Shorthand: dst ADDR
        Token::Dst => {
            cursor.advance();
            let addr = parse_addr_value(cursor)?;
            Ok(Expr::Shorthand(ShorthandKind::Dst(addr)))
        }

        // Shorthand: host ADDR
        Token::Host => {
            cursor.advance();
            let addr = parse_addr_value(cursor)?;
            Ok(Expr::Shorthand(ShorthandKind::Host(addr)))
        }

        // Identifier: field comparison or bare field
        Token::Ident(_) => {
            // Clone the identifier string so we don't hold a borrow
            let field = match cursor.advance() {
                Some(SpannedToken {
                    token: Token::Ident(s),
                    ..
                }) => s.clone(),
                _ => unreachable!(),
            };

            // Check if next token is a comparison operator
            if let Some(op) = peek_cmp_op(cursor) {
                cursor.advance(); // consume the operator
                let value = parse_value(cursor)?;
                Ok(Expr::Compare(field, op, value))
            } else if cursor.peek() == Some(&Token::BitAnd) {
                cursor.advance();
                parse_masked(cursor, field)
            } else if matches!(cursor.peek(), Some(Token::Ident(word)) if word == "in") {
                cursor.advance();
                parse_set(cursor, field)
            } else if cursor.peek() == Some(&Token::Contains) {
                cursor.advance();
                let value = parse_string_value(cursor)?;
                Ok(Expr::Compare(field, CmpOp::Contains, Value::Str(value)))
            } else if cursor.peek() == Some(&Token::Matches) {
                let matches_pos = cursor.current_position();
                cursor.advance();
                let pattern_str = parse_string_value(cursor)?;
                let compiled = regex::Regex::new(&pattern_str)
                    .map_err(|e| FilterError::new(format!("invalid regex: {e}"), matches_pos))?;
                Ok(Expr::Compare(
                    field,
                    CmpOp::Matches,
                    Value::Regex(RegexPattern {
                        pattern: pattern_str,
                        compiled,
                    }),
                ))
            } else {
                Ok(Expr::BareField(field))
            }
        }

        Token::FrameSlice { offset, length } => {
            let (offset, length) = (*offset, *length);
            cursor.advance();
            parse_frame_bytes(cursor, offset, length)
        }

        _ => Err(FilterError::new(
            format!("unexpected token {:?}", token),
            cursor.current_position(),
        )),
    }
}

/// Parse the rest of `field & mask`, alone or compared with an integer. Alone,
/// it asks whether any of the selected bits is set.
fn parse_masked(cursor: &mut Cursor<'_>, field: String) -> Result<Expr, FilterError> {
    let mask = parse_integer(cursor, "mask")?;
    let Some(op) = peek_cmp_op(cursor) else {
        return Ok(Expr::Masked(field, mask, CmpOp::Gt, 0));
    };
    cursor.advance();
    Ok(Expr::Masked(
        field,
        mask,
        op,
        parse_integer(cursor, "integer")?,
    ))
}

/// Parse the rest of `field in {a, b}` as `field == a or field == b`.
fn parse_set(cursor: &mut Cursor<'_>, field: String) -> Result<Expr, FilterError> {
    let open = cursor.expect_advance("'{'")?;
    if open.token != Token::LBrace {
        return Err(FilterError::new(
            "expected '{' after 'in', as in 'tcp.port in {80, 443}'",
            open.position,
        ));
    }
    let member = |cursor: &mut Cursor<'_>| {
        parse_value(cursor).map(|value| Expr::Compare(field.clone(), CmpOp::Eq, value))
    };
    let first = member(cursor)?;
    let mut rest = Vec::new();
    loop {
        let next = cursor.expect_advance("',' or '}'")?;
        match next.token {
            Token::Comma => {
                cursor.count_term()?;
                rest.push(member(cursor)?);
            }
            Token::RBrace => return Ok(join(first, rest, Expr::Or)),
            _ => return Err(FilterError::new("expected ',' or '}'", next.position)),
        }
    }
}

/// Parse the rest of `frame[offset:length] == bytes`.
fn parse_frame_bytes(
    cursor: &mut Cursor<'_>,
    offset: usize,
    length: usize,
) -> Result<Expr, FilterError> {
    let operator = cursor.expect_advance("'==' or '!='")?;
    let equal = match operator.token {
        Token::Eq => true,
        Token::Neq => false,
        _ => {
            return Err(FilterError::new(
                "bytes can only be compared with '==' or '!='",
                operator.position,
            ));
        }
    };
    let value = cursor.expect_advance("bytes")?;
    match &value.token {
        Token::Bytes(bytes) if bytes.len() == length => Ok(Expr::FrameBytes {
            offset,
            bytes: bytes.clone(),
            equal,
        }),
        Token::Bytes(bytes) => Err(FilterError::new(
            format!(
                "comparing {length} bytes of the frame with {} bytes",
                bytes.len()
            ),
            value.position,
        )),
        other => Err(FilterError::new(
            format!("expected bytes, got {other:?}"),
            value.position,
        )),
    }
}

fn parse_integer(cursor: &mut Cursor<'_>, context: &str) -> Result<u64, FilterError> {
    let token = cursor.expect_advance(context)?;
    match token.token {
        Token::Integer(n) => Ok(n),
        _ => Err(FilterError::new(
            format!("expected {context}, got {:?}", token.token),
            token.position,
        )),
    }
}

/// Check if the cursor is at a comparison operator, return it without advancing.
fn peek_cmp_op(cursor: &Cursor<'_>) -> Option<CmpOp> {
    match cursor.peek()? {
        Token::Eq => Some(CmpOp::Eq),
        Token::Neq => Some(CmpOp::Neq),
        Token::Gt => Some(CmpOp::Gt),
        Token::Lt => Some(CmpOp::Lt),
        Token::Gte => Some(CmpOp::Gte),
        Token::Lte => Some(CmpOp::Lte),
        _ => None,
    }
}

/// Parse the integer after `port`, validating u16 range.
fn parse_port_value(cursor: &mut Cursor<'_>) -> Result<u16, FilterError> {
    let token = cursor.expect_advance("port number")?;
    match &token.token {
        Token::Integer(n) => u16::try_from(*n).map_err(|_| {
            FilterError::new(
                format!("port value {n} exceeds maximum 65535"),
                token.position,
            )
        }),
        _ => Err(FilterError::new(
            format!("expected port number, got {:?}", token.token),
            token.position,
        )),
    }
}

/// Parse an address value for src/dst/host shorthands.
fn parse_addr_value(cursor: &mut Cursor<'_>) -> Result<AddrValue, FilterError> {
    let token = cursor.expect_advance("address")?;
    match &token.token {
        Token::IpV4Addr(addr) => Ok(AddrValue::V4(*addr)),
        Token::Cidr4(addr, prefix) => Ok(AddrValue::V4Cidr(*addr, *prefix)),
        Token::IpV6Addr(addr) => Ok(AddrValue::V6(*addr)),
        _ => Err(FilterError::new(
            format!("expected address, got {:?}", token.token),
            token.position,
        )),
    }
}

/// Parse a value on the right-hand side of a comparison.
fn parse_value(cursor: &mut Cursor<'_>) -> Result<Value, FilterError> {
    let token = cursor.expect_advance("value")?;
    match &token.token {
        Token::Integer(n) => Ok(Value::Integer(*n)),
        Token::IpV4Addr(addr) => Ok(Value::IpV4(*addr)),
        Token::IpV6Addr(addr) => Ok(Value::IpV6(*addr)),
        Token::Cidr4(addr, prefix) => Ok(Value::Cidr4(*addr, *prefix)),
        Token::Bool(b) => Ok(Value::Bool(*b)),
        Token::Str(s) => Ok(Value::Str(s.clone())),
        _ => Err(FilterError::new(
            format!("expected value, got {:?}", token.token),
            token.position,
        )),
    }
}

/// Parse a string value (expects a `Token::Str`).
fn parse_string_value(cursor: &mut Cursor<'_>) -> Result<String, FilterError> {
    let token = cursor.expect_advance("string value")?;
    match &token.token {
        Token::Str(s) => Ok(s.clone()),
        _ => Err(FilterError::new(
            format!("expected string, got {:?}", token.token),
            token.position,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn parse_bare_protocol() {
        let expr = parse("tcp").unwrap();
        assert_eq!(expr, Expr::HasProtocol(Protocol::Tcp));
    }

    #[test]
    fn parse_not_binds_tighter_than_and() {
        // "not tcp and udp" -> And(Not(HasProtocol(Tcp)), HasProtocol(Udp))
        let expr = parse("not tcp and udp").unwrap();
        assert_eq!(
            expr,
            Expr::And(
                Box::new(Expr::Not(Box::new(Expr::HasProtocol(Protocol::Tcp)))),
                Box::new(Expr::HasProtocol(Protocol::Udp)),
            )
        );
    }

    #[test]
    fn parse_parentheses_override_precedence() {
        // "not (tcp and udp)" -> Not(And(HasProtocol(Tcp), HasProtocol(Udp)))
        let expr = parse("not (tcp and udp)").unwrap();
        assert_eq!(
            expr,
            Expr::Not(Box::new(Expr::And(
                Box::new(Expr::HasProtocol(Protocol::Tcp)),
                Box::new(Expr::HasProtocol(Protocol::Udp)),
            )))
        );
    }

    #[test]
    fn parse_or_precedence() {
        // "tcp or udp and icmp" -> Or(Tcp, And(Udp, Icmp))
        let expr = parse("tcp or udp and icmp").unwrap();
        assert_eq!(
            expr,
            Expr::Or(
                Box::new(Expr::HasProtocol(Protocol::Tcp)),
                Box::new(Expr::And(
                    Box::new(Expr::HasProtocol(Protocol::Udp)),
                    Box::new(Expr::HasProtocol(Protocol::Icmp)),
                )),
            )
        );
    }

    #[test]
    fn parse_field_comparison() {
        let expr = parse("ip.ttl > 64").unwrap();
        assert_eq!(
            expr,
            Expr::Compare("ip.ttl".to_string(), CmpOp::Gt, Value::Integer(64))
        );
    }

    #[test]
    fn parse_field_eq_ipv4() {
        let expr = parse("ip.src == 192.168.1.1").unwrap();
        assert_eq!(
            expr,
            Expr::Compare(
                "ip.src".to_string(),
                CmpOp::Eq,
                Value::IpV4(Ipv4Addr::new(192, 168, 1, 1)),
            )
        );
    }

    #[test]
    fn parse_field_eq_cidr() {
        let expr = parse("ip.dst == 10.0.0.0/8").unwrap();
        assert_eq!(
            expr,
            Expr::Compare(
                "ip.dst".to_string(),
                CmpOp::Eq,
                Value::Cidr4(Ipv4Addr::new(10, 0, 0, 0), 8),
            )
        );
    }

    #[test]
    fn parse_shorthand_port() {
        let expr = parse("port 443").unwrap();
        assert_eq!(expr, Expr::Shorthand(ShorthandKind::Port(443)));
    }

    #[test]
    fn parse_shorthand_src_cidr() {
        let expr = parse("src 10.0.0.0/8").unwrap();
        assert_eq!(
            expr,
            Expr::Shorthand(ShorthandKind::Src(AddrValue::V4Cidr(
                Ipv4Addr::new(10, 0, 0, 0),
                8
            )))
        );
    }

    #[test]
    fn parse_shorthand_dst_ipv6() {
        let expr = parse("dst 2001:db8::1").unwrap();
        assert_eq!(
            expr,
            Expr::Shorthand(ShorthandKind::Dst(AddrValue::V6(
                "2001:db8::1".parse().unwrap()
            )))
        );
    }

    #[test]
    fn parse_shorthand_host() {
        let expr = parse("host 192.168.1.1").unwrap();
        assert_eq!(
            expr,
            Expr::Shorthand(ShorthandKind::Host(AddrValue::V4(Ipv4Addr::new(
                192, 168, 1, 1
            ))))
        );
    }

    #[test]
    fn parse_bare_field() {
        let expr = parse("tcp.flags.syn").unwrap();
        assert_eq!(expr, Expr::BareField("tcp.flags.syn".to_string()));
    }

    #[test]
    fn parse_bare_field_eq_bool() {
        let expr = parse("tcp.flags.syn == true").unwrap();
        assert_eq!(
            expr,
            Expr::Compare("tcp.flags.syn".to_string(), CmpOp::Eq, Value::Bool(true))
        );
    }

    #[test]
    fn parse_complex_expression() {
        // "tcp and port 443 and not src 10.0.0.0/8"
        let expr = parse("tcp and port 443 and not src 10.0.0.0/8").unwrap();
        assert_eq!(
            expr,
            Expr::And(
                Box::new(Expr::And(
                    Box::new(Expr::HasProtocol(Protocol::Tcp)),
                    Box::new(Expr::Shorthand(ShorthandKind::Port(443))),
                )),
                Box::new(Expr::Not(Box::new(Expr::Shorthand(ShorthandKind::Src(
                    AddrValue::V4Cidr(Ipv4Addr::new(10, 0, 0, 0), 8)
                ))))),
            )
        );
    }

    #[test]
    fn parse_or_simple() {
        let expr = parse("tcp or udp").unwrap();
        assert_eq!(
            expr,
            Expr::Or(
                Box::new(Expr::HasProtocol(Protocol::Tcp)),
                Box::new(Expr::HasProtocol(Protocol::Udp)),
            )
        );
    }

    #[test]
    fn parse_paren_or_and_port() {
        let expr = parse("(tcp or udp) and port 53").unwrap();
        assert_eq!(
            expr,
            Expr::And(
                Box::new(Expr::Or(
                    Box::new(Expr::HasProtocol(Protocol::Tcp)),
                    Box::new(Expr::HasProtocol(Protocol::Udp)),
                )),
                Box::new(Expr::Shorthand(ShorthandKind::Port(53))),
            )
        );
    }

    #[test]
    fn parse_error_empty_expression() {
        let err = parse("").unwrap_err();
        assert!(err.message.contains("empty"));
    }

    #[test]
    fn parse_error_double_and() {
        let err = parse("tcp and and").unwrap_err();
        assert!(err.message.contains("unexpected token"));
        assert_eq!(err.position, 8);
    }

    #[test]
    fn parse_error_trailing_rparen() {
        let err = parse(")").unwrap_err();
        assert!(err.message.contains("unexpected token"));
    }

    #[test]
    fn parse_error_port_overflow() {
        let err = parse("port 70000").unwrap_err();
        assert!(
            err.message
                .contains("port value 70000 exceeds maximum 65535")
        );
    }

    #[test]
    fn parse_error_port_missing_number() {
        let err = parse("port tcp").unwrap_err();
        assert!(err.message.contains("expected port number"));
    }

    #[test]
    fn parse_error_trailing_tokens() {
        let err = parse("tcp udp").unwrap_err();
        assert!(err.message.contains("unexpected token"));
    }

    #[test]
    fn parse_all_comparison_ops() {
        assert_eq!(
            parse("ip.ttl == 64").unwrap(),
            Expr::Compare("ip.ttl".to_string(), CmpOp::Eq, Value::Integer(64))
        );
        assert_eq!(
            parse("ip.ttl != 64").unwrap(),
            Expr::Compare("ip.ttl".to_string(), CmpOp::Neq, Value::Integer(64))
        );
        assert_eq!(
            parse("ip.ttl >= 64").unwrap(),
            Expr::Compare("ip.ttl".to_string(), CmpOp::Gte, Value::Integer(64))
        );
        assert_eq!(
            parse("ip.ttl <= 64").unwrap(),
            Expr::Compare("ip.ttl".to_string(), CmpOp::Lte, Value::Integer(64))
        );
        assert_eq!(
            parse("ip.ttl < 64").unwrap(),
            Expr::Compare("ip.ttl".to_string(), CmpOp::Lt, Value::Integer(64))
        );
        assert_eq!(
            parse("ip.ttl > 64").unwrap(),
            Expr::Compare("ip.ttl".to_string(), CmpOp::Gt, Value::Integer(64))
        );
    }

    #[test]
    fn parse_all_protocols() {
        assert_eq!(parse("tcp").unwrap(), Expr::HasProtocol(Protocol::Tcp));
        assert_eq!(parse("udp").unwrap(), Expr::HasProtocol(Protocol::Udp));
        assert_eq!(parse("arp").unwrap(), Expr::HasProtocol(Protocol::Arp));
        assert_eq!(parse("icmp").unwrap(), Expr::HasProtocol(Protocol::Icmp));
        assert_eq!(parse("ip").unwrap(), Expr::HasProtocol(Protocol::Ipv4));
        assert_eq!(parse("ipv6").unwrap(), Expr::HasProtocol(Protocol::Ipv6));
        assert_eq!(parse("eth").unwrap(), Expr::HasProtocol(Protocol::Ethernet));
        assert_eq!(parse("dns").unwrap(), Expr::HasProtocol(Protocol::Dns));
        assert_eq!(parse("http").unwrap(), Expr::HasProtocol(Protocol::Http));
    }

    #[test]
    fn parse_error_deeply_nested_parens() {
        let input = "(".repeat(200) + "tcp" + &")".repeat(200);
        let err = parse(&input).unwrap_err();
        assert!(err.message.contains("nesting depth"));
    }

    #[test]
    fn parse_error_deeply_nested_not() {
        let input = "not ".repeat(200) + "tcp";
        let err = parse(&input).unwrap_err();
        assert!(err.message.contains("nesting depth"));
    }

    // --- String filter tests ---

    #[test]
    fn parse_contains_string() {
        let expr = parse(r#"dns.qname contains "example""#).unwrap();
        assert_eq!(
            expr,
            Expr::Compare(
                "dns.qname".to_string(),
                CmpOp::Contains,
                Value::Str("example".to_string()),
            )
        );
    }

    #[test]
    fn parse_matches_regex() {
        let expr = parse(r#"tls.sni matches "^evil""#).unwrap();
        match expr {
            Expr::Compare(field, CmpOp::Matches, Value::Regex(re)) => {
                assert_eq!(field, "tls.sni");
                assert_eq!(re.pattern, "^evil");
            }
            other => panic!("unexpected expr: {other:?}"),
        }
    }

    #[test]
    fn parse_string_eq() {
        let expr = parse(r#"dns.qname == "example.com""#).unwrap();
        assert_eq!(
            expr,
            Expr::Compare(
                "dns.qname".to_string(),
                CmpOp::Eq,
                Value::Str("example.com".to_string()),
            )
        );
    }

    #[test]
    fn parse_string_neq() {
        let expr = parse(r#"dns.qname != "evil.com""#).unwrap();
        assert_eq!(
            expr,
            Expr::Compare(
                "dns.qname".to_string(),
                CmpOp::Neq,
                Value::Str("evil.com".to_string()),
            )
        );
    }

    #[test]
    fn parse_error_invalid_regex() {
        let err = parse(r#"dns.qname matches "[""#).unwrap_err();
        assert!(err.message.contains("invalid regex"));
    }

    #[test]
    fn parse_contains_expects_string() {
        let err = parse("dns.qname contains 123").unwrap_err();
        assert!(err.message.contains("expected string"));
    }

    fn depth(expr: &Expr) -> usize {
        match expr {
            Expr::And(l, r) | Expr::Or(l, r) => 1 + depth(l).max(depth(r)),
            Expr::Not(e) => 1 + depth(e),
            _ => 0,
        }
    }

    #[test]
    fn long_chains_stay_shallow_and_keep_their_order() {
        for op in [" and ", " or "] {
            let expr = parse(&vec!["tcp"; MAX_TERMS].join(op)).unwrap();
            assert_eq!(depth(&expr), 16);
        }
        let ports = |expr: &Expr| {
            let mut found = Vec::new();
            let mut pending = vec![expr.clone()];
            while let Some(expr) = pending.pop() {
                match expr {
                    Expr::Or(l, r) => pending.extend([*r, *l]),
                    Expr::Shorthand(ShorthandKind::Port(port)) => found.push(port),
                    other => panic!("unexpected {other:?}"),
                }
            }
            found
        };
        for count in 1..=9 {
            let terms: Vec<_> = (1..=count).map(|n| format!("port {n}")).collect();
            let expr = parse(&terms.join(" or ")).unwrap();
            assert_eq!(ports(&expr), (1..=count).collect::<Vec<u16>>());
        }
    }

    #[test]
    fn too_many_terms_are_an_error() {
        for op in [" and ", " or ", " or not "] {
            let err = parse(&vec!["tcp"; 100_000].join(op)).unwrap_err();
            assert_eq!(err.message, "filter has more than 65536 terms");
        }
        // Nested chains share one budget.
        let group = format!("({})", vec!["tcp"; MAX_TERMS / 2].join(" and "));
        assert!(parse(&[group.as_str(); 2].join(" or ")).is_ok());
        assert!(parse(&[group.as_str(); 3].join(" or ")).is_err());
    }
}
