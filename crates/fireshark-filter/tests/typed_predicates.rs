use fireshark_core::{DecodedFrame, Frame};
use fireshark_dissectors::decode_packet;
use fireshark_filter::{compile, compile_known, compile_v1_0_3, matches, unknown_field_names};

fn syn() -> DecodedFrame {
    let bytes = include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp.bin");
    let frame = Frame::builder().data(bytes.to_vec()).build().unwrap();
    DecodedFrame::new(frame, decode_packet(bytes).unwrap())
}

#[test]
fn diagnostics_point_to_the_actual_token_in_utf8_bytes() {
    for (text, token, expected) in [
        (r#"tcp.port == "443""#, r#""443""#, "expected integer"),
        (
            r#"dns.qname == "tcp.prot é" or tcp.prot == 443"#,
            "tcp.prot",
            "unknown field",
        ),
        (
            r#"http.host == "ä" and (tcp.port == 443 or tcp.port == "443")"#,
            r#""443""#,
            "expected integer",
        ),
        (
            r#"tcp.port in {443, 80, "443"}"#,
            r#""443""#,
            "expected integer",
        ),
        (
            r#"http.host == "ä" or dns.qname matches   "[""#,
            r#""[""#,
            "invalid regex",
        ),
        ("dns.qr == 1", "1", "expected boolean"),
        ("dns.qname == 1", "1", "expected string"),
        (
            r#"ip.src == "192.0.2.10""#,
            r#""192.0.2.10""#,
            "expected address",
        ),
        (r#"wlan.ra == "bad""#, r#""bad""#, "expected MAC address"),
        (
            "tcp.flags.syn != true and tcp.flags.syn > false",
            ">",
            "operator",
        ),
        ("ip.src & 1", "&", "integer"),
        ("dns.qname & 1", "&", "integer"),
        ("tcp.port == 65536", "65536", "65535"),
        ("tcp.flags & 0x1000", "0x1000", "4095"),
        ("udp.port in {123, 65536}", "65536", "65535"),
    ] {
        let error = compile_known(text).unwrap_err();
        assert_eq!(
            error.position,
            text.rfind(token).unwrap(),
            "{text}: {error}"
        );
        assert!(error.message.contains(expected), "{text}: {error}");
    }
}

#[test]
fn compiled_values_preserve_absence_and_pair_quantifiers() {
    let packet = syn();
    for (text, expected) in [
        ("tcp.port == 443", true),
        ("tcp.port != 51514", false),
        ("tcp.port != 443", false),
        ("tcp.port != 80", true),
        ("tcp.port in {80, 443}", true),
        ("tcp.port & 1 != 0", false),
        ("udp.port != 53", false),
        ("not udp.port == 53", true),
        ("tcp.flags.ack", false),
        ("tcp.flags.ack == false", true),
        ("dns.answer == false", false),
        ("tcp.stream != 2", false),
        (r#"tcp.port contains "443""#, true),
        (r#"ip.src matches "^192""#, true),
    ] {
        assert_eq!(
            matches(&compile_known(text).unwrap(), &packet),
            expected,
            "{text}"
        );
    }

    let text = r#"not (tcp.port == "443" or ip.src & 1)"#;
    assert!(matches(&compile_v1_0_3(text).unwrap(), &packet));
    let unknown = compile("not tcp.unknown").unwrap();
    assert_eq!(unknown_field_names(&unknown), ["tcp.unknown"]);
    assert!(matches(&unknown, &packet));
}

#[test]
fn integer_fields_accept_their_declared_widths() {
    use fireshark_filter::catalog::{FIELDS, ValueType};
    for field in FIELDS {
        let Some(max) = field.id.integer_max() else {
            assert_ne!(field.value_type, ValueType::Integer, "{}", field.name);
            continue;
        };
        assert_eq!(field.value_type, ValueType::Integer, "{}", field.name);
        let name = field.name;
        compile_known(&format!("{name} & {max} == {max}")).unwrap();
        if let Some(over) = max.checked_add(1) {
            for predicate in [
                format!("{name} & {over}"),
                format!("{name} == {over}"),
                format!("{name} & 1 != {over}"),
            ] {
                let error = compile_known(&predicate).unwrap_err();
                assert_eq!(error.position, predicate.rfind(' ').unwrap() + 1);
            }
        }
    }
}
