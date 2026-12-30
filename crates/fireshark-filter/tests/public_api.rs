use fireshark_core::{DecodedFrame, Frame};
use fireshark_dissectors::decode_packet;
use fireshark_filter::{
    compile, compile_known, compile_v1_0_2, matches, parse, unknown_field_names,
};

/// 51514 -> 443 with only SYN set and a TTL of 64.
fn syn() -> DecodedFrame {
    let bytes = include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp.bin");
    let frame = Frame::builder().data(bytes.to_vec()).build().unwrap();
    DecodedFrame::new(frame, decode_packet(bytes).unwrap())
}

fn check(filters: &[(&str, bool)]) {
    let decoded = syn();
    for (text, expected) in filters {
        let filter = compile_known(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(matches(&filter, &decoded), *expected, "{text}");
    }
}

#[test]
fn a_set_matches_when_any_member_equals_the_field() {
    check(&[
        ("tcp.port in {80, 443}", true),
        ("tcp.port in {443}", true),
        ("tcp.port in {80,8080}", false),
        ("not tcp.port in {80, 8080}", true),
        ("udp.port in {443}", false),
        ("ip.src in {198.51.100.0/24, 192.0.2.10}", true),
        ("ip.dst in {10.0.0.0/8, 2001:db8::1}", false),
        (
            "tcp.port in {80} or tcp.port in {443} and ip.ttl == 64",
            true,
        ),
    ]);
    assert_eq!(
        parse("tcp.port in {80, 443}").unwrap(),
        parse("tcp.port == 80 or tcp.port == 443").unwrap()
    );
}

#[test]
fn a_mask_selects_bits_of_a_number() {
    check(&[
        ("tcp.flags == 0x002", true),
        ("tcp.flags & 0x02 != 0", true),
        ("tcp.flags & 0x12 == 0x02", true),
        ("tcp.flags & 0x12 == 0x12", false),
        ("tcp.flags & 0x02", true),
        ("tcp.flags & 0x10", false),
        ("not tcp.flags & 0x10 and tcp", true),
        ("ip.ttl & 0xf0 > 32", true),
        // 443 is odd and 51514 is even. One of the ports is enough, except for !=.
        ("tcp.port & 1 == 1", true),
        ("tcp.port & 1 == 0", true),
        ("tcp.port & 1 != 1", false),
        // A mask means nothing for text and addresses or a missing field.
        ("ip.src & 1", false),
        ("udp.length & 0 == 0", false),
    ]);
}

#[test]
fn flags_include_the_bits_beyond_the_eight_named_ones() {
    let mut bytes = include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp.bin").to_vec();
    bytes[14 + 20 + 12] |= 0x01; // the AE bit, 0x100
    let packet = decode_packet(&bytes).unwrap();
    let decoded = DecodedFrame::new(Frame::builder().data(bytes).build().unwrap(), packet);
    for text in ["tcp.flags == 0x102", "tcp.flags & 0x100", "tcp.flags.syn"] {
        assert!(matches(&compile_known(text).unwrap(), &decoded), "{text}");
    }
}

#[test]
fn a_slice_compares_bytes_of_the_frame() {
    // Byte 12 starts the EtherType, 23 is the IP protocol.
    let last = syn().frame().data().len() - 1;
    let past_the_end = |operator| format!("frame[{last}:2] {operator} 00:00");
    check(&[
        ("frame[12:2] == 08:00", true),
        ("frame[12:2] == 86:DD", false),
        ("frame[12:2] != 86:dd", true),
        ("frame[12:2] != 08:00", false),
        ("frame[23] == 06", true),
        ("frame[ 12 : 2 ]==08:00 and tcp", true),
        // Six groups read as a MAC address elsewhere, eight as an IPv6 address.
        ("frame[12:6] == 08:00:45:00:00:28", true),
        ("frame[12:8] == 08:00:45:00:00:28:00:00", false),
        // The frame ends before these bytes, so it differs, as in Wireshark.
        (&past_the_end("=="), false),
        (&past_the_end("!="), true),
        ("frame[4294967295] == 00", false),
        ("frame[4294967295] != 00", true),
    ]);
}

#[test]
fn new_syntax_explains_mistakes() {
    for (text, message, position) in [
        ("tcp.port in 80", "expected '{' after 'in'", 12),
        ("tcp.port in {}", "expected value", 13),
        ("tcp.port in {80,}", "expected value", 16),
        ("tcp.port in {80 443}", "expected ',' or '}'", 16),
        ("tcp.port in {80", "unexpected end", 15),
        ("tcp.port in", "unexpected end", 11),
        ("tcp && udp", "use 'and'", 4),
        ("tcp & 1", "unexpected token", 4),
        ("tcp.flags & syn", "expected mask", 12),
        ("tcp.flags & 2 == true", "expected integer", 17),
        (
            "frame[0:4] == 0a:0d",
            "comparing 4 bytes of the frame with 2",
            14,
        ),
        ("frame[0:4] == 1.2.3.4", "expected bytes such as", 14),
        ("frame[0:2] == 0a:0", "expected bytes such as", 14),
        ("frame[0:2] == é", "expected bytes such as", 14),
        ("frame[0:2] == ", "unexpected end", 14),
        (
            "frame[0:2] > 00:00",
            "only be compared with '==' or '!='",
            11,
        ),
        ("frame[0:2]", "unexpected end", 10),
        ("frame[0:0] == 00", "length of at least 1", 5),
        ("frame[-1:2] == 00:00", "length of at least 1", 5),
        ("frame[0:4 == 00", "length of at least 1", 5),
        ("frame[4294967296] == 00", "length of at least 1", 5),
        ("tcp[13] == 02", "use 'frame[offset:length]'", 0),
    ] {
        let error = compile(text).unwrap_err();
        assert!(error.message.contains(message), "{text}: {error}");
        assert_eq!(error.position, position, "{text}: {error}");
    }
    let error = compile_known("tcp.falgs & 2").unwrap_err();
    assert!(error.message.starts_with("unknown field 'tcp.falgs'"));
    assert!(error.message.contains("fireshark fields"));
    assert!(compile_known("tcp.prot in {80, 443}").is_err());
}

#[test]
fn filters_saved_by_older_versions_keep_their_meaning() {
    let decoded = syn();
    // They saved these fields although they did not know them.
    for text in ["tcp.flags == 2", "tcp.flags", "tcp.urgent_pointer == 0"] {
        let released = fireshark_filter::compile_v1_0_3(text).unwrap();
        assert!(matches(&released, &decoded), "{text}");
        let old = compile_v1_0_2(text).unwrap();
        assert!(!matches(&old, &decoded), "{text}");
    }
    check(&[
        ("tcp.urgent_pointer == 0", false),
        ("tcp.urgent_pointer.raw == 0", true),
    ]);
    let text = "not (tcp.flags or dns) and tcp.flags.syn and tcp.port == 443";
    assert!(!matches(&compile(text).unwrap(), &decoded));
    assert!(matches(&compile_v1_0_2(text).unwrap(), &decoded));
}

#[test]
fn pointer_presence_comparisons_and_masks_use_the_saved_interpretation() {
    let syn = syn();
    for text in [
        "tcp.urgent_pointer",
        "tcp.urgent_pointer == 0",
        "tcp.urgent_pointer != 1",
        "tcp.urgent_pointer in {0, 7}",
        "tcp.urgent_pointer & 0xFF == 0",
    ] {
        let current = compile_known(text).unwrap();
        let old = fireshark_filter::compile_v1_0_3(text).unwrap();
        assert!(!matches(&current, &syn), "{text}");
        assert!(matches(&old, &syn), "{text}");
        assert_eq!(fireshark_filter::required_field_version(&current), Some(1));
        let raw = text.replace("tcp.urgent_pointer", "tcp.urgent_pointer.raw");
        assert!(matches(&compile_known(&raw).unwrap(), &syn), "{raw}");
        assert!(
            !matches(&fireshark_filter::compile_v1_0_3(&raw).unwrap(), &syn),
            "{raw}"
        );
    }
    let nested = compile_known("tcp and not tcp.urgent_pointer").unwrap();
    assert!(matches(&nested, &syn));
    assert_eq!(fireshark_filter::required_field_version(&nested), Some(1));
    assert_eq!(
        fireshark_filter::required_field_version(&compile_known("tcp.flags").unwrap()),
        None
    );
}

#[test]
fn compiled_filter_api_matches_decoded_frame() {
    let bytes = include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp.bin");
    let packet = decode_packet(bytes).unwrap();
    let frame = Frame::builder().data(bytes.to_vec()).build().unwrap();
    let decoded = DecodedFrame::new(frame, packet);

    let filter = compile("tcp and port 443").unwrap();

    assert!(matches(&filter, &decoded));
}

#[test]
fn invalid_regex_rejected_at_compile_time() {
    let result = compile(r#"dns.qname matches "[invalid""#);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("invalid regex"),
        "error should mention regex: {err}"
    );
}

#[test]
fn unknown_field_names_detects_typos() {
    let filter = compile("tcp.srport == 80").unwrap();
    let unknown = unknown_field_names(&filter);
    assert_eq!(unknown, vec!["tcp.srport"]);
}

#[test]
fn known_fields_produce_no_warnings() {
    let filter = compile("tcp.srcport == 80 and ip.dst == 10.0.0.1").unwrap();
    let unknown = unknown_field_names(&filter);
    assert!(unknown.is_empty());
}

#[test]
fn compile_known_names_the_unknown_field() {
    assert!(compile_known("tcp.srcport == 80 and not dns").is_ok());
    let error = compile_known("tcp and tcp.srport == 80").unwrap_err();
    assert_eq!(
        error.to_string(),
        "filter error: unknown field 'tcp.srport' (use 'fireshark fields' or 'list_fields' for valid names) at position 8"
    );
}

#[test]
fn the_largest_filters_fit_on_a_small_stack() {
    let bytes = include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp.bin");
    let packet = decode_packet(bytes).unwrap();
    let frame = Frame::builder().data(bytes.to_vec()).build().unwrap();
    let decoded = DecodedFrame::new(frame, packet);

    // One chain of 65,536 terms, and 64 nested ones with as many in total.
    let chain = vec!["tcp"; 1 << 16].join(" and ");
    let mut nested = String::from("tcp");
    for _ in 0..64 {
        nested = format!("not ({} or {nested})", vec!["udp"; 1_000].join(" or "));
    }
    let members = |count: usize| format!("tcp.port in {{{}443}}", "80,".repeat(count - 1));
    let error = compile(&members((1 << 16) + 1)).unwrap_err();
    assert!(error.message.contains("more than 65536 terms"));
    let set = members(1 << 16);
    // Worker threads have 2 MiB by default.
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            for text in [chain, nested, set] {
                let filter = compile(&text).unwrap();
                assert!(unknown_field_names(&filter).is_empty());
                assert!(matches(&filter.clone(), &decoded));
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
