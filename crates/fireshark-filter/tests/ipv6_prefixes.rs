use fireshark_core::{DecodedFrame, Frame};
use fireshark_dissectors::decode_packet;
use fireshark_filter::{compile, compile_known, evaluate, matches, parse};

#[test]
fn legacy_compilers_preserve_exact_addresses_and_reject_new_prefix_syntax() {
    use fireshark_filter::{
        compile_field_v1, compile_v1_0_2, compile_v1_0_3, required_filter_version,
    };
    let packet = decode(include_bytes!(
        "../../../fixtures/bytes/ethernet_ipv6_icmp.bin"
    ));
    for legacy in [compile_v1_0_2, compile_v1_0_3, compile_field_v1] {
        for text in [
            "src 2001:db8::1",
            "ip.dst != ::1",
            "not ip.src != 192.0.2.0/24",
        ] {
            let original = legacy(text).unwrap();
            assert!(matches(&original, &packet));
            assert_eq!(required_filter_version(&original), None);
        }
        for text in ["src ::/0", "ip.dst in {::1, ::/0}", "ip.src != ::/0"] {
            assert_eq!(
                legacy(text).unwrap_err().position,
                text.find("::/0").unwrap()
            );
            assert_eq!(
                required_filter_version(&compile_known(text).unwrap()),
                Some(1)
            );
        }
        let quoted = r#"dns.qname == "::/0""#;
        assert_eq!(required_filter_version(&legacy(quoted).unwrap()), None);
        assert_eq!(
            required_filter_version(&compile_known(quoted).unwrap()),
            None
        );
    }
}

fn decode(bytes: &[u8]) -> DecodedFrame {
    let frame = Frame::builder().data(bytes.to_vec()).build().unwrap();
    DecodedFrame::new(frame, decode_packet(bytes).unwrap())
}

fn check(packet: &DecodedFrame, text: &str, expected: bool) {
    let filter = compile_known(text).unwrap();
    assert_eq!(matches(&filter, packet), expected, "{text}");
    assert_eq!(evaluate(&parse(text).unwrap(), packet), expected, "{text}");
}

#[test]
fn prefixes_compare_only_the_requested_high_bits() {
    // Source 2001:db8::1, destination 2001:db8::2.
    let v6 = decode(include_bytes!(
        "../../../fixtures/bytes/ethernet_ipv6_icmp.bin"
    ));
    for (text, expected) in [
        ("ip.src == ::/0", true),
        ("ip.src != ffff::/0", false),
        ("ip.src == ::/1", true),
        ("ip.src == 8000::/1", false),
        ("ip.src == 2001:db8:0:0:4000::/65", true),
        ("ip.src != 2001:db8:0:0:8000::/65", true),
        ("src 2001:db8::/127", true),
        ("dst 2001:db8::/127", false),
        ("host 2001:DB8::2/128", true),
        ("ip.src == 2001:db8::1/128", true),
        ("ip.src == 2001:db8::2/128", false),
        ("ip.dst in {fe80::/10, 2001:db8::2/128}", true),
        ("ip.src in {192.0.2.0/24, 2001:db8::/32}", true),
        ("host ::ffff:192.0.2.0/120", false),
    ] {
        check(&v6, text, expected);
    }
}

#[test]
fn mismatched_families_never_compare_even_for_inequality() {
    let v4 = decode(include_bytes!(
        "../../../fixtures/bytes/ethernet_ipv4_tcp.bin"
    ));
    let v6 = decode(include_bytes!(
        "../../../fixtures/bytes/ethernet_ipv6_icmp.bin"
    ));
    for (packet, prefix) in [
        (&v4, "::/0"),
        (&v4, "::ffff:192.0.2.0/120"),
        (&v6, "0.0.0.0/0"),
    ] {
        for predicate in ["ip.src ==", "ip.dst !=", "host", "src", "dst"] {
            check(packet, &format!("{predicate} {prefix}"), false);
        }
        check(packet, &format!("not ip.src == {prefix}"), true);
    }
    check(&v4, "ip.src in {::/0, 192.0.2.0/24}", true);
}

#[test]
fn reject_bad_lengths_addresses_types_and_operators_at_the_token() {
    for (text, token) in [
        ("ip.src == 2001:db8::/129", "2001:db8::/129"),
        ("ip.dst in {::1, fe80::/256}", "fe80::/256"),
        ("src ::/-1", "::/-1"),
        ("dst ::/", "::/"),
        ("host fe80::/0x40", "fe80::/0x40"),
        ("host ::/64/96", "::/64/96"),
        ("src ::ffff:192.0.2.1/129", "::ffff:192.0.2.1/129"),
        ("src 2001::db8::/64", "2001::db8::/64"),
        ("host 01:02:03:04:05:06/24", "01:02:03:04:05:06/24"),
        ("ip.src == 192.0.2.1/33", "192.0.2.1/33"),
        ("tcp.port == ::/0", "::/0"),
        ("ip.src > ::/0", ">"),
        (r#"dns.qname == "ä" or ip.dst == fe80::/129"#, "fe80::/129"),
    ] {
        for error in [compile_known(text).unwrap_err(), compile(text).unwrap_err()] {
            assert_eq!(
                error.position,
                text.rfind(token).unwrap(),
                "{text}: {error}"
            );
        }
    }
}
