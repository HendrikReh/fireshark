use fireshark_core::{DecodedFrame, Frame};
use fireshark_dissectors::decode_packet;
use fireshark_filter::{compile, compile_known, matches, unknown_field_names};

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
        "filter error: unknown field 'tcp.srport' at position 8"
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
    // Worker threads have 2 MiB by default.
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            for text in [chain, nested] {
                let filter = compile(&text).unwrap();
                assert!(unknown_field_names(&filter).is_empty());
                assert!(matches(&filter.clone(), &decoded));
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
