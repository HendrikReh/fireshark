use fireshark_core::Layer;
use fireshark_dissectors::decode_packet;

#[test]
fn decodes_tls_client_hello() {
    let bytes = include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp_tls_client_hello.bin");
    let packet = decode_packet(bytes).unwrap();

    let ch = packet
        .layers()
        .iter()
        .find_map(|layer| match layer {
            Layer::TlsClientHello(l) => Some(l),
            _ => None,
        })
        .expect("TLS ClientHello layer");

    assert_eq!(ch.sni.as_deref(), Some("example.com"));
    assert_eq!(ch.cipher_suites.len(), 4);
    assert_eq!(ch.cipher_suites, vec![0x1301, 0x1302, 0x1303, 0xC02F]);
    assert_eq!(ch.alpn, vec!["h2", "http/1.1"]);
    assert_eq!(ch.supported_versions, vec![0x0304, 0x0303]);
    assert_eq!(ch.signature_algorithms, vec![0x0403, 0x0804]);
    assert_eq!(ch.key_share_groups, vec![0x001D]);
    assert_eq!(ch.client_version, 0x0303);
    assert_eq!(ch.compression_methods, vec![0x00]);
}

#[test]
fn decodes_tls_server_hello() {
    let bytes = include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp_tls_server_hello.bin");
    let packet = decode_packet(bytes).unwrap();

    let sh = packet
        .layers()
        .iter()
        .find_map(|layer| match layer {
            Layer::TlsServerHello(l) => Some(l),
            _ => None,
        })
        .expect("TLS ServerHello layer");

    assert_eq!(sh.cipher_suite, 0x1301);
    assert_eq!(sh.selected_version, Some(0x0304));
    assert_eq!(sh.key_share_group, Some(0x001D));
    assert_eq!(sh.server_version, 0x0303);
    assert_eq!(sh.compression_method, 0x00);
}

#[test]
fn tls_layer_names() {
    let bytes = include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp_tls_client_hello.bin");
    let packet = decode_packet(bytes).unwrap();

    let names: Vec<&str> = packet.layers().iter().map(|l| l.name()).collect();
    assert_eq!(names, vec!["Ethernet", "IPv4", "TCP", "TLS"]);
}

#[test]
fn tls_truncated_record() {
    // Build a TCP packet with a TLS-like payload that's too short (< 9 bytes of TLS)
    // Ethernet(14) + IPv4(20) + TCP(20) + TLS(4 bytes, truncated)
    let mut frame = Vec::new();

    // Ethernet header
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // dst
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]); // src
    frame.extend_from_slice(&[0x08, 0x00]); // IPv4

    // IPv4 header (20 bytes)
    let ip_total_len: u16 = 20 + 20 + 8; // 8 bytes of payload
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&ip_total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&[0x40, 0x00]);
    frame.push(64);
    frame.push(6); // TCP
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&[192, 0, 2, 10]);
    frame.extend_from_slice(&[198, 51, 100, 20]);

    // TCP header (20 bytes)
    frame.extend_from_slice(&49152u16.to_be_bytes()); // src port
    frame.extend_from_slice(&443u16.to_be_bytes()); // dst port
    frame.extend_from_slice(&1000u32.to_be_bytes()); // seq
    frame.extend_from_slice(&0u32.to_be_bytes()); // ack
    frame.push(0x50); // data_offset=5
    frame.push(0x18); // PSH+ACK
    frame.extend_from_slice(&65535u16.to_be_bytes()); // window
    frame.extend_from_slice(&[0x00, 0x00]); // checksum
    frame.extend_from_slice(&[0x00, 0x00]); // urgent

    // TLS-like payload, 8 bytes (heuristic passes but record < 9 bytes)
    frame.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00]);

    let packet = decode_packet(&frame).unwrap();

    // Should have Ethernet + IPv4 + TCP; the heuristic now requires >= 9 bytes
    // (matching MIN_RECORD_LEN) so TLS dispatch is skipped entirely — no issue recorded.
    assert!(packet.layer_names().contains(&"TCP"));
    assert!(!packet.layer_names().contains(&"TLS"));
    assert!(packet.issues().is_empty());
}

#[test]
fn non_tls_tcp_not_dispatched() {
    // TCP packet with HTTP-like payload (starts with 'G' = 0x47)
    let mut frame = Vec::new();

    // Ethernet header
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame.extend_from_slice(&[0x08, 0x00]);

    // IPv4 header
    let ip_total_len: u16 = 20 + 20 + 10;
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&ip_total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&[0x40, 0x00]);
    frame.push(64);
    frame.push(6); // TCP
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&[192, 0, 2, 10]);
    frame.extend_from_slice(&[198, 51, 100, 20]);

    // TCP header
    frame.extend_from_slice(&49152u16.to_be_bytes());
    frame.extend_from_slice(&80u16.to_be_bytes()); // port 80
    frame.extend_from_slice(&1000u32.to_be_bytes());
    frame.extend_from_slice(&0u32.to_be_bytes());
    frame.push(0x50); // data_offset=5
    frame.push(0x18);
    frame.extend_from_slice(&65535u16.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&[0x00, 0x00]);

    // HTTP-like payload: "GET / HTTP"
    frame.extend_from_slice(b"GET / HTTP");

    let packet = decode_packet(&frame).unwrap();

    let names = packet.layer_names();
    assert!(names.contains(&"TCP"));
    assert!(!names.contains(&"TLS"));
    assert!(packet.issues().is_empty());
}

/// Offset of the TLS record in both hello fixtures.
const RECORD: usize = 54;

#[test]
fn hello_ends_with_its_record_or_handshake() {
    let original = include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp_tls_client_hello.bin");
    // Both lengths end after the session ID. A handshake that continues in the
    // next record is cut. One that is just short is complete.
    for (field, length, issues) in [(3, &[0, 39][..], 1), (6, &[0, 0, 35][..], 0)] {
        let mut bytes = original.to_vec();
        let at = RECORD + field;
        bytes[at..at + length.len()].copy_from_slice(length);
        let packet = decode_packet(&bytes).unwrap();
        let Some(Layer::TlsClientHello(hello)) = packet.layers().last() else {
            panic!("expected a partial hello");
        };
        assert_eq!(hello.client_version, 0x0303);
        assert!(hello.cipher_suites.is_empty());
        assert_eq!(hello.sni, None);
        assert_eq!(packet.issues().len(), issues);
    }
}

#[test]
fn server_hello_without_extensions_does_not_read_the_next_message() {
    let mut bytes =
        include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp_tls_server_hello.bin").to_vec();
    let session_id = usize::from(bytes[RECORD + 43]);
    // Version, random, session ID, cipher suite and compression method.
    bytes[RECORD + 6..RECORD + 9].copy_from_slice(&[0, 0, 38 + session_id as u8]);
    let packet = decode_packet(&bytes).unwrap();
    let Some(Layer::TlsServerHello(hello)) = packet.layers().last() else {
        panic!("expected a server hello");
    };
    assert_eq!(hello.cipher_suite, 0x1301);
    assert_eq!(hello.selected_version, None);
    assert_eq!(hello.key_share_group, None);
    assert!(packet.issues().is_empty());
}

#[test]
fn extension_lists_end_with_their_own_length() {
    let mut bytes =
        include_bytes!("../../../fixtures/bytes/ethernet_ipv4_tcp_tls_client_hello.bin").to_vec();
    // Shorten each list so that it ends before its last entry does.
    for (list, length) in [
        (&b"\0\x0e\0\0\x0bexample.com"[..], 13),
        (b"\0\x0c\x02h2\x08http/1.1", 11),
        (b"\0\x24\0\x1d\0\x20", 35),
    ] {
        let mut windows = bytes.windows(list.len());
        let at = windows.position(|bytes| bytes == list).unwrap();
        bytes[at + 1] = length;
    }
    let packet = decode_packet(&bytes).unwrap();
    let Some(Layer::TlsClientHello(hello)) = packet.layers().last() else {
        panic!("expected a client hello");
    };
    assert_eq!(hello.sni, None);
    assert_eq!(hello.alpn, ["h2"]);
    assert!(hello.key_share_groups.is_empty());
    // Everything after the lists is still read.
    assert_eq!(hello.supported_versions, [0x0304, 0x0303]);
}
