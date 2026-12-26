//! Contents of ICMP messages and DNS answers, from generated captures.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use fireshark_core::{DnsAnswerData, IcmpDetail, IcmpLayer, Layer, Packet, QuotedPacket, TcpLayer};
use fireshark_dissectors::decode_packet;

const ICMP: &[u8] = include_bytes!("../../../fixtures/smoke/icmp-details.pcap");
const DNS: &[u8] = include_bytes!("../../../fixtures/smoke/dns-records.pcap");
const MAC: Option<[u8; 6]> = Some([2, 0, 0, 0, 0, 1]);
const V4: (Ipv4Addr, Ipv4Addr) = (
    Ipv4Addr::new(192, 0, 2, 10),
    Ipv4Addr::new(198, 51, 100, 20),
);
const V6: (Ipv6Addr, Ipv6Addr) = (
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
);

/// The frames of a little-endian pcap file.
fn frames(mut file: &[u8]) -> Vec<&[u8]> {
    file = &file[24..];
    let mut frames = Vec::new();
    while !file.is_empty() {
        let len = u32::from_le_bytes(file[8..12].try_into().unwrap()) as usize;
        frames.push(&file[16..16 + len]);
        file = &file[16 + len..];
    }
    frames
}

fn packet(file: &[u8], number: usize) -> Packet {
    decode_packet(frames(file)[number - 1]).unwrap()
}

fn icmp(number: usize) -> IcmpLayer {
    match packet(ICMP, number).layers().last() {
        Some(Layer::Icmp(layer)) => layer.clone(),
        other => panic!("frame {number}: {other:?}"),
    }
}

fn tcp(number: usize) -> TcpLayer {
    let packet = packet(ICMP, number);
    let layer = packet.layers().iter().find_map(|layer| match layer {
        Layer::Tcp(tcp) => Some(tcp.clone()),
        _ => None,
    });
    layer.unwrap()
}

#[test]
fn icmp_errors_name_the_packet_that_caused_them() {
    let v4 = |protocol, ports| {
        Some(QuotedPacket {
            source: IpAddr::V4(V4.0),
            destination: IpAddr::V4(V4.1),
            protocol,
            ports,
        })
    };
    let v6 = |protocol, ports| {
        Some(QuotedPacket {
            source: IpAddr::V6(V6.0),
            destination: IpAddr::V6(V6.1),
            protocol,
            ports,
        })
    };
    let (udp, tcp) = (Some((40000, 53)), Some((51514, 443)));
    for (number, expected) in [
        (1, v4(17, udp)),
        (2, v4(6, tcp)),
        (3, v4(17, udp)), // behind IP options
        (4, v4(17, udp)),
        (5, v4(17, None)), // a later fragment has no ports
        (6, v4(47, None)),
        (7, v4(6, None)), // ends inside the ports
        (8, None),        // ends inside the address
        (9, None),        // an echo request
        (10, v6(6, tcp)),
        (11, v6(17, udp)), // behind a fragment header
        (12, v6(17, udp)),
        (13, None),
    ] {
        assert_eq!(icmp(number).quoted, expected, "frame {number}");
        assert!(packet(ICMP, number).issues().is_empty(), "frame {number}");
    }
}

#[test]
fn icmp_messages_have_typed_contents() {
    let solicitation = |link_address| IcmpDetail::NeighborSolicitation {
        target: V6.1,
        link_address,
    };
    for (number, expected, header) in [
        (
            1,
            IcmpDetail::Redirect {
                gateway: Ipv4Addr::new(192, 0, 2, 1),
            },
            8,
        ),
        (3, IcmpDetail::ParameterProblem { pointer: 20 }, 8),
        (10, IcmpDetail::ParameterProblem { pointer: 40 }, 8),
        (13, IcmpDetail::RouterSolicitation { link_address: MAC }, 8),
        (
            14,
            IcmpDetail::RouterAdvertisement {
                hop_limit: 64,
                managed: true,
                other_config: false,
                lifetime_seconds: 1800,
                link_address: MAC, // after another option
            },
            16,
        ),
        (
            15,
            IcmpDetail::RouterAdvertisement {
                hop_limit: 0,
                managed: false,
                other_config: true,
                lifetime_seconds: 0,
                link_address: None,
            },
            16,
        ),
        (16, solicitation(MAC), 24),
        (
            17,
            IcmpDetail::NeighborAdvertisement {
                target: V6.1,
                router: true,
                solicited: true,
                replaces: true,
                link_address: MAC,
            },
            24,
        ),
        (
            18,
            IcmpDetail::NeighborAdvertisement {
                target: V6.1,
                router: false,
                solicited: false,
                replaces: true,
                link_address: None,
            },
            24,
        ),
        (
            19,
            IcmpDetail::RouteRedirect {
                next_hop: "fe80::fffe".parse().unwrap(),
                destination: V6.1,
            },
            40,
        ),
        // Ends inside the target, so only the first word is certain.
        (20, IcmpDetail::Other { rest_of_header: 0 }, 8),
        // Options with a length of zero, and beyond the end of the message.
        (21, solicitation(None), 24),
        (22, solicitation(None), 24),
    ] {
        assert_eq!(icmp(number).detail, Some(expected), "frame {number}");
        let span = *packet(ICMP, number).spans().last().unwrap();
        assert_eq!(span.len, header, "frame {number}");
        assert!(packet(ICMP, number).issues().is_empty(), "frame {number}");
    }
}

#[test]
fn tcp_keeps_the_urgent_pointer_and_all_flag_bits() {
    let fields = |number| {
        let tcp = tcp(number);
        (tcp.flags.urg, tcp.urgent_pointer, tcp.flag_bits)
    };
    assert_eq!(fields(23), (true, 5, 0x038));
    assert_eq!(fields(24), (false, 5, 0x018));
    assert_eq!(fields(25), (false, 0, 0x1C2));
}

#[test]
fn dns_answers_have_readable_contents() {
    let expected: [&[&str]; 13] = [
        &["www.example.com", "192.0.2.1", "2001:db8::1"],
        &["ns1.example.com", "ns.example.net"],
        &["host.example.org"],
        &["10 mail.example.com", "0 ."],
        &["ns1.example.com hostmaster.example.com 2026010100 7200 3600 1209600 300"],
        &[
            r#""v=spf1 -all" "say \"a\\b""#,
            r#""""#,
            "\"\u{fffd}B\u{1b}\"",
        ],
        &["10 5 5060 sip.example.com"],
        // Damaged contents, which are kept as bytes.
        &["6 bytes", "3 bytes", "3 bytes"],
        &["1 bytes", "2 bytes", "5 bytes"],
        &["7 bytes", "26 bytes"],
        &["5 bytes", "0 bytes", "2 bytes"],
        &["2 bytes"],
        &["3 bytes"],
    ];
    assert_eq!(frames(DNS).len(), expected.len());
    for (number, expected) in (1..).zip(expected) {
        let packet = packet(DNS, number);
        let Some(Layer::Dns(dns)) = packet.layers().last() else {
            panic!("frame {number} has no DNS layer");
        };
        let shown: Vec<_> = dns.answers.iter().map(|a| a.data.to_string()).collect();
        assert_eq!(shown, expected, "frame {number}");
        for answer in &dns.answers {
            let kept_as_bytes = matches!(answer.data, DnsAnswerData::Other(_));
            assert_eq!(kept_as_bytes, number >= 8, "frame {number}");
        }
    }
}

#[test]
fn shortened_and_damaged_messages_never_panic() {
    for frame in frames(ICMP).into_iter().chain(frames(DNS)) {
        for len in 0..frame.len() {
            let _ = decode_packet(&frame[..len]);
            let mut damaged = frame.to_vec();
            for value in [0x00, 0x01, 0x3F, 0x7F, 0xC0, 0xFF] {
                damaged[len] = value;
                let _ = decode_packet(&damaged);
            }
        }
    }
}
