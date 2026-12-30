//! Small, deterministic companion to the dispatch_cost decoder benchmark.
use fireshark_core::{DecodedFrame, Frame};
use fireshark_dissectors::decode_packet;
use fireshark_filter::{compile_known, matches};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    macro_rules! packet {
        ($name:literal) => {{
            let bytes = include_bytes!(concat!(
                "../../../fixtures/bytes/ethernet_ipv4_",
                $name,
                ".bin"
            ));
            let frame = Frame::builder()
                .data(bytes.to_vec())
                .build()
                .expect("synthetic frame");
            DecodedFrame::new(frame, decode_packet(bytes).expect("synthetic packet"))
        }};
    }
    let frames = [
        packet!("tcp"),
        packet!("udp_dns"),
        packet!("tcp_http_get"),
        packet!("udp_dns_response"),
        packet!("tcp_tls_client_hello"),
    ];
    // Bit i is the expected result for packet i, checked outside the timer.
    let probes = [
        ("field", "frame.len", 0b11111),
        ("port", "udp.port == 53", 0b01010),
        (
            "predicate",
            r#"dns.qname == "example.com" or (tcp.port == 443 and tls.sni)"#,
            0b11010,
        ),
    ];
    const ROUNDS: usize = 100_000;
    println!("metric,operations,elapsed_ns");
    for warmup in [true, false] {
        let start = Instant::now();
        for _ in 0..ROUNDS / 10 {
            for (_, text, _) in probes {
                black_box(compile_known(black_box(text)).expect("valid fixture predicate"));
            }
        }
        let elapsed = start.elapsed().as_nanos();
        if !warmup {
            println!("compile,{},{}", ROUNDS / 10 * probes.len(), elapsed);
        }
        for (name, text, expected) in probes {
            let filter = compile_known(text).expect("valid fixture predicate");
            let mask = frames.iter().enumerate().fold(0, |mask, (i, frame)| {
                mask | (usize::from(matches(&filter, frame)) << i)
            });
            assert_eq!(mask, expected, "frame parity for {name}");
            let start = Instant::now();
            for _ in 0..ROUNDS {
                for frame in &frames {
                    black_box(matches(black_box(&filter), black_box(frame)));
                }
            }
            let elapsed = start.elapsed().as_nanos();
            if !warmup {
                println!("{name},{},{elapsed}", ROUNDS * frames.len());
            }
        }
    }
}
