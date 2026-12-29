//! Expected values were checked against tshark; see fixtures/smoke/PROVENANCE.md.

use fireshark_core::{Frame, FrameDecoder, HelloPart, Layer, Packet};
use fireshark_dissectors::{CaptureDecoder, decode_frame};
use fireshark_file::CaptureReader;

mod support;

fn frames(name: &str) -> Vec<Frame> {
    let path = support::repo_root().join("fixtures/smoke").join(name);
    let frames = CaptureReader::open(path).unwrap();
    frames.collect::<Result<_, _>>().unwrap()
}

fn decode(frames: &[Frame], mut decoder: CaptureDecoder) -> Vec<Packet> {
    let packets = frames.iter().map(|frame| decoder.decode(frame).unwrap());
    packets.collect()
}

fn names(packets: &[Packet]) -> Vec<(usize, &str)> {
    let named = |p: &Packet| matches!(p.layers().last(), Some(Layer::TlsClientHello(_)));
    let hellos = (1..).zip(packets).filter(|(_, p)| named(p));
    hellos
        .map(|(i, p)| match p.layers().last() {
            Some(Layer::TlsClientHello(hello)) => (i, hello.sni.as_deref().unwrap_or("")),
            _ => unreachable!(),
        })
        .collect()
}

fn with_part(packets: &[Packet], part: HelloPart) -> Vec<usize> {
    let numbered = (1..).zip(packets);
    let found = numbered.filter(|(_, p)| p.hello_part() == Some(part));
    found.map(|(i, _)| i).collect()
}

/// The first packets of both samples are those in appendix A of RFC 9001 and
/// RFC 9369.
#[test]
fn the_examples_of_both_versions_can_be_read() {
    for (sample, version) in [("quic.pcapng", 1), ("quic-rfc9369.pcapng", 0x6b33_43cf)] {
        let packets = decode(&frames(sample)[..2], CaptureDecoder::default());
        let [.., Layer::Quic(quic), Layer::TlsClientHello(hello)] = packets[0].layers() else {
            panic!("no hello in {sample}");
        };
        assert_eq!(quic.version, version);
        assert_eq!(hello.sni.as_deref(), Some("example.com"));
        assert_eq!(hello.cipher_suites, [0x1301, 0x1302]);
        assert_eq!(hello.key_share_groups, [0x001d]);
        assert_eq!(hello.record_version, None);
        assert!(!hello.encrypted_client_hello);
        // The answer has the keys of the server.
        assert_eq!(packets[1].layer_names().last(), Some(&"QUIC"));
    }
}

#[test]
fn the_packet_that_completes_a_hello_has_the_server_name() {
    let packets = decode(&frames("quic.pcapng"), CaptureDecoder::default());
    assert_eq!(
        names(&packets),
        [
            (1, "example.com"),
            (3, "one.example"),
            (7, "two.example"),
            (12, "split.example"),
            (14, "reordered.example"),
            (18, "retry.example"),
            (21, "moved.example"),
            (22, "early.example"),
            (23, "together.example"),
            (26, "left.example"),
            (27, "right.example"),
            (30, "new.example"),
            (31, "again.example"),
            (36, "cover.example"),
            (37, ""),
        ]
    );
    // 17 is a new start after the server asked for one. 23 has both parts.
    let starts = [11, 13, 15, 17, 19, 24, 25, 28, 29, 35];
    assert_eq!(with_part(&packets, HelloPart::Start), starts);
    let ends = [12, 14, 18, 21, 26, 27, 30];
    assert_eq!(with_part(&packets, HelloPart::End), ends);
    let hidden = packets.iter().filter(
        |p| matches!(p.layers().last(), Some(Layer::TlsClientHello(h)) if h.encrypted_client_hello),
    );
    assert_eq!(hidden.count(), 1);

    // After the QUIC header: 1200 bytes less 18 and, in the second, 1 for the ID.
    let span = packets[2].spans()[4];
    assert_eq!((span.offset, span.len), (42 + 18, 1200 - 18));
    // The packet with the second half follows the first one in the datagram.
    let span = packets[22].spans()[4];
    assert!(span.offset > 42 + 100);
    assert_eq!(span.offset + span.len, 42 + 1029);
}

#[test]
fn a_frame_on_its_own_and_old_versions_show_only_the_header() {
    let frames = frames("quic.pcapng");
    let old = decode(&frames, CaptureDecoder::with_v1_0_3_quic());
    assert_eq!(names(&old), []);
    assert!(old.iter().all(|p| p.hello_part().is_none()));
    let alone: Vec<_> = frames.iter().map(|f| decode_frame(f).unwrap()).collect();
    assert_eq!(names(&alone), []);
}

#[test]
fn damaged_and_shortened_packets_have_no_name() {
    let frame = &frames("quic.pcapng")[2];
    let hello = |data: Vec<u8>| {
        let frame = Frame::builder().data(data).build().unwrap();
        let mut decoder = CaptureDecoder::default();
        let packet = decoder.decode(&frame).unwrap();
        assert_eq!(packet.hello_part(), None);
        !names(&[packet]).is_empty()
    };
    assert!(hello(frame.data().to_vec()));
    for at in 42..frame.data().len() {
        let mut data = frame.data().to_vec();
        data[at] ^= 0x01;
        assert!(!hello(data), "byte {at} is damaged");
    }
    for len in 14..frame.data().len() {
        assert!(!hello(frame.data()[..len].to_vec()), "only {len} bytes");
    }
}
