mod support;

use std::sync::Arc;

use fireshark_backend::{AnalyzedCapture, TextSearch};
use fireshark_core::{DecodedFrame, Frame, ProcessReference};

fn matching(fixture: &str, text: &str) -> Vec<u64> {
    let path = support::repo_root().join("fixtures/smoke").join(fixture);
    let search = TextSearch::new(text);
    AnalyzedCapture::open(path)
        .unwrap()
        .packets()
        .iter()
        .filter(|packet| search.matches(packet, &packet.summary()))
        .map(|packet| packet.frame().origin().unwrap().frame_number)
        .collect()
}

#[test]
fn text_matches_summary_layers_and_recorded_process() {
    let history = "apple-history.pcapng";
    for (text, frames) in [
        ("quic", vec![7]),
        ("198.51.100.20:53", vec![1, 2]),
        // Only a layer name. The protocol of these frames is DNS.
        ("udp", vec![1, 2, 7]),
        ("reSOLver", vec![1, 2]),
        ("helper", vec![3, 5, 6]),
        // Frames 3, 5 and 6 have TraceClient as the effective process only.
        ("TraceClient", vec![7]),
        // Part of the path of TraceClient.
        ("/Applications", vec![]),
        ("Conflicting", vec![]),
        ("nothing like this", vec![]),
    ] {
        assert_eq!(matching(history, text), frames, "{text}");
    }
    assert_eq!(matching(history, "").len(), 9);

    // Frames 1 to 4 have conflicting, invalid or unresolved records.
    let conflicts = "apple-conflicts.pcapng";
    assert_eq!(matching(conflicts, "BigEndian"), [5]);
    assert!(matching(conflicts, "TraceHelper").is_empty());
    assert!(matching(conflicts, "ReusedPID").is_empty());
}

#[test]
fn case_is_ignored_beyond_ascii() {
    let path = support::repo_root().join("fixtures/smoke/apple-history.pcapng");
    let capture = AnalyzedCapture::open(path).unwrap();
    let packet = &capture.packets()[0];
    let mut origin = packet.frame().origin().unwrap().clone();
    let ProcessReference::Observed { info, .. } = &mut origin.metadata.process else {
        panic!("the process of this frame is recorded");
    };
    Arc::make_mut(info).name = Some("Übertragung".into());
    let frame = Frame::builder()
        .origin(origin)
        .data(packet.frame().data().to_vec())
        .build()
        .unwrap();
    let packet = DecodedFrame::new(frame, packet.packet().clone());

    assert!(TextSearch::new("ÜBERTRAGUNG").matches(&packet, &packet.summary()));
    assert!(!TextSearch::new("Resolver").matches(&packet, &packet.summary()));
}
