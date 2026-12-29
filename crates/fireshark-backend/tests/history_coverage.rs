use fireshark_backend::{
    AnalyzedCapture, ProcessIdentity,
    history::{HistoryQuery, history},
};

type Label = Option<(u32, &'static str)>;
const CLIENT: Label = Some((41, "TraceClient"));
const HELPER: Label = Some((52, "TraceHelper"));
const NEW: Label = Some((41, "NewProcess"));
const RESOLVER: Label = Some((7, "Resolver"));

fn observation(role: &ProcessIdentity) -> Option<(u32, &str)> {
    match role {
        ProcessIdentity::Observed { pid, name, .. } => {
            Some((*pid, name.as_deref().unwrap_or_default()))
        }
        _ => None,
    }
}

#[test]
fn labeled_process_precision_and_coverage() {
    // Independent per-record labels. A conflict has no single valid identity.
    type Trace<'a> = (&'a str, &'a [(Label, Label)]);
    let traces: [Trace; 3] = [
        (
            "apple-processes",
            &[(HELPER, CLIENT), (CLIENT, None), (None, None), (NEW, None)],
        ),
        (
            "apple-conflicts",
            &[
                (None, HELPER),
                (None, None),
                (None, None),
                (None, Some((41, "ReusedPID"))),
                (Some((9, "BigEndian")), None),
            ],
        ),
        (
            "apple-history",
            &[
                (RESOLVER, None),
                (RESOLVER, None),
                (HELPER, CLIENT),
                (None, None),
                (HELPER, CLIENT),
                (HELPER, CLIENT),
                (CLIENT, None),
                (None, None),
                (NEW, None),
            ],
        ),
    ];
    let (mut frames, mut direct, mut effective, mut either, mut wrong) = (0, 0, 0, 0, 0);
    for (name, labels) in traces {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../fixtures/smoke/{name}.pcapng"));
        let capture = AnalyzedCapture::open(path).unwrap();
        let report = history(&capture, &HistoryQuery::default()).unwrap();
        let mut visited = vec![false; labels.len()];
        for row in &report.connections {
            for &number in &row.frame_numbers {
                let i = number as usize - 1;
                assert!(!visited[i]);
                visited[i] = true;
                let pair = (
                    observation(&row.process),
                    observation(&row.effective_process),
                );
                frames += 1;
                direct += usize::from(pair.0.is_some());
                effective += usize::from(pair.1.is_some());
                either += usize::from(pair.0.is_some() || pair.1.is_some());
                wrong += usize::from(pair.0.is_some() && pair.0 != labels[i].0);
                wrong += usize::from(pair.1.is_some() && pair.1 != labels[i].1);
                assert_eq!(pair, labels[i], "{name} frame {number}");
            }
        }
        assert!(visited.iter().all(|v| *v));
        assert_eq!(report.coverage.decoded_frames, labels.len());
    }
    println!(
        "{frames} labeled frames, {direct} direct, {effective} effective, {either} with either role, {wrong} incorrect"
    );
    assert_eq!(
        (frames, direct, effective, either, wrong),
        (18, 11, 6, 13, 0)
    );
}

#[test]
fn history_lists_the_hellos_of_quic_clients() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/smoke/quic.pcapng");
    let capture = AnalyzedCapture::open(path).unwrap();
    let report = history(&capture, &HistoryQuery::default()).unwrap();
    let rows = |i: usize| {
        let connection = &report.connections[i];
        let tls = connection.tls.iter();
        let tls = tls.map(|t| (t.frame_number, t.hello, t.sni.as_deref()));
        (connection.quic.len(), tls.collect::<Vec<_>>())
    };
    assert_eq!(rows(3), (2, vec![(12, "client", Some("split.example"))]));
    let both = [
        (26, "client", Some("left.example")),
        (27, "client", Some("right.example")),
    ];
    assert_eq!(rows(9), (4, both.to_vec()));
    assert_eq!(rows(14), (1, vec![]));
}

#[test]
fn a_split_hello_is_listed_once_with_its_server_name() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/smoke/split-tls.pcapng");
    let capture = AnalyzedCapture::open(path).unwrap();
    let report = history(&capture, &HistoryQuery::default()).unwrap();
    let rows = |i: usize| -> Vec<_> {
        let tls = &report.connections[i].tls;
        tls.iter()
            .map(|t| (t.frame_number, t.hello, t.sni.as_deref()))
            .collect()
    };
    assert_eq!(
        rows(0),
        [(3, "client", Some("in-order.example")), (5, "server", None)]
    );
    assert_eq!(rows(1), [(8, "client", Some("reordered.example"))]);
    // The rest of this hello was never recorded.
    assert_eq!(rows(3), [(15, "client", None)]);
}
