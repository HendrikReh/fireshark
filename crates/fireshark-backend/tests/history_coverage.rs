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
