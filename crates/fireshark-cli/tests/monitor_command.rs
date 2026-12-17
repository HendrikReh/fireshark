mod support;
use assert_cmd::Command;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

fn monitor(action: &str, path: &Path) -> Command {
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.args(["monitor", action]).arg(path);
    cmd
}

#[test]
fn flow_reports_keep_packet_roles_and_clock_domains_separate() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("monitor");
    let file = temp.path().join("policy");
    let reports = temp.path().join("reports");
    let mut grant = policy(&dir, "apple-history.pcapng", 0);
    grant["flows"] = json!({"max_bytes":65536,"max_age_secs":3600,"reports":reports});
    save(&file, &grant);
    let r = json!({"section":0,"interface":0,"source":"192.0.2.10:49152","destination":"198.51.100.20:443",
        "protocol":6,"start_ns":3_000_000_000_u64,"end_ns":4_000_000_000_u64,"process_pid":52,"app_id":"org.example.Trace"});
    save(&reports, &json!([r]));
    answer("start", &file);
    let stats = finished(&dir)["flows"].clone();
    assert_eq!(stats["report_matches"], 3);
    assert_eq!(stats["direct"], 7);
    assert_eq!(stats["no_observed_role"], 2);
    assert_eq!(stats["clock_gaps"], 1);
    let history = answer("flows", &file);
    let find = |n: u64| {
        history["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["first_frame"] == n)
            .unwrap()
    };
    let helper = find(3);
    assert_eq!(helper["process"]["pid"], 52);
    assert_eq!(helper["effective_process"]["pid"], 41);
    assert_eq!(helper["comparison"], "same_pid");
    assert_eq!(helper["outbound"]["frames"], 2);
    assert_eq!(helper["inbound"]["frames"], 1);
    assert_eq!(helper["saw_reset"], true);
    assert_eq!(find(4)["interface_name"], "utun3");
    assert_eq!(find(4)["comparison"], "unavailable");
    assert_eq!(find(8)["process"]["status"], "conflicting");
    assert_eq!(find(8)["comparison"], "unavailable");
    assert_eq!(find(9)["process"]["name"], "NewProcess");
    let mut different = r.clone();
    different["process_pid"] = json!(41);
    save(&reports, &json!([different]));
    answer("start", &file);
    assert_eq!(finished(&dir)["flows"]["report_conflicts"], 3);
    save(&reports, &json!([r, different]));
    answer("start", &file);
    assert_eq!(finished(&dir)["flows"]["ambiguous_reports"], 3);
    let first: Value = serde_json::from_slice(
        &monitor("flows", &file)
            .args(["--limit", "1"])
            .assert()
            .success()
            .get_output()
            .stdout,
    )
    .unwrap();
    let next: Value = serde_json::from_slice(
        &monitor("flows", &file)
            .arg("--before")
            .arg(first["next_before"].to_string())
            .assert()
            .success()
            .get_output()
            .stdout,
    )
    .unwrap();
    assert_eq!(next["rows"][0], answer("flows", &file)["rows"][1]);
}

#[test]
fn flow_only_never_persists_packet_contents() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("monitor");
    let file = temp.path().join("policy");
    let mut g = policy(&dir, "cleartext-observations.pcap", 0);
    g["snaplen"] = json!(65535);
    g["flows"] = json!({"max_bytes":65536,"max_age_secs":3600});
    save(&file, &g);
    answer("start", &file);
    assert!(finished(&dir)["flows"]["frames"].as_u64().unwrap() > 0);
    for f in fs::read_dir(&dir).unwrap() {
        let path = f.unwrap().path();
        assert!(matches!(
            path.file_name().unwrap().to_str().unwrap(),
            "flows.sqlite" | "status.json" | "worker.lock"
        ));
        let data = fs::read(path).unwrap();
        for marker in ["fixture-marker", "example.test", "Bearer"] {
            assert!(!data.windows(marker.len()).any(|w| w == marker.as_bytes()));
        }
    }
}

fn answer(action: &str, path: &Path) -> Value {
    serde_json::from_slice(&monitor(action, path).assert().success().get_output().stdout).unwrap()
}
fn finished(dir: &Path) -> Value {
    for _ in 0..100 {
        let s = answer("status", dir);
        if s["state"] != "running" {
            assert_eq!(s["state"], "stopped", "{s}");
            return s;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    panic!("worker did not finish")
}
fn policy(dir: &Path, name: &str, delay: u64) -> Value {
    json!({"directory":dir,"source":{"kind":"replay","path":support::repo_root().join("fixtures/smoke").join(name),"delay_ms":delay},"duration_secs":10,"snaplen":128})
}
fn save(path: &Path, v: &Value) {
    fs::write(path, serde_json::to_vec(v).unwrap()).unwrap();
}

#[test]
fn replay_worker_is_exclusive_stops_and_respects_limits() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("monitor");
    let file = temp.path().join("policy");
    save(&file, &policy(&dir, "apple-history.pcapng", 500));
    let s = answer("start", &file);
    assert_eq!(s["live"], false);
    monitor("start", &file).assert().failure();
    let stopped = answer("stop", &dir);
    assert_eq!(stopped["id"], s["id"]);
    assert_eq!(stopped["state"], "stopped");
    assert_eq!(stopped["kernel"], Value::Null);
    let mut grant = policy(&dir, "mixed-interfaces.pcapng", 0);
    grant["max_packets"] = json!(4);
    save(&file, &grant);
    answer("start", &file);
    let done = finished(&dir);
    assert_eq!(done["received"], 4);
    assert_eq!(done["processed"], 4);
    assert_eq!(done["decode_failures"], 1);
    assert_eq!(done["queue_loss"], 0);
}

#[test]
fn no_grant_cannot_open_an_interface_or_create_state() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("monitor");
    let file = temp.path().join("policy");
    let mut g = policy(&dir, "apple-history.pcapng", 0);
    g["source"] = json!({"kind":"live","interface":"lo0","bpf":"udp"});
    save(&file, &g);
    monitor("start", &file)
        .assert()
        .failure()
        .stderr(predicates::str::contains("--allow-live"));
    assert!(!dir.exists());
}

#[test]
fn duration_stops_a_paced_replay_and_short_snapshots_are_counted() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("monitor");
    let file = temp.path().join("policy");
    let mut g = policy(&dir, "apple-history.pcapng", 400);
    g["duration_secs"] = json!(1);
    g["snaplen"] = json!(64);
    save(&file, &g);
    answer("start", &file);
    let s = finished(&dir);
    assert!(s["truncated"].as_u64().unwrap() > 0);
    assert!(s["received"].as_u64().unwrap() < 9);
    assert!(s["elapsed_ms"].as_u64().unwrap() >= 950);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
}
