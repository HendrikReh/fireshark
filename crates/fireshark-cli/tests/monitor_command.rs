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
fn offline_idle_wait_is_interruptible_and_rate_limits_are_validated() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("monitor");
    let file = temp.path().join("policy");
    let mut g = policy(&dir, "apple-history.pcapng", 50);
    g["source"]["rate_mbps"] = json!(1000);
    save(&file, &g);
    monitor("start", &file).assert().failure();
    g["source"]["delay_ms"] = json!(0);
    g["source"]["idle_secs"] = json!(10);
    save(&file, &g);
    answer("start", &file);
    let s = answer("stop", &dir);
    assert_eq!(s["state"], "stopped");
    assert_eq!(s["received"], 9);
    assert!(s["elapsed_ms"].as_u64().unwrap() < 5000);
    #[cfg(unix)]
    assert!(s["usage"]["cpu_us"].is_u64());
    assert!(s["kernel"].is_null());
}

#[test]
fn paced_duration_excludes_a_frame_due_at_expiry() {
    // At 1 Mbit/s the two records are due at 500 ms and 1,000 ms.
    let pcap = support::write_single_packet_pcap(&vec![0; 62_500]);
    let mut bytes = fs::read(pcap.path()).unwrap();
    bytes.extend_from_within(24..);
    fs::write(pcap.path(), bytes).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("monitor");
    let file = tmp.path().join("policy");
    save(
        &file,
        &json!({
            "directory":dir, "source":{"kind":"replay","path":pcap.path(),"rate_mbps":1},
            "duration_secs":1,"snaplen":128
        }),
    );
    answer("start", &file);
    let status = finished(&dir);
    assert_eq!(status["received"], 1);
    assert_eq!(status["processed"], 1);
    assert_eq!(status["pacing"]["scheduled_ns"], 500_000_000);
    assert_eq!(status["queue_loss"], 0);
}

#[test]
fn paced_limit_drains_the_last_frames_and_reports_wire_time() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("monitor");
    let file = temp.path().join("policy");
    let mut g = policy(&dir, "apple-history.pcapng", 0);
    let key = temp.path().join("key");
    monitor("keygen", &key).assert().success();
    g["source"]["rate_mbps"] = json!(1000);
    g["max_packets"] = json!(5);
    g["snaplen"] = json!(64);
    g["flows"] = json!({"max_bytes":131072,"max_age_secs":3600});
    g["packets"] = json!({"max_bytes":131072,"max_age_secs":3600,"segment_bytes":8192,"rotate_secs":30,"key_file":key});
    save(&file, &g);
    recording(&file);
    let s = finished(&dir);
    assert_eq!(s["received"], 5);
    assert_eq!(s["processed"], 5);
    assert_eq!(s["packets"]["stored_frames"], 5);
    assert_eq!(s["queue_loss"], 0);
    assert_eq!(s["packets"]["storage_loss"], 0);
    assert_eq!(
        s["pacing"]["scheduled_ns"],
        s["wire_bytes"].as_u64().unwrap() * 8
    );
    assert!(s["pacing"]["delivery_ns"].is_u64());
    assert_eq!(s["pacing"]["recovered"], 0);
    let timing = &s["pacing"];
    for field in [
        "inline_frames",
        "max_reader_lag_ns",
        "max_wake_lag_ns",
        "max_queue_ns",
        "max_decode_ns",
        "max_checkpoint_ns",
    ] {
        assert!(timing[field].is_u64(), "missing {field}");
    }
    assert!(timing["max_wake_lag_ns"].as_u64() <= timing["max_reader_lag_ns"].as_u64());
    assert_eq!(timing["checkpoint_drops"], 0);
    assert_eq!(timing["expired_on_arrival"], 0);
}

fn recording(file: &Path) -> Value {
    serde_json::from_slice(
        &monitor("start", file)
            .arg("--allow-packets")
            .assert()
            .success()
            .get_output()
            .stdout,
    )
    .unwrap()
}

fn interval(action: &str, file: &Path) -> Command {
    let mut cmd = monitor(action, file);
    cmd.args(["--start-ms", "0", "--end-ms", "4102444800000"]);
    cmd
}

#[test]
fn encrypted_packets_require_consent_and_round_trip_across_restarts() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("monitor");
    let file = temp.path().join("policy");
    let key = temp.path().join("key");
    let out = temp.path().join("evidence.pcapng");
    monitor("keygen", &key).assert().success();
    monitor("keygen", &key).assert().failure();
    let mut g = policy(&dir, "apple-history.pcapng", 0);
    g["snaplen"] = json!(4096);
    g["packets"] = json!({"key_file":key,"max_bytes":131072,"max_age_secs":3600,"segment_bytes":8192,"rotate_secs":30,"export_path":out});
    save(&file, &g);
    monitor("start", &file)
        .assert()
        .failure()
        .stderr(predicates::str::contains("--allow-packets"));
    assert!(!dir.exists());
    recording(&file);
    assert_eq!(finished(&dir)["packets"]["stored_frames"], 9);
    interval("export", &file).assert().failure();
    assert!(!out.exists());
    let first = answer("window", &file);
    let segments = first["segments"].as_array().unwrap();
    assert!(segments.len() >= 3);
    assert_eq!(segments[0]["pinned"], false);
    assert_eq!(segments[0]["sha256"].as_str().unwrap().len(), 64);
    interval("pin", &file).assert().success();
    recording(&file);
    assert_eq!(finished(&dir)["packets"]["storage_loss"], 0);
    let page = answer("window", &file);
    assert!(
        page["segments"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["pinned"] == true)
    );
    assert_ne!(
        page["segments"][segments.len()]["sha256"],
        segments[0]["sha256"]
    );
    interval("export", &file).assert().success();
    interval("export", &file).assert().failure();
    let original = fireshark_file::CaptureReader::open(g["source"]["path"].as_str().unwrap())
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let exported = fireshark_file::CaptureReader::open(&out)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(exported.len(), 18);
    for (a, b) in exported.iter().zip(original.iter().cycle()) {
        assert_eq!(a.data(), b.data());
        assert_eq!(a.timestamp(), b.timestamp());
        assert_eq!(a.original_len(), b.original_len());
        assert_eq!(a.origin().unwrap().interface, b.origin().unwrap().interface);
    }
    let different = temp.path().join("other-key");
    monitor("keygen", &different).assert().success();
    g["packets"]["key_file"] = json!(different);
    save(&file, &g);
    monitor("start", &file)
        .arg("--allow-packets")
        .assert()
        .failure()
        .stderr(predicates::str::contains("wrong packet key"));
}

#[test]
fn pinned_incident_survives_restart_and_repeated_rotation_under_budget() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("monitor");
    let file = temp.path().join("policy");
    let key = temp.path().join("key");
    let out = temp.path().join("pinned.pcapng");
    monitor("keygen", &key).assert().success();
    let mut g = policy(&dir, "apple-history.pcapng", 0);
    let source = std::path::PathBuf::from(g["source"]["path"].as_str().unwrap());
    g["snaplen"] = json!(4096);
    g["queue_capacity"] = json!(1024);
    g["packets"] = json!({"key_file":key,"max_bytes":65536,"max_age_secs":3600,
        "segment_bytes":8192,"rotate_secs":30,"export_path":out});
    save(&file, &g);
    recording(&file);
    assert_eq!(finished(&dir)["packets"]["stored_frames"], 9);
    let window = answer("window", &file);
    let start = window["first_ms"].to_string();
    let end = window["last_ms"].to_string();
    let interval = ["--start-ms", &start, "--end-ms", &end];
    monitor("pin", &file).args(interval).assert().success();
    let before = answer("window", &file);

    // Independent pcapng sections exercise interface rotation and force
    // many replacements after the first incident has been pinned.
    let pressure = temp.path().join("pressure.pcapng");
    fs::write(&pressure, fs::read(&source).unwrap().repeat(80)).unwrap();
    g["source"]["path"] = json!(pressure);
    save(&file, &g);
    let next = recording(&file);
    assert!(next["started_ms"].as_u64().unwrap() > window["last_ms"].as_u64().unwrap());
    let done = finished(&dir);
    let stats = &done["packets"];
    assert_eq!(done["queue_loss"], 0);
    assert_eq!(stats["stored_frames"], 720);
    assert_eq!(stats["storage_loss"], 0);
    assert!(stats["writer_batches"].as_u64().unwrap() > 1);
    assert!(stats["largest_batch_bytes"].as_u64().unwrap() <= 128 * 1024);
    assert!(stats["expired_segments"].as_u64().unwrap() > 0);
    assert!(dir.join("packets.sqlite").metadata().unwrap().len() <= 65536);
    let after = answer("window", &file);
    assert!(
        after["segments"]
            .as_array()
            .unwrap()
            .starts_with(before["segments"].as_array().unwrap())
    );
    monitor("export", &file).args(interval).assert().success();
    let read = |path: &Path| {
        fireshark_file::CaptureReader::open(path)
            .unwrap()
            .map(|frame| {
                let f = frame.unwrap();
                (f.timestamp(), f.original_len(), f.data().to_vec())
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(read(&out), read(&source));
}

#[test]
fn packet_file_contains_no_cleartext_payload() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("state");
    let file = t.path().join("grant");
    let key = t.path().join("key");
    monitor("keygen", &key).assert().success();
    let mut g = policy(&dir, "cleartext-observations.pcap", 0);
    g["packets"] = json!({"key_file":key,"max_bytes":65536,"max_age_secs":60,"segment_bytes":768,"rotate_secs":5});
    save(&file, &g);
    recording(&file);
    let stats = finished(&dir);
    assert!(stats["packets"]["segments"].as_u64().unwrap() > 1);
    let bytes = fs::read(dir.join("packets.sqlite")).unwrap();
    assert!(!bytes.windows(14).any(|w| w == b"fixture-marker"));
    assert!(!dir.join("flows.sqlite").exists());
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
