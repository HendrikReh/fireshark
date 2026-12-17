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
