//! Use separate CLI processes to test restart and key-provider selection.
#![cfg(unix)]
mod support;
use assert_cmd::Command;
use serde_json::json;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Stdio;

const KEY: &str = "FIRESHARK_STORAGE_KEY_FILE";
const CHAIN: &str = "FIRESHARK_STORAGE_KEYCHAIN";

fn cli(key: &Path) -> Command {
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.env_remove(CHAIN).env(KEY, key);
    cmd
}

fn private_key(dir: &Path, name: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    fireshark_monitor::keygen(&path).unwrap();
    path
}

fn protected(path: &Path, marker: &[u8]) {
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
    let bytes = fs::read(path).unwrap();
    assert!(!bytes.starts_with(b"SQLite format 3"));
    assert!(!bytes.windows(marker.len()).any(|w| w == marker));
}

#[test]
fn recover_rotate_and_delete_only_the_selected_index() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let key = private_key(dir, "current");
    let other = private_key(dir, "new");
    let source = dir.join("sensitive-name.pcapng");
    fs::copy(
        support::repo_root().join("fixtures/smoke/apple-history.pcapng"),
        &source,
    )
    .unwrap();
    let index = dir.join("db");
    let missing = dir.join("missing");
    cli(&missing)
        .args(["index", "build"])
        .arg(&index)
        .arg(&source)
        .assert()
        .failure();
    assert!(!missing.exists() && !index.exists());
    cli(&missing).arg("audit").arg(&source).assert().success();
    cli(&key)
        .args(["index", "build"])
        .arg(&index)
        .arg(&source)
        .assert()
        .success();
    protected(&index, b"sensitive-name");
    let initial = fs::read(&index).unwrap();
    let backup = dir.join("backup");
    fs::rename(&key, &backup).unwrap();
    for invalid in [&key, &other] {
        cli(invalid)
            .args(["index", "verify"])
            .arg(&index)
            .assert()
            .failure()
            .stderr(predicates::str::contains("storage key"));
        cli(invalid)
            .args(["index", "delete"])
            .arg(&index)
            .assert()
            .failure();
    }
    assert_eq!(fs::read(&index).unwrap(), initial);
    fs::rename(&backup, &key).unwrap();
    cli(&key)
        .args(["index", "verify"])
        .arg(&index)
        .assert()
        .success();
    cli(&key)
        .args(["index", "rotate-key"])
        .arg(&index)
        .arg(&other)
        .assert()
        .success();
    cli(&key)
        .args(["index", "verify"])
        .arg(&index)
        .assert()
        .failure();
    cli(&other)
        .args(["index", "verify"])
        .arg(&index)
        .assert()
        .success();
    protected(&index, b"sensitive-name");
    let link = dir.join("link");
    symlink(&index, &link).unwrap();
    cli(&other)
        .args(["index", "delete"])
        .arg(&link)
        .assert()
        .failure();
    cli(&other)
        .args(["index", "delete"])
        .arg(&source)
        .assert()
        .failure();
    cli(&other)
        .args(["index", "delete"])
        .arg(&index)
        .assert()
        .success();
    assert!(!index.exists() && source.is_file() && key.is_file() && other.is_file());
}

#[test]
fn managed_key_is_private_and_never_reprovisioned_for_an_existing_index() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let key = dir.join(".fireshark/metadata.key");
    let source = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let index = dir.join("index");
    let managed = || {
        let mut command = cli(&key);
        command.env_remove(KEY).env("HOME", dir);
        command
    };
    managed()
        .args(["index", "build"])
        .arg(&index)
        .arg(&source)
        .assert()
        .success();
    assert_eq!(key.metadata().unwrap().len(), 32);
    assert_eq!(key.metadata().unwrap().permissions().mode() & 0o077, 0);
    managed()
        .args(["index", "verify"])
        .arg(&index)
        .assert()
        .success();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    managed()
        .args(["index", "verify"])
        .arg(&index)
        .assert()
        .failure();
    fs::remove_file(&key).unwrap();
    managed()
        .args(["index", "build", "--rebuild"])
        .arg(&index)
        .arg(&source)
        .assert()
        .failure();
    assert!(!key.exists());
}

#[test]
fn stopped_flow_history_uses_its_own_key_and_expires_on_access() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let source = support::repo_root().join("fixtures/smoke/apple-history.pcapng");
    let grant = root.join("grant");
    let dir = root.join("history");
    let key = private_key(root, "key");
    let new = private_key(root, "new");
    let data = json!({
        "directory":dir,"source":{"kind":"replay","path":source},
        "duration_secs":10,"snaplen":128,
        "flows":{"max_bytes":131072,"max_age_secs":2}
    });
    let enabled: fireshark_monitor::flows::FlowPolicy =
        serde_json::from_value(json!({"max_bytes":131072})).unwrap();
    assert_eq!(enabled.max_age_secs, 30 * 86400);
    fs::write(&grant, serde_json::to_vec(&data).unwrap()).unwrap();
    cli(&key)
        .args(["monitor", "start"])
        .arg(&grant)
        .assert()
        .success();
    for _ in 0..100 {
        let state: serde_json::Value = serde_json::from_slice(
            &cli(&key)
                .args(["monitor", "status"])
                .arg(&dir)
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        if state["state"] == "stopped" {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let history = dir.join("flows.sqlite");
    protected(&history, b"192.0.2.");
    assert!(!dir.join("packets.sqlite").exists());
    let flows = |key: &Path| {
        let out = cli(key)
            .args(["monitor", "flows"])
            .arg(&grant)
            .assert()
            .success();
        serde_json::from_slice::<serde_json::Value>(&out.get_output().stdout).unwrap()["rows"]
            .as_array()
            .unwrap()
            .len()
    };
    let count = flows(&key);
    assert!(count > 0);
    cli(&key)
        .args(["monitor", "rotate-history-key"])
        .arg(&grant)
        .arg(&new)
        .assert()
        .success();
    cli(&key)
        .args(["monitor", "flows"])
        .arg(&grant)
        .assert()
        .failure();
    assert_eq!(flows(&new), count);
    std::thread::sleep(std::time::Duration::from_millis(2100));
    assert_eq!(flows(&new), 0);
    cli(&new)
        .args(["monitor", "delete-history"])
        .arg(&grant)
        .assert()
        .success();
    assert!(!history.exists() && grant.exists() && dir.join("status.json").exists());
}

#[test]
fn interrupted_build_keeps_the_published_generation_and_recovers_only_its_stage() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let key = private_key(dir, "key");
    let index = dir.join("index");
    let capture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    cli(&key)
        .args(["index", "build"])
        .arg(&index)
        .arg(&capture)
        .assert()
        .success();
    let original = fs::read(&index).unwrap();
    let mut pcap = fs::read(&capture).unwrap();
    let frame = pcap[24..].to_vec();
    for _ in 0..50_000 {
        pcap.extend_from_slice(&frame);
    }
    let large = dir.join("many.pcap");
    fs::write(&large, pcap).unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_fireshark"))
        .env(KEY, &key)
        .env_remove(CHAIN)
        .args(["index", "build", "--rebuild", "--progress"])
        .arg(&index)
        .arg(large)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stderr.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(line.contains("provisional"), "{line}");
    assert_eq!(fs::read(&index).unwrap(), original);
    let stage = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .find(|f| {
            f.file_name()
                .to_string_lossy()
                .starts_with(".fireshark-build-")
        })
        .unwrap()
        .path();
    assert!(stage.join("pages").is_file());
    let unrelated = dir.join(".tmp-legacy");
    fs::write(&unrelated, b"keep me").unwrap();
    cli(&key)
        .args(["index", "build", "--rebuild"])
        .arg(&index)
        .arg(&capture)
        .assert()
        .success();
    assert!(!stage.exists());
    assert_eq!(fs::read(unrelated).unwrap(), b"keep me");
    cli(&key)
        .args(["index", "verify"])
        .arg(index)
        .assert()
        .success();
}
