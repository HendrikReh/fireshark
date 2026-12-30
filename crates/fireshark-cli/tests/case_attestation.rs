mod support;

use std::fs;
use std::path::Path;

use assert_cmd::Command;
use predicates::str::contains;
use ring::rand::SystemRandom;
use ring::signature::Ed25519KeyPair;
use serde_json::{Value, json};

const KEY: &str = "d5dd0a63349cbf41f9a685094245bcde60b91efed5f79bdd94b31f0f0001dbec";

fn case(action: &str) -> Command {
    let mut command = Command::cargo_bin("fireshark").unwrap();
    command.arg("case").arg(action);
    command
}

fn verify(
    capture: &Path,
    manifest: &Path,
    proof: Option<&Path>,
    key: Option<&str>,
    success: bool,
) -> Value {
    let mut command = case("verify");
    command.arg(capture).arg(manifest);
    // Either signature option alone must enable reporting and enforcement.
    if proof.is_none() && key.is_none() {
        command.arg("--report");
    }
    if let Some(path) = proof {
        command.arg("--attestation").arg(path);
    }
    if let Some(pin) = key {
        command.arg("--trusted-key").arg(pin);
    }
    let result = command.assert();
    let result = if success {
        result.success()
    } else {
        result.failure()
    };
    serde_json::from_slice(&result.get_output().stdout).unwrap()
}

#[test]
fn released_manifest_replays_with_or_without_the_detached_attestation() {
    let fixtures = support::repo_root().join("fixtures");
    let source = fixtures.join("smoke/quic.pcapng");
    let manifest = fixtures.join("smoke/quic-v1.0.3.json");
    let proof = fixtures.join("contracts/case-attestation-v1.json");
    let expected: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/contracts/case-report-v1.json"
    ))
    .unwrap();
    assert_eq!(
        verify(&source, &manifest, Some(&proof), Some(KEY), true),
        expected
    );

    let legacy = case("verify")
        .arg(&source)
        .arg(&manifest)
        .assert()
        .success();
    let mut old = expected.clone();
    old.as_object_mut().unwrap().remove("report");
    assert_eq!(
        serde_json::from_slice::<Value>(&legacy.get_output().stdout).unwrap(),
        old
    );

    let unsigned = verify(&source, &manifest, None, None, true);
    assert_eq!(unsigned["report"]["signature"], "absent");
    assert_eq!(unsigned["verified"], true);
    assert_eq!(verify(&source, &manifest, None, Some(KEY), false), unsigned);
    for pin in [None, Some("00".repeat(32).as_str())] {
        let untrusted = verify(&source, &manifest, Some(&proof), pin, false);
        assert_eq!(untrusted["report"]["signature"], "untrusted");
        assert_eq!(untrusted["report"]["publisher_key"], KEY);
        assert_eq!(untrusted["verified"], true);
    }

    // A genuine publisher signature cannot turn a different file into evidence.
    let other = fixtures.join("smoke/minimal.pcap");
    let changed = verify(&other, &manifest, Some(&proof), Some(KEY), false);
    assert_eq!(changed["verified"], false);
    assert_ne!(changed["source_sha256"], expected["source_sha256"]);
    assert_eq!(
        changed["report"]["observed_bytes"],
        fs::metadata(other).unwrap().len()
    );
    assert_eq!(changed["report"]["source_matches"], false);
    assert_eq!(changed["report"]["replay"], "source_changed");
    assert_eq!(changed["report"]["signature"], "trusted");
    assert_eq!(changed["findings"], json!([]));
}

#[test]
fn changed_signature_never_conceals_successful_replay() {
    let fixtures = support::repo_root().join("fixtures/smoke");
    let dir = tempfile::tempdir().unwrap();
    let proof = dir.path().join("proof.json");
    fs::write(&proof, b"{").unwrap();
    let truncated = verify(
        &fixtures.join("quic.pcapng"),
        &fixtures.join("quic-v1.0.3.json"),
        Some(&proof),
        Some(KEY),
        false,
    );
    assert_eq!(truncated["report"]["signature"], "invalid");
    assert_eq!(truncated["verified"], true);
    for (field, value, status) in [
        ("signature", json!("00".repeat(64)), "invalid"),
        ("signature", json!("malformed"), "invalid"),
        ("public_key", json!("00".repeat(32)), "invalid"),
        ("attestation_version", json!(5), "unsupported_version"),
    ] {
        let mut attestation: Value = serde_json::from_slice(include_bytes!(
            "../../../fixtures/contracts/case-attestation-v1.json"
        ))
        .unwrap();
        attestation[field] = value;
        fs::write(&proof, serde_json::to_vec(&attestation).unwrap()).unwrap();
        let result = verify(
            &fixtures.join("quic.pcapng"),
            &fixtures.join("quic-v1.0.3.json"),
            Some(&proof),
            Some(KEY),
            false,
        );
        assert_eq!(result["report"]["signature"], status);
        assert!(result["report"]["publisher_key"].is_null());
        assert_eq!(result["report"]["replay"], "reproduced");
        assert_eq!(result["verified"], true);
    }
}

#[test]
fn signed_ipv6_prefix_cases_require_their_filter_grammar() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key.der");
    let source = support::repo_root().join("fixtures/smoke/ipv6-hop-tcp.pcap");
    let manifest = dir.path().join("case.json");
    let proof = dir.path().join("case.sig");
    case("export")
        .arg(&source)
        .arg(&manifest)
        .args(["--filter", "src 2001:db8::/32"])
        .assert()
        .success();
    let mut typed: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    assert_eq!(typed["filter_version"], 1);
    assert!(typed.get("field_version").is_none());
    assert_eq!(typed["frames"][0]["matches_filter"], true);
    let bytes = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    fs::write(&key, bytes.as_ref()).unwrap();
    let signed = case("sign")
        .arg(&manifest)
        .arg(&proof)
        .arg("--key")
        .arg(&key)
        .assert()
        .success();
    let pin = std::str::from_utf8(&signed.get_output().stdout)
        .unwrap()
        .trim();
    let check = |value: &Value, success| {
        fs::write(&manifest, serde_json::to_vec(value).unwrap()).unwrap();
        verify(&source, &manifest, Some(&proof), Some(pin), success)
    };
    assert_eq!(check(&typed, true)["report"]["signature"], "trusted");
    typed.as_object_mut().unwrap().remove("filter_version");
    let missing = check(&typed, false);
    assert_eq!(missing["report"]["signature"], "invalid");
    assert_eq!(missing["report"]["replay"], "invalid_query");
    typed["filter_version"] = json!(2);
    assert_eq!(
        check(&typed, false)["report"]["replay"],
        "unsupported_version"
    );
    typed["filter_version"] = json!(1);
    typed["query"]["filter"] = json!("src 2001:db8::1");
    assert_eq!(check(&typed, false)["report"]["replay"], "mismatch");
}

#[test]
fn local_signing_covers_the_typed_manifest_and_never_overwrites() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key.der");
    let source = support::repo_root().join("fixtures/smoke/apple-history.pcapng");
    let manifest = dir.path().join("case.json");
    let proof = dir.path().join("case.sig");
    case("export")
        .arg(&source)
        .arg(&manifest)
        .assert()
        .success();
    let original = fs::read(&manifest).unwrap();
    let sign = || {
        let mut cmd = case("sign");
        cmd.arg(&manifest).arg(&proof).arg("--key").arg(&key);
        cmd
    };
    fs::write(&key, [0; 4097]).unwrap();
    sign().assert().failure().stderr(contains("4096 bytes"));
    assert!(!proof.exists());
    fs::write(&key, b"not a private key").unwrap();
    sign().assert().failure().stderr(contains("PKCS#8"));
    assert!(!proof.exists());
    fs::write(
        &key,
        Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    let signed = sign().assert().success();
    let pin = std::str::from_utf8(&signed.get_output().stdout)
        .unwrap()
        .trim();
    assert_eq!(pin.len(), 64);
    assert_eq!(fs::read(&manifest).unwrap(), original);
    let detached = fs::read(&proof).unwrap();
    sign().assert().failure();
    assert_eq!(fs::read(&proof).unwrap(), detached);
    fs::remove_file(key).unwrap();

    let mut typed: Value = serde_json::from_slice(&original).unwrap();
    let check = |value: &Value, success| {
        fs::write(&manifest, serde_json::to_vec_pretty(value).unwrap()).unwrap();
        verify(&source, &manifest, Some(&proof), Some(pin), success)
    };
    assert_eq!(check(&typed, true)["report"]["signature"], "trusted");
    // All nine frames fit both query spellings. Replay alone cannot detect
    // this edit to the signed query.
    typed["query"]["filter"] = json!("frame.len > 0");
    let edited = check(&typed, false);
    assert_eq!(edited["report"]["replay"], "reproduced");
    assert_eq!(edited["report"]["signature"], "invalid");
    typed["frames"][0]["matches_filter"] = json!(false);
    let mismatch = check(&typed, false);
    assert_eq!(mismatch["report"]["source_matches"], true);
    assert_eq!(mismatch["report"]["replay"], "mismatch");
    assert_eq!(mismatch["findings"], json!([]));
    typed["query"]["profile"] = json!("unknown");
    let invalid = check(&typed, false);
    assert_eq!(invalid["report"]["replay"], "invalid_query");
    assert_eq!(invalid["report"]["signature"], "invalid");
    typed["rules_version"] = json!("future");
    let future = check(&typed, false);
    assert_eq!(future["report"]["replay"], "unsupported_version");
    assert_eq!(future["report"]["source_matches"], true);
}
