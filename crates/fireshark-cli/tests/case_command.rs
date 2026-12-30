mod support;

use assert_cmd::Command;
use predicates::str::contains;
use serde_json::Value;
use std::fs;

fn case() -> Command {
    let mut cmd = Command::cargo_bin("fireshark").unwrap();
    cmd.arg("case");
    cmd
}

#[test]
fn legacy_ethernet_replay_uses_original_fields_while_new_cases_check_apple_identity() {
    let dir = tempfile::tempdir().unwrap();
    let source = support::repo_root().join("fixtures/smoke/apple-processes.pcapng");
    let file = dir.path().join("manifest.json");
    case()
        .arg("export")
        .arg(&source)
        .arg(&file)
        .assert()
        .success();
    let mut json: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(json["schema_version"], 2);
    assert_eq!(json["frames"][0]["frame"]["process"]["pid"], 52);
    let verify = |manifest: &Value, success: bool| {
        fs::write(&file, serde_json::to_vec(manifest).unwrap()).unwrap();
        let result = case().arg("verify").arg(&source).arg(&file).assert();
        if success {
            result.success();
        } else {
            result.failure().stderr(contains("replay"));
        }
    };
    verify(&json, true);
    json["frames"][0]["frame"]["process"]["pid"] = 999.into();
    verify(&json, false);
    json["schema_version"] = 1.into();
    json["tool_version"] = "0.10.0".into();
    json["rules_version"] = "native-audit-1".into();
    verify(&json, false);

    // This export predates interface-scoped streams. The two sections
    // contributed to a single handshake finding in v0.11.
    let mut legacy: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/smoke/apple-processes-v1.json"
    ))
    .unwrap();
    assert_eq!(legacy["frames"][3]["stream_id"], 0);
    assert_eq!(legacy["findings"].as_array().unwrap().len(), 1);
    verify(&legacy, true);
    legacy["frames"][3]["stream_id"] = 1.into();
    verify(&legacy, false);
    legacy["frames"][3]["stream_id"] = 0.into();
    legacy["frames"][0]["frame"]["record_offset"] = 1.into();
    verify(&legacy, false);
}

#[test]
fn legacy_udp_replay_retains_checksum_evidence_before_quic_dissection() {
    let dir = tempfile::tempdir().unwrap();
    let source = support::repo_root().join("fixtures/smoke/udp-headers.pcapng");
    let file = dir.path().join("manifest.json");
    let mut legacy: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/smoke/udp-headers-v1.json"
    ))
    .unwrap();
    fs::write(&file, serde_json::to_vec(&legacy).unwrap()).unwrap();
    case()
        .arg("verify")
        .arg(&source)
        .arg(&file)
        .assert()
        .success();
    legacy["frames"][3]["issues"] = serde_json::json!([]);
    fs::write(&file, serde_json::to_vec(&legacy).unwrap()).unwrap();
    case()
        .arg("verify")
        .arg(&source)
        .arg(&file)
        .assert()
        .failure()
        .stderr(contains("replay"));

    let current = dir.path().join("current.json");
    case()
        .arg("export")
        .arg(&source)
        .arg(&current)
        .assert()
        .success();
    let manifest: Value = serde_json::from_slice(&fs::read(&current).unwrap()).unwrap();
    let rows = manifest["frames"].as_array().unwrap();
    assert_eq!(
        rows.iter()
            .map(|r| r["issues"].as_array().unwrap().len())
            .collect::<Vec<_>>(),
        [0, 1, 1, 1]
    );
    assert_eq!(rows[3]["issues"][0]["kind"], "Checksum mismatch");
    case()
        .arg("verify")
        .arg(&source)
        .arg(&current)
        .assert()
        .success();
}

#[test]
fn replay_accepts_only_known_producer_versions_and_checks_their_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let source = support::repo_root().join("fixtures/smoke/apple-processes.pcapng");
    let file = dir.path().join("manifest.json");
    case()
        .arg("export")
        .arg(&source)
        .arg(&file)
        .assert()
        .success();
    let mut manifest: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(manifest["tool_version"], env!("CARGO_PKG_VERSION"));
    let verify = |m: &Value| {
        fs::write(&file, serde_json::to_vec(m).unwrap()).unwrap();
        case().arg("verify").arg(&source).arg(&file).assert()
    };
    for (key, value) in [
        ("tool_version", serde_json::json!("0.10.1")),
        ("schema_version", serde_json::json!(1)),
        ("schema_version", serde_json::json!(3)),
        ("rules_version", serde_json::json!("native-audit-5")),
    ] {
        let mut unknown = manifest.clone();
        unknown[key] = value;
        verify(&unknown)
            .failure()
            .stderr(contains("unsupported case"));
    }
    for (version, rules) in [
        ("0.10.0", "native-audit-1"),
        ("1.0.0-rc.1", "native-audit-1"),
        ("1.0.0-rc.2", "native-audit-1"),
        ("1.0.0", "native-audit-1"),
        ("1.0.1", "native-audit-1"),
        ("1.0.2", "native-audit-2"),
        ("1.0.3", "native-audit-3"),
    ] {
        let mut previous = manifest.clone();
        previous["tool_version"] = version.into();
        previous["rules_version"] = rules.into();
        verify(&previous).success();
        previous["frames"][0]["frame"]["process"]["pid"] = 999.into();
        verify(&previous).failure().stderr(contains("replay"));
    }
    manifest["schema_version"] = 1.into();
    manifest["tool_version"] = "1.0.0-rc.1".into();
    verify(&manifest)
        .failure()
        .stderr(contains("unsupported case"));
}

/// The manifest was exported before Wi-Fi and PPP decoding existed.
#[test]
fn replay_accepts_cases_that_skipped_link_types_added_later() {
    let dir = tempfile::tempdir().unwrap();
    let source = support::repo_root().join("fixtures/smoke/wifi-ppp.pcapng");
    let file = dir.path().join("manifest.json");
    let mut old: Value =
        serde_json::from_slice(include_bytes!("../../../fixtures/smoke/wifi-ppp-rc1.json"))
            .unwrap();
    assert_eq!(
        old["frames"][7]["decode_error"],
        "unsupported capture link type 127"
    );
    let verify = |manifest: &Value| {
        fs::write(&file, serde_json::to_vec(manifest).unwrap()).unwrap();
        case().arg("verify").arg(&source).arg(&file).assert()
    };
    verify(&old).success();
    // Skipped records must be skipped consistently.
    let error = old["frames"][1]["decode_error"].take();
    verify(&old).failure().stderr(contains("replay"));
    old["frames"][1]["decode_error"] = error;
    old["frames"][1]["frame"]["record_offset"] = 1.into();
    verify(&old).failure().stderr(contains("replay"));

    let current = dir.path().join("current.json");
    case()
        .arg("export")
        .arg(&source)
        .arg(&current)
        .assert()
        .success();
    let current: Value = serde_json::from_slice(&fs::read(&current).unwrap()).unwrap();
    assert_eq!(current["frames"][1]["packet_index"], 1);
    verify(&current).success();
}

/// The manifest was exported by the published v1.0.1, which decoded Wi-Fi but
/// not Linux cooked headers.
#[test]
fn replay_skips_only_the_link_types_that_the_case_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let source = support::repo_root().join("fixtures/smoke/linux-cooked.pcapng");
    let file = dir.path().join("manifest.json");
    let mut old: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/smoke/linux-cooked-v1.0.1.json"
    ))
    .unwrap();
    assert_eq!(
        old["frames"][0]["decode_error"],
        "unsupported capture link type 113"
    );
    assert_eq!(old["frames"][10]["packet_index"], 0);
    let verify = |manifest: &Value| {
        fs::write(&file, serde_json::to_vec(manifest).unwrap()).unwrap();
        case().arg("verify").arg(&source).arg(&file).assert()
    };
    verify(&old).success();
    old["frames"][0]["decode_error"] = Value::Null;
    verify(&old).failure().stderr(contains("replay"));

    let current = dir.path().join("current.json");
    case()
        .arg("export")
        .arg(&source)
        .arg(&current)
        .assert()
        .success();
    let current: Value = serde_json::from_slice(&fs::read(&current).unwrap()).unwrap();
    assert_eq!(current["frames"][10]["packet_index"], 10);
    verify(&current).success();
}

/// The manifest was exported when each TCP segment was decoded on its own.
#[test]
fn replay_accepts_cases_that_reported_split_hellos_as_truncated() {
    let dir = tempfile::tempdir().unwrap();
    let source = support::repo_root().join("fixtures/smoke/split-tls.pcapng");
    let file = dir.path().join("manifest.json");
    let old: Value =
        serde_json::from_slice(include_bytes!("../../../fixtures/smoke/split-tls-rc1.json"))
            .unwrap();
    assert_eq!(old["frames"][1]["issues"][0]["kind"], "Truncated");
    assert_eq!(old["frames"][2]["matches_filter"], false);
    let verify = |manifest: &Value| {
        fs::write(&file, serde_json::to_vec(manifest).unwrap()).unwrap();
        case().arg("verify").arg(&source).arg(&file).assert()
    };
    verify(&old).success();
    // Every split hello must be reported the same way.
    let mut mixed = old.clone();
    mixed["frames"][1]["issues"] = serde_json::json!([]);
    verify(&mixed).failure().stderr(contains("replay"));

    // Schema 1 saved the same decode result without interface metadata.
    let mut first = old.clone();
    first["schema_version"] = 1.into();
    first["tool_version"] = "0.10.0".into();
    for row in first["frames"].as_array_mut().unwrap() {
        row["frame"]["interface_name"] = Value::Null;
    }
    verify(&first).success();

    let current = dir.path().join("current.json");
    case()
        .arg("export")
        .arg(&source)
        .arg(&current)
        .args(["--filter", "tls.sni contains \".\""])
        .assert()
        .success();
    let current: Value = serde_json::from_slice(&fs::read(&current).unwrap()).unwrap();
    assert_eq!(current["frames"][1]["issues"], serde_json::json!([]));
    assert_eq!(current["frames"][2]["matches_filter"], true);
    verify(&current).success();
}

#[test]
fn urgent_pointer_cases_distinguish_recorded_bits_from_the_urg_flag() {
    let dir = tempfile::tempdir().unwrap();
    let source = support::repo_root().join("fixtures/smoke/icmp-details.pcap");
    let file = dir.path().join("case.json");
    let export = |field: &str| {
        let output = dir.path().join(field);
        case()
            .arg("export")
            .arg(&source)
            .arg(&output)
            .args(["--filter", &format!("{field} == 5")])
            .assert()
            .success();
        serde_json::from_slice::<Value>(&fs::read(output).unwrap()).unwrap()
    };
    let verify = |manifest: &Value| {
        fs::write(&file, serde_json::to_vec(manifest).unwrap()).unwrap();
        case().arg("verify").arg(&source).arg(&file).assert()
    };
    let interpreted = export("tcp.urgent_pointer");
    let raw = export("tcp.urgent_pointer.raw");
    for (manifest, second) in [(&interpreted, false), (&raw, true)] {
        assert_eq!(manifest["field_version"], 1);
        assert_eq!(manifest["frames"][22]["matches_filter"], true);
        assert_eq!(manifest["frames"][23]["matches_filter"], second);
        verify(manifest).success();
    }

    let mut previous = raw.clone();
    previous.as_object_mut().unwrap().remove("field_version");
    // The raw spelling was unknown. Old cases cannot acquire new matches.
    verify(&previous).failure();
    previous["query"]["filter"] = "tcp.urgent_pointer == 5".into();
    verify(&previous).success();
    previous["rules_version"] = "native-audit-3".into();
    verify(&previous).success();
    previous["field_version"] = 1.into();
    verify(&previous)
        .failure()
        .stderr(contains("unsupported case"));
    let mut unknown = interpreted;
    unknown["field_version"] = 99.into();
    verify(&unknown)
        .failure()
        .stderr(contains("unsupported case"));
}

/// The manifest was exported by the published v1.0.0.
#[test]
fn replay_accepts_cases_with_the_old_checksum_reports() {
    let dir = tempfile::tempdir().unwrap();
    let source = support::repo_root().join("fixtures/smoke/checksums.pcap");
    let file = dir.path().join("manifest.json");
    let old: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/smoke/checksums-v1.0.0.json"
    ))
    .unwrap();
    assert_eq!(old["frames"][2]["issues"][0]["kind"], "Checksum mismatch");
    let verify = |manifest: &Value| {
        fs::write(&file, serde_json::to_vec(manifest).unwrap()).unwrap();
        case().arg("verify").arg(&source).arg(&file).assert()
    };
    verify(&old).success();
    let mut first = old.clone();
    first["schema_version"] = 1.into();
    first["tool_version"] = "0.10.0".into();
    verify(&first).success();
    // Every checksum must be reported the same way.
    let mut mixed = old.clone();
    mixed["frames"][2]["issues"] = serde_json::json!([]);
    verify(&mixed).failure().stderr(contains("replay"));
    // Older versions also saved filters with unknown fields, which matched
    // nothing. That holds for fields added since.
    let mut unknown = old.clone();
    for row in unknown["frames"].as_array_mut().unwrap() {
        row["matches_filter"] = false.into();
    }
    for filter in ["tcp.prot == 5", "tcp.flags", "tcp.urgent_pointer == 0"] {
        unknown["query"]["filter"] = filter.into();
        verify(&unknown).success();
    }

    let current = dir.path().join("current.json");
    let export = |filter: &str| {
        let args = ["--filter", filter];
        case()
            .arg("export")
            .arg(&source)
            .arg(&current)
            .args(args)
            .assert()
    };
    export("tcp.prot == 5")
        .failure()
        .stderr(contains("unknown field"));
    export("ip or ipv6").success();
    let current: Value = serde_json::from_slice(&fs::read(&current).unwrap()).unwrap();
    assert_eq!(current["frames"][2]["issues"], serde_json::json!([]));
    assert_eq!(
        current["frames"][8]["issues"][0]["kind"],
        "Checksum mismatch"
    );
    verify(&current).success();
}

/// The manifest was exported by the published v1.0.1.
#[test]
fn replay_accepts_cases_that_rated_shortened_captures_as_high() {
    let dir = tempfile::tempdir().unwrap();
    let source = support::repo_root().join("fixtures/smoke/shortened.pcap");
    let file = dir.path().join("manifest.json");
    let old: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/smoke/shortened-v1.0.1.json"
    ))
    .unwrap();
    assert_eq!(old["findings"][0]["id"], "decode-issues");
    let verify = |manifest: &Value| {
        fs::write(&file, serde_json::to_vec(manifest).unwrap()).unwrap();
        case().arg("verify").arg(&source).arg(&file).assert()
    };
    verify(&old).success();
    let mut without = old.clone();
    without["findings"].as_array_mut().unwrap().remove(0);
    verify(&without).failure().stderr(contains("replay"));

    let current = dir.path().join("current.json");
    case()
        .arg("export")
        .arg(&source)
        .arg(&current)
        .assert()
        .success();
    let current: Value = serde_json::from_slice(&fs::read(&current).unwrap()).unwrap();
    assert_eq!(current["rules_version"], "native-audit-4");
    assert_eq!(current["findings"], without["findings"]);
    // The packets themselves are still listed as truncated.
    assert_eq!(current["frames"], old["frames"]);
    verify(&current).success();
}

/// The manifest was exported by the published v1.0.2.
#[test]
fn replay_accepts_cases_that_read_past_declared_lengths() {
    let dir = tempfile::tempdir().unwrap();
    let source = support::repo_root().join("fixtures/smoke/declared-lengths.pcap");
    let file = dir.path().join("manifest.json");
    let old: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/smoke/declared-lengths-v1.0.2.json"
    ))
    .unwrap();
    let ids = |manifest: &Value| -> Vec<String> {
        let findings = manifest["findings"].as_array().unwrap().iter();
        findings.map(|f| f["id"].as_str().unwrap().into()).collect()
    };
    let matching = |manifest: &Value| -> Vec<u64> {
        let rows = manifest["frames"].as_array().unwrap().iter();
        rows.filter(|r| r["matches_filter"] == true)
            .map(|r| r["frame"]["frame_number"].as_u64().unwrap())
            .collect()
    };
    let verify = |manifest: &Value| {
        fs::write(&file, serde_json::to_vec(manifest).unwrap()).unwrap();
        case().arg("verify").arg(&source).arg(&file).assert()
    };
    assert_eq!(old["frames"][0]["issues"][0]["kind"], "Checksum mismatch");
    // Two names from after the end of a hello or list, and one that the filter
    // excludes since it is read as Unicode.
    assert_eq!(matching(&old), [3, 4, 5]);
    assert_eq!(
        ids(&old),
        [
            "incomplete-handshake-4",
            "half-open-4",
            "dns-tunneling-192.0.2.53",
            "nxdomain-storm"
        ]
    );
    verify(&old).success();

    let current = dir.path().join("current.json");
    case()
        .arg("export")
        .arg(&source)
        .arg(&current)
        .arg("--filter")
        .arg(old["query"]["filter"].as_str().unwrap())
        .assert()
        .success();
    let current: Value = serde_json::from_slice(&fs::read(&current).unwrap()).unwrap();
    assert_eq!(current["frames"][0]["issues"], serde_json::json!([]));
    assert_eq!(current["frames"][1]["issues"][0]["kind"], "Truncated");
    assert!(matching(&current).is_empty());
    assert_eq!(ids(&current), ["incomplete-handshake-4", "nxdomain-storm"]);
    let handshake = current["findings"][0]["title"].as_str().unwrap();
    assert!(handshake.contains("[2001:db8::10]:50004"), "{handshake}");
    let storm = current["findings"][1]["summary"].as_str().unwrap();
    assert!(storm.contains("101 DNS responses"), "{storm}");
    verify(&current).success();

    // Neither version accepts the results of the other one.
    for (manifest, rules) in [(&old, "native-audit-3"), (&current, "native-audit-2")] {
        let mut mixed = manifest.clone();
        mixed["tool_version"] = "1.0.2".into();
        mixed["rules_version"] = rules.into();
        verify(&mixed).failure();
    }
}

/// The manifest was exported by v1.0.3.
#[test]
fn replay_accepts_cases_without_the_hellos_in_quic() {
    let dir = tempfile::tempdir().unwrap();
    let source = support::repo_root().join("fixtures/smoke/quic.pcapng");
    let file = dir.path().join("manifest.json");
    let old: Value =
        serde_json::from_slice(include_bytes!("../../../fixtures/smoke/quic-v1.0.3.json")).unwrap();
    assert_eq!(old["schema_version"], 2);
    assert_eq!(old["tool_version"], "1.0.3");
    assert_eq!(old["rules_version"], "native-audit-3");
    let verify = |manifest: &Value| {
        fs::write(&file, serde_json::to_vec(manifest).unwrap()).unwrap();
        case().arg("verify").arg(&source).arg(&file).assert()
    };
    assert_eq!(old["query"]["filter"], "tls");
    assert!(
        old["frames"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["matches_filter"] == false)
    );
    verify(&old).success();

    let current = dir.path().join("current.json");
    let mut export = case();
    export.arg("export").arg(&source).arg(&current);
    export.args(["--filter", "tls"]).assert().success();
    let current: Value = serde_json::from_slice(&fs::read(&current).unwrap()).unwrap();
    // Only the rule generation and TLS matches change for this recording.
    // In particular, preserve all original frame coordinates and findings.
    let mut expected = old.clone();
    expected["tool_version"] = env!("CARGO_PKG_VERSION").into();
    expected["rules_version"] = "native-audit-4".into();
    for number in [1, 3, 7, 12, 14, 18, 21, 22, 23, 26, 27, 30, 31, 36, 37] {
        let row = &mut expected["frames"][number - 1];
        assert_eq!(row["frame"]["frame_number"], number);
        row["matches_filter"] = true.into();
    }
    assert_eq!(current, expected);
    verify(&current).success();

    // Neither version accepts the results of the other one.
    for (manifest, rules) in [(&old, "native-audit-4"), (&current, "native-audit-3")] {
        let mut mixed = manifest.clone();
        mixed["rules_version"] = rules.into();
        verify(&mixed).failure().stderr(contains("replay"));
    }
}

#[test]
fn round_trip_is_reproducible_and_never_overwrites_sources() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("trace.pcap");
    let file = temp.path().join("evidence.json");
    let again = temp.path().join("again.json");
    let original =
        fs::read(support::repo_root().join("fixtures/smoke/cleartext-observations.pcap")).unwrap();
    fs::write(&path, &original).unwrap();
    case()
        .arg("export")
        .arg(&path)
        .arg(&path)
        .assert()
        .failure();
    assert_eq!(fs::read(&path).unwrap(), original);
    for output in [&file, &again] {
        case()
            .arg("export")
            .arg(&path)
            .arg(output)
            .args(["--profile", "security", "--filter", "udp"])
            .assert()
            .success();
    }
    let bytes = fs::read(&file).unwrap();
    assert_eq!(bytes, fs::read(again).unwrap());
    case()
        .arg("export")
        .arg(&path)
        .arg(&file)
        .assert()
        .failure();
    let mut manifest: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        manifest["source_sha256"],
        "2d9514f65d53eab3b1c84abdee1ce03ce3ba230c49daa8ba60c1837350bbecbd"
    );
    assert_eq!(manifest["query"]["profile"], "security");
    assert_eq!(manifest["query"]["filter"], "udp");
    assert_eq!(manifest["frames"][0]["matches_filter"], false);
    assert_eq!(manifest["findings"].as_array().unwrap().len(), 7);
    assert!(manifest["findings"][0].get("notes").is_none());
    let result = case()
        .arg("verify")
        .arg(&path)
        .arg(&file)
        .assert()
        .success();
    let verified: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["findings"], manifest["findings"]);
    manifest["findings"][0]["severity"] = "changed".into();
    fs::write(&file, serde_json::to_vec(&manifest).unwrap()).unwrap();
    case()
        .arg("verify")
        .arg(&path)
        .arg(&file)
        .assert()
        .failure()
        .stderr(contains("replay"));
    fs::write(&file, bytes).unwrap();
    let mut changed = original;
    changed[24] ^= 1;
    fs::write(&path, changed).unwrap();
    case()
        .arg("verify")
        .arg(&path)
        .arg(&file)
        .assert()
        .failure()
        .stderr(contains("SHA-256"));
}

#[test]
fn maps_failed_decodes_and_truncation_before_filtering() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("short.pcap");
    let file = temp.path().join("case.json");
    let mut bytes = fs::read(support::repo_root().join("fixtures/smoke/minimal.pcap")).unwrap();
    bytes.splice(24..24, [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 60, 0, 0, 0, 0]);
    fs::write(&path, bytes).unwrap();
    for invalid in [
        ["--max-packets", "1"],
        ["--profile", "bad"],
        ["--filter", "("],
    ] {
        case()
            .arg("export")
            .arg(&path)
            .arg(&file)
            .args(invalid)
            .assert()
            .failure();
        assert!(!file.exists());
    }
    case()
        .arg("export")
        .arg(&path)
        .arg(&file)
        .assert()
        .success();
    let manifest: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    let frames = &manifest["frames"];
    assert_eq!(frames[0]["truncated"], true);
    assert_eq!(frames[0]["frame"]["original_len"], 60);
    assert!(frames[0]["decode_error"].is_string());
    assert!(frames[0]["packet_index"].is_null());
    assert_eq!(frames[1]["packet_index"], 0);
    assert_eq!(frames[1]["frame"]["frame_number"], 2);
    assert_eq!(
        manifest["findings"][0]["evidence"][0]["frame_numbers"][0],
        2
    );
    assert!(manifest["drop_reports"].is_null());
    case()
        .arg("verify")
        .arg(&path)
        .arg(&file)
        .assert()
        .success();
}

#[test]
fn dns_tcp_replays_with_the_recorded_decoder_and_preserves_every_other_fact() {
    let dir = tempfile::tempdir().unwrap();
    let source = support::repo_root().join("fixtures/smoke/dns-tcp.pcap");
    let file = dir.path().join("case.json");
    let old: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/smoke/dns-tcp-audit-4.json"
    ))
    .unwrap();
    let verify = |m: &Value| {
        fs::write(&file, serde_json::to_vec(m).unwrap()).unwrap();
        case().arg("verify").arg(&source).arg(&file).assert()
    };

    let current = dir.path().join("new.json");
    case()
        .arg("export")
        .arg(&source)
        .arg(&current)
        .args(["--filter", "dns"])
        .assert()
        .success();
    let current: Value = serde_json::from_slice(&fs::read(current).unwrap()).unwrap();
    let mut expected = old.clone();
    expected["decoder_version"] = 1.into();
    expected["tool_version"] = env!("CARGO_PKG_VERSION").into();
    for number in [1, 2, 10] {
        expected["frames"][number - 1]["matches_filter"] = true.into();
    }
    assert_eq!(current, expected);
    verify(&old).success();
    verify(&current).success();
    let mut mixed = current;
    mixed.as_object_mut().unwrap().remove("decoder_version");
    verify(&mixed).failure().stderr(contains("replay"));
    mixed["decoder_version"] = 99.into();
    verify(&mixed)
        .failure()
        .stderr(contains("unsupported case"));
}
