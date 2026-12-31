mod support;

use assert_cmd::cargo::cargo_bin;
use rmcp::{ServiceExt, model::CallToolRequestParams, transport::TokioChildProcess};
use tokio::process::Command;

fn fixture_server() -> Command {
    let mut cmd = Command::new(cargo_bin("fireshark-mcp"));
    cmd.arg("--directory")
        .arg(support::repo_root().join("fixtures/smoke"))
        .args(["--allow-history", "--allow-case-export"]);
    cmd
}

fn index_server(dir: &std::path::Path, db: &std::path::Path, source: &std::path::Path) -> Command {
    let policy = dir.join("workspace.json");
    std::fs::write(
        &policy,
        serde_json::json!({
            "captures":[source], "indexes":[db], "create_indexes":[db]
        })
        .to_string(),
    )
    .unwrap();
    let mut cmd = Command::new(cargo_bin("fireshark-mcp"));
    cmd.arg("--workspace").arg(policy);
    cmd
}

fn request(name: &'static str, args: serde_json::Value) -> CallToolRequestParams {
    CallToolRequestParams::new(name).with_arguments(args.as_object().unwrap().clone())
}

#[tokio::test]
async fn discovery_and_legacy_handshakes_identify_fireshark() {
    use rmcp::{
        model::{ClientConfig, DiscoverResult, InitializeResult, ProtocolVersion, ServerPeerInfo},
        service::{ClientLifecycleMode, ClientServiceExt},
    };

    // Both lifecycle formats were captured from the tagged stdio server.
    let responses: serde_json::Value = serde_json::from_str(include_str!(
        "../../../fixtures/contracts/v1.0.3/handshakes.json"
    ))
    .unwrap();
    for version in [
        ProtocolVersion::V_2025_03_26,
        ProtocolVersion::V_2025_11_25,
        ProtocolVersion::V_2026_07_28,
    ] {
        let transport = TokioChildProcess::new(Command::new(cargo_bin("fireshark-mcp"))).unwrap();
        let client = if version == ProtocolVersion::V_2026_07_28 {
            ClientConfig::default()
                .serve_with_lifecycle(
                    transport,
                    ClientLifecycleMode::Discover {
                        preferred_versions: vec![version.clone()],
                    },
                )
                .await
                .unwrap()
        } else {
            ClientConfig::default()
                .with_protocol_version(version.clone())
                .serve(transport)
                .await
                .unwrap()
        };
        let recorded = responses[version.to_string()].clone();
        let released = if version == ProtocolVersion::V_2026_07_28 {
            let discovery: DiscoverResult = serde_json::from_value(recorded).unwrap();
            assert!(discovery.supported_versions.contains(&version));
            ServerPeerInfo::from_discover_result(version.clone(), discovery)
        } else {
            serde_json::from_value::<InitializeResult>(recorded)
                .unwrap()
                .into()
        };
        let peer = client.peer_info().unwrap();
        assert_eq!(peer.protocol_version, released.protocol_version);
        assert_eq!(peer.capabilities.tools, released.capabilities.tools);
        assert_eq!(peer.protocol_version, version);
        let info = peer.server_info.as_ref().unwrap();
        let released_info = released.server_info.unwrap();
        assert_eq!(released_info.version, "1.0.3");
        assert_eq!(info.name, released_info.name);
        assert_eq!(info.name, "fireshark-mcp");
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert!(peer.capabilities.tools.is_some());
        assert_eq!(client.list_all_tools().await.unwrap().len(), 37);
        client.cancel().await.unwrap();
    }
}

#[tokio::test]
async fn every_tool_advertises_its_result_and_side_effects() {
    let transport = TokioChildProcess::new(Command::new(cargo_bin("fireshark-mcp"))).unwrap();
    let client = ().serve(transport).await.unwrap();
    let tools = client.list_all_tools().await.unwrap();
    let mut writes = Vec::new();
    for tool in &tools {
        let name = tool.name.as_ref();
        let schema = tool
            .output_schema
            .as_ref()
            .unwrap_or_else(|| panic!("{name} has no output schema"));
        assert_eq!(schema["type"], "object", "{name}");
        assert!(
            schema["properties"]
                .as_object()
                .is_some_and(|p| !p.is_empty()),
            "{name}"
        );
        let hints = tool
            .annotations
            .as_ref()
            .unwrap_or_else(|| panic!("{name} has no annotations"));
        assert_eq!(
            hints.open_world_hint,
            Some(name == "start_monitor"),
            "{name}"
        );
        if !hints.read_only_hint.unwrap() {
            writes.push(name);
            assert_eq!(
                hints.destructive_hint,
                Some(matches!(
                    name,
                    "close_capture" | "escalate_finding" | "start_monitor" | "stop_monitor"
                )),
                "{name}"
            );
        }
    }
    writes.sort_unstable();
    assert_eq!(
        writes,
        [
            "build_index",
            "close_capture",
            "escalate_finding",
            "export_incident",
            "open_capture",
            "pin_incident",
            "start_monitor",
            "stop_monitor"
        ]
    );
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn packet_controls_obey_server_export_permission_and_path() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy");
    let key = dir.path().join("key");
    let path = dir.path().join("export.pcapng");
    fireshark_monitor::keygen(&key).unwrap();
    let source = support::repo_root().join("fixtures/smoke/apple-history.pcapng");
    std::fs::write(
        &policy,
        serde_json::to_vec(&serde_json::json!({
            "directory":dir.path().join("data"),"duration_secs":30,"snaplen":512,
            "source":{"kind":"replay","path":source,"delay_ms":100},
            "packets":{"max_bytes":131072,"max_age_secs":120,"segment_bytes":4096,
                "rotate_secs":10,"key_file":key,"export_path":path}
        }))
        .unwrap(),
    )
    .unwrap();
    for allow in [false, true] {
        let mut cmd = Command::new(cargo_bin("fireshark-mcp"));
        cmd.arg("--monitor-grant")
            .arg(&policy)
            .arg("--allow-packets");
        if allow {
            cmd.arg("--allow-export");
        }
        let client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
        let range = serde_json::json!({"start_ms":0,"end_ms":4102444800000u64});
        if !allow {
            client
                .call_tool(request("start_monitor", serde_json::json!({})))
                .await
                .unwrap();
            client
                .call_tool(request("stop_monitor", serde_json::json!({})))
                .await
                .unwrap();
            client
                .call_tool(request("pin_incident", range.clone()))
                .await
                .unwrap();
            let window = client
                .call_tool(request("packet_window", serde_json::json!({})))
                .await
                .unwrap()
                .structured_content
                .unwrap();
            assert_eq!(window["segments"][0]["pinned"], true);
        }
        let result = client.call_tool(request("export_incident", range)).await;
        assert_eq!(result.is_ok(), allow);
        assert_eq!(path.exists(), allow);
        client.cancel().await.unwrap();
    }
}

#[tokio::test]
async fn monitoring_uses_only_an_operator_grant_and_start_is_one_shot() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy");
    let source = support::repo_root().join("fixtures/smoke/apple-history.pcapng");
    std::fs::write(
        &policy,
        serde_json::to_vec(&serde_json::json!({
            "flows":{"max_bytes":65536,"max_age_secs":3600},
            "directory":dir.path().join("monitor"),"duration_secs":10,"snaplen":128,
            "source":{"kind":"replay","path":source,"delay_ms":400}
        }))
        .unwrap(),
    )
    .unwrap();
    let transport = TokioChildProcess::new(Command::new(cargo_bin("fireshark-mcp"))).unwrap();
    let client = ().serve(transport).await.unwrap();
    let start = || request("start_monitor", serde_json::json!({}));
    assert!(client.call_tool(start()).await.is_err());
    client.cancel().await.unwrap();

    let mut cmd = Command::new(cargo_bin("fireshark-mcp"));
    cmd.arg("--monitor-grant").arg(&policy);
    let client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
    std::fs::write(&policy, b"{}").unwrap();
    let s = client
        .call_tool(start())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(s["live"], false);
    let state = client
        .call_tool(request("monitor_status", serde_json::json!({})))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(state["id"], s["id"]);
    let stop = client
        .call_tool(request("stop_monitor", serde_json::json!({})))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(stop["state"], "stopped");
    let page = client
        .call_tool(request("monitor_flows", serde_json::json!({"limit":1})))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(page["rows"][0]["process"]["pid"], 7);
    assert!(client.call_tool(start()).await.is_err());
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn index_operations_work_without_opening_a_packet_session() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("index");
    let source = support::repo_root().join("fixtures/smoke/apple-processes.pcapng");
    let transport = TokioChildProcess::new(index_server(dir.path(), &db, &source)).unwrap();
    let client = ().serve(transport).await.unwrap();
    let build = client
        .call_tool(request(
            "build_index",
            serde_json::json!({"index":db,"sources":[source]}),
        ))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let verify = client
        .call_tool(request("verify_index", serde_json::json!({"index":db})))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(build, verify);
    let page = client
        .call_tool(request(
            "query_index",
            serde_json::json!({"index":db,"app":"Trace","pid":41,"limit":1}),
        ))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(page["hits"][0]["frame"]["frame_number"], 1);
    let next = client
        .call_tool(request(
            "query_index",
            serde_json::json!({"index":db,"app":"Trace","pid":41,"after":page["next_cursor"]}),
        ))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(next["hits"][0]["frame"]["frame_number"], 2);
    assert!(next["next_cursor"].is_null());
    assert_eq!(build["segments"][0]["frames"], 4);
    let audit = client
        .call_tool(request(
            "audit_index",
            serde_json::json!({"index":db,"segment":0,"limit":1}),
        ))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(audit["next_offset"], 1);
    assert_eq!(
        audit["findings"][0]["frame_numbers"],
        serde_json::json!([1, 2, 3])
    );
    let detail = client
        .call_tool(request(
            "index_packet",
            serde_json::json!({"index":db,"source":source,"segment":0,"frame":4}),
        ))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(detail["stream_id"], 1);
    assert_eq!(detail["frame"]["process"]["name"], "NewProcess");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn process_history_links_an_app_to_its_original_frames() {
    let path = support::repo_root().join("fixtures/smoke/apple-history.pcapng");
    let transport = TokioChildProcess::new(fixture_server()).unwrap();
    let client = ().serve(transport).await.unwrap();
    let opened = client
        .call_tool(request("open_capture", serde_json::json!({"path":path})))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let session = &opened["session_id"];
    let result = client
        .call_tool(request(
            "process_history",
            serde_json::json!({"session_id":session,"app":"Trace","role":"effective"}),
        ))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(result["total_connections"], 1);
    let row = &result["connections"][0];
    assert_eq!(row["frame_numbers"], serde_json::json!([3, 5, 6]));
    assert_eq!(row["dns_candidates"].as_array().unwrap().len(), 2);
    assert_eq!(row["outcome"], "reset_observed");
    let detail = client
        .call_tool(request(
            "get_packet",
            serde_json::json!({"session_id":session,"packet_index":row["packet_indexes"][1]}),
        ))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(
        detail["frame"]["frame_number"],
        row["tls"][0]["frame_number"]
    );
    assert_eq!(
        detail["frame"]["effective_process"],
        row["effective_process"]
    );
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn changes_between_two_sessions_have_packets_in_both() {
    let transport = TokioChildProcess::new(fixture_server()).unwrap();
    let client = ().serve(transport).await.unwrap();
    let mut sessions = Vec::new();
    for name in [
        "changes-before.pcapng",
        "changes-after.pcapng",
        "changes-mixed.pcapng",
    ] {
        let path = support::repo_root().join("fixtures/smoke").join(name);
        let opened = client
            .call_tool(request("open_capture", serde_json::json!({"path":path})))
            .await
            .unwrap();
        sessions.push(opened.structured_content.unwrap()["session_id"].clone());
    }
    let list = async |after: usize, mut arguments: serde_json::Value| {
        arguments["session_id_before"] = sessions[0].clone();
        arguments["session_id_after"] = sessions[after].clone();
        let answer = client.call_tool(request("list_changes", arguments)).await;
        answer.unwrap().structured_content.unwrap()
    };
    let changes = list(1, serde_json::json!({})).await;
    assert_eq!(changes["total_changes"], 10);
    let page = list(
        1,
        serde_json::json!({"text":"longer WORKS", "offset":3, "limit":1}),
    )
    .await;
    assert_eq!(page["total_changes"], 4);
    assert_eq!(page["changes"], serde_json::json!([changes["changes"][9]]));
    assert_eq!(changes["updated_apps"], serde_json::json!(["Chatter"]));
    let refused = &changes["changes"][3];
    assert_eq!(refused["kind"], "server_fails");
    assert_eq!(refused["before"]["evidence"][0]["first_frame"], 19);
    assert_eq!(
        refused["after"]["failures"],
        serde_json::json!([{"kind":"refused"}])
    );
    // The packets that the change names are the ones in the session.
    let stream = client
        .call_tool(request(
            "get_stream",
            serde_json::json!({
                "session_id": sessions[1],
                "stream_id": refused["after"]["evidence"][0]["stream_id"],
            }),
        ))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert!(stream.to_string().contains("198.51.100.11"), "{stream}");

    let one = serde_json::json!({"app":"macos","ignore_new_servers":["macOS"]});
    let one = list(1, one).await;
    assert_eq!(one["total_changes"], 1);
    assert_eq!(one["changes"][0]["server"], "time.local.example");

    let mixed = list(2, serde_json::json!({})).await;
    assert_eq!(mixed["total_changes"], 1);
    let change = &mixed["changes"][0];
    assert_eq!(change["kind"], "server_fails");
    assert_eq!(
        change["summary"],
        "Of 4 attempts by Chatter to reach log.chatter.example, 1 failed (connection refused) and 3 remain unresolved"
    );
    let after = &change["after"];
    assert_eq!(after["failed"], 1);
    assert_eq!(after["unresolved"], 3);
    let refusal = &after["evidence"][0];
    assert_eq!(refusal["first_frame"], 4);
    assert_eq!(refusal["first_packet_index"], 3);
    assert_eq!(refusal["failures"][0]["kind"], "refused");
    let stream = client
        .call_tool(request(
            "get_stream",
            serde_json::json!({
                "session_id": sessions[2], "stream_id": refusal["stream_id"]
            }),
        ))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(stream["packets"][1]["frame"]["frame_number"], 5);
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn services_link_lookups_connections_and_failures() {
    let path = support::repo_root().join("fixtures/smoke/services.pcap");
    let transport = TokioChildProcess::new(fixture_server()).unwrap();
    let client = ().serve(transport).await.unwrap();
    let opened = client
        .call_tool(request("open_capture", serde_json::json!({"path":path})))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let list = async |mut arguments: serde_json::Value| {
        arguments["session_id"] = opened["session_id"].clone();
        client.call_tool(request("list_services", arguments)).await
    };
    let page = list(serde_json::json!({"offset":1,"limit":1,"entry_limit":3}))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(page["packets"], 79);
    assert_eq!(page["total_groups"], 12);
    let api = &page["groups"][0];
    assert_eq!(api["name"], "api.example");
    assert_eq!(
        (&api["total_entries"], &api["packets"]),
        (&6.into(), &27.into())
    );
    assert_eq!(api["entries"].as_array().unwrap().len(), 3);
    assert_eq!(api["entries"][2]["name_source"], "tls");

    let failed = list(serde_json::json!({"failures":true,"filter":"http"}))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(failed["total_groups"], 1);
    let web = &failed["groups"][0]["entries"][0];
    assert_eq!(
        web["failures"],
        serde_json::json!([{"kind":"http_error","detail":"404, 503"}])
    );
    assert!(
        list(serde_json::json!({"filter":"tcp.nonsense == 1"}))
            .await
            .is_err()
    );
    client.cancel().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn certificates_use_verified_bytes_and_decoded_frame_references() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.pcap");
    let original = dir.path().join("original.pcap");
    let rows = dir.path().join("rows");
    let mut bytes = fs::read(support::repo_root().join("fixtures/smoke/minimal.pcap")).unwrap();
    // The short first record is skipped by native decoding.
    bytes.splice(24..24, [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 60, 0, 0, 0, 0]);
    fs::write(&input, &bytes).unwrap();
    fs::write(&original, &bytes).unwrap();
    fs::write(&rows, "2\texample.test\twww.example.test\n").unwrap();

    // Only the child server sees the stand-in. Verify the entire input stream.
    let tshark = dir.path().join("tshark");
    fs::write(
        &tshark,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo "TShark (Wireshark) 5.0.1"; exit 0; fi
[ "$1 $2 $3" = "-n -r -" ] || exit 1
/usr/bin/cmp - "$ORIGINAL" || exit 2
/bin/cat "$ROWS"
"#,
    )
    .unwrap();
    fs::set_permissions(&tshark, fs::Permissions::from_mode(0o700)).unwrap();
    let mut cmd = Command::new(cargo_bin("fireshark-mcp"));
    cmd.arg("--capture").arg(&input);
    cmd.env("PATH", dir.path())
        .env("ORIGINAL", &original)
        .env("ROWS", &rows);
    let client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
    let opened = client
        .call_tool(request("open_capture", serde_json::json!({"path": input})))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let certificates = || {
        request(
            "get_certificates",
            serde_json::json!({"session_id": opened["session_id"]}),
        )
    };
    let result = client
        .call_tool(certificates())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let cert = &result["certificates"][0];
    assert_eq!(cert["packet_index"], 0);
    assert_eq!(cert["frame"]["frame_number"], 2);
    assert_eq!(cert["frame"]["record_offset"], 41);
    assert_eq!(cert["common_name"], "example.test");
    assert_eq!(cert["san_dns_names"][0], "www.example.test");

    for frame in [1, 3] {
        fs::write(&rows, format!("{frame}\tunknown.test\t\n")).unwrap();
        let error = client.call_tool(certificates()).await.unwrap_err();
        assert!(error.to_string().contains("no decoded packet"), "{error}");
    }

    // Replace the source with another valid capture of the same size.
    bytes[24] ^= 1;
    let replacement = dir.path().join("replacement.pcap");
    fs::write(&replacement, bytes).unwrap();
    fs::rename(replacement, input).unwrap();
    let error = client.call_tool(certificates()).await.unwrap_err();
    assert!(error.to_string().contains("source changed"), "{error}");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn case_replays_the_open_snapshot_and_detects_a_changed_source_on_reopen() {
    let path = support::repo_root().join("fixtures/smoke/cleartext-observations.pcap");
    let input = tempfile::NamedTempFile::new().unwrap();
    let mut bytes = std::fs::read(path).unwrap();
    std::fs::write(input.path(), &bytes).unwrap();
    let transport = TokioChildProcess::new({
        let mut cmd = Command::new(cargo_bin("fireshark-mcp"));
        cmd.arg("--capture")
            .arg(input.path())
            .arg("--allow-case-export");
        cmd
    })
    .unwrap();
    let client = ().serve(transport).await.unwrap();
    let open = || request("open_capture", serde_json::json!({"path": input.path()}));
    let opened = client
        .call_tool(open())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let session = &opened["session_id"];
    let export = || {
        request(
            "export_case",
            serde_json::json!({"session_id":session,"profile":"security","filter":"tcp"}),
        )
    };
    let manifest = client
        .call_tool(export())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(manifest["findings"].as_array().unwrap().len(), 7);
    assert_eq!(
        manifest["source_sha256"],
        "2d9514f65d53eab3b1c84abdee1ce03ce3ba230c49daa8ba60c1837350bbecbd"
    );
    let escalation = client.call_tool(request("escalate_finding",serde_json::json!({
        "session_id":session, "finding_id":manifest["findings"][0]["id"], "notes":"private note"
    }))).await.unwrap().structured_content.unwrap();
    assert_eq!(escalation["escalated"], true);
    bytes[24] ^= 1;
    std::fs::write(input.path(), bytes).unwrap();
    let after = client
        .call_tool(export())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(manifest, after);
    let verify = |session: &serde_json::Value| {
        request(
            "verify_case",
            serde_json::json!({"session_id":session,"manifest":manifest}),
        )
    };
    let replay = client
        .call_tool(verify(session))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(replay["findings"], manifest["findings"]);
    let reopened = client
        .call_tool(open())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let error = client
        .call_tool(verify(&reopened["session_id"]))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("SHA-256"), "{error}");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn reused_tuple_is_separate_in_mcp_streams_and_payloads() {
    let path = support::repo_root().join("fixtures/smoke/reused-tcp.pcap");
    let transport = TokioChildProcess::new(fixture_server()).unwrap();
    let client = ().serve(transport).await.unwrap();
    let opened = client
        .call_tool(request("open_capture", serde_json::json!({"path":path})))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    for (id, expected) in [(0, vec![1, 2]), (1, vec![3])] {
        let args = serde_json::json!({"session_id":opened["session_id"],"stream_id":id});
        let stream = client
            .call_tool(request("get_stream", args.clone()))
            .await
            .unwrap()
            .structured_content
            .unwrap();
        let numbers = stream["packets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["frame"]["frame_number"].as_u64().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(numbers, expected);
        if fireshark_tshark::is_available() {
            let payload = client
                .call_tool(request("get_stream_payload", args))
                .await
                .unwrap()
                .structured_content
                .unwrap();
            assert_eq!(payload["stream_id"], id);
            assert_eq!(payload["segments"], serde_json::json!([]));
        }
    }
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn payload_uses_the_open_session_stream_even_if_the_file_changes() {
    if !fireshark_tshark::is_available() {
        return;
    }
    let fixture = support::repo_root().join("fixtures/smoke/mixed-streams.pcapng");
    let input = tempfile::NamedTempFile::new().unwrap();
    std::fs::copy(fixture, input.path()).unwrap();
    let transport = TokioChildProcess::new({
        let mut cmd = Command::new(cargo_bin("fireshark-mcp"));
        cmd.arg("--capture").arg(input.path());
        cmd
    })
    .unwrap();
    let client = ().serve(transport).await.unwrap();
    let opened = client
        .call_tool(request(
            "open_capture",
            serde_json::json!({"path": input.path()}),
        ))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let session = opened["session_id"].as_str().unwrap();
    let payload = |id: u32| {
        request(
            "get_stream_payload",
            serde_json::json!({"session_id": session, "stream_id": id}),
        )
    };
    let handshake = client
        .call_tool(payload(1))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(handshake["server"], "212.58.226.142:80");
    assert_eq!(handshake["segments"], serde_json::json!([]));

    std::fs::write(input.path(), b"replaced").unwrap();
    let data = client
        .call_tool(payload(2))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(data["stream_id"], 2);
    assert_eq!(data["server"], "10.3.71.7:1043");
    assert_eq!(data["segments"][0]["data_len"], 648);
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn http_payload_has_one_segment_per_header_and_body() {
    if !fireshark_tshark::is_available() {
        return;
    }
    let transport = TokioChildProcess::new(fixture_server()).unwrap();
    let client = ().serve(transport).await.unwrap();
    let opened = client
        .call_tool(request(
            "open_capture",
            serde_json::json!({"path": support::repo_root().join("fixtures/smoke/http-chunks.pcap")}),
        ))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let payload = client
        .call_tool(request(
            "get_stream_payload",
            serde_json::json!({"session_id": opened["session_id"], "stream_id": 0, "mode": "http"}),
        ))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let segments = payload["segments"].as_array().unwrap();
    let shape: Vec<_> = segments
        .iter()
        .map(|s| {
            (
                s["direction"].as_str().unwrap(),
                s["data_len"].as_u64().unwrap(),
            )
        })
        .collect();
    let (client_data, server_data) = ("client_to_server", "server_to_client");
    assert_eq!(
        shape,
        [
            (client_data, 89),
            (client_data, 13),
            (server_data, 66),
            (server_data, 162),
            (client_data, 90),
            (client_data, 11),
            (server_data, 65),
            (server_data, 75),
        ]
    );
    // "three\nfour\n"
    assert_eq!(segments[5]["data_hex"], "74687265650a666f75720a");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn both_payload_modes_agree_on_the_client() {
    if !fireshark_tshark::is_available() {
        return;
    }
    let transport = TokioChildProcess::new(fixture_server()).unwrap();
    let client = ().serve(transport).await.unwrap();
    let path = support::repo_root().join("fixtures/smoke/http-server-first.pcap");
    let opened = client
        .call_tool(request("open_capture", serde_json::json!({"path": path})))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let (web, other) = ("198.51.100.20:80", "198.51.100.20:7777");
    let (up, down) = ("client_to_server", "server_to_client");
    let streams = [
        ("192.0.2.10:51514", web, vec![down, up]),
        ("192.0.2.10:51515", web, vec![down, up]),
        ("192.0.2.10:51516", web, vec![up]),
        ("192.0.2.10:51517", web, vec![down, up]),
        ("192.0.2.10:51518", web, vec![down]),
        ("192.0.2.10:51519", web, vec![down, up]),
        ("192.0.2.10:51520", other, vec![down, up]),
        // Neither a handshake nor HTTP: the sender of the first packet
        (other, "192.0.2.10:51521", vec![up, down]),
        ("192.0.2.10:51522", web, vec![down, up]),
        ("192.0.2.10:51523", other, vec![down, up]),
    ];
    for (id, (from, to, expected)) in streams.into_iter().enumerate() {
        for mode in ["tcp", "http"] {
            let payload = client
                .call_tool(request(
                    "get_stream_payload",
                    serde_json::json!({
                        "session_id": opened["session_id"], "stream_id": id, "mode": mode
                    }),
                ))
                .await
                .unwrap()
                .structured_content
                .unwrap();
            let mut directions: Vec<_> = payload["segments"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["direction"].as_str().unwrap())
                .collect();
            // HTTP mode has a segment for each header and each body.
            directions.dedup();
            assert_eq!(payload["client"], from, "stream {id}, mode {mode}");
            assert_eq!(payload["server"], to, "stream {id}, mode {mode}");
            if mode == "http" && [from, to].contains(&other) {
                assert!(directions.is_empty());
            } else {
                assert_eq!(directions, expected, "stream {id}, mode {mode}");
            }
        }
    }
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn stdio_server_handles_open_capture_tool() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let transport = TokioChildProcess::new(fixture_server()).unwrap();
    let client = ().serve(transport).await.unwrap();

    let result = client
        .call_tool(request(
            "open_capture",
            serde_json::json!({
                "path": fixture.to_string_lossy(),
            }),
        ))
        .await
        .unwrap();

    let structured = result.structured_content.unwrap();
    let session_id = structured
        .get("session_id")
        .and_then(|value| value.as_str())
        .unwrap();

    let packets = client
        .call_tool(request(
            "list_packets",
            serde_json::json!({
                "session_id": session_id,
                "offset": 0,
                "limit": 10,
            }),
        ))
        .await
        .unwrap();

    assert_eq!(
        packets
            .structured_content
            .unwrap()
            .get("packets")
            .and_then(|value| value.as_array())
            .map(|value| value.len()),
        Some(1)
    );

    let findings = client
        .call_tool(request(
            "audit_capture",
            serde_json::json!({
                "session_id": session_id,
            }),
        ))
        .await
        .unwrap();

    assert_eq!(
        findings
            .structured_content
            .unwrap()
            .get("findings")
            .and_then(|value| value.as_array())
            .map(|value| value.len()),
        Some(1)
    );

    client.cancel().await.unwrap();
}

#[tokio::test]
async fn ipv6_prefixes_select_packets_and_round_trip_in_cases() {
    use serde_json::json;
    let transport = TokioChildProcess::new(fixture_server()).unwrap();
    let client = ().serve(transport).await.unwrap();
    let path = support::repo_root().join("fixtures/smoke/ipv6-hop-tcp.pcap");
    let opened = client
        .call_tool(request("open_capture", json!({"path": path})))
        .await
        .unwrap();
    let id = opened.structured_content.unwrap()["session_id"].clone();
    let query = |tool, filter: &str| request(tool, json!({"session_id": id, "filter": filter}));
    let bad = client
        .call_tool(query("list_packets", "src fe80::/129"))
        .await
        .unwrap_err();
    assert!(
        bad.to_string()
            .contains("exceeds maximum 128 at position 4"),
        "{bad}"
    );
    let page = client
        .call_tool(query(
            "list_packets",
            "ip.dst in {fe80::/10, 2001:db8::/32}",
        ))
        .await
        .unwrap();
    assert_eq!(
        page.structured_content.unwrap()["packets"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let exported = client
        .call_tool(query(
            "export_case",
            "host 2001:db8::/32 or tcp.urgent_pointer.raw",
        ))
        .await
        .unwrap();
    let case = exported.structured_content.unwrap();
    assert_eq!(case["filter_version"], 1);
    assert_eq!(case["field_version"], 1);
    let verified = client
        .call_tool(request(
            "verify_case",
            json!({"session_id": id, "manifest": case}),
        ))
        .await
        .unwrap();
    assert_eq!(verified.structured_content.unwrap()["verified"], true);
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn typed_filter_failures_identify_the_bad_literal_and_leave_the_session_open() {
    use serde_json::json;
    let transport = TokioChildProcess::new(fixture_server()).unwrap();
    let client = ().serve(transport).await.unwrap();
    let path = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let opened = client
        .call_tool(request("open_capture", json!({"path": path})))
        .await
        .unwrap();
    let id = opened.structured_content.unwrap()["session_id"].clone();
    let query = |tool, filter: &str| request(tool, json!({"session_id": id, "filter": filter}));
    for tool in ["list_packets", "export_case"] {
        let error = client
            .call_tool(query(tool, r#"tcp.port == "443""#))
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("expected integer for 'tcp.port' at position 12"),
            "{error}"
        );
    }
    let page = client
        .call_tool(query("list_packets", "tcp.port == 443"))
        .await
        .unwrap();
    assert_eq!(
        page.structured_content.unwrap()["packets"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn an_oversized_filter_is_an_error_and_the_server_lives_on() {
    let transport = TokioChildProcess::new(fixture_server()).unwrap();
    let client = ().serve(transport).await.unwrap();
    let path = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let opened = client
        .call_tool(request("open_capture", serde_json::json!({"path": path})))
        .await
        .unwrap();
    let id = opened.structured_content.unwrap()["session_id"].clone();
    let filtered = |terms: usize| {
        let filter = vec!["tcp"; terms].join(" and ");
        request(
            "list_packets",
            serde_json::json!({"session_id": id, "filter": filter}),
        )
    };
    let error = client.call_tool(filtered(100_000)).await.unwrap_err();
    assert!(
        error.to_string().contains("more than 65536 terms"),
        "{error}"
    );
    let page = client.call_tool(filtered(65_536)).await.unwrap();
    let packets = &page.structured_content.unwrap()["packets"];
    assert_eq!(packets.as_array().unwrap().len(), 1);
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn field_catalog_without_a_session_matches_the_native_catalog() {
    use serde_json::json;
    let transport = TokioChildProcess::new(Command::new(cargo_bin("fireshark-mcp"))).unwrap();
    let client = ().serve(transport).await.unwrap();
    for name in [
        None,
        Some("dns.answer"),
        Some("tcp.port"),
        Some("tcp.urgent_pointer"),
    ] {
        let args = name.map_or(json!({}), |name| json!({"name":name}));
        let result = client
            .call_tool(request("list_fields", args))
            .await
            .unwrap();
        let catalog = fireshark_backend::filter_catalog::list_fields(name).unwrap();
        assert_eq!(result.structured_content.unwrap(), json!(catalog));
    }
    let error = client
        .call_tool(request("list_fields", json!({"name":"dns.answr"})))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("list_fields"), "{error}");
    let invalid = client
        .call_tool(request("list_fields", json!({"nam":"tcp.port"})))
        .await
        .unwrap();
    assert_eq!(invalid.is_error, Some(true));
    assert!(invalid.structured_content.is_none());
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn case_attestations_use_only_the_server_operators_trust_anchor() {
    use serde_json::{Value, json};

    let fixtures = support::repo_root().join("fixtures/smoke");
    let manifest: Value =
        serde_json::from_slice(include_bytes!("../../../fixtures/smoke/quic-v1.0.3.json")).unwrap();
    let proof: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/contracts/case-attestation-v1.json"
    ))
    .unwrap();
    let expected: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/contracts/case-report-v1.json"
    ))
    .unwrap();
    let key = expected["report"]["publisher_key"].as_str().unwrap();
    for trusted in [false, true] {
        let mut server = fixture_server();
        if trusted {
            server.args(["--trusted-case-key", key]);
        }
        let client = ().serve(TokioChildProcess::new(server).unwrap()).await.unwrap();
        let open = |path| request("open_capture", json!({"path":fixtures.join(path)}));
        let opened = client
            .call_tool(open("quic.pcapng"))
            .await
            .unwrap()
            .structured_content
            .unwrap();
        let mut args = json!({"session_id":opened["session_id"],"manifest":manifest,"report":true});
        let unsigned = client
            .call_tool(request("verify_case", args.clone()))
            .await
            .unwrap()
            .structured_content
            .unwrap();
        assert_eq!(unsigned["report"]["signature"], "absent");
        assert_eq!(unsigned["verified"], true);
        args.as_object_mut().unwrap().remove("report");
        args["attestation"] = proof.clone();
        let result = client
            .call_tool(request("verify_case", args.clone()))
            .await
            .unwrap()
            .structured_content
            .unwrap();
        if trusted {
            assert_eq!(result, expected);
        } else {
            assert_eq!(result["report"]["signature"], "untrusted");
        }
        let mut forged = args.clone();
        forged["trusted_key"] = json!(key);
        let rejected = client
            .call_tool(request("verify_case", forged))
            .await
            .unwrap();
        assert_eq!(rejected.is_error, Some(true));
        assert!(rejected.structured_content.is_none());

        let another = client
            .call_tool(open("minimal.pcap"))
            .await
            .unwrap()
            .structured_content
            .unwrap();
        args["session_id"] = another["session_id"].clone();
        let mismatch = client
            .call_tool(request("verify_case", args.clone()))
            .await
            .unwrap()
            .structured_content
            .unwrap();
        assert_eq!(mismatch["report"]["replay"], "source_changed");
        assert_eq!(mismatch["verified"], false);
        assert_eq!(
            mismatch["report"]["signature"],
            result["report"]["signature"]
        );
        args["session_id"] = opened["session_id"].clone();
        args["attestation"]["signature"] = json!("00".repeat(64));
        let edited = client
            .call_tool(request("verify_case", args))
            .await
            .unwrap()
            .structured_content
            .unwrap();
        assert_eq!(edited["report"]["signature"], "invalid");
        assert_eq!(edited["verified"], true);
        client.cancel().await.unwrap();
    }
}

#[tokio::test]
async fn dns_tcp_facts_are_packet_local_and_legacy_replay_leaves_the_session_intact() {
    use serde_json::{Value, json};
    let client = ().serve(TokioChildProcess::new(fixture_server()).unwrap()).await.unwrap();
    let path = support::repo_root().join("fixtures/smoke/dns-tcp.pcap");
    let call = |tool, args| client.call_tool(request(tool, args));
    let opened = call("open_capture", json!({"path":path}))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let session = &opened["session_id"];
    let old: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/smoke/dns-tcp-audit-4.json"
    ))
    .unwrap();
    let check = call("verify_case", json!({"session_id":session,"manifest":old}))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(check["verified"], true);
    for index in [1, 3, 5, 6, 7] {
        let packet = call(
            "get_packet",
            json!({"session_id":session,"packet_index":index}),
        )
        .await
        .unwrap()
        .structured_content
        .unwrap();
        let layers = packet["layers"].as_array().unwrap();
        let last = layers.last().unwrap();
        if index == 1 {
            assert_eq!(last["type"], "DNS");
            assert_eq!(last["transaction_id"], 0x1234);
            assert_eq!(last["query_name"], "example.test");
            assert_eq!(last["answers"][0]["data"], "192.0.2.42");
        } else {
            assert_eq!(last["type"], "TCP");
        }
    }
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn index_filter_requires_the_operator_grant_and_rechecks_each_page() {
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db");
    let path = dir.path().join("dns.pcap");
    std::fs::copy(
        support::repo_root().join("fixtures/smoke/dns-tcp.pcap"),
        &path,
    )
    .unwrap();
    let client =
        ().serve(TokioChildProcess::new(index_server(dir.path(), &db, &path)).unwrap())
            .await
            .unwrap();
    client
        .call_tool(request("build_index", json!({"index":db,"sources":[path]})))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let error = client
        .call_tool(request(
            "query_index",
            json!({
                "index":db, "sources":[path], "filter":"frame.len == 0"
            }),
        ))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("--filter-index"));
    client.cancel().await.unwrap();

    let mut cmd = Command::new(cargo_bin("fireshark-mcp"));
    cmd.arg("--filter-index")
        .arg(&db)
        .arg("--filter-source")
        .arg(&path);
    let client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
    let query = |args| client.call_tool(request("query_index", args));
    // The operator authorized the filtered operation only.
    assert!(
        query(json!({"index":db}))
            .await
            .unwrap_err()
            .to_string()
            .contains("not authorized")
    );
    assert!(
        client
            .call_tool(request("open_capture", json!({"path":path})))
            .await
            .unwrap_err()
            .to_string()
            .contains("not authorized")
    );
    let denied = query(json!({"index":dir.path().join("other"),"filter":"tcp"}))
        .await
        .unwrap_err();
    assert!(denied.to_string().contains("not authorized"));
    let first = query(json!({"index":db,"filter":"dns","limit":2}))
        .await
        .unwrap()
        .structured_content
        .unwrap();
    let cursor = first["next_cursor"].as_str().unwrap();
    assert_eq!(first["hits"][0]["frame"]["frame_number"], 1);
    assert_eq!(first["hits"][1]["frame"]["frame_number"], 2);
    let next = json!({"index":db,"filter":"dns","after":cursor});
    let last = query(next.clone())
        .await
        .unwrap()
        .structured_content
        .unwrap();
    assert_eq!(last["hits"][0]["frame"]["frame_number"], 10);
    assert!(last["next_cursor"].is_null());
    std::fs::write(&path, b"changed").unwrap();
    let stale = query(next).await.unwrap_err();
    assert!(stale.to_string().contains("changed"));
    client.cancel().await.unwrap();
}
