mod support;

use fireshark_mcp::tools::ToolService;

#[tokio::test]
async fn apple_process_roles_are_kept_in_packet_detail_and_summary() {
    let service = ToolService::new_default();
    let session = service
        .open_capture(
            support::repo_root().join("fixtures/smoke/apple-processes.pcapng"),
            None,
        )
        .await
        .unwrap();
    let packet = service.get_packet(&session.session_id, 0).await.unwrap();
    let row = serde_json::to_value(packet).unwrap();
    let packets = service
        .list_packets(&session.session_id, 0, 10, None, None, None)
        .await
        .unwrap();
    assert_eq!(
        row["frame"],
        serde_json::to_value(&packets[0]).unwrap()["frame"]
    );
    assert_eq!(row["frame"]["process"]["name"], "TraceHelper");
    assert_eq!(row["frame"]["effective_process"]["pid"], 41);
}

#[tokio::test]
async fn mixed_interfaces_preserve_vpn_copies_and_report_partial_coverage() {
    let service = ToolService::new_default();
    let path = support::repo_root().join("fixtures/smoke/mixed-interfaces.pcapng");
    let session = service.open_capture(path, None).await.unwrap();
    let metadata = serde_json::to_value(&session).unwrap();
    assert_eq!(metadata["skipped_frames"], 1);
    assert_eq!(metadata["unsupported_link_types"]["258"], 1);
    assert_eq!(session.packet_count, 4);
    let detail = service.get_packet(&session.session_id, 2).await.unwrap();
    let row = serde_json::to_value(detail).unwrap();
    assert_eq!(row["frame"]["frame_number"], 4);
    assert_eq!(row["frame"]["interface_name"], "utun3");
    assert_eq!(row["layers"][0]["type"], "IPv4");
}

#[tokio::test]
async fn wifi_layers_expose_addresses_and_why_decoding_stopped() {
    let service = ToolService::new_default();
    let path = support::repo_root().join("fixtures/smoke/wifi-ppp.pcapng");
    let session = service.open_capture(path, None).await.unwrap();
    let metadata = serde_json::to_value(&session).unwrap();
    assert_eq!(metadata["packet_count"], 13);
    assert_eq!(metadata["skipped_frames"], 1);
    assert_eq!(metadata["unsupported_link_types"], serde_json::json!({}));
    let detail = service.get_packet(&session.session_id, 3).await.unwrap();
    let row = serde_json::to_value(detail).unwrap();
    assert_eq!(row["protocol"], "802.11");
    assert_eq!(row["source"], "02:00:00:00:00:02");
    let layer = &row["layers"][0];
    assert_eq!(layer["type"], "802.11");
    assert_eq!(layer["frame_name"], "QoS data");
    assert_eq!(layer["protected"], true);
    assert_eq!(layer["bssid"], "02:00:00:00:00:01");
    assert_eq!(layer["ether_type"], serde_json::Value::Null);
}

#[tokio::test]
async fn split_hellos_show_their_server_name_and_role() {
    let service = ToolService::new_default();
    let path = support::repo_root().join("fixtures/smoke/split-tls.pcapng");
    let session = service.open_capture(path, None).await.unwrap();
    let mut rows = Vec::new();
    for index in [0, 1, 2] {
        let detail = service.get_packet(&session.session_id, index).await;
        rows.push(serde_json::to_value(detail.unwrap()).unwrap());
    }
    assert!(rows[0].get("hello_part").is_none());
    assert_eq!(rows[1]["hello_part"], "start");
    assert_eq!(rows[1]["has_issues"], false);
    assert_eq!(rows[2]["hello_part"], "end");
    assert_eq!(rows[2]["layers"][3]["sni"], "in-order.example");
}

#[tokio::test]
async fn hellos_in_quic_show_their_server_name() {
    let service = ToolService::new_default();
    let path = support::repo_root().join("fixtures/smoke/quic.pcapng");
    let session = service.open_capture(path, None).await.unwrap();
    let detail = service.get_packet(&session.session_id, 35).await.unwrap();
    let row = serde_json::to_value(detail).unwrap();
    assert_eq!(row["protocol"], "QUIC");
    let hello = &row["layers"][4];
    assert_eq!(hello["sni"], "cover.example");
    assert_eq!(hello["encrypted_client_hello"], true);
    assert_eq!(hello["record_version"], serde_json::Value::Null);
}

#[tokio::test]
async fn open_capture_tool_returns_session_metadata() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let service = ToolService::new_default();

    let result = service.open_capture(&fixture, None).await.unwrap();

    assert_eq!(result.packet_count, 1);
    assert!(!result.session_id.is_empty());
}

#[tokio::test]
async fn packet_reference_survives_skipped_frame_and_dense_index() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("short.pcap");
    let mut bytes =
        std::fs::read(support::repo_root().join("fixtures/smoke/minimal.pcap")).unwrap();
    bytes.splice(24..24, [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 60, 0, 0, 0, 0]);
    std::fs::write(&path, bytes).unwrap();
    let service = ToolService::new_default();
    let session = service.open_capture(path, None).await.unwrap();
    let packet = service.get_packet(&session.session_id, 0).await.unwrap();
    let row = serde_json::to_value(packet).unwrap();
    assert_eq!(row["index"], 0);
    assert_eq!(row["frame"]["frame_number"], 2);
    assert_eq!(row["frame"]["record_offset"], 41);
}

#[tokio::test]
async fn list_packets_tool_returns_capture_packets() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let service = ToolService::new_default();
    let capture = service.open_capture(&fixture, None).await.unwrap();

    let packets = service
        .list_packets(&capture.session_id, 0, 10, None, None, None)
        .await
        .unwrap();

    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].protocol, "TCP");
    assert!(packets[0].timestamp.is_some());
    assert!(packets[0].original_len > 0);
}

#[tokio::test]
async fn list_streams_tool_returns_streams() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let service = ToolService::new_default();
    let response = service.open_capture(&fixture, None).await.unwrap();

    let streams = service
        .list_streams(&response.session_id, 0, 100)
        .await
        .unwrap();

    assert!(!streams.is_empty());
    assert_eq!(streams[0].id, 0);
    assert!(!streams[0].protocol.is_empty());
}

#[tokio::test]
async fn get_stream_tool_returns_stream_packets() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let service = ToolService::new_default();
    let response = service.open_capture(&fixture, None).await.unwrap();

    let (stream, packets) = service.get_stream(&response.session_id, 0).await.unwrap();

    assert_eq!(stream.id, 0);
    assert!(!packets.is_empty());
}

#[tokio::test]
async fn get_stream_tool_returns_error_for_invalid_id() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let service = ToolService::new_default();
    let response = service.open_capture(&fixture, None).await.unwrap();

    let result = service.get_stream(&response.session_id, 99999).await;

    assert!(result.is_err());
}

#[tokio::test]
async fn summarize_capture_tool_returns_combined_summary() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let service = ToolService::new_default();
    let response = service.open_capture(&fixture, None).await.unwrap();

    let summary = service
        .summarize_capture(&response.session_id)
        .await
        .unwrap();

    assert!(summary.packet_count > 0);
    assert!(summary.stream_count > 0);
    assert!(!summary.protocols.is_empty());
}

#[tokio::test]
async fn compare_captures_identical_returns_no_differences() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let service = ToolService::new_default();

    let resp_a = service.open_capture(&fixture, None).await.unwrap();
    let resp_b = service.open_capture(&fixture, None).await.unwrap();

    let comparison = service
        .compare_captures(&resp_a.session_id, &resp_b.session_id)
        .await
        .unwrap();

    assert_eq!(comparison.a_packet_count, comparison.b_packet_count);
    assert!(comparison.new_hosts.is_empty());
    assert!(comparison.missing_hosts.is_empty());
    assert!(comparison.new_protocols.is_empty());
    assert!(comparison.missing_protocols.is_empty());
    assert!(comparison.new_ports.is_empty());
    assert!(comparison.missing_ports.is_empty());
}

#[tokio::test]
async fn compare_captures_returns_differences() {
    let fixture_a = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let fixture_b = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");
    let service = ToolService::new_default();

    let resp_a = service.open_capture(&fixture_a, None).await.unwrap();
    let resp_b = service.open_capture(&fixture_b, None).await.unwrap();

    let comparison = service
        .compare_captures(&resp_a.session_id, &resp_b.session_id)
        .await
        .unwrap();

    // The two captures are different, so we should see different packet counts
    assert_ne!(comparison.a_packet_count, comparison.b_packet_count);
}

#[tokio::test]
async fn credential_evidence_excludes_unrelated_packets_and_secret_values() {
    let fixture = support::repo_root().join("fixtures/smoke/cleartext-observations.pcap");
    let service = ToolService::new_default();
    let session = service.open_capture(fixture, None).await.unwrap();
    let findings = service
        .audit_capture(&session.session_id, Some("security"))
        .await
        .unwrap();
    for (id, index) in [
        ("cleartext-http", 1),
        ("cleartext-ftp", 2),
        ("cleartext-pop3", 3),
        ("cleartext-imap", 4),
    ] {
        let finding = findings.iter().find(|f| f.id == id).unwrap();
        assert_eq!(finding.category, "cleartext_credentials");
        assert_eq!(finding.severity, "high");
        assert_eq!(finding.evidence[0].packet_indexes, [index]);
    }
    let telnet = findings
        .iter()
        .find(|f| f.id == "cleartext-protocol-telnet")
        .unwrap();
    assert_eq!(telnet.category, "cleartext_protocol");
    assert_eq!(telnet.severity, "low");
    assert_eq!(telnet.evidence[0].packet_indexes, [5]);
    assert!(
        !serde_json::to_string(&findings)
            .unwrap()
            .contains("fixture-marker")
    );
}

#[tokio::test]
async fn handshake_alone_never_reports_credentials() {
    let fixture = support::repo_root().join("fixtures/smoke/ppa-tcp-handshake.pcapng");
    let service = ToolService::new_default();
    let session = service.open_capture(fixture, None).await.unwrap();
    for profile in [None, Some("security")] {
        let findings = service
            .audit_capture(&session.session_id, profile)
            .await
            .unwrap();
        assert!(
            findings
                .iter()
                .all(|f| !f.category.starts_with("cleartext"))
        );
    }
}

#[tokio::test]
async fn audit_capture_with_no_profile_returns_findings() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");
    let service = ToolService::new_default();
    let response = service.open_capture(&fixture, None).await.unwrap();

    let findings = service
        .audit_capture(&response.session_id, None)
        .await
        .unwrap();

    // The fuzz fixture should produce at least one finding
    assert!(!findings.is_empty());
}

#[tokio::test]
async fn audit_capture_with_security_profile_filters_findings() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");
    let service = ToolService::new_default();
    let response = service.open_capture(&fixture, None).await.unwrap();

    let findings = service
        .audit_capture(&response.session_id, Some("security"))
        .await
        .unwrap();

    let security_categories = [
        "scan_activity",
        "suspicious_ports",
        "cleartext_credentials",
        "cleartext_protocol",
        "connection_anomaly",
    ];

    for finding in &findings {
        assert!(
            security_categories.contains(&finding.category.as_str()),
            "security profile returned unexpected category: {}",
            finding.category
        );
    }
}

#[tokio::test]
async fn audit_capture_with_invalid_profile_returns_error() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let service = ToolService::new_default();
    let response = service.open_capture(&fixture, None).await.unwrap();

    let result = service
        .audit_capture(&response.session_id, Some("bogus"))
        .await;

    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(
        err_msg.contains("unknown audit profile"),
        "error should mention unknown profile, got: {err_msg}"
    );
}

#[tokio::test]
async fn escalate_finding_marks_finding_as_escalated() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");
    let service = ToolService::new_default();
    let response = service.open_capture(&fixture, None).await.unwrap();

    // Get findings first to find a valid finding id.
    let findings = service
        .list_findings(&response.session_id, None, None)
        .await
        .unwrap();
    assert!(
        !findings.is_empty(),
        "need at least one finding to escalate"
    );

    let finding_id = &findings[0].id;
    let result = service
        .escalate_finding(&response.session_id, finding_id, "Confirmed by analyst")
        .await
        .unwrap();

    assert!(result.escalated);
    assert_eq!(result.notes.as_deref(), Some("Confirmed by analyst"));
    assert_eq!(&result.id, finding_id);
}

#[tokio::test]
async fn escalate_nonexistent_finding_returns_error() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let service = ToolService::new_default();
    let response = service.open_capture(&fixture, None).await.unwrap();

    let result = service
        .escalate_finding(&response.session_id, "nonexistent-finding", "notes")
        .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn list_findings_after_escalation_shows_notes() {
    let fixture = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");
    let service = ToolService::new_default();
    let response = service.open_capture(&fixture, None).await.unwrap();

    // Get findings to find a valid finding id.
    let findings = service
        .list_findings(&response.session_id, None, None)
        .await
        .unwrap();
    assert!(!findings.is_empty());

    let finding_id = findings[0].id.clone();
    service
        .escalate_finding(&response.session_id, &finding_id, "Analyst confirmed")
        .await
        .unwrap();

    // list_findings should now show escalation status.
    let updated_findings = service
        .list_findings(&response.session_id, None, None)
        .await
        .unwrap();

    let escalated = updated_findings
        .iter()
        .find(|f| f.id == finding_id)
        .unwrap();
    assert!(escalated.escalated);
    assert_eq!(escalated.notes.as_deref(), Some("Analyst confirmed"));

    let explained = service
        .explain_finding(&response.session_id, &finding_id)
        .await
        .unwrap();
    assert!(explained.escalated);
    assert_eq!(explained.notes, escalated.notes);
    let audited = service
        .audit_capture(&response.session_id, None)
        .await
        .unwrap();
    for finding in audited {
        assert_eq!(finding.escalated, finding.id == finding_id);
        assert_eq!(finding.notes.is_some(), finding.escalated);
    }
}

#[tokio::test]
async fn summarize_capture_times_do_not_depend_on_packet_order() {
    let mut pcap = std::fs::read(support::repo_root().join("fixtures/smoke/minimal.pcap")).unwrap();
    // Repeat the only packet, once later and once earlier.
    let packet = pcap[24..].to_vec();
    let seconds = u32::from_le_bytes(packet[..4].try_into().unwrap());
    for time in [seconds + 2, seconds - 1] {
        pcap.extend_from_slice(&time.to_le_bytes());
        pcap.extend_from_slice(&packet[4..]);
    }
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), pcap).unwrap();

    let service = ToolService::new_default();
    let session = service.open_capture(file.path(), None).await.unwrap();
    let summary = service
        .summarize_capture(&session.session_id)
        .await
        .unwrap();
    assert_eq!(summary.duration_ms, Some(3_000));
    assert!(summary.first_timestamp < summary.last_timestamp);
}

/// Opening a named pipe would wait for a writer that never comes.
#[cfg(unix)]
#[tokio::test]
async fn open_capture_accepts_only_files() {
    let service = ToolService::new_default();
    let dir = tempfile::tempdir().unwrap();
    let pipe = dir.path().join("pipe.pcap");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    for path in [pipe.as_path(), dir.path()] {
        let service = service.clone();
        let path = path.to_owned();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let _ = sender.send(runtime.block_on(service.open_capture(&path, None)));
        });
        let result = receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("open_capture must answer");
        assert_eq!(result.unwrap_err().to_string(), "not a file");
    }
}

#[tokio::test]
async fn session_notes_survive_denied_interrupted_and_completed_index_rebuilds() {
    use fireshark_backend::index::{Index, IndexError};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("index");
    let source = support::repo_root().join("fixtures/smoke/fuzz-2006-06-26-2594.pcap");
    let service = ToolService::new_default();
    let session = service
        .open_capture(&source, None)
        .await
        .unwrap()
        .session_id;
    let finding = service.list_findings(&session, None, None).await.unwrap()[0]
        .id
        .clone();
    let note = "Local investigation marker";
    service
        .escalate_finding(&session, &finding, note)
        .await
        .unwrap();
    let sources = [source];
    drop(Index::build(&path, &sources, false).unwrap());
    let before = std::fs::read(&path).unwrap();
    assert!(Index::build(&path, &sources, false).is_err());
    assert!(matches!(
        Index::build_with(&path, &sources, true, Some(0), |_, _| {}),
        Err(IndexError::Limit(0))
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    for replace in [false, true] {
        if replace {
            Index::build(&path, &sources, true)
                .unwrap()
                .verify()
                .unwrap();
        }
        let current = service.explain_finding(&session, &finding).await.unwrap();
        assert_eq!(current.notes.as_deref(), Some(note));
        assert!(
            !std::fs::read(&path)
                .unwrap()
                .windows(note.len())
                .any(|s| s == note.as_bytes())
        );
    }
}
