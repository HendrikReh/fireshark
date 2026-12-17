mod support;

use assert_cmd::cargo::cargo_bin;
use rmcp::{ServiceExt, model::CallToolRequestParams, transport::TokioChildProcess};
use tokio::process::Command;

fn request(name: &'static str, args: serde_json::Value) -> CallToolRequestParams {
    CallToolRequestParams {
        name: name.into(),
        arguments: args.as_object().cloned(),
        meta: None,
        task: None,
    }
}

#[tokio::test]
async fn reused_tuple_is_separate_in_mcp_streams_and_payloads() {
    let path = support::repo_root().join("fixtures/smoke/reused-tcp.pcap");
    let transport = TokioChildProcess::new(Command::new(cargo_bin("fireshark-mcp"))).unwrap();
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
    let transport = TokioChildProcess::new(Command::new(cargo_bin("fireshark-mcp"))).unwrap();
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
async fn stdio_server_handles_open_capture_tool() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let transport = TokioChildProcess::new(Command::new(cargo_bin("fireshark-mcp"))).unwrap();
    let client = ().serve(transport).await.unwrap();

    let result = client
        .call_tool(CallToolRequestParams {
            meta: None,
            name: "open_capture".into(),
            arguments: Some(
                serde_json::json!({
                    "path": fixture.to_string_lossy(),
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
            task: None,
        })
        .await
        .unwrap();

    let structured = result.structured_content.unwrap();
    let session_id = structured
        .get("session_id")
        .and_then(|value| value.as_str())
        .unwrap();

    let packets = client
        .call_tool(CallToolRequestParams {
            meta: None,
            name: "list_packets".into(),
            arguments: Some(
                serde_json::json!({
                    "session_id": session_id,
                    "offset": 0,
                    "limit": 10,
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
            task: None,
        })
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
        .call_tool(CallToolRequestParams {
            meta: None,
            name: "audit_capture".into(),
            arguments: Some(
                serde_json::json!({
                    "session_id": session_id,
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
            task: None,
        })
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
