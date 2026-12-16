mod support;

use assert_cmd::cargo::cargo_bin;
use rmcp::{ServiceExt, model::CallToolRequestParams, transport::TokioChildProcess};
use tokio::process::Command;

#[tokio::test]
async fn stdio_server_handles_open_capture_tool() {
    let fixture = support::repo_root().join("fixtures/smoke/minimal.pcap");
    let transport = TokioChildProcess::new(Command::new(cargo_bin("fireshark-mcp"))).unwrap();
    let client = ().serve(transport).await.unwrap();

    let result = client
        .call_tool(
            CallToolRequestParams::new("open_capture").with_arguments(
                serde_json::json!({
                    "path": fixture.to_string_lossy(),
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();

    let structured = result.structured_content.unwrap();
    let session_id = structured
        .get("session_id")
        .and_then(|value| value.as_str())
        .unwrap();

    let packets = client
        .call_tool(
            CallToolRequestParams::new("list_packets").with_arguments(
                serde_json::json!({
                    "session_id": session_id,
                    "offset": 0,
                    "limit": 10,
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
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
        .call_tool(
            CallToolRequestParams::new("audit_capture").with_arguments(
                serde_json::json!({
                    "session_id": session_id,
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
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
