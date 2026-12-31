//! Compare actual stdio results with the typed views and the released wire data.
mod support;

use assert_cmd::cargo::cargo_bin;
use fireshark_mcp::model::{CaptureSummaryView, PacketDetailView};
use rmcp::{
    Peer, RoleClient, ServiceExt, model::CallToolRequestParams, transport::TokioChildProcess,
};
use serde_json::{Value, json};
use tokio::process::Command;

async fn call(client: &Peer<RoleClient>, name: &'static str, args: Value) -> Value {
    let params = CallToolRequestParams::new(name).with_arguments(args.as_object().unwrap().clone());
    let result = client.call_tool(params).await.unwrap();
    assert_ne!(result.is_error, Some(true), "{name}: {:?}", result.content);
    result.structured_content.unwrap()
}

fn example(path: &str) -> Value {
    let path = support::repo_root().join("fixtures/contracts").join(path);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[tokio::test]
async fn typed_results_preserve_the_released_frame_and_distinguish_null_from_missing() {
    let mut cmd = Command::new(cargo_bin("fireshark-mcp"));
    cmd.arg("--directory")
        .arg(support::repo_root().join("fixtures/smoke"));
    let transport = TokioChildProcess::new(cmd).unwrap();
    let client = ().serve(transport).await.unwrap();
    for (capture, index, transport) in [("split-tls.pcapng", 2, "tcp"), ("quic.pcapng", 11, "quic")]
    {
        let path = support::repo_root().join("fixtures/smoke").join(capture);
        let opened = call(client.peer(), "open_capture", json!({"path": path})).await;
        let session = opened["session_id"].as_str().unwrap();
        let mut packet = call(
            client.peer(),
            "get_packet",
            json!({"session_id": session, "packet_index": index}),
        )
        .await;
        let expected = example(&format!("current/packet-{transport}.json"));
        let released = example(&format!("v1.0.3/packet-{transport}.json"));
        assert_eq!(packet, expected);
        let typed: PacketDetailView = serde_json::from_value(packet.clone()).unwrap();
        assert_eq!(serde_json::to_value(typed).unwrap(), packet);
        assert_eq!(packet["index"], index);
        assert_eq!(packet["frame"]["frame_number"], index + 1);
        let hello = packet["layers"].as_array_mut().unwrap().last_mut().unwrap();
        assert_eq!(hello["type"], "TlsClientHello");
        if transport == "quic" {
            assert_eq!(hello.get("record_version"), Some(&Value::Null));
            assert_eq!(hello["sni"], "split.example");
            // v1.0.3 stopped at the QUIC header.
            packet["layers"].as_array_mut().unwrap().pop();
            assert_eq!(
                packet.as_object_mut().unwrap().remove("hello_part"),
                Some(json!("end"))
            );
        } else {
            assert_eq!(hello["record_version"], 769);
            // The release did not report ECH. Only drop the new field for
            // comparison, never interpret missing historical evidence as false.
            assert_eq!(
                hello
                    .as_object_mut()
                    .unwrap()
                    .remove("encrypted_client_hello"),
                Some(json!(false))
            );
            let summary = call(
                client.peer(),
                "summarize_capture",
                json!({"session_id": session}),
            )
            .await;
            assert_eq!(summary, example("v1.0.3/summary-mcp.json"));
            let typed: CaptureSummaryView = serde_json::from_value(summary.clone()).unwrap();
            assert_eq!(summary, serde_json::to_value(typed).unwrap());
        }
        assert_eq!(packet, released);
    }
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn discovery_advertises_nullable_client_record_version_only() {
    let transport = TokioChildProcess::new(Command::new(cargo_bin("fireshark-mcp"))).unwrap();
    let client = ().serve(transport).await.unwrap();
    let tools = client.list_all_tools().await.unwrap();
    let packet = tools.iter().find(|t| t.name == "get_packet").unwrap();
    let schema = packet.output_schema.as_ref().unwrap();
    let variants = schema["$defs"]["LayerView"]["oneOf"].as_array().unwrap();
    let version = |kind: &str| {
        let hello = variants
            .iter()
            .find(|v| v["properties"]["type"]["const"] == kind)
            .unwrap();
        &hello["properties"]["record_version"]["type"]
    };
    assert_eq!(version("TlsClientHello"), &json!(["integer", "null"]));
    assert_eq!(version("TlsServerHello"), "integer");
    client.cancel().await.unwrap();
}
