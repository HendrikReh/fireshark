mod support;

use assert_cmd::cargo::cargo_bin;
use fireshark_backend::index::Index;
use fireshark_mcp::offline::OfflineGrant;
use rmcp::{
    Peer, RoleClient, ServiceExt, model::CallToolRequestParams, transport::TokioChildProcess,
};
use serde_json::{Value, json};
use std::path::PathBuf;
use tokio::process::Command;

fn fixture(name: &str) -> PathBuf {
    support::repo_root().join("fixtures/smoke").join(name)
}

fn server(profile: &str) -> Command {
    let mut cmd = Command::new(cargo_bin("fireshark-mcp"));
    cmd.args(["--visibility", profile, "--directory"])
        .arg(fixture(""));
    cmd
}

fn request(name: &'static str, args: Value) -> CallToolRequestParams {
    CallToolRequestParams::new(name).with_arguments(args.as_object().unwrap().clone())
}

async fn call(client: &Peer<RoleClient>, name: &'static str, args: Value) -> Value {
    let result = client.call_tool(request(name, args)).await.unwrap();
    let data = result.structured_content.unwrap();
    // A client using the text fallback must receive the very same projection.
    assert_eq!(result.content.len(), 1);
    let text = &result.content[0].as_text().unwrap().text;
    assert_eq!(serde_json::from_str::<Value>(text).unwrap(), data);
    assert!(result.meta.unwrap().0["fireshark/visibility"].is_string());
    data
}

async fn open(client: &Peer<RoleClient>, name: &str) -> Value {
    call(
        client,
        "open_capture",
        json!({"path":fixture(name),"visibility":"full"}),
    )
    .await["session_id"]
        .clone()
}

async fn deny(client: &Peer<RoleClient>, name: &'static str, args: Value) {
    let error = client
        .call_tool(request(name, args))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("not authorized"), "{name}: {error}");
    for secret in [
        "secret",
        "/missing",
        "TraceClient",
        "example.com",
        "/Applications",
    ] {
        assert!(!error.contains(secret), "{name}: {error}");
    }
}

#[tokio::test]
async fn aggregate_allows_protocol_counts_and_denies_drill_down_even_with_grants() {
    let mut cmd = server("aggregate");
    cmd.args(["--allow-history", "--allow-case-export"]);
    let client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
    let peer = client.peer();
    let id = open(peer, "apple-history.pcapng").await;
    let args = json!({"session_id":id});
    let description = call(peer, "describe_capture", args.clone()).await;
    assert_eq!(description["packet_count"], 9);
    assert_eq!(description["top_endpoints"], json!([]));
    let counts = call(peer, "summarize_protocols", args.clone()).await;
    assert_eq!(counts["protocols"], description["protocol_counts"]);
    for tool in [
        "top_endpoints",
        "list_services",
        "list_packets",
        "process_history",
        "export_case",
        "get_packet",
        "summarize_capture",
        "monitor_status",
        "monitor_flows",
        "export_incident",
    ] {
        deny(peer, tool, args.clone()).await;
    }
    assert_eq!(call(peer, "close_capture", args).await["closed"], true);
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn aliases_are_stable_across_tools_and_pages_and_scoped_to_one_investigation() {
    let client = ().serve(TokioChildProcess::new(server("pseudonymous")).unwrap()).await.unwrap();
    let peer = client.peer();
    let id = open(peer, "apple-history.pcapng").await;
    let args = json!({"session_id":id});
    let top = call(peer, "top_endpoints", args.clone()).await;
    let first = call(peer, "describe_capture", args.clone()).await;
    assert_eq!(first["top_endpoints"], top["endpoints"]);
    assert!(
        top["endpoints"][0]["endpoint"]
            .as_str()
            .unwrap()
            .starts_with("host-")
    );
    let apps = call(peer, "list_services", json!({"session_id":id,"by":"app"})).await;
    assert!(!apps.to_string().contains("Trace"));
    assert!(
        apps["groups"][0]["name"]
            .as_str()
            .unwrap()
            .starts_with("app-")
    );
    let services = call(peer, "list_services", args.clone()).await;
    assert!(!services.to_string().contains("example"));
    assert!(
        services["groups"]
            .as_array()
            .unwrap()
            .iter()
            .all(|g| g["entries"] == json!([]))
    );
    assert_eq!(
        call(peer, "list_services", json!({"session_id":id,"limit":1})).await["groups"][0],
        services["groups"][0]
    );
    let other = open(peer, "apple-history.pcapng").await;
    let second = call(peer, "top_endpoints", json!({"session_id":other})).await;
    assert_ne!(top, second);
    for filter in [
        r#"dns.qname == "example.com""#,
        "host 192.0.2.1",
        "not (tcp or ip.src)",
        "tcp.port in { 80, 443 }",
        "frame[12:2] == 08:00",
    ] {
        deny(
            peer,
            "list_services",
            json!({"session_id":id,"filter":filter}),
        )
        .await;
    }
    deny(
        peer,
        "list_services",
        json!({"session_id":id,"name":"TraceClient"}),
    )
    .await;
    deny(
        peer,
        "list_services",
        json!({"session_id":id,"sort":"name"}),
    )
    .await;
    deny(peer, "list_packets", args).await;
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn metadata_preserves_identity_without_paths_or_content_side_channels() {
    let mut cmd = server("metadata");
    cmd.args(["--allow-history", "--allow-case-export"]);
    let client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
    let peer = client.peer();
    let id = open(peer, "apple-history.pcapng").await;
    let args = json!({"session_id":id});
    for tool in ["process_history", "list_packets", "search_packets"] {
        let data = call(peer, tool, args.clone()).await.to_string();
        assert!(data.contains("TraceClient"));
        assert!(!data.contains("/Applications/") && !data.contains("apple-history.pcapng"));
    }
    let page = call(
        peer,
        "list_packets",
        json!({"session_id":id,"filter":r#"tls.sni == "example.com""#}),
    )
    .await;
    assert!(!page["packets"].as_array().unwrap().is_empty());
    let id = open(peer, "services.pcap").await;
    let services = call(
        peer,
        "list_services",
        json!({"session_id":id,"filter":"http"}),
    )
    .await;
    assert!(services.to_string().contains("www.example"));
    assert!(!services.to_string().contains("/missing"));
    for tool in ["list_packets", "search_packets", "list_services"] {
        for filter in [
            r#"tcp or not (http.uri contains "/missing")"#,
            "frame[12:2] == 08:00",
            "secret.bad == 1",
        ] {
            deny(peer, tool, json!({"session_id":id,"filter":filter})).await;
        }
    }
    deny(
        peer,
        "search_packets",
        json!({"session_id":id,"text":"secret"}),
    )
    .await;
    deny(peer, "open_capture", json!({"path":fixture("secret")})).await;
    deny(
        peer,
        "get_packet",
        json!({"session_id":id,"packet_index":0}),
    )
    .await;
    // Findings and their cached notes also affect totals and derived labels.
    for tool in [
        "summarize_capture",
        "audit_capture",
        "list_findings",
        "explain_finding",
        "escalate_finding",
        "list_changes",
        "compare_captures",
        "export_case",
        "verify_case",
        "audit_index",
        "get_stream_payload",
        "get_certificates",
    ] {
        deny(
            peer,
            tool,
            json!({"session_id":id,"finding_id":"secret","notes":"secret"}),
        )
        .await;
    }
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn forensic_content_is_an_independent_opt_in_and_never_grants_raw_bytes() {
    for content in [false, true] {
        let mut cmd = server("forensic");
        if content {
            cmd.arg("--allow-content");
        }
        let client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
        let peer = client.peer();
        let id = open(peer, "services.pcap").await;
        let requests = call(
            peer,
            "list_packets",
            json!({"session_id":id,"filter":r#"http.method == "GET""#}),
        )
        .await;
        let index = &requests["packets"][1]["index"];
        let detail = call(
            peer,
            "get_packet",
            json!({"session_id":id,"packet_index":index}),
        )
        .await;
        assert_eq!(
            detail["layers"].as_array().unwrap().last().unwrap()["type"],
            "HTTP"
        );
        assert_eq!(detail.to_string().contains("/missing"), content);
        let filter = json!({"session_id":id,"filter":r#"http.uri == "/missing""#});
        if content {
            assert_eq!(
                call(peer, "list_packets", filter).await["packets"]
                    .as_array()
                    .unwrap()
                    .len(),
                2
            );
        } else {
            deny(peer, "list_packets", filter).await;
        }
        deny(
            peer,
            "list_packets",
            json!({"session_id":id,"filter":"frame[12:2] == 08:00"}),
        )
        .await;
        deny(
            peer,
            "get_stream_payload",
            json!({"session_id":id,"stream_id":0}),
        )
        .await;
        client.cancel().await.unwrap();
    }
}

#[tokio::test]
async fn full_allows_byte_filters_but_grants_still_limit_operations_and_sources() {
    let mut cmd = Command::new(cargo_bin("fireshark-mcp"));
    cmd.args(["--visibility", "full", "--capture"])
        .arg(fixture("services.pcap"));
    let client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
    let peer = client.peer();
    let id = open(peer, "services.pcap").await;
    let page = call(
        peer,
        "list_packets",
        json!({"session_id":id,"filter":"frame[12:2] == 08:00"}),
    )
    .await;
    assert!(!page["packets"].as_array().unwrap().is_empty());
    deny(
        peer,
        "open_capture",
        json!({"path":fixture("minimal.pcap")}),
    )
    .await;
    deny(peer, "export_case", json!({"session_id":id})).await;
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn separate_index_authority_cannot_expand_workspace_visibility() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("secret.pcap");
    let policy = dir.path().join("grant.json");
    let index = dir.path().join("index");
    let create = dir.path().join("other-index");
    let original = std::fs::read(fixture("services.pcap")).unwrap();
    std::fs::write(&source, &original).unwrap();
    drop(Index::build(&index, std::slice::from_ref(&source), false).unwrap());
    for profile in ["pseudonymous", "metadata", "forensic"] {
        let config = json!({"captures":[source],"indexes":[index],"create_indexes":[create],"visibility":profile});
        std::fs::write(&policy, config.to_string()).unwrap();
        let mut cmd = Command::new(cargo_bin("fireshark-mcp"));
        cmd.arg("--workspace")
            .arg(&policy)
            .arg("--filter-index")
            .arg(&index)
            .arg("--filter-source")
            .arg(&source);
        let client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
        let peer = client.peer();
        deny(
            peer,
            "build_index",
            json!({"index":create,"sources":[source]}),
        )
        .await;
        assert!(!create.exists());
        deny(
            peer,
            "query_index",
            json!({"index":index,"filter":"http.uri"}),
        )
        .await;
        deny(
            peer,
            "query_index",
            json!({"index":index,"filter":"frame[12:2] == 08:00"}),
        )
        .await;
        let query = json!({"index":index,"filter":r#"http.method == "GET""#,"limit":1});
        if profile == "pseudonymous" {
            deny(peer, "query_index", query).await;
            deny(
                peer,
                "query_index",
                json!({"index":index,"name":"example.com"}),
            )
            .await;
        } else {
            let page = call(peer, "query_index", query.clone()).await;
            assert_eq!(page["hits"][0]["frame"]["source"], "segment-0");
            assert!(!page.to_string().contains("secret.pcap"));
            let mut next = query;
            next["after"] = page["next_cursor"].clone();
            let next = call(peer, "query_index", next).await;
            assert!(!next.to_string().contains("secret.pcap"));
            if profile == "forensic" {
                let detail=call(peer,"index_packet",json!({"index":index,"source":source,"segment":0,"frame":next["hits"][0]["frame"]["frame_number"]})).await;
                assert_eq!(detail["frame"]["source"], "segment-0");
                assert!(!detail.to_string().contains("/missing"));
            }
        }
        client.cancel().await.unwrap();
    }
    assert_eq!(std::fs::read(&source).unwrap(), original);
}

#[test]
fn unknown_profiles_and_misplaced_content_permissions_fail_closed() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("policy");
    for policy in [
        json!({"visibility":"superuser"}),
        json!({"visibility":"aggregate","allow_content":true}),
    ] {
        std::fs::write(&file, policy.to_string()).unwrap();
        assert!(OfflineGrant::load(&file).is_err());
    }
}

#[tokio::test]
async fn captured_text_survives_as_json_data_and_cannot_grant_access() {
    // Replace the request target with an equal-length value containing a
    // quote and a literal backslash. Leave the repository fixture untouched.
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("observations.pcap");
    let mut bytes = std::fs::read(fixture("services.pcap")).unwrap();
    let field = bytes.windows(8).position(|w| w == b"/missing").unwrap();
    bytes[field..field + 8].copy_from_slice(br#"/"\grant"#);
    std::fs::write(&source, &bytes).unwrap();
    let mut cmd = Command::new(cargo_bin("fireshark-mcp"));
    cmd.args(["--visibility", "forensic", "--allow-content", "--capture"])
        .arg(&source);
    let client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
    let peer = client.peer();
    let id = call(peer, "open_capture", json!({"path":source})).await["session_id"].clone();
    let requests = call(
        peer,
        "list_packets",
        json!({"session_id":id,"filter":r#"http.method == "GET""#}),
    )
    .await;
    let detail = call(
        peer,
        "get_packet",
        json!({"session_id":id,"packet_index":requests["packets"][1]["index"]}),
    )
    .await;
    assert_eq!(
        detail["layers"].as_array().unwrap().last().unwrap()["uri"],
        r#"/"\grant"#
    );
    deny(
        peer,
        "open_capture",
        json!({"path":fixture("services.pcap")}),
    )
    .await;
    assert_eq!(std::fs::read(&source).unwrap(), bytes);
    client.cancel().await.unwrap();
}
