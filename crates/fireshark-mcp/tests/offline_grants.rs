mod support;

use assert_cmd::cargo::cargo_bin;
use fireshark_backend::index::{Index, IndexError};
use fireshark_mcp::{offline::OfflineGrant, session::SessionManager, tools::ToolService};
use rmcp::{
    Peer, RoleClient, ServiceExt, model::CallToolRequestParams, transport::TokioChildProcess,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::{fs, time::Duration};
use tokio::process::Command;

fn fixture() -> PathBuf {
    support::repo_root().join("fixtures/smoke/apple-history.pcapng")
}

fn request(name: &'static str, args: Value) -> CallToolRequestParams {
    CallToolRequestParams::new(name).with_arguments(args.as_object().unwrap().clone())
}

async fn call(client: &Peer<RoleClient>, tool: &'static str, args: Value) -> Value {
    client
        .call_tool(request(tool, args))
        .await
        .unwrap()
        .structured_content
        .unwrap()
}

async fn denied(client: &Peer<RoleClient>, tool: &'static str, args: Value) {
    let error = client
        .call_tool(request(tool, args))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("not authorized") || error.contains("revoked"),
        "{tool}: {error}"
    );
}

fn server() -> Command {
    Command::new(cargo_bin("fireshark-mcp"))
}

fn workspace(path: &Path, policy: Value) -> TokioChildProcess {
    fs::write(path, policy.to_string()).unwrap();
    let mut cmd = server();
    cmd.arg("--workspace").arg(path);
    TokioChildProcess::new(cmd).unwrap()
}

#[tokio::test]
async fn no_grant_allows_discovery_and_denies_data_even_with_client_supplied_grants() {
    let client = ().serve(TokioChildProcess::new(server()).unwrap()).await.unwrap();
    assert_eq!(client.list_all_tools().await.unwrap().len(), 37);
    let fields = call(client.peer(), "list_fields", json!({"name":"dns.answer"})).await;
    assert_eq!(fields["fields"][0]["name"], "dns.answer");
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db");
    for (tool, args) in [
        (
            "open_capture",
            json!({"path":fixture(),"captures":[fixture()],"workspace":"/tmp"}),
        ),
        ("list_packets", json!({"session_id":"fake"})),
        ("process_history", json!({"session_id":"fake"})),
        ("export_case", json!({"session_id":"fake"})),
        ("build_index", json!({"index":db,"sources":[fixture()]})),
        ("query_index", json!({"index":db})),
        ("verify_index", json!({"index":db})),
        ("audit_index", json!({"index":db,"segment":0})),
        (
            "index_packet",
            json!({"index":db,"source":fixture(),"segment":0,"frame":1}),
        ),
    ] {
        denied(client.peer(), tool, args).await;
    }
    assert!(!db.exists());
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn capture_grant_cannot_be_widened_to_other_files_history_or_export() {
    let mut cmd = server();
    cmd.arg("--capture").arg(fixture());
    let client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
    let opened = call(client.peer(), "open_capture", json!({"path":fixture()})).await;
    let id = &opened["session_id"];
    let other = fixture().with_file_name("minimal.pcap");
    denied(
        client.peer(),
        "open_capture",
        json!({"path":other,"directory":other.parent(),"session_id":id}),
    )
    .await;
    for tool in ["process_history", "export_case"] {
        denied(
            client.peer(),
            tool,
            json!({"session_id":id,"allow_history":true,"allow_case_export":true}),
        )
        .await;
    }
    let summary = call(client.peer(), "summarize_capture", json!({"session_id":id})).await;
    assert_eq!(summary["packet_count"], 9);
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn directory_scope_excludes_siblings_parent_traversal_and_symlink_escapes() {
    let dir = tempfile::tempdir().unwrap();
    let selected = dir.path().join("selected");
    fs::create_dir(&selected).unwrap();
    let inside = selected.join("trace");
    let outside = dir.path().join("selected-other");
    fs::copy(fixture(), &inside).unwrap();
    fs::copy(fixture(), &outside).unwrap();
    let mut cmd = server();
    cmd.arg("--directory").arg(&selected);
    let client = ().serve(TokioChildProcess::new(cmd).unwrap()).await.unwrap();
    call(client.peer(), "open_capture", json!({"path":inside})).await;
    for path in [&outside, &selected.join("../selected-other")] {
        denied(client.peer(), "open_capture", json!({"path":path})).await;
    }
    #[cfg(unix)]
    {
        fs::remove_file(&inside).unwrap();
        std::os::unix::fs::symlink(&outside, &inside).unwrap();
        denied(client.peer(), "open_capture", json!({"path":inside})).await;
    }
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn workspace_revocation_stops_sessions_exports_and_index_cursors_until_restart() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("grant.json");
    let source = dir.path().join("trace");
    let db = dir.path().join("db");
    fs::copy(fixture(), &source).unwrap();
    Index::build(&db, std::slice::from_ref(&source), false).unwrap();
    let config = json!({"captures":["trace"],"indexes":["db"],"allow_case_export":true,"allow_history":true});
    let client = ().serve(workspace(&policy, config.clone())).await.unwrap();
    let opened = call(client.peer(), "open_capture", json!({"path":source})).await;
    let session = json!({"session_id":opened["session_id"]});
    call(client.peer(), "process_history", session.clone()).await;
    call(client.peer(), "export_case", session.clone()).await;
    let page = call(client.peer(), "query_index", json!({"index":db,"limit":1})).await;
    let cursor = page["next_cursor"].as_str().unwrap();
    fs::remove_file(&policy).unwrap();
    denied(client.peer(), "describe_capture", session.clone()).await;
    fs::write(&policy, config.to_string()).unwrap();
    denied(client.peer(), "export_case", session).await;
    denied(
        client.peer(),
        "query_index",
        json!({"index":db,"after":cursor}),
    )
    .await;
    denied(client.peer(), "open_capture", json!({"path":source})).await;
    call(client.peer(), "list_fields", json!({})).await;
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn every_index_operation_checks_each_source_and_the_exact_destination() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("grant.json");
    let db = dir.path().join("db");
    let allowed = fixture();
    let other = fixture().with_file_name("minimal.pcap");
    Index::build(&db, &[allowed.clone(), other.clone()], false).unwrap();
    let output = dir.path().join("new");
    let client = ()
        .serve(workspace(
            &policy,
            json!({
                "captures":[allowed],"indexes":[db],"create_indexes":[output]
            }),
        ))
        .await
        .unwrap();
    for (tool, args) in [
        ("verify_index", json!({"index":db})),
        ("query_index", json!({"index":db,"app":"Trace"})),
        ("audit_index", json!({"index":db,"segment":0})),
        (
            "index_packet",
            json!({"index":db,"source":allowed,"segment":0,"frame":1}),
        ),
        (
            "build_index",
            json!({"index":output,"sources":[allowed,other]}),
        ),
        (
            "build_index",
            json!({"index":dir.path().join("sibling"),"sources":[allowed]}),
        ),
    ] {
        denied(client.peer(), tool, args).await;
    }
    assert!(!output.exists());
    assert!(!dir.path().join("sibling").exists());
    call(
        client.peer(),
        "build_index",
        json!({"index":output,"sources":[allowed]}),
    )
    .await;
    denied(client.peer(), "verify_index", json!({"index":output})).await;
    assert!(
        client
            .call_tool(request(
                "build_index",
                json!({"index":output,"sources":[allowed]})
            ))
            .await
            .is_err()
    );
    Index::open(&output).unwrap().verify().unwrap();
    client.cancel().await.unwrap();
}

#[test]
fn expired_or_unknown_workspace_permissions_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("policy");
    for policy in [
        json!({"captures":[fixture()],"expires_at":1}),
        json!({"directories":[""]}),
        json!({"create_indexes":[""]}),
        json!({"allow_all":true}),
    ] {
        fs::write(&path, policy.to_string()).unwrap();
        assert!(OfflineGrant::load(&path).is_err());
    }
}

#[tokio::test]
async fn expired_session_cannot_disclose_cached_data() {
    let tools = ToolService::new(SessionManager::with_idle_timeout(1, Duration::ZERO));
    let opened = tools.open_capture(fixture(), None).await.unwrap();
    assert!(tools.describe_capture(&opened.session_id).await.is_err());
    assert!(
        tools
            .list_findings(&opened.session_id, None, None)
            .await
            .is_err()
    );
}

#[test]
fn revoked_build_leaves_no_index_or_temporary_output() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db");
    let attempt = Index::build_authorized(&db, &[fixture()], || {
        if fs::read_dir(dir.path())?.next().is_some() {
            Err(IndexError::Invalid("revoked"))
        } else {
            Ok(())
        }
    });
    assert!(matches!(attempt, Err(IndexError::Invalid("revoked"))));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}
