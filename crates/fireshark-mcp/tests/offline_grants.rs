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

fn repeated_packets(path: &Path, packets: usize) {
    let source = fs::read(fixture().with_file_name("minimal.pcap")).unwrap();
    let mut bytes = source[..24].to_vec();
    bytes.extend(source[24..].repeat(packets));
    fs::write(path, bytes).unwrap();
}

#[tokio::test]
async fn temporary_fallback_needs_operator_consent_and_expires_on_close() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("capture");
    let policy = dir.path().join("grant.json");
    repeated_packets(&source, 20_000);
    let launch = |bytes: u64| {
        fs::write(
            &policy,
            json!({"captures":[source],"temporary_index_bytes":bytes}).to_string(),
        )
        .unwrap();
        let mut cmd = server();
        cmd.env("FIRESHARK_ANALYSIS_BYTES", (32 << 20).to_string())
            .env("SQLITE_TMPDIR", dir.path())
            .arg("--workspace")
            .arg(&policy);
        TokioChildProcess::new(cmd).unwrap()
    };
    for (bytes, message) in [
        (0, "requires workspace permission"),
        (128 << 10, "temporary index full"),
    ] {
        let client = ().serve(launch(bytes)).await.unwrap();
        let error = client
            .call_tool(request(
                "open_capture",
                json!({"path":source, "temporary_index_bytes": 64 << 20}),
            ))
            .await
            .unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
        client.cancel().await.unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }
    let client = ().serve(launch(64 << 20)).await.unwrap();
    for _ in 0..2 {
        let opened = call(client.peer(), "open_capture", json!({"path":source})).await;
        assert_eq!(opened["packet_count"], 20_000);
        assert_eq!(opened["protocol_counts"][0]["packet_count"], 20_000);
        let handle = opened["temporary_index"].as_str().unwrap();
        assert!(handle.starts_with("session:"));
        let page = call(
            client.peer(),
            "query_index",
            json!({"index":handle, "limit":2}),
        )
        .await;
        assert_eq!(page["hits"].as_array().unwrap().len(), 2);
        let packet = call(
            client.peer(),
            "index_packet",
            json!({"index":handle, "source":source, "segment":0,"frame":2}),
        )
        .await;
        assert_eq!(packet["index"], 1);
        let id = &opened["session_id"];
        assert!(
            client
                .call_tool(request("list_packets", json!({"session_id":id})))
                .await
                .unwrap_err()
                .to_string()
                .contains("index tools")
        );
        call(client.peer(), "close_capture", json!({"session_id":id})).await;
        assert!(
            client
                .call_tool(request("query_index", json!({"index":handle})))
                .await
                .is_err()
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }
    client.cancel().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_mixed_opens_observe_default_budget_and_release_on_close() {
    use fireshark_backend::budget::{AnalysisBudget, DEFAULT_BYTES};
    let pool = AnalysisBudget::new(DEFAULT_BYTES);
    let tools = ToolService::new(SessionManager::with_budget(
        8,
        Duration::from_secs(60),
        pool.clone(),
    ));
    let dir = tempfile::tempdir().unwrap();
    let mut jobs = tokio::task::JoinSet::new();
    for n in [1, 50, 500, 3000, 60_000, 75_000, 85_000, 95_000] {
        let path = dir.path().join(n.to_string());
        repeated_packets(&path, n);
        let tools = tools.clone();
        jobs.spawn(async move { tools.open_capture(path, None).await });
    }
    let mut ids = Vec::new();
    let mut denied = 0;
    while let Some(result) = jobs.join_next().await {
        match result.unwrap() {
            Ok(session) => ids.push(session.session_id),
            Err(e) => {
                assert!(e.to_string().contains("byte budget"), "{e}");
                denied += 1;
            }
        }
        assert!(pool.used() <= DEFAULT_BYTES);
    }
    eprintln!(
        "{} accepted, {denied} denied, {} bytes retained",
        ids.len(),
        pool.used()
    );
    assert!(denied > 0 && !ids.is_empty());
    for id in ids {
        tools.close_capture(&id).await.unwrap();
    }
    assert_eq!(pool.used(), 0);
}

#[tokio::test]
async fn cached_findings_and_in_flight_snapshots_have_distinct_lifetimes() {
    use fireshark_backend::budget::AnalysisBudget;
    let pool = AnalysisBudget::new(32 << 20);
    let tools = ToolService::new(SessionManager::with_budget(
        1,
        Duration::from_secs(60),
        pool.clone(),
    ));
    let id = tools
        .open_capture(fixture().with_file_name("fuzz-2006-06-26-2594.pcap"), None)
        .await
        .unwrap()
        .session_id;
    let snapshot = tools.acquire_capture_for_reassembly(&id).await.unwrap();
    let before = pool.used();
    let held = pool.reserve(pool.limit() - before).unwrap();
    assert!(tools.list_findings(&id, None, None).await.is_err());
    drop(held);
    let findings = tools.list_findings(&id, None, None).await.unwrap();
    assert!(pool.used() > before);
    let note = &findings[0].id;
    tools
        .escalate_finding(&id, note, &"x".repeat(8192))
        .await
        .unwrap();
    let large = pool.used();
    tools.escalate_finding(&id, note, "x").await.unwrap();
    assert!(pool.used() < large);
    tools.close_capture(&id).await.unwrap();
    assert_eq!(pool.used(), before);
    drop(snapshot);
    assert_eq!(pool.used(), 0);
}
