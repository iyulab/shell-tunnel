//! `/api/v1/checkpoints` through the real router: who may call it, what it
//! answers, what it records, and what it holds off while it works.

mod common;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shell_tunnel::api::activity::{is_idle, latch_if_idle};
use shell_tunnel::api::handlers::AppState;
use shell_tunnel::api::{create_secure_router, SecurityConfig};
use shell_tunnel::audit::AuditSink;
use shell_tunnel::checkpoint::{Checkpoints, Settings};
use shell_tunnel::security::{preset, CapabilitySet};
use tempfile::TempDir;
use tower::ServiceExt;

const CONTENT: &[u8] = b"content that no response may name by hash";

struct Api {
    dir: TempDir,
    state: AppState,
}

impl Api {
    /// A server without checkpoints.
    fn bare() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let trail = dir.path().join("audit.jsonl");
        let state = AppState::new().with_audit(Arc::new(AuditSink::file(&trail).expect("audit")));
        Self { dir, state }
    }

    fn new() -> Self {
        Self::with_limit(1024 * 1024)
    }

    fn with_limit(max_bytes: u64) -> Self {
        let mut api = Self::bare();
        let root = api.dir.path().join("work");
        std::fs::create_dir(&root).expect("mkdir");
        std::fs::write(root.join("file"), CONTENT).expect("write");
        let checkpoints = Checkpoints::open(Settings {
            root,
            store: api.dir.path().join("store"),
            keep: 5,
            max_bytes,
            max_file_bytes: None,
        })
        .expect("open");
        api.state = api.state.with_checkpoints(checkpoints);
        api
    }

    fn checkpoints(&self) -> &Checkpoints {
        self.state.checkpoints.as_ref().expect("configured")
    }

    async fn call(&self, method: Method, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        send(
            common::plain_app(self.state.clone()),
            method,
            uri,
            None,
            body,
        )
        .await
    }

    /// Poll until the checkpoint leaves `creating`.
    async fn finished(&self, id: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let (status, summary) = self
                .call(Method::GET, &format!("/api/v1/checkpoints/{id}"), None)
                .await;
            assert_eq!(status, StatusCode::OK, "{summary}");
            if summary["state"] != "creating" {
                return summary;
            }
            assert!(Instant::now() < deadline, "the checkpoint never finished");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn created(&self) -> Value {
        let (status, accepted) = self.call(Method::POST, "/api/v1/checkpoints", None).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
        self.finished(accepted["id"].as_str().expect("an id")).await
    }

    /// The audit lines about checkpoints, once there are `count` of them.
    async fn trail(&self, count: usize) -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let lines: Vec<Value> = std::fs::read_to_string(self.dir.path().join("audit.jsonl"))
                .unwrap_or_default()
                .lines()
                .map(|line| serde_json::from_str(line).expect("json"))
                .filter(|event: &Value| {
                    event["kind"]
                        .as_str()
                        .is_some_and(|k| k.starts_with("checkpoint."))
                })
                .collect();
            if lines.len() >= count {
                return lines;
            }
            assert!(Instant::now() < deadline, "only {lines:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

async fn send(
    app: Router,
    method: Method,
    uri: &str,
    key: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(key) = key {
        request = request.header("authorization", format!("Bearer {key}"));
    }
    if body.is_some() {
        request = request.header("content-type", "application/json");
    }
    let mut request = request
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .expect("request");
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.oneshot(request).await.expect("answer");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

const VERBS: [(Method, &str); 5] = [
    (
        Method::POST,
        "/api/v1/checkpoints/cp-0123456789abcdef/restore",
    ),
    (Method::POST, "/api/v1/checkpoints"),
    (Method::GET, "/api/v1/checkpoints"),
    (Method::GET, "/api/v1/checkpoints/cp-0123456789abcdef"),
    (Method::DELETE, "/api/v1/checkpoints/cp-0123456789abcdef"),
];

#[tokio::test]
async fn a_server_without_checkpoints_says_so() {
    let api = Api::bare();

    for (method, uri) in VERBS {
        let (status, body) = api.call(method.clone(), uri, None).await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{method} {uri}");
        assert_eq!(body["error"], "checkpoints-not-enabled", "{body}");
    }
    let (_, info) = api.call(Method::GET, "/api/v1", None).await;
    assert_eq!(info["checkpoints"], json!({ "enabled": false }));
}

#[tokio::test]
async fn the_server_reports_the_folder_the_store_and_the_limits() {
    let api = Api::new();
    api.created().await;

    let (_, info) = api.call(Method::GET, "/api/v1", None).await;

    let report = &info["checkpoints"];
    assert_eq!(report["enabled"], true, "{report}");
    assert!(report["root"].as_str().expect("root").ends_with("work"));
    assert!(report["store"].as_str().expect("store").ends_with("store"));
    assert_eq!(
        report["limits"],
        json!({ "keep": 5, "max_bytes": 1048576, "max_file_bytes": 1048576 })
    );
    assert_eq!(
        report["usage"],
        json!({ "checkpoints": 1, "bytes": CONTENT.len() })
    );
}

#[tokio::test]
async fn a_checkpoint_is_created_read_listed_and_deleted() {
    let api = Api::new();
    let (status, accepted) = api
        .call(
            Method::POST,
            "/api/v1/checkpoints",
            Some(json!({ "label": "before" })),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    assert_eq!(accepted["state"], "creating");
    let first = accepted["id"].as_str().expect("an id").to_string();

    let done = api.finished(&first).await;

    assert_eq!(done["state"], "ready", "{done}");
    assert_eq!(done["kind"], "explicit");
    assert_eq!(done["label"], "before");
    assert_eq!(done["files"], 1);
    assert_eq!(done["bytes"], CONTENT.len());
    assert_eq!(done["skipped"], json!([]));
    assert!(done["created_at"].as_u64().expect("a time") > 0);

    let second = api.created().await["id"].as_str().expect("id").to_string();
    let (status, list) = api.call(Method::GET, "/api/v1/checkpoints", None).await;
    assert_eq!(status, StatusCode::OK);
    let listed: Vec<&str> = list["checkpoints"]
        .as_array()
        .expect("list")
        .iter()
        .map(|c| c["id"].as_str().expect("id"))
        .collect();
    assert_eq!(listed, [second.as_str(), first.as_str()]);

    let uri = format!("/api/v1/checkpoints/{first}");
    let (status, _) = api.call(Method::DELETE, &uri, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = api.call(Method::GET, &uri, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "checkpoint-not-found", "{body}");

    let hash: String = Sha256::digest(CONTENT)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    for text in [accepted.to_string(), done.to_string(), list.to_string()] {
        assert!(!text.contains(&hash), "{text}");
    }
}

#[tokio::test]
async fn while_a_job_runs_a_second_is_refused_and_the_server_is_not_idle() {
    let api = Api::new();
    assert!(is_idle(&api.state));
    let job = api.checkpoints().begin(None).expect("begin");
    let uri = format!("/api/v1/checkpoints/{}", job.id());

    let (status, body) = api.call(Method::POST, "/api/v1/checkpoints", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "checkpoint-busy", "{body}");
    let (status, body) = api.call(Method::DELETE, &uri, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "checkpoint-busy", "{body}");
    let (status, body) = api.call(Method::GET, &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "creating", "{body}");

    // A job holds no request between requests, so an update must ask for it.
    assert!(!is_idle(&api.state));
    assert!(!latch_if_idle(&api.state));
    assert!(!api.state.activity.is_latched());

    job.run();
    assert!(is_idle(&api.state));
    assert!(latch_if_idle(&api.state));
}

#[tokio::test]
async fn a_request_that_does_not_make_sense_is_refused() {
    let api = Api::new();

    let (status, body) = api
        .call(Method::GET, "/api/v1/checkpoints/not-an-id", None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "bad-id", "{body}");
    let (status, _) = api
        .call(
            Method::POST,
            "/api/v1/checkpoints",
            Some(json!({ "lable": "typo" })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(api.checkpoints().list().is_empty());
}

#[tokio::test]
async fn what_was_done_and_what_was_refused_is_recorded() {
    let api = Api::new();
    let done = api.created().await;
    let id = done["id"].as_str().expect("id");
    api.trail(1).await;
    let job = api.checkpoints().begin(None).expect("begin");
    api.call(Method::POST, "/api/v1/checkpoints", None).await;
    api.call(Method::DELETE, &format!("/api/v1/checkpoints/{id}"), None)
        .await;
    drop(job);
    api.call(Method::DELETE, "/api/v1/checkpoints/nonsense", None)
        .await;
    api.call(Method::DELETE, &format!("/api/v1/checkpoints/{id}"), None)
        .await;
    api.call(Method::GET, "/api/v1/checkpoints", None).await;

    let lines = api.trail(5).await;

    let seen: Vec<(&str, Option<&str>, Option<&str>)> = lines
        .iter()
        .map(|e| {
            (
                e["kind"].as_str().expect("kind"),
                e["checkpoint_id"].as_str(),
                e["reason"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("checkpoint.create", Some(id), None),
            ("checkpoint.create.refused", None, Some("checkpoint-busy")),
            (
                "checkpoint.delete.refused",
                Some(id),
                Some("checkpoint-busy")
            ),
            ("checkpoint.delete.refused", None, Some("bad-id")),
            ("checkpoint.delete", Some(id), None),
        ]
    );
    assert_eq!(lines[0]["entries"], 1);
    assert_eq!(lines[0]["bytes"], CONTENT.len());
    assert!(lines[0]["duration_ms"].is_u64(), "{}", lines[0]);
    assert_eq!(lines[1]["status"], 409);
}

#[tokio::test]
async fn a_checkpoint_that_does_not_fit_is_recorded_as_refused() {
    let api = Api::with_limit(1);

    let done = api.created().await;

    assert_eq!(done["state"], "ready", "{done}");
    assert_eq!(done["skipped"][0]["reason"], "too_large", "{done}");

    // Two files that each fit alone, together over the limit.
    let api = Api::with_limit(CONTENT.len() as u64);
    std::fs::write(api.dir.path().join("work/other"), b"x").expect("write");

    let done = api.created().await;

    assert_eq!(done["state"], "failed", "{done}");
    assert_eq!(done["failure"]["reason"], "store_full", "{done}");
    let line = &api.trail(1).await[0];
    assert_eq!(line["kind"], "checkpoint.create.refused", "{line}");
    assert_eq!(line["reason"], "store-full", "{line}");
    assert_eq!(line["checkpoint_id"], done["id"]);
}

/// `GET /api/v1` answers any valid token. Whether checkpoints are on is for
/// all of them; the folder, the store and the limits are for those that may use
/// them.
#[tokio::test]
async fn where_the_checkpoints_are_is_told_to_those_that_may_use_them() {
    let on = Api::new();
    let off = Api::bare();
    let told = |api: &Api, capabilities: CapabilitySet| {
        let security = SecurityConfig::secure()
            .with_api_key("key")
            .with_capabilities(capabilities);
        let app = create_secure_router(api.state.clone(), security).0;
        async move {
            let (status, info) = send(app, Method::GET, "/api/v1", Some("key"), None).await;
            assert_eq!(status, StatusCode::OK, "{info}");
            info["checkpoints"].clone()
        }
    };
    let only = |capability: &str| [capability].into_iter().collect::<CapabilitySet>();

    for capabilities in [
        only("action:restart"),
        only("expose:llm"),
        preset("file-write").expect("preset"),
        only("checkpoint.restore"),
    ] {
        let named = format!("{capabilities:?}");
        assert_eq!(
            told(&on, capabilities.clone()).await,
            json!({ "enabled": true }),
            "{named}"
        );
        assert_eq!(
            told(&off, capabilities).await,
            json!({ "enabled": false }),
            "{named}"
        );
    }
    for capabilities in [
        only("checkpoint"),
        preset("operator").expect("preset"),
        preset("full-control").expect("preset"),
    ] {
        let named = format!("{capabilities:?}");
        let report = told(&on, capabilities).await;
        assert_eq!(report["enabled"], true, "{named}: {report}");
        for field in ["root", "store", "limits", "usage"] {
            assert!(!report[field].is_null(), "{named}: {report}");
        }
    }
}

#[tokio::test]
async fn only_a_token_granted_checkpoint_may_call_it() {
    let api = Api::new();
    let may = |capabilities| {
        let security = SecurityConfig::secure()
            .with_api_key("key")
            .with_capabilities(capabilities);
        create_secure_router(api.state.clone(), security).0
    };
    let held: HashSet<&str> = ["checkpoint"].into();
    let only_checkpoint: CapabilitySet = held.into_iter().collect();

    for name in ["file-read", "file-write"] {
        let app = may(preset(name).expect("preset"));
        for (method, uri) in VERBS {
            let (status, _) = send(app.clone(), method.clone(), uri, Some("key"), None).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{name} {method} {uri}");
        }
    }
    for capabilities in [only_checkpoint, preset("operator").expect("preset")] {
        let app = may(capabilities);
        let (status, _) = send(app, Method::GET, "/api/v1/checkpoints", Some("key"), None).await;
        assert_eq!(status, StatusCode::OK);
    }
}

/// Bringing the folder back is one thing, and ending what others run another.
#[tokio::test]
async fn ending_processes_for_a_restore_takes_the_capability_to_end_them() {
    let api = Api::new();
    let id = api.created().await["id"].as_str().expect("id").to_string();
    let sleep = if cfg!(windows) {
        "ping -n 60 127.0.0.1"
    } else {
        "sleep 60"
    };
    let start = json!({ "command": sleep });
    let (status, _) = api
        .call(Method::POST, "/api/v1/processes", Some(start))
        .await;
    assert!(status.is_success());
    let uri = format!("/api/v1/checkpoints/{id}/restore");
    let ask = |held: &[&str]| {
        let security = SecurityConfig::secure()
            .with_api_key("key")
            .with_capabilities(held.iter().copied().collect());
        let app = create_secure_router(api.state.clone(), security).0;
        let body = json!({ "stop_processes": true });
        let uri = uri.clone();
        async move { send(app, Method::POST, &uri, Some("key"), Some(body)).await }
    };

    let (status, answer) = ask(&["checkpoint.restore"]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(answer["error"], "missing-capability");
    assert_eq!(api.state.processes.running_count(), 1);

    let (status, answer) = ask(&["checkpoint.restore", "exec"]).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(api.state.processes.running_count(), 0);
}

/// The removal runs to its end whether or not anyone waits for the answer, so
/// its line in the trail may not depend on the caller still being there.
#[tokio::test]
async fn a_removal_is_recorded_when_its_caller_is_gone() {
    let api = Api::new();
    let done = api.created().await;
    let id = done["id"].as_str().expect("id");
    api.trail(1).await;

    // Polled once, which starts the removal, and then dropped.
    let _ = futures_util::FutureExt::now_or_never(api.call(
        Method::DELETE,
        &format!("/api/v1/checkpoints/{id}"),
        None,
    ));
    let deadline = Instant::now() + Duration::from_secs(30);
    while !api.checkpoints().list().is_empty() {
        assert!(Instant::now() < deadline, "the removal never started");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let lines = api.trail(2).await;
    assert_eq!(lines[1]["kind"], "checkpoint.delete");
    assert_eq!(lines[1]["checkpoint_id"], id);
}

/// A label is repeated in every listing and kept in the store, outside the
/// limit on saved content, so it has a limit of its own. Counted in characters:
/// the same limit for every script.
#[tokio::test]
async fn a_label_past_the_limit_is_refused_and_recorded() {
    let api = Api::new();

    let (status, body) = api
        .call(
            Method::POST,
            "/api/v1/checkpoints",
            Some(json!({ "label": "가".repeat(201) })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"], "label-too-long");
    assert!(api.checkpoints().list().is_empty());

    let longest = "가".repeat(200);
    let (status, body) = api
        .call(
            Method::POST,
            "/api/v1/checkpoints",
            Some(json!({ "label": longest })),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["label"], longest);

    let lines = api.trail(2).await;
    assert_eq!(lines[0]["kind"], "checkpoint.create.refused");
    assert_eq!(lines[0]["reason"], "label-too-long");
    assert_eq!(lines[0]["status"], 422);
}

impl Api {
    fn file(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join("work").join(name)
    }

    async fn ask(&self, id: &str, body: Value) -> (StatusCode, Value) {
        let uri = format!("/api/v1/checkpoints/{id}/restore");
        self.call(Method::POST, &uri, Some(body)).await
    }

    /// The result of a dry run that was accepted.
    async fn restored(&self, id: &str, body: Value) -> Value {
        let (status, accepted) = self.ask(id, body).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
        assert_eq!(accepted["state"], "restoring", "{accepted}");
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let uri = format!("/api/v1/checkpoints/{id}");
            let (_, summary) = self.call(Method::GET, &uri, None).await;
            if summary["state"] != "restoring" {
                assert_eq!(summary["state"], "ready", "{summary}");
                return summary["restore"].clone();
            }
            assert!(Instant::now() < deadline, "the restore never finished");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// Every path under `dir` with its content and modification time.
fn everything(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>, std::time::SystemTime)> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("entry").path();
            let meta = std::fs::symlink_metadata(&path).expect("metadata");
            // The server holds the lock file open to itself.
            let content = if meta.is_dir() || path.ends_with("lock") {
                Vec::new()
            } else {
                std::fs::read(&path).expect("read")
            };
            found.push((path.clone(), content, meta.modified().expect("mtime")));
            if meta.is_dir() {
                pending.push(path);
            }
        }
    }
    found.sort();
    found
}

#[tokio::test]
async fn a_dry_run_says_what_a_restore_restored_and_changes_nothing() {
    let api = Api::new();
    std::fs::create_dir(api.file("gone")).expect("mkdir");
    std::fs::write(api.file("gone/inside"), b"inside").expect("write");
    let id = api.created().await["id"].as_str().expect("id").to_string();
    std::fs::write(api.file("file"), b"edited").expect("write");
    std::fs::write(api.file("new"), b"new content, in no checkpoint").expect("write");
    std::fs::remove_dir_all(api.file("gone")).expect("remove");
    let before = (
        everything(&api.file("")),
        everything(&api.dir.path().join("store")),
    );

    let all = api.restored(&id, json!({ "dry_run": true })).await;
    let some = api
        .restored(&id, json!({ "dry_run": true, "paths": ["gone/inside"] }))
        .await;

    assert_eq!(
        all,
        json!({ "outcome": "completed", "dry_run": true, "written": 3, "removed": 1,
                "kept": [], "failed": [] })
    );
    assert_eq!(
        (&some["written"], &some["removed"]),
        (&json!(2), &json!(0)),
        "the file and the directory it goes into: {some}"
    );
    let after = (
        everything(&api.file("")),
        everything(&api.dir.path().join("store")),
    );
    assert_eq!(before, after);
    assert!(is_idle(&api.state));

    let lines = api.trail(3).await;
    assert_eq!(lines[1]["kind"], "checkpoint.restore", "{}", lines[1]);
    assert_eq!(lines[1]["checkpoint_id"], json!(id));
    assert_eq!(lines[1]["dry_run"], true);
    assert_eq!(lines[1]["written"], 3);
    assert_eq!(lines[1]["removed"], 1);
    assert!(lines[1]["duration_ms"].is_u64());
}

/// Only its name would still say the file can be brought back.
#[tokio::test]
async fn content_missing_from_the_store_is_reported_and_nothing_is_changed() {
    let api = Api::new();
    std::fs::write(api.file("another"), b"whole").expect("write");
    let id = api.created().await["id"].as_str().expect("id").to_string();
    std::fs::write(api.file("file"), b"edited").expect("write");
    std::fs::write(api.file("another"), b"edited").expect("write");
    std::fs::write(api.file("new"), b"new").expect("write");
    let hash: String = Sha256::digest(CONTENT)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let object = api.dir.path().join("store/objects").join(&hash[..2]);
    // The store is read when it is opened, so it is damaged while closed.
    let Api { dir, state } = api;
    drop(state);
    std::fs::write(object.join(&hash), b"short").expect("damage");
    let reopened = Checkpoints::open(Settings {
        root: dir.path().join("work"),
        store: dir.path().join("store"),
        keep: 5,
        max_bytes: 1024 * 1024,
        max_file_bytes: None,
    })
    .expect("open");
    let audit = AuditSink::file(dir.path().join("audit.jsonl")).expect("audit");
    let api = Api {
        dir,
        state: AppState::new()
            .with_audit(Arc::new(audit))
            .with_checkpoints(reopened),
    };

    let result = api.restored(&id, json!({ "dry_run": true })).await;

    assert_eq!(result["outcome"], "failed", "{result}");
    assert_eq!(
        result["failed"],
        json!([{ "path": "file", "reason": "damaged" }])
    );
    assert_eq!(result["written"], 1, "the other one");

    let before = tree(&api);
    let result = api.restored(&id, json!({})).await;

    assert_eq!(result["outcome"], "failed", "{result}");
    assert_eq!(
        result["failed"],
        json!([{ "path": "file", "reason": "damaged" }])
    );
    assert_eq!(
        (&result["written"], &result["removed"]),
        (&json!(0), &json!(0))
    );
    assert_eq!(tree(&api), before);
    let lines = api.trail(5).await;
    let last = lines.last().expect("a line");
    assert_eq!(last["kind"], "checkpoint.restore", "{last}");
    assert_eq!(last["reason"], "damaged", "{last}");
}

#[tokio::test]
async fn a_restore_that_cannot_be_worked_out_is_refused_and_recorded() {
    let api = Api::new();
    let id = api.created().await["id"].as_str().expect("id").to_string();

    let mut refused = vec![
        (
            json!({ "dry_run": true, "paths": ["nothing"] }),
            "no-such-path",
        ),
        (json!({ "dry_run": true, "paths": [] }), "bad-path"),
    ];
    for path in ["", "/file", "../work/file", "./file", "file/", "a//b", ".."] {
        refused.push((json!({ "dry_run": true, "paths": [path] }), "bad-path"));
    }
    if cfg!(windows) {
        for path in ["C:file", "a\\b"] {
            refused.push((json!({ "dry_run": true, "paths": [path] }), "bad-path"));
        }
    }
    let count = refused.len();
    for (body, code) in refused {
        let (status, answer) = api.ask(&id, body.clone()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
        assert_eq!(answer["error"], code, "{body}: {answer}");
    }
    let (status, _) = api
        .ask(&id, json!({ "dry_run": true, "stop_procesess": true }))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, answer) = api
        .ask("cp-0123456789abcdef", json!({ "dry_run": true }))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");

    // Nothing above left the job slot taken.
    let job = api.checkpoints().begin(None).expect("begin");
    let (status, answer) = api.ask(&id, json!({ "dry_run": true })).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(answer["error"], "checkpoint-busy", "{answer}");
    let failed = job.id().to_string();
    drop(job);
    let (status, answer) = api.ask(&failed, json!({ "dry_run": true })).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(answer["error"], "checkpoint-not-ready", "{answer}");

    let lines = api.trail(count + 4).await;
    let refused = &lines[1];
    assert_eq!(refused["kind"], "checkpoint.restore.refused", "{refused}");
    assert_eq!(refused["reason"], "no-such-path");
    assert_eq!(refused["status"], 422);
    assert_eq!(refused["checkpoint_id"], json!(id));
}

/// Saving copies the folder; restoring replaces it. A token granted the one is
/// not granted the other.
#[tokio::test]
async fn restoring_needs_a_capability_of_its_own() {
    let api = Api::new();
    let id = api.created().await["id"].as_str().expect("id").to_string();
    let uri = format!("/api/v1/checkpoints/{id}/restore");
    for (capabilities, expected) in [
        (
            ["checkpoint"].into_iter().collect::<CapabilitySet>(),
            StatusCode::FORBIDDEN,
        ),
        (
            ["checkpoint.restore"].into_iter().collect(),
            StatusCode::ACCEPTED,
        ),
    ] {
        let security = SecurityConfig::secure()
            .with_api_key("key")
            .with_capabilities(capabilities);
        let app = create_secure_router(api.state.clone(), security).0;
        let body = Some(json!({ "dry_run": true }));
        let (status, answer) = send(app, Method::POST, &uri, Some("key"), body).await;
        assert_eq!(status, expected, "{answer}");
    }
    assert!(preset("operator")
        .expect("preset")
        .satisfies("checkpoint.restore"));
}

/// The folder as content: what is there and what it holds.
fn tree(api: &Api) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let seen = everything(&api.file(""));
    seen.into_iter()
        .map(|(path, content, _)| (path, content))
        .collect()
}

#[tokio::test]
async fn a_restore_brings_the_folder_back_and_can_itself_be_undone() {
    let api = Api::new();
    std::fs::create_dir_all(api.file("gone/deep")).expect("mkdir");
    std::fs::write(api.file("gone/deep/x"), b"x").expect("write");
    std::fs::create_dir(api.file("turned")).expect("mkdir");
    std::fs::write(api.file("turned/inside"), b"in").expect("write");
    let saved = tree(&api);
    let id = api.created().await["id"].as_str().expect("id").to_string();

    std::fs::write(api.file("file"), b"edited").expect("write");
    std::fs::remove_dir_all(api.file("gone")).expect("remove");
    std::fs::remove_dir_all(api.file("turned")).expect("remove");
    std::fs::write(api.file("turned"), b"a file now").expect("write");
    std::fs::create_dir_all(api.file("new/deep")).expect("mkdir");
    std::fs::write(api.file("new/deep/y"), b"y").expect("write");
    let edited = tree(&api);

    let result = api.restored(&id, json!({})).await;
    let auto = result["auto_checkpoint_id"].as_str().expect("an id");
    assert_eq!(
        result,
        json!({ "outcome": "completed", "dry_run": false, "auto_checkpoint_id": auto,
                "written": 6, "removed": 4, "kept": [], "failed": [] })
    );
    assert_eq!(tree(&api), saved);

    let undone = api.restored(auto, json!({})).await;
    assert_eq!(undone["outcome"], "completed", "{undone}");
    assert_eq!(tree(&api), edited);
    assert!(is_idle(&api.state));

    let lines = api.trail(7).await;
    let kinds: Vec<_> = lines.iter().map(|l| l["kind"].as_str().unwrap()).collect();
    let one = [
        "checkpoint.restore.started",
        "checkpoint.create",
        "checkpoint.restore",
    ];
    assert_eq!(kinds[1..4], one);
    assert_eq!(kinds[4..7], one);
    assert_eq!(lines[2]["checkpoint_id"], json!(auto));
    assert_eq!(lines[3]["checkpoint_id"], json!(id));
    assert_eq!(
        (&lines[3]["written"], &lines[3]["removed"]),
        (&json!(6), &json!(4))
    );
}

/// Content goes into the store in batches; this is more than one of them, with
/// content that comes up again within a batch and after it.
#[tokio::test]
async fn many_files_are_all_stored_and_come_back() {
    let api = Api::new();
    for i in 0..200 {
        std::fs::write(api.file(&format!("f{i}")), format!("content {}", i % 150)).expect("write");
    }
    let before = tree(&api);
    let made = api.created().await;
    assert_eq!(
        (&made["state"], &made["files"]),
        (&json!("ready"), &json!(201))
    );
    let left = std::fs::read_dir(api.dir.path().join("store/tmp")).expect("tmp");
    assert_eq!(left.count(), 0);

    for i in 0..200 {
        std::fs::remove_file(api.file(&format!("f{i}"))).expect("remove");
    }
    let id = made["id"].as_str().expect("id");
    let result = api.restored(id, json!({})).await;
    assert_eq!(result["outcome"], "completed", "{result}");
    assert_eq!(tree(&api), before);
}

/// Nothing holds a copy of it: not the checkpoint, which is older, nor the one
/// taken before restoring, which could not.
#[tokio::test]
async fn what_could_not_be_saved_survives_a_restore() {
    let mut api = Api::bare();
    std::fs::create_dir(api.file("")).expect("mkdir");
    std::fs::write(api.file("small"), b"old").expect("write");
    let checkpoints = Checkpoints::open(Settings {
        root: api.file(""),
        store: api.dir.path().join("store"),
        keep: 1,
        max_bytes: 1024,
        max_file_bytes: Some(10),
    })
    .expect("open");
    api.state = api.state.with_checkpoints(checkpoints);
    let id = api.created().await["id"].as_str().expect("id").to_string();
    std::fs::write(api.file("small"), b"new").expect("write");
    std::fs::create_dir(api.file("out")).expect("mkdir");
    std::fs::write(api.file("out/big"), [7; 100]).expect("write");

    let result = api.restored(&id, json!({})).await;

    assert_eq!(result["outcome"], "completed", "{result}");
    assert_eq!(
        result["kept"],
        json!([{ "path": "out", "reason": "holds_kept" },
               { "path": "out/big", "reason": "cannot_be_saved" }])
    );
    assert_eq!(std::fs::read(api.file("small")).expect("read"), b"old");
    assert_eq!(std::fs::read(api.file("out/big")).expect("read"), [7; 100]);
}

/// The limits would have removed it to make place for the one taken first.
#[tokio::test]
async fn the_checkpoint_being_restored_outlives_the_limits() {
    let mut api = Api::bare();
    std::fs::create_dir(api.file("")).expect("mkdir");
    let checkpoints = Checkpoints::open(Settings {
        root: api.file(""),
        store: api.dir.path().join("store"),
        keep: 2,
        max_bytes: 1024,
        max_file_bytes: None,
    })
    .expect("open");
    api.state = api.state.with_checkpoints(checkpoints);
    std::fs::write(api.file("file"), b"first").expect("write");
    let first = api.created().await["id"].as_str().expect("id").to_string();
    std::fs::write(api.file("file"), b"second").expect("write");
    api.created().await;
    std::fs::write(api.file("file"), b"third").expect("write");

    let result = api.restored(&first, json!({})).await;

    assert_eq!(result["outcome"], "completed", "{result}");
    assert_eq!(std::fs::read(api.file("file")).expect("read"), b"first");
}

/// What cannot be saved first is not changed.
#[tokio::test]
async fn a_folder_that_does_not_fit_the_store_is_not_restored() {
    let api = Api::with_limit(100);
    let id = api.created().await["id"].as_str().expect("id").to_string();
    std::fs::write(api.file("file"), [1; 90]).expect("write");
    let before = tree(&api);

    let result = api.restored(&id, json!({})).await;

    assert_eq!(result["outcome"], "failed", "{result}");
    let why = result["message"].as_str().expect("a message");
    assert!(why.ends_with("nothing was changed"), "{why}");
    assert_eq!(tree(&api), before);
    let lines = api.trail(4).await;
    assert_eq!(
        lines[2]["kind"], "checkpoint.create.refused",
        "{}",
        lines[2]
    );
    assert_eq!(lines[3]["reason"], "not-started", "{}", lines[3]);
}

#[tokio::test]
async fn a_restore_waits_for_nothing_else_to_be_under_way() {
    let api = Api::new();
    let id = api.created().await["id"].as_str().expect("id").to_string();
    std::fs::write(api.file("file"), b"edited").expect("write");

    // What an open WebSocket holds.
    let open = api.state.activity.guard();
    let (status, answer) = api.ask(&id, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["error"], "not-quiescent");
    assert_eq!(
        answer["busy"],
        json!({ "requests": 1, "session_commands": 0, "uploads": 0, "processes": 0 })
    );
    drop(open);

    let start =
        json!({ "command": if cfg!(windows) { "ping -n 60 127.0.0.1" } else { "sleep 60" } });
    let (status, process) = api
        .call(Method::POST, "/api/v1/processes", Some(start))
        .await;
    assert!(status.is_success(), "{process}");
    let (status, answer) = api.ask(&id, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["busy"]["processes"], 1);

    // Refused for something else, it must not have ended the process.
    let open = api.state.activity.guard();
    let (status, _) = api.ask(&id, json!({ "stop_processes": true })).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(api.state.processes.running_count(), 1);
    drop(open);
    assert_eq!(std::fs::read(api.file("file")).expect("read"), b"edited");

    let result = api.restored(&id, json!({ "stop_processes": true })).await;
    assert_eq!(result["outcome"], "completed", "{result}");
    assert_eq!(std::fs::read(api.file("file")).expect("read"), CONTENT);
    assert_eq!(api.state.processes.running_count(), 0);
    assert_eq!(api.state.processes.list().len(), 1, "its handle stays");
}

#[tokio::test]
async fn while_the_folder_changes_only_how_it_goes_is_answered() {
    let api = Api::new();
    let id = api.created().await["id"].as_str().expect("id").to_string();
    let frozen = api.state.activity.freeze(0).expect("nothing under way");
    assert!(!latch_if_idle(&api.state));

    let one = format!("/api/v1/checkpoints/{id}");
    for uri in ["/health", "/api/v1", "/api/v1/checkpoints", &one] {
        let (status, _) = api.call(Method::GET, uri, None).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
    }
    let restore = format!("{one}/restore");
    for (method, uri) in [
        (Method::POST, "/api/v1/execute"),
        (Method::GET, "/api/v1/fs/list"),
        (Method::GET, "/api/v1/sessions"),
        (Method::POST, "/api/v1/checkpoints"),
        (Method::DELETE, one.as_str()),
        (Method::POST, restore.as_str()),
        (Method::GET, "/x/service/"),
    ] {
        let (status, answer) = api.call(method, uri, Some(json!({}))).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        assert_eq!(answer["error"], "restoring", "{uri}");
    }

    drop(frozen);
    let (status, _) = api.call(Method::GET, "/api/v1/sessions", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(latch_if_idle(&api.state));
}

/// The state a process killed while it was changing the folder leaves.
#[tokio::test]
async fn a_restore_cut_short_is_reported_after_a_restart_and_can_be_undone() {
    let api = Api::new();
    let id = api.created().await["id"].as_str().expect("id").to_string();
    std::fs::write(api.file("file"), b"edited").expect("write");
    let auto = api.restored(&id, json!({})).await["auto_checkpoint_id"]
        .as_str()
        .expect("id")
        .to_string();
    let Api { dir, state } = api;
    drop(state);
    let records = dir.path().join("store/checkpoints");
    let begun = json!({ "outcome": "interrupted", "dry_run": false, "auto_checkpoint_id": auto,
                        "written": 0, "removed": 0, "kept": [], "failed": [] });
    std::fs::write(records.join(format!("{id}.restoring")), begun.to_string()).expect("write");
    let sub = dir.path().join("work/sub");
    std::fs::create_dir(&sub).expect("mkdir");
    let part = sub.join(format!(".shell-tunnel-restore-{auto}.part"));
    std::fs::write(&part, b"half").expect("write");
    let other = sub.join(".shell-tunnel-restore-mine.part");
    std::fs::write(&other, b"not ours").expect("write");

    let reopen = || {
        Checkpoints::open(Settings {
            root: dir.path().join("work"),
            store: dir.path().join("store"),
            keep: 5,
            max_bytes: 1024 * 1024,
            max_file_bytes: None,
        })
        .expect("open")
    };
    drop(reopen());
    // Still said after a second start.
    let state = AppState::new().with_checkpoints(reopen());
    let api = Api { dir, state };

    let (_, summary) = api
        .call(Method::GET, &format!("/api/v1/checkpoints/{id}"), None)
        .await;
    assert_eq!(summary["state"], "ready", "{summary}");
    assert_eq!(summary["restore"], begun);
    assert!(!part.exists(), "what it was writing is gone");
    assert!(other.exists(), "and nothing else is");
    assert!(!records_left(&api), "no marker is left");
    let undone = api.restored(&auto, json!({})).await;
    assert_eq!(undone["outcome"], "completed", "{undone}");
    assert_eq!(std::fs::read(api.file("file")).expect("read"), b"edited");
}

fn records_left(api: &Api) -> bool {
    std::fs::read_dir(api.dir.path().join("store/checkpoints"))
        .expect("read_dir")
        .any(|e| {
            e.expect("entry")
                .path()
                .extension()
                .is_some_and(|e| e == "restoring")
        })
}

/// What `icacls` says of a path.
#[cfg(windows)]
fn access(path: &std::path::Path) -> String {
    let said = std::process::Command::new("icacls")
        .arg(path)
        .output()
        .expect("icacls");
    assert!(said.status.success(), "{said:?}");
    String::from_utf8_lossy(&said.stdout).into_owned()
}

#[cfg(windows)]
fn icacls(path: &std::path::Path, args: &[&str]) {
    let done = std::process::Command::new("icacls")
        .arg(path)
        .args(args)
        .output()
        .expect("icacls");
    assert!(done.status.success(), "{done:?}");
}

/// A file closed to others is not opened to them by being deleted, replaced or
/// given other permissions before a restore, nor by someone putting their own
/// directory where a closed one was.
#[cfg(windows)]
#[tokio::test]
async fn who_may_open_what_is_as_it_was_after_a_restore() {
    // The owner, the system and nobody else.
    let closed = ["/inheritance:r", "/grant", "*S-1-3-4:F", "*S-1-5-18:F"];
    let closed_dir = [
        "/inheritance:r",
        "/grant",
        "*S-1-3-4:(OI)(CI)F",
        "*S-1-5-18:(OI)(CI)F",
    ];
    let api = Api::new();
    std::fs::create_dir(api.file("dir")).expect("mkdir");
    icacls(&api.file("dir"), &closed_dir);
    for name in ["gone", "replaced", "opened", "open", "dir/inside"] {
        std::fs::write(api.file(name), name).expect("write");
    }
    for name in ["gone", "replaced", "opened"] {
        icacls(&api.file(name), &closed);
    }
    let names = ["gone", "replaced", "opened", "open", "dir", "dir/inside"];
    let look = || names.map(|name| access(&api.file(name)));
    let before = look();
    let id = api.created().await["id"].as_str().expect("id").to_string();

    for name in ["gone", "replaced", "open"] {
        std::fs::remove_file(api.file(name)).expect("remove");
    }
    std::fs::write(api.file("replaced"), b"someone else's").expect("write");
    icacls(&api.file("opened"), &["/reset"]);
    std::fs::remove_dir_all(api.file("dir")).expect("remove");
    std::fs::create_dir(api.file("dir")).expect("mkdir");
    icacls(&api.file("dir"), &["/grant", "*S-1-1-0:(OI)(CI)F"]);

    let result = api.restored(&id, json!({})).await;

    assert_eq!(result["outcome"], "completed", "{result}");
    assert_eq!(look(), before);
    for name in ["gone", "replaced", "opened", "open", "dir/inside"] {
        let content = std::fs::read(api.file(name)).expect("read");
        assert_eq!(content, name.as_bytes(), "{name}");
    }
    let again = api.restored(&id, json!({"dry_run": true})).await;
    assert_eq!(
        (&again["written"], &again["removed"]),
        (&json!(0), &json!(0))
    );

    // Given to the folder and only passed on, so nothing about any one file.
    icacls(&api.file(""), &["/grant", "*S-1-5-32-546:(OI)(CI)R"]);
    let again = api.restored(&id, json!({"dry_run": true})).await;
    assert_eq!(again["written"], 0, "{again}");
}

/// A directory put where a closed one was, which this server's account can list
/// and write in but not close: nothing that was saved goes into it. Run with the
/// privilege to restore files switched on, as some shells do for an
/// administrator, it can close it after all, and then has to.
#[cfg(windows)]
#[tokio::test]
async fn nothing_is_put_into_a_directory_that_cannot_be_closed() {
    let rights = "RD,WD,AD,X,RA,WA,REA,WEA,DE,DC,S";
    for (reads_list, left, reason) in [
        (false, "kept", "cannot_be_saved"),
        (true, "failed", "denied"),
    ] {
        let api = Api::new();
        std::fs::create_dir(api.file("dir")).expect("mkdir");
        let closed = ["/inheritance:r", "/grant", "*S-1-3-4:(OI)(CI)F"];
        icacls(&api.file("dir"), &closed);
        std::fs::write(api.file("dir/inside"), b"secret").expect("write");
        let before = access(&api.file("dir"));
        let id = api.created().await["id"].as_str().expect("id").to_string();

        std::fs::remove_dir_all(api.file("dir")).expect("remove");
        std::fs::create_dir(api.file("dir")).expect("mkdir");
        // What its owner may do is said too, and is less than an owner has.
        let more = if reads_list { ",RC" } else { "" };
        let open = format!("*S-1-3-4:(OI)(CI)({rights}{more})");
        icacls(&api.file("dir"), &["/inheritance:r", "/grant", &open]);

        let result = api.restored(&id, json!({})).await;

        if api.file("dir/inside").exists() {
            assert_eq!(access(&api.file("dir")), before, "{result}");
            continue;
        }
        let said = result[left].as_array().expect("list").iter();
        let said = said.clone().find(|one| one["path"] == "dir");
        assert_eq!(said.expect("dir")["reason"], reason, "{result}");
    }
}

/// Whoever owns a directory can let themselves in whatever it is set to.
#[cfg(windows)]
#[tokio::test]
async fn nothing_is_put_into_a_directory_that_became_someone_elses() {
    let api = Api::new();
    std::fs::create_dir(api.file("dir")).expect("mkdir");
    let closed = ["/inheritance:r", "/grant", "*S-1-3-4:(OI)(CI)F"];
    icacls(&api.file("dir"), &closed);
    std::fs::write(api.file("dir/inside"), b"secret").expect("write");
    let id = api.created().await["id"].as_str().expect("id").to_string();

    std::fs::remove_dir_all(api.file("dir")).expect("remove");
    std::fs::create_dir(api.file("dir")).expect("mkdir");
    icacls(&api.file("dir"), &["/grant", "*S-1-1-0:(OI)(CI)F"]);
    let given = std::process::Command::new("icacls")
        .arg(api.file("dir"))
        .args(["/setowner", "*S-1-5-32-546"])
        .output()
        .expect("icacls");
    if !given.status.success() {
        eprintln!("not looked at: only an administrator can give a directory away");
        return;
    }

    let result = api.restored(&id, json!({})).await;

    assert!(!api.file("dir/inside").exists(), "{result}");
    assert_eq!(
        result["kept"],
        json!([{ "path": "dir", "reason": "belongs_to_another" }]),
        "{result}"
    );
    assert_eq!(result["outcome"], "completed", "{result}");
}

/// What else there is about a file stays with the one that takes its place.
#[cfg(windows)]
#[tokio::test]
async fn a_replaced_file_keeps_its_attributes_and_when_it_was_made() {
    use std::os::windows::fs::MetadataExt;
    let api = Api::new();
    let path = api.file("file");
    let made = std::fs::metadata(&path).expect("meta").creation_time();
    let id = api.created().await["id"].as_str().expect("id").to_string();
    std::fs::write(&path, b"edited").expect("write");
    let hidden = std::process::Command::new("attrib")
        .args(["+h", "+r"])
        .arg(&path)
        .status()
        .expect("attrib");
    assert!(hidden.success());

    let result = api.restored(&id, json!({})).await;

    assert_eq!(result["outcome"], "completed", "{result}");
    assert_eq!(std::fs::read(&path).expect("read"), CONTENT);
    let meta = std::fs::metadata(&path).expect("meta");
    assert_eq!(meta.file_attributes() & 0x3, 0x3, "read-only and hidden");
    assert_eq!(meta.creation_time(), made);
    let mut permissions = meta.permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&path, permissions).expect("so that it can go");
}

/// Whom to give a restored file to is only known from the checkpoint: whoever
/// owns the directory by then, or a file put in its place, may be someone who
/// could not read it. Giving it away takes root, so what is checked here is
/// that it is written down.
#[cfg(unix)]
#[tokio::test]
async fn a_checkpoint_records_whose_everything_was() {
    use std::os::unix::fs::MetadataExt;
    let api = Api::new();
    std::fs::create_dir(api.file("d")).expect("mkdir");
    let id = api.created().await["id"].as_str().expect("id").to_string();
    let record = api.dir.path().join(format!("store/checkpoints/{id}.json"));
    let record = std::fs::read_to_string(record).expect("read");
    let record: Value = serde_json::from_str(&record).expect("json");
    let entries = record["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 2);
    for entry in entries {
        let path = api.file(entry["path"].as_str().expect("path"));
        let meta = std::fs::metadata(path).expect("meta");
        assert_eq!(entry["owner"], json!([meta.uid(), meta.gid()]), "{entry}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn permissions_come_back_with_what_they_close() {
    use std::os::unix::fs::PermissionsExt;
    let set = |path: std::path::PathBuf, mode| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).expect("chmod");
    };
    let mode = |path: std::path::PathBuf| {
        std::fs::metadata(path).expect("meta").permissions().mode() & 0o777
    };
    let api = Api::new();
    std::fs::create_dir(api.file("closed")).expect("mkdir");
    std::fs::write(api.file("closed/secret"), b"s").expect("write");
    std::os::unix::fs::symlink("../file", api.file("closed/link")).expect("symlink");
    set(api.file("closed/secret"), 0o600);
    set(api.file("closed"), 0o555);
    let id = api.created().await["id"].as_str().expect("id").to_string();
    set(api.file("closed"), 0o755);
    std::fs::remove_dir_all(api.file("closed")).expect("remove");
    std::fs::create_dir(api.file("new")).expect("mkdir");
    std::fs::write(api.file("new/x"), b"x").expect("write");
    set(api.file("new"), 0o555);

    let result = api.restored(&id, json!({})).await;

    assert_eq!(result["outcome"], "completed", "{result}");
    assert_eq!(mode(api.file("closed")), 0o555);
    assert_eq!(mode(api.file("closed/secret")), 0o600);
    let link = std::fs::read_link(api.file("closed/link")).expect("link");
    assert_eq!(link.to_str(), Some("../file"));
    assert!(!api.file("new").exists());
    // So that the temporary directory can be removed.
    set(api.file("closed"), 0o755);
}
