//! A request the server cannot carry out as written is refused before anything
//! runs, on every route that takes a command line — and a request it does run
//! says which limits it ran under.

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::{json, Value};
use shell_tunnel::api::AppState;
use shell_tunnel::audit::AuditSink;
use tower::ServiceExt;

async fn call(state: &AppState, method: Method, uri: &str, body: Value) -> (StatusCode, Value) {
    let response = common::plain_app(state.clone())
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 4 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn new_session(state: &AppState) -> u64 {
    let (status, body) = call(state, Method::POST, "/api/v1/sessions", json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["session_id"].as_u64().expect("a session id")
}

/// Each request that cannot run, with the code `execute` answers and the one the
/// process routes answer.
fn unrunnable() -> Vec<(Value, &'static str, &'static str)> {
    let scratch = std::env::temp_dir();
    let missing = scratch.join("shell-tunnel-no-such-directory");
    let a_file = std::env::current_exe().unwrap();
    let mut cases = vec![
        (json!({"command": ""}), "EMPTY_COMMAND", "empty-command"),
        (
            json!({"command": " \t\r\n "}),
            "EMPTY_COMMAND",
            "empty-command",
        ),
        (
            json!({"command": "echo a\u{0}b"}),
            "INVALID_COMMAND",
            "invalid-command",
        ),
        (
            json!({"command": "echo a", "working_dir": missing}),
            "WORKING_DIR_UNUSABLE",
            "working-dir-unusable",
        ),
        (
            json!({"command": "echo a", "working_dir": a_file}),
            "WORKING_DIR_UNUSABLE",
            "working-dir-unusable",
        ),
    ];
    if cfg!(windows) {
        // `cmd /c` runs the first line and drops the rest, or drops a lone
        // carriage return and joins what stood on either side of it.
        for command in [
            "echo one\necho two",
            "echo one\r\necho two",
            "echo one\recho two",
            "(\necho one\n)",
        ] {
            cases.push((
                json!({ "command": command }),
                "MULTILINE_COMMAND",
                "multiline-command",
            ));
        }
    }
    cases
}

#[tokio::test(flavor = "multi_thread")]
async fn execute_refuses_what_it_cannot_run_as_written() {
    let state = AppState::new();
    let session = new_session(&state).await;

    for (request, code, _) in unrunnable() {
        for uri in [
            "/api/v1/execute".to_string(),
            format!("/api/v1/sessions/{session}/execute"),
        ] {
            let (status, body) = call(&state, Method::POST, &uri, request.clone()).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{uri} {request}: {body}"
            );
            assert_eq!(body["code"], code, "{uri} {request}: {body}");
            assert!(body["message"].as_str().is_some_and(|m| !m.is_empty()));
        }
    }

    // A refusal leaves the session as it was: idle, with nothing counted.
    let uri = format!("/api/v1/sessions/{session}/execute");
    let (status, body) = call(&state, Method::POST, &uri, json!({"command": "echo ok"})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, status_body) = call(
        &state,
        Method::GET,
        &format!("/api/v1/sessions/{session}"),
        Value::Null,
    )
    .await;
    assert_eq!(status_body["execution_count"], 1, "{status_body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn starting_a_process_refuses_what_it_cannot_run_as_written() {
    let state = AppState::new();

    for (request, _, code) in unrunnable() {
        let (status, body) = call(&state, Method::POST, "/api/v1/processes", request.clone()).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{request}: {body}"
        );
        assert_eq!(body["error"], code, "{request}: {body}");
    }

    let (_, listed) = call(&state, Method::GET, "/api/v1/processes", Value::Null).await;
    assert_eq!(listed["processes"], json!([]), "a refusal starts nothing");
}

/// Line breaks around a single command line are not a second command.
#[tokio::test(flavor = "multi_thread")]
async fn line_breaks_around_one_command_are_accepted() {
    let state = AppState::new();
    for command in ["echo one\n", "echo one\r\n\r\n", "\necho one"] {
        let (status, body) = call(
            &state,
            Method::POST,
            "/api/v1/execute",
            json!({ "command": command }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{command:?}: {body}");
        assert!(
            body["stdout"].as_str().unwrap().contains("one"),
            "{command:?}: {body}"
        );
    }
}

/// `sh -c` runs every line, so there is nothing to refuse.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_unix_shell_runs_every_line() {
    let state = AppState::new();
    let (status, body) = call(
        &state,
        Method::POST,
        "/api/v1/execute",
        json!({"command": "echo one\necho two"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["stdout"], "one\ntwo\n", "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_names_the_limits_the_command_ran_under() {
    let state = AppState::new();

    // Nothing asked for: the defaults.
    let (_, body) = call(
        &state,
        Method::POST,
        "/api/v1/execute",
        json!({"command": "echo one"}),
    )
    .await;
    assert_eq!(body["timeout_secs"], 30, "{body}");
    assert_eq!(body["max_output_bytes"], 1024 * 1024, "{body}");

    // More than the server gives: what it gives instead.
    let (_, body) = call(
        &state,
        Method::POST,
        "/api/v1/execute",
        json!({"command": "echo one", "timeout_secs": 9999, "max_output_bytes": u64::MAX}),
    )
    .await;
    assert_eq!(body["timeout_secs"], 300, "{body}");
    assert_eq!(body["max_output_bytes"], 8 * 1024 * 1024, "{body}");

    // Less than the floor, and an amount taken as asked.
    let (_, body) = call(
        &state,
        Method::POST,
        "/api/v1/execute",
        json!({"command": "echo one", "timeout_secs": 0, "max_output_bytes": 2}),
    )
    .await;
    assert_eq!(body["timeout_secs"], 1, "{body}");
    assert_eq!(body["max_output_bytes"], 2, "{body}");
}

/// Nothing ran, so the trail has nothing to say about it.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_command_leaves_no_audit_entry() {
    let trail = tempfile::NamedTempFile::new().unwrap();
    let state = AppState::new().with_audit(Arc::new(AuditSink::file(trail.path()).unwrap()));

    for uri in ["/api/v1/execute", "/api/v1/processes"] {
        let (status, body) = call(&state, Method::POST, uri, json!({"command": ""})).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{uri}: {body}");
    }
    assert_eq!(std::fs::read_to_string(trail.path()).unwrap(), "");

    // The trail is being written: a command that runs does leave an entry.
    call(
        &state,
        Method::POST,
        "/api/v1/execute",
        json!({"command": "echo one"}),
    )
    .await;
    assert!(std::fs::read_to_string(trail.path())
        .unwrap()
        .contains("echo one"));
}

/// A directory the account may not enter cannot be started in either.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_directory_that_cannot_be_entered_is_refused() {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), Permissions::from_mode(0o000)).unwrap();
    // A privileged account enters it regardless: nothing to refuse then.
    if std::fs::read_dir(dir.path()).is_ok() {
        return;
    }

    let state = AppState::new();
    let request = json!({"command": "echo a", "working_dir": dir.path()});
    let executed = call(&state, Method::POST, "/api/v1/execute", request.clone()).await;
    let started = call(&state, Method::POST, "/api/v1/processes", request).await;
    std::fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();

    assert_eq!(
        executed.0,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        executed.1
    );
    assert_eq!(executed.1["code"], "WORKING_DIR_UNUSABLE", "{}", executed.1);
    assert_eq!(started.0, StatusCode::UNPROCESSABLE_ENTITY, "{}", started.1);
    assert_eq!(started.1["error"], "working-dir-unusable", "{}", started.1);
}
