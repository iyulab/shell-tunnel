//! API integration tests.
//!
//! These tests verify the complete API flow end-to-end using axum's test utilities.

mod common;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use serde_json::{json, Value};
use shell_tunnel::api::{create_secure_router, AppState, SecurityConfig};
use tower::ServiceExt;

/// Helper to create a JSON request.
fn json_request(method: Method, uri: &str, body: Option<Value>) -> Request<Body> {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");

    match body {
        Some(json) => builder.body(Body::from(json.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    }
}

/// Helper to extract body as string.
async fn response_text(response: axum::response::Response) -> String {
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8_lossy(&body).to_string()
}

/// Helper to extract JSON from response.
async fn response_json(response: axum::response::Response) -> Value {
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap_or(Value::Null)
}

// ============================================================================
// Health & Info Tests
// ============================================================================

#[tokio::test]
async fn test_health_endpoint() {
    let app = common::plain_app(AppState::new());

    let response = app
        .oneshot(json_request(Method::GET, "/health", None))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_text(response).await, "OK");
}

#[tokio::test]
async fn test_api_info_endpoint() {
    let state = AppState::new();
    let app = common::plain_app(state);

    // Try both with and without trailing slash
    let response = app
        .oneshot(json_request(Method::GET, "/api/v1", None))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let json = response_json(response).await;
    assert_eq!(json["name"], "shell-tunnel");
    assert_eq!(json["status"], "running");
}

// ============================================================================
// Session Management Tests
// ============================================================================

#[tokio::test]
async fn test_list_sessions_empty() {
    let state = AppState::new();
    let app = common::plain_app(state);

    let response = app
        .oneshot(json_request(Method::GET, "/api/v1/sessions", None))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let json = response_json(response).await;
    assert!(json["sessions"].is_array());
    assert_eq!(json["count"], 0);
}

#[tokio::test]
async fn test_create_session() {
    let state = AppState::new();
    let app = common::plain_app(state);

    let response = app
        .oneshot(json_request(
            Method::POST,
            "/api/v1/sessions",
            Some(json!({})),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);

    let json = response_json(response).await;
    // session_id is u64, session_id_str is the string version
    assert!(json["session_id"].is_u64());
    assert!(json["session_id_str"].is_string());
}

/// Create takes no fields at all, and says so rather than accepting them.
///
/// All three once existed and none of them ever reached a command: `shell` was
/// documented as ignored, while `working_dir` and `env` were documented as
/// taking effect and did not. Accepting them again would restore a body that
/// reads as configuration and configures nothing.
#[tokio::test]
async fn a_session_create_refuses_every_field_it_used_to_ignore() {
    for field in [
        json!({"shell": "bash"}),
        json!({"working_dir": "/tmp"}),
        json!({"env": {"MY_VAR": "my_value"}}),
    ] {
        let app = common::plain_app(AppState::new());
        let response = app
            .oneshot(json_request(
                Method::POST,
                "/api/v1/sessions",
                Some(field.clone()),
            ))
            .await
            .unwrap();

        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{field} should be refused, not accepted and dropped"
        );
    }
}

/// A route that takes no fields should not insist on a body carrying none.
///
/// This is the plain `curl -X POST .../sessions` shape: no body and no
/// content type. Declaring `application/json` and then sending nothing is a
/// different thing and still a refusal — the caller said a body was coming.
#[tokio::test]
async fn a_session_can_be_created_without_a_request_body() {
    let app = common::plain_app(AppState::new());

    let bodyless = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/sessions")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(bodyless).await.unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);
}

/// Status reports whether a command is in flight, and nothing that governs
/// nothing.
///
/// `working_dir` used to be echoed back from creation while having no bearing
/// on where anything ran, and `state` published a four-value internal enum of
/// which two values this API can never return.
#[tokio::test]
async fn a_session_status_reports_running_and_not_a_working_directory() {
    let app = common::plain_app(AppState::new());

    let created = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/api/v1/sessions",
            Some(json!({})),
        ))
        .await
        .unwrap();
    let id = response_json(created).await["session_id"].as_u64().unwrap();

    let status = app
        .oneshot(json_request(
            Method::GET,
            &format!("/api/v1/sessions/{id}"),
            None,
        ))
        .await
        .unwrap();

    let json = response_json(status).await;
    assert_eq!(json["running"], json!(false));
    assert!(
        json.get("working_dir").is_none(),
        "status still carries working_dir: {json}"
    );
    assert!(
        json.get("state").is_none(),
        "status still publishes the internal state enum: {json}"
    );
}

/// `running` carries the one fact `idle_seconds` cannot: the executor touches
/// the session when a command *starts* as well as when it ends, so a session
/// two seconds into a command and one idle for two seconds report the same
/// `idle_seconds`.
#[tokio::test]
async fn a_session_reports_running_while_a_command_is_in_flight() {
    let app = common::plain_app(AppState::new());

    let created = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/api/v1/sessions",
            Some(json!({})),
        ))
        .await
        .unwrap();
    let id = response_json(created).await["session_id"].as_u64().unwrap();

    let slow = if cfg!(windows) {
        "ping -n 4 127.0.0.1"
    } else {
        "sleep 2"
    };
    let executing = app.clone();
    let in_flight = tokio::spawn(async move {
        executing
            .oneshot(json_request(
                Method::POST,
                &format!("/api/v1/sessions/{id}/execute"),
                Some(json!({ "command": slow })),
            ))
            .await
            .unwrap()
    });

    tokio::time::sleep(std::time::Duration::from_millis(400)).await;

    let status = app
        .oneshot(json_request(
            Method::GET,
            &format!("/api/v1/sessions/{id}"),
            None,
        ))
        .await
        .unwrap();
    let json = response_json(status).await;
    assert_eq!(
        json["running"],
        json!(true),
        "a session with a command in flight reported {json}"
    );

    in_flight.await.unwrap();
}

/// Until this cycle, `SessionSummary` (the list view) carried neither
/// `execution_count` nor `last_exit_code` while `SessionStatusResponse` (the
/// detail view) carried both — an asymmetry observed live (2026-08-05) and
/// left undecided since for the first field, discovered as the same pattern
/// while fixing it. The list entry now carries the same values the detail
/// view would report for the same session, read from the same in-memory
/// `Session`.
#[tokio::test]
async fn a_session_list_entry_carries_the_same_execution_count_as_its_detail() {
    let app = common::plain_app(AppState::new());

    let created = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/api/v1/sessions",
            Some(json!({})),
        ))
        .await
        .unwrap();
    let id = response_json(created).await["session_id"].as_u64().unwrap();

    app.clone()
        .oneshot(json_request(
            Method::POST,
            &format!("/api/v1/sessions/{id}/execute"),
            Some(json!({ "command": "echo hi" })),
        ))
        .await
        .unwrap();

    let list = app
        .clone()
        .oneshot(json_request(Method::GET, "/api/v1/sessions", None))
        .await
        .unwrap();
    let list_json = response_json(list).await;
    let entry = &list_json["sessions"][0];
    assert_eq!(entry["session_id"], json!(id));
    assert_eq!(
        entry["execution_count"],
        json!(1),
        "list entry did not carry execution_count: {entry}"
    );
    assert_eq!(
        entry["last_exit_code"],
        json!(0),
        "list entry did not carry last_exit_code: {entry}"
    );

    let detail = app
        .oneshot(json_request(
            Method::GET,
            &format!("/api/v1/sessions/{id}"),
            None,
        ))
        .await
        .unwrap();
    let detail_json = response_json(detail).await;
    assert_eq!(
        entry["execution_count"], detail_json["execution_count"],
        "list and detail disagree on execution_count: list={entry} detail={detail_json}"
    );
    assert_eq!(
        entry["last_exit_code"], detail_json["last_exit_code"],
        "list and detail disagree on last_exit_code: list={entry} detail={detail_json}"
    );
}

/// Before any command has run, `last_exit_code` is absent — omitted, not
/// `null` — the same as `SessionStatusResponse::last_exit_code` on the
/// detail view (`#[serde(skip_serializing_if = "Option::is_none")]` on both).
#[tokio::test]
async fn a_session_list_entry_omits_last_exit_code_before_any_command_runs() {
    let app = common::plain_app(AppState::new());

    app.clone()
        .oneshot(json_request(
            Method::POST,
            "/api/v1/sessions",
            Some(json!({})),
        ))
        .await
        .unwrap();

    let list = app
        .oneshot(json_request(Method::GET, "/api/v1/sessions", None))
        .await
        .unwrap();
    let list_json = response_json(list).await;
    let entry = &list_json["sessions"][0];
    assert!(
        entry.get("last_exit_code").is_none(),
        "last_exit_code must be omitted, not null, before any command runs: {entry}"
    );
}

#[tokio::test]
async fn test_get_session_not_found() {
    let state = AppState::new();
    let app = common::plain_app(state);

    let response = app
        .oneshot(json_request(Method::GET, "/api/v1/sessions/99999", None))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_delete_session_not_found() {
    let state = AppState::new();
    let app = common::plain_app(state);

    let response = app
        .oneshot(json_request(Method::DELETE, "/api/v1/sessions/99999", None))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

// ============================================================================
// Execution Tests
// ============================================================================

/// Ignored until 0.20.0 as "Requires PTY execution". It never did: `/execute`
/// has run its command in a piped `cmd /c` / `sh -c` since execution moved off
/// the PTY module, and that module is now gone. Ran green under `--ignored`
/// before the gate came off.
#[tokio::test]
async fn test_execute_oneshot() {
    let state = AppState::new();
    let app = common::plain_app(state);

    let response = app
        .oneshot(json_request(
            Method::POST,
            "/api/v1/execute",
            Some(json!({
                "command": "echo hello"
            })),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

/// `stdin` reaches the command, and the response reports stdout and stderr
/// apart as well as together.
#[tokio::test]
async fn an_execute_takes_stdin_and_reports_each_stream() {
    #[cfg(windows)]
    let command = r#"findstr "^" & echo to_err 1>&2"#;
    #[cfg(unix)]
    let command = "cat; echo to_err 1>&2";

    let app = common::plain_app(AppState::new());
    let response = app
        .oneshot(json_request(
            Method::POST,
            "/api/v1/execute",
            Some(json!({ "command": command, "stdin": "from_stdin
" })),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;

    let stdout = body["stdout"].as_str().expect("stdout is a string");
    let stderr = body["stderr"].as_str().expect("stderr is a string");
    assert!(
        stdout.contains("from_stdin") && !stdout.contains("to_err"),
        "{body}"
    );
    assert!(
        stderr.contains("to_err") && !stderr.contains("from_stdin"),
        "{body}"
    );
    let output = body["output"].as_str().unwrap();
    assert!(
        output.contains("from_stdin") && output.contains("to_err"),
        "{body}"
    );
    assert_eq!(body["stdin_written"], 11, "{body}");
}

/// The session route reads the same body: `stdin` is not a one-shot-only field.
#[tokio::test]
async fn a_session_execute_takes_stdin_too() {
    let app = common::plain_app(AppState::new());
    let created = response_json(
        app.clone()
            .oneshot(json_request(
                Method::POST,
                "/api/v1/sessions",
                Some(json!({})),
            ))
            .await
            .unwrap(),
    )
    .await;
    let id = created["session_id"].as_u64().expect("session id");

    #[cfg(windows)]
    let command = r#"findstr "^""#;
    #[cfg(unix)]
    let command = "cat";
    let response = app
        .oneshot(json_request(
            Method::POST,
            &format!("/api/v1/sessions/{id}/execute"),
            Some(json!({ "command": command, "stdin": "session_input
" })),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response_json(response).await;
    assert!(
        body["stdout"].as_str().unwrap().contains("session_input"),
        "{body}"
    );
}

/// Without `stdin` the field is absent rather than zero: zero would claim the
/// command was given input and took none of it.
#[tokio::test]
async fn an_execute_without_stdin_omits_stdin_written() {
    let app = common::plain_app(AppState::new());
    let response = app
        .oneshot(json_request(
            Method::POST,
            "/api/v1/execute",
            Some(json!({ "command": "echo hi" })),
        ))
        .await
        .unwrap();
    let body = response_json(response).await;
    assert!(body.get("stdin_written").is_none(), "{body}");
    assert!(body["stdout"].as_str().unwrap().contains("hi"), "{body}");
    assert_eq!(body["stderr"], "", "{body}");
}

// ============================================================================
// Error Handling Tests
// ============================================================================

#[tokio::test]
async fn test_invalid_json_body() {
    let state = AppState::new();
    let app = common::plain_app(state);

    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/sessions")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{ invalid json }"))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    // Should return 422 Unprocessable Entity for invalid JSON
    assert!(response.status().is_client_error());
}

#[tokio::test]
async fn test_method_not_allowed() {
    let state = AppState::new();
    let app = common::plain_app(state);

    let response = app
        .oneshot(json_request(Method::PUT, "/health", None))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn test_not_found_route() {
    let state = AppState::new();
    let app = common::plain_app(state);

    let response = app
        .oneshot(json_request(Method::GET, "/nonexistent", None))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

// ============================================================================
// Security Unit Tests (no server required)
// ============================================================================

#[test]
fn test_security_config_creation() {
    use shell_tunnel::api::SecurityConfig;

    let config = SecurityConfig::secure().with_api_key("test-key");
    assert!(config.auth.enabled);
    assert_eq!(config.api_keys.len(), 1);
}

#[test]
fn test_security_config_development() {
    use shell_tunnel::api::SecurityConfig;

    let config = SecurityConfig::development();
    assert!(!config.auth.enabled);
    assert!(config.rate_limit.enabled);
}

#[test]
fn test_api_key_store_validation() {
    use shell_tunnel::security::{ApiKeyStore, AuthConfig};

    let store = ApiKeyStore::new(AuthConfig::default());
    store.add_key("valid-key");

    assert!(store.is_valid("valid-key"));
    assert!(!store.is_valid("invalid-key"));
}

#[test]
fn test_command_validator_basics() {
    use shell_tunnel::security::{CommandValidator, ValidationConfig};

    let validator = CommandValidator::new(ValidationConfig::default());

    // Valid commands
    assert!(validator.validate_command("ls -la").is_ok());
    assert!(validator.validate_command("echo hello").is_ok());

    // Invalid commands
    assert!(validator.validate_command("").is_err());
    assert!(validator.validate_command("   ").is_err());
}

#[test]
fn test_dangerous_command_detection() {
    use shell_tunnel::security::{CommandValidator, ValidationConfig};

    let validator = CommandValidator::new(ValidationConfig::default());

    // Dangerous patterns should be blocked
    assert!(validator.validate_command("rm -rf /").is_err());
    assert!(validator.validate_command(":(){ :|:& };:").is_err());
    assert!(validator.validate_command("shutdown -h now").is_err());
}

// ============================================================================
// CORS Tests
// ============================================================================

/// Build a cross-origin preflight (OPTIONS) request, as a browser would send
/// before a cross-origin JSON POST to the execute endpoint.
fn cors_preflight(uri: &str) -> Request<Body> {
    Request::builder()
        .method(Method::OPTIONS)
        .uri(uri)
        .header(header::ORIGIN, "http://evil.test")
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "content-type")
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn test_cors_restrictive_by_default() {
    // Default build must emit no permissive CORS headers, so a browser preflight
    // for a cross-origin execute POST is not approved.
    let app = common::plain_app(AppState::new());

    let response = app
        .oneshot(cors_preflight("/api/v1/execute"))
        .await
        .unwrap();

    assert!(
        response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "default build must not emit Access-Control-Allow-Origin"
    );
}

#[tokio::test]
async fn test_cors_allow_any_opt_in() {
    // With the opt-in enabled, the preflight is approved with a wildcard origin.
    let state = AppState::new();
    let (app, _store, _rl) =
        create_secure_router(state, SecurityConfig::development().with_cors_allow_any());

    let response = app
        .oneshot(cors_preflight("/api/v1/execute"))
        .await
        .unwrap();

    let acao = response
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .expect("opt-in must emit Access-Control-Allow-Origin");
    assert_eq!(acao, "*");
}

// ============================================================================
// Authentication Property Tests
// ============================================================================
//
// These assert the *enforcement* behavior of the secure router end-to-end
// (through `auth_middleware`), not just the key-store unit logic: a request
// with no/invalid Bearer key is rejected with 401, a valid key passes through,
// and `/health` stays exempt even when auth is on. The unit tests above only
// cover `ApiKeyStore::is_valid`; nothing exercised the middleware's HTTP
// contract until now.

/// Build a secure router from `config` with mock connection info attached.
///
/// The secure stack includes `rate_limit_middleware`, which extracts
/// `ConnectInfo<SocketAddr>`. A bare `oneshot` request carries no connection
/// info, so we attach a `MockConnectInfo` layer — the canonical axum idiom for
/// driving connect-info middleware in tests (matches how `serve` supplies it
/// via `into_make_service_with_connect_info` in production). The fixed mock IP
/// also means every request in a test shares one rate-limit bucket.
fn secure_app_from(config: SecurityConfig) -> axum::Router {
    use axum::extract::connect_info::MockConnectInfo;
    use std::net::SocketAddr;

    let state = AppState::new();
    let (app, _store, _rl) = create_secure_router(state, config);
    app.layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 8080))))
}

/// Build a secure router (auth on) pre-registered with `key`.
///
/// Uses `RateLimitConfig::default()` (100 req/window) via `secure()`, so the
/// handful of requests each test issues cannot trip the rate limiter.
fn secure_app_with_key(key: &str) -> axum::Router {
    secure_app_from(SecurityConfig::secure().with_api_key(key))
}

/// A GET request carrying an optional `Authorization: Bearer <key>` header.
fn get_with_auth(uri: &str, bearer: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method(Method::GET).uri(uri);
    if let Some(key) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {key}"));
    }
    builder.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn test_auth_rejects_missing_key() {
    // Auth enabled, no Authorization header -> 401 (not reaching the handler).
    let app = secure_app_with_key("secret-key");

    let response = app
        .oneshot(get_with_auth("/api/v1/sessions", None))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_auth_rejects_wrong_key() {
    // Auth enabled, wrong Bearer key -> 401.
    let app = secure_app_with_key("secret-key");

    let response = app
        .oneshot(get_with_auth("/api/v1/sessions", Some("wrong-key")))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_auth_accepts_valid_key() {
    // Auth enabled, correct Bearer key -> request reaches the handler (200).
    // Target /sessions (no PTY) rather than /execute so the happy path does not
    // require command execution.
    let app = secure_app_with_key("secret-key");

    let response = app
        .oneshot(get_with_auth("/api/v1/sessions", Some("secret-key")))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let json = response_json(response).await;
    assert_eq!(json["count"], 0);
}

#[tokio::test]
async fn test_auth_exempts_health() {
    // `/health` must stay reachable without a key even when auth is enabled,
    // so liveness probes never require credentials (auth.rs bypasses /health).
    let app = secure_app_with_key("secret-key");

    let response = app.oneshot(get_with_auth("/health", None)).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response_text(response).await, "OK");
}

// ============================================================================
// Capability Authorization Property Tests
// ============================================================================
//
// Assert the *capability enforcement* of the scope-aware middleware (spec §3/§5):
// a valid but under-privileged token gets 403 on a route requiring a capability
// it lacks, passes (2xx) on a route it holds, and always passes authenticated-
// only routes. Wildcard/legacy tokens satisfy everything. This is distinct from
// the 401 auth tests above (missing/invalid token) — here the token IS valid.

/// Build a secure router pre-registered with a fine-grained `token` holding
/// exactly `caps`, with mock connection info attached for the rate limiter.
fn secure_app_with_token(token: &str, caps: &[&str]) -> axum::Router {
    use axum::extract::connect_info::MockConnectInfo;
    use shell_tunnel::security::CapabilitySet;
    use std::net::SocketAddr;

    let state = AppState::new();
    let (app, store, _rl) = create_secure_router(state, SecurityConfig::secure());
    let capset: CapabilitySet = caps.iter().copied().collect();
    store.add_key_with_capabilities(token, capset, "test");
    app.layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 8080))))
}

/// A request with method/uri and a `Bearer <token>` header (JSON content type).
fn authed_request(method: Method, uri: &str, token: &str, body: Option<Value>) -> Request<Body> {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    match body {
        Some(json) => builder.body(Body::from(json.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    }
}

#[tokio::test]
async fn test_capability_allows_held_capability() {
    // A token holding `session.read` may list sessions (GET requires session.read).
    let app = secure_app_with_token("reader", &["session.read"]);

    let response = app
        .oneshot(authed_request(
            Method::GET,
            "/api/v1/sessions",
            "reader",
            None,
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_capability_forbids_missing_capability() {
    // The same read-only token may NOT create a session (POST requires
    // session.manage) — valid token, insufficient capability → 403 (not 401).
    let app = secure_app_with_token("reader", &["session.read"]);

    let response = app
        .oneshot(authed_request(
            Method::POST,
            "/api/v1/sessions",
            "reader",
            Some(json!({})),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_capability_manage_token_creates_session() {
    // A token holding `session.manage` may create a session (201).
    let app = secure_app_with_token("manager", &["session.manage"]);

    let response = app
        .oneshot(authed_request(
            Method::POST,
            "/api/v1/sessions",
            "manager",
            Some(json!({})),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn test_authenticated_only_route_passes_any_valid_token() {
    // `GET /api/v1` requires no specific capability — any valid token passes,
    // even one holding zero capabilities.
    let app = secure_app_with_token("empty", &[]);

    let response = app
        .oneshot(authed_request(Method::GET, "/api/v1", "empty", None))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_zero_capability_token_forbidden_on_capability_route() {
    // A valid token holding no capabilities is 403 on any capability-gated route.
    let app = secure_app_with_token("empty", &[]);

    let response = app
        .oneshot(authed_request(
            Method::GET,
            "/api/v1/sessions",
            "empty",
            None,
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_security_config_with_capabilities_scopes_registered_key() {
    // Exercise the full wiring path: SecurityConfig::with_capabilities ->
    // create_secure_router registers the key scoped (not full-control), so the
    // key is 403 on a route requiring a capability outside its set.
    use axum::extract::connect_info::MockConnectInfo;
    use shell_tunnel::security::CapabilitySet;
    use std::net::SocketAddr;

    let caps: CapabilitySet = ["session.read"].into_iter().collect();
    let config = SecurityConfig::secure()
        .with_api_key("scoped-key")
        .with_capabilities(caps);
    let (app, _store, _rl) = create_secure_router(AppState::new(), config);
    let app = app.layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 8080))));

    // Holds session.read -> list is 200.
    let ok = app
        .clone()
        .oneshot(authed_request(
            Method::GET,
            "/api/v1/sessions",
            "scoped-key",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    // Lacks session.manage -> create is 403 (scoped, not full-control).
    let forbidden = app
        .oneshot(authed_request(
            Method::POST,
            "/api/v1/sessions",
            "scoped-key",
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_legacy_wildcard_key_satisfies_every_route() {
    // A legacy `--api-key` maps to full-control (wildcard): it must pass every
    // capability-gated route, so no existing consumer can hit a 403 (spec §4).
    let app = secure_app_with_key("legacy");

    // Wildcard passes a manage-gated route.
    let created = app
        .clone()
        .oneshot(authed_request(
            Method::POST,
            "/api/v1/sessions",
            "legacy",
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);

    // ...and a read-gated route.
    let listed = app
        .oneshot(authed_request(
            Method::GET,
            "/api/v1/sessions",
            "legacy",
            None,
        ))
        .await
        .unwrap();
    assert_eq!(listed.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_ws_route_enforces_exec_capability() {
    // The WebSocket routes require `exec`. Capability enforcement happens in the
    // middleware, before the WebSocketUpgrade extractor runs, so a token lacking
    // `exec` is rejected with 403 on a plain GET to the WS path — no upgrade needed.
    let app = secure_app_with_token("reader", &["session.read"]);

    for path in ["/api/v1/ws", "/api/v1/sessions/1/ws"] {
        let response = app
            .clone()
            .oneshot(authed_request(Method::GET, path, "reader", None))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "WS path {path} must be 403 for a non-exec token"
        );
    }
}

#[tokio::test]
async fn test_ws_route_passes_auth_for_exec_capability() {
    // A token holding `exec` clears the auth/capability layer on the WS route;
    // the request then fails only at the upgrade step (missing WS headers), i.e.
    // it is neither 401 nor 403 — proving the middleware let it through.
    let app = secure_app_with_token("runner", &["exec"]);

    let response = app
        .oneshot(authed_request(Method::GET, "/api/v1/ws", "runner", None))
        .await
        .unwrap();

    assert_ne!(response.status(), StatusCode::UNAUTHORIZED);
    assert_ne!(response.status(), StatusCode::FORBIDDEN);
}

// ============================================================================
// Rate Limit Property Tests
// ============================================================================
//
// Assert the *enforcement* behavior of `rate_limit_middleware` through the
// secure router: once an IP exceeds its window budget the response is 429 with
// a `Retry-After` header. Prior coverage only checked config values, never the
// HTTP contract. Auth is disabled here to isolate the rate-limit behavior.

#[tokio::test]
async fn test_rate_limit_returns_429_past_threshold() {
    use shell_tunnel::security::RateLimitConfig;

    // 2 requests / 60s window from one IP; auth off so 200s aren't gated on keys.
    let mut config = SecurityConfig::development();
    config.rate_limit = RateLimitConfig::custom(2, 60);
    let app = secure_app_from(config);

    // The first two requests are within budget.
    for _ in 0..2 {
        let response = app
            .clone()
            .oneshot(json_request(Method::GET, "/api/v1/sessions", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    // The third exceeds the window budget -> 429 with a Retry-After hint.
    let response = app
        .oneshot(json_request(Method::GET, "/api/v1/sessions", None))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        response.headers().get("Retry-After").is_some(),
        "429 response must carry a Retry-After header"
    );
}

#[tokio::test]
async fn test_rate_limit_exempts_health() {
    use shell_tunnel::security::RateLimitConfig;

    // `/health` bypasses the rate limiter (rate_limit.rs), so it stays available
    // for liveness probes even after the budget for other routes is exhausted.
    let mut config = SecurityConfig::development();
    config.rate_limit = RateLimitConfig::custom(1, 60);
    let app = secure_app_from(config);

    // Exhaust the budget on a non-health route (2nd is 429).
    let _ = app
        .clone()
        .oneshot(json_request(Method::GET, "/api/v1/sessions", None))
        .await
        .unwrap();
    let limited = app
        .clone()
        .oneshot(json_request(Method::GET, "/api/v1/sessions", None))
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);

    // /health is still 200 despite the exhausted bucket.
    let health = app
        .oneshot(json_request(Method::GET, "/health", None))
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
}

/// A server started without a rate limit does not advertise one.
///
/// It used to answer `X-RateLimit-Limit: 100 / X-RateLimit-Remaining: 100` on
/// every response, a budget that nothing was counting and nothing would ever
/// enforce — the counter simply sat at 100 forever. A client pacing itself by
/// the header would throttle to a limit that does not exist. Saying nothing is
/// the honest answer; the header is optional, the assurance was not true.
#[tokio::test]
async fn a_disabled_limiter_advertises_no_budget() {
    use shell_tunnel::security::RateLimitConfig;

    let mut config = SecurityConfig::development();
    config.rate_limit = RateLimitConfig::disabled();
    let app = secure_app_from(config);

    let response = app
        .oneshot(json_request(Method::GET, "/api/v1/sessions", None))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers().get("X-RateLimit-Limit").is_none(),
        "a disabled limiter must not advertise a limit"
    );
    assert!(
        response.headers().get("X-RateLimit-Remaining").is_none(),
        "a disabled limiter must not advertise a remaining count"
    );
}

/// A refusal the limiter *did* make says zero, and says it as its own.
///
/// The companion to `a_429_from_elsewhere_is_not_given_a_spare_count` in
/// `tests/relay_data_e2e.rs`, which covers the other half — a `429` this
/// limiter merely allowed through.
#[tokio::test]
async fn a_refusal_this_limiter_made_reports_zero() {
    use shell_tunnel::security::RateLimitConfig;

    let mut config = SecurityConfig::development();
    config.rate_limit = RateLimitConfig::custom(1, 60);
    let app = secure_app_from(config);

    let _ = app
        .clone()
        .oneshot(json_request(Method::GET, "/api/v1/sessions", None))
        .await
        .unwrap();
    let refused = app
        .oneshot(json_request(Method::GET, "/api/v1/sessions", None))
        .await
        .unwrap();

    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.headers().get("X-RateLimit-Remaining").unwrap(), "0");
    assert_eq!(refused.headers().get("X-RateLimit-Limit").unwrap(), "1");
}

/// The other side of the same rule: an *enabled* limiter still reports itself.
///
/// Paired with the test above deliberately. The fix for the disabled case is a
/// suppression, and a suppression that goes one step too far would silently
/// remove the headers §8 of the operating guide tells callers to read.
#[tokio::test]
async fn an_enabled_limiter_reports_its_budget() {
    use shell_tunnel::security::RateLimitConfig;

    let mut config = SecurityConfig::development();
    config.rate_limit = RateLimitConfig::custom(5, 60);
    let app = secure_app_from(config);

    let response = app
        .oneshot(json_request(Method::GET, "/api/v1/sessions", None))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("X-RateLimit-Limit").unwrap(),
        "5",
        "the limit is the configured budget"
    );
    assert_eq!(
        response.headers().get("X-RateLimit-Remaining").unwrap(),
        "4",
        "one of five requests has been spent"
    );
}

/// The body ceiling that keeps a refusal from being answered on an unread
/// request body (`drain_request_body_middleware`) is user-facing twice over:
/// the status a caller gets past it, and the sentence explaining it. Nothing
/// asserted on either, and this repo has shipped four user-facing strings that
/// no test read back.
///
/// Two configurations are checked — the development one every handler test
/// uses and the default one a server starts with. The guard is attached in one
/// place (`seal`), shared by whatever layers are stacked under it; checking more
/// than one stack is what would catch a layer that answers before it.
#[tokio::test]
async fn a_body_past_the_ceiling_is_refused_before_it_is_read_by_either_configuration() {
    // One byte past `fs::MAX_CHUNK_SIZE`, the largest body any route accepts.
    let past_the_ceiling = || vec![0_u8; 8 * 1024 * 1024 + 1];

    for (name, router) in [
        ("development", common::plain_app(AppState::new())),
        (
            "default",
            create_secure_router(AppState::new(), SecurityConfig::default()).0,
        ),
    ] {
        let response = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/execute")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(past_the_ceiling()))
                    .expect("request"),
            )
            .await
            .expect("response");

        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{name}");
        assert_eq!(
            response_text(response).await,
            "request body exceeds the server's ceiling",
            "{name}"
        );
    }
}

/// The other half of the same guard, and the half that actually fixes the
/// defect: a body *under* the ceiling but over a route's own limit must reach
/// that route's refusal — the middleware reads it off the socket and hands it
/// on, rather than short-circuiting it.
#[tokio::test]
async fn a_body_under_the_ceiling_still_reaches_the_route_that_refuses_it() {
    // The no-security constructor on purpose: on the secure one this body is
    // under the ceiling, so it passes the middleware and is then refused by
    // authentication — which would prove nothing about the route's own limit.
    // That it gets that far is itself the point of the test above.
    let response = common::plain_app(AppState::new())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/execute")
                .header(header::CONTENT_TYPE, "application/json")
                // Over `/execute`'s 2 MiB default, under the 8 MiB ceiling.
                .body(Body::from(vec![0_u8; 3 * 1024 * 1024]))
                .expect("request"),
        )
        .await
        .expect("response");

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    // Not the middleware's sentence: this refusal came from the route.
    assert_ne!(
        response_text(response).await,
        "request body exceeds the server's ceiling"
    );
}

/// The route table and the outermost guard are each written once.
///
/// Both public constructors used to spell out every route and attach
/// `drain_request_body_middleware` themselves. Two copies of a route table can
/// only be kept equal by reading both, and `RequiredCapability::for_route` maps
/// matched-path strings — a route present in one copy and not the other would
/// authenticate in one router and 404 in the other, silently. The guard was
/// worse: adding it meant adding it twice, and it was added twice (0.24.0).
///
/// A structural pin over a rule the compiler cannot see, in the same shape as
/// `execution_takes_its_deadline_from_one_bounded_place`: counting strings in
/// source is name-dependent and a doc comment can trip it, but that direction
/// is loud, and the split this guards against would otherwise compile quietly.
#[test]
fn the_route_table_and_the_outermost_guard_are_written_once() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api/router.rs");
    let source = std::fs::read_to_string(&path).expect("source file is readable");

    assert_eq!(
        source.matches(".route(\"/health\"").count(),
        1,
        "the route table is written in one place (`routes()`); a second `/health` \
         means a constructor grew a table of its own again"
    );
    assert_eq!(
        source.matches(".nest(\"/api/v1\"").count(),
        1,
        "same rule for the API mount point"
    );
    assert_eq!(
        // No trailing `\n` in the pattern: a source file checked out with
        // CRLF line endings (every Windows runner, by git's own default)
        // carries `\r` before that newline, so a pattern ending in a bare
        // `\n` never matches there and this assertion sees 0 instead of 1 —
        // discovered when this exact line was the one CI job that failed.
        source.matches("drain_request_body_middleware,").count(),
        1,
        "the outermost guard is attached in one place (`seal()`); each public \
         constructor ends by calling it rather than layering the guard itself"
    );
}

// ---------------------------------------------------------------------------
// Activity gauge and update latch
// ---------------------------------------------------------------------------

/// A command long enough that "it is still running" is observed rather than
/// raced: the margin is bought in the command, not in a tolerance.
fn long_command() -> &'static str {
    if cfg!(windows) {
        "ping -n 9 127.0.0.1"
    } else {
        "sleep 8"
    }
}

/// Start `long_command` in a fresh one-shot request and return once the
/// server has had time to begin it.
async fn start_long_command(app: &axum::Router) -> tokio::task::JoinHandle<StatusCode> {
    let app = app.clone();
    let running = tokio::spawn(async move {
        app.oneshot(json_request(
            Method::POST,
            "/api/v1/execute",
            Some(json!({ "command": long_command() })),
        ))
        .await
        .unwrap()
        .status()
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    running
}

#[tokio::test]
async fn a_running_command_is_activity() {
    let state = AppState::new();
    let app = common::plain_app(state.clone());
    assert!(shell_tunnel::api::activity::is_idle(&state));

    let running = start_long_command(&app).await;
    assert!(
        !shell_tunnel::api::activity::is_idle(&state),
        "a command in flight did not count as activity"
    );

    assert_eq!(running.await.unwrap(), StatusCode::OK);
    assert!(shell_tunnel::api::activity::is_idle(&state));
}

#[tokio::test]
async fn an_idle_session_does_not_block_idleness() {
    let state = AppState::new();
    let app = common::plain_app(state.clone());

    let created = app
        .oneshot(json_request(
            Method::POST,
            "/api/v1/sessions",
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    assert_eq!(state.store.count(), 1);
    assert!(
        shell_tunnel::api::activity::is_idle(&state),
        "a session with no command running held idleness off"
    );
}

#[tokio::test]
async fn a_session_command_counts_while_it_runs_and_not_after() {
    let state = AppState::new();
    let app = common::plain_app(state.clone());
    let created = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/api/v1/sessions",
            Some(json!({})),
        ))
        .await
        .unwrap();
    let id = response_json(created).await["session_id"].as_u64().unwrap();

    let executing = app.clone();
    let running = tokio::spawn(async move {
        executing
            .oneshot(json_request(
                Method::POST,
                &format!("/api/v1/sessions/{id}/execute"),
                Some(json!({ "command": long_command() })),
            ))
            .await
            .unwrap()
            .status()
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(state.store.count_active(), 1);
    assert!(!shell_tunnel::api::activity::is_idle(&state));

    running.await.unwrap();
    assert_eq!(state.store.count_active(), 0);
    assert!(shell_tunnel::api::activity::is_idle(&state));
}

/// Flavour: multi-thread, because the server this guards runs under
/// `new_multi_thread`, and a real socket outlives the request that opened it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_websocket_is_activity() {
    let state = AppState::new();
    let router = common::plain_app(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/api/v1/ws"))
        .await
        .expect("WebSocket connect failed");

    // Idle on the wire, and still counted: the socket is the work.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !shell_tunnel::api::activity::is_idle(&state),
        "an open WebSocket did not count as activity"
    );

    ws.close(None).await.unwrap();
    drop(ws);
    for _ in 0..50 {
        if shell_tunnel::api::activity::is_idle(&state) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("the server stayed busy after its WebSocket closed");
}

#[tokio::test]
async fn a_latched_server_answers_503_with_retry_after_except_health() {
    let state = AppState::new();
    let app = common::plain_app(state.clone());
    assert!(state.activity.latch());

    for (method, uri) in [
        (Method::GET, "/api/v1"),
        (Method::POST, "/api/v1/sessions"),
        (Method::GET, "/no/such/route"),
    ] {
        let response = app
            .clone()
            .oneshot(json_request(method.clone(), uri, None))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {uri}"
        );
        assert_eq!(response.headers()[header::RETRY_AFTER], "30");
        assert!(response_text(response).await.contains("retry shortly"));
    }

    let health = app
        .clone()
        .oneshot(json_request(Method::GET, "/health", None))
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // Health is not counted: a probe must never hold idleness off.
    assert_eq!(state.activity.in_flight(), 0);

    state.activity.unlatch();
    let after = app
        .oneshot(json_request(Method::GET, "/api/v1", None))
        .await
        .unwrap();
    assert_eq!(after.status(), StatusCode::OK);
}

#[tokio::test]
async fn latch_fails_while_a_request_is_in_flight() {
    let state = AppState::new();
    let app = common::plain_app(state.clone());

    let running = start_long_command(&app).await;
    assert!(!state.activity.latch(), "latched over a running command");
    assert!(
        !state.activity.is_latched(),
        "a failed latch left the door closed"
    );

    running.await.unwrap();
    assert!(state.activity.latch());
    assert!(state.activity.is_latched());
    assert!(
        state.activity.try_guard().is_none(),
        "a guard was handed out through a closed latch"
    );
}

/// An upload is live between requests: the request that created it has
/// finished, no guard is held, and `Activity::latch` alone would succeed.
/// `latch_if_idle` must still refuse, and must leave the door open.
#[tokio::test]
async fn latch_if_idle_refuses_while_an_upload_is_open() {
    use shell_tunnel::api::activity::latch_if_idle;

    let dir = tempfile::tempdir().expect("tempdir");
    let root = shell_tunnel::FsRoot::new(dir.path()).expect("root");
    let state = AppState::new().with_fs_root(root);
    let app = common::plain_app(state.clone());

    let payload = b"half an upload";
    let digest = {
        let mut hasher = shell_tunnel::fs::sha256::Hasher::new();
        hasher.update(payload);
        hasher.finish()
    };
    let created = app
        .oneshot(json_request(
            Method::POST,
            "/api/v1/fs/uploads",
            Some(json!({
                "path": "pending.bin",
                "size": payload.len() as u64,
                "sha256": digest,
            })),
        ))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);

    // The premise: nothing is being served, yet an upload is live.
    assert_eq!(state.activity.in_flight(), 0);
    assert_eq!(state.uploads.live_count(), 1);

    assert!(!latch_if_idle(&state), "latched over a live upload");
    assert!(
        !state.activity.is_latched(),
        "a refused latch stayed closed"
    );
}

#[tokio::test]
async fn latch_if_idle_latches_a_server_with_nothing_running() {
    use shell_tunnel::api::activity::latch_if_idle;

    let state = AppState::new();
    assert!(latch_if_idle(&state));
    assert!(state.activity.is_latched());
}

// ============================================================================
// Output text
// ============================================================================

/// What a command wrote is what the response carries, control characters
/// included. They used to be stripped here and nowhere else: the same command
/// read through a background process or a WebSocket kept them, so a
/// NUL-separated list came back as one joined entry with no error.
#[tokio::test]
async fn execute_returns_the_control_characters_a_command_wrote() {
    const WRITTEN: &str = concat!(
        "a\0b\u{1e}c\u{1f}d\u{7}e\u{c}f\u{8}g\u{1b}h",
        "\u{1b}[31mred\u{1b}[0m\u{1b}]0;title\u{7}\ti\r\nend",
    );

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("bytes"), WRITTEN).unwrap();
    let print = if cfg!(windows) {
        "type bytes"
    } else {
        "cat bytes"
    };

    let app = common::plain_app(AppState::new());
    let created = app
        .clone()
        .oneshot(json_request(
            Method::POST,
            "/api/v1/sessions",
            Some(json!({})),
        ))
        .await
        .unwrap();
    assert!(created.status().is_success(), "{}", created.status());
    let session = response_json(created).await["session_id"].as_u64().unwrap();

    for uri in [
        "/api/v1/execute".to_string(),
        format!("/api/v1/sessions/{session}/execute"),
    ] {
        for (command, stream, other) in [
            (print.to_string(), "stdout", "stderr"),
            (format!("{print} 1>&2"), "stderr", "stdout"),
        ] {
            let response = app
                .clone()
                .oneshot(json_request(
                    Method::POST,
                    &uri,
                    Some(json!({ "command": command, "working_dir": dir.path() })),
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}: {command}");
            let body = response_json(response).await;

            assert_eq!(body[stream], WRITTEN, "{uri}: {command}");
            assert_eq!(body["output"], WRITTEN, "{uri}: {command}");
            assert_eq!(body[other], "", "{uri}: {command}");
            assert_eq!(body["total_bytes"], WRITTEN.len(), "{uri}: {command}");
        }
    }
}
