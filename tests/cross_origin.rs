//! A server with authentication off answers whoever can reach it, and a web
//! page open in a browser on the same machine can: the browser sends a page's
//! WebSocket, some of its POSTs, and its GETs to another origin without asking
//! first. Such a request names the page's origin, or says in `Sec-Fetch-Site`
//! that it comes from elsewhere, and is refused.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use shell_tunnel::actions::ActionSet;
use shell_tunnel::api::{create_secure_router, AppState, SecurityConfig};
use shell_tunnel::audit::AuditSink;
use shell_tunnel::expose::ExposeSet;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tower::ServiceExt;

const HOST: &str = "127.0.0.1:3000";

/// Origins that are not the server's, as a browser would name them.
const FOREIGN: [&str; 6] = [
    "https://another.example",
    "http://127.0.0.1:9999",
    "http://localhost:3000",
    "https://127.0.0.1:3000.another.example",
    "null",
    "file://",
];

fn state_with_an_action() -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().expect("tempdir");
    let echo = |argument: &str| {
        if cfg!(windows) {
            serde_json::json!(["cmd", "/c", "echo", argument])
        } else {
            serde_json::json!(["echo", argument])
        }
    };
    let definitions = serde_json::json!({"actions": {
        "say": {"argv": echo("ran")},
        "greet": {"argv": echo("{who}"), "params": {"who": {"type": "name"}}},
    }});
    let actions = ActionSet::from_json(&definitions.to_string()).expect("actions");
    (dir, AppState::new().with_actions(actions))
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> StatusCode {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, HOST);
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            request.headers_mut().expect("headers").remove(header::HOST);
        }
        request = request.header(*name, *value);
    }
    let mut request = request.body(Body::from(body.to_string())).expect("request");
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    app.clone().oneshot(request).await.expect("answer").status()
}

/// Every way of making this server do something, as a page could send it.
const REQUESTS: [(&str, &str, &str); 5] = [
    // No body and no content type: sent by a browser without asking.
    ("/api/v1/actions/say", "", ""),
    ("/api/v1/sessions", "", ""),
    // So is this: an action reads its parameters whatever the body is called.
    (
        "/api/v1/actions/greet",
        "text/plain",
        r#"{"params":{"who":"page"}}"#,
    ),
    // With a JSON body a browser asks first; refused all the same.
    (
        "/api/v1/execute",
        "application/json",
        r#"{"command":"echo x"}"#,
    ),
    (
        "/api/v1/processes",
        "application/json",
        r#"{"command":"echo x"}"#,
    ),
];

#[tokio::test]
async fn a_page_of_another_origin_makes_the_server_do_nothing() {
    let (_dir, state) = state_with_an_action();
    let app = common::plain_app(state.clone());

    for origin in FOREIGN {
        for (path, content_type, body) in REQUESTS {
            let mut headers = vec![("origin", origin)];
            if !content_type.is_empty() {
                headers.push(("content-type", content_type));
            }
            let status = send(&app, Method::POST, path, &headers, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{origin} {path}");
        }
        let status = send(&app, Method::GET, "/api/v1", &[("origin", origin)], "").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{origin}");
    }

    assert!(state.store.list_ids().expect("sessions").is_empty());
    assert!(state.processes.list().is_empty());
}

#[tokio::test]
async fn a_caller_that_names_no_origin_or_the_servers_own_is_served() {
    let (_dir, state) = state_with_an_action();
    let app = common::plain_app(state);

    let status = send(&app, Method::POST, "/api/v1/actions/say", &[], "").await;
    assert_eq!(status, StatusCode::OK);
    for (host, origin) in [
        ("127.0.0.1:3000", "http://127.0.0.1:3000"),
        ("localhost", "http://localhost"),
        ("localhost:80", "http://localhost"),
        // Behind something that terminates TLS and passes the name on.
        ("Gateway.Example", "https://gateway.example"),
        ("gateway.example:443", "https://gateway.example"),
        ("[::1]:3000", "http://[::1]:3000"),
    ] {
        let status = send(
            &app,
            Method::POST,
            "/api/v1/actions/say",
            &[("host", host), ("origin", origin)],
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{host} {origin}");
    }
}

#[tokio::test]
async fn with_authentication_on_the_key_decides_whatever_the_origin() {
    let (_dir, state) = state_with_an_action();
    let security = SecurityConfig::secure().with_api_key("key");
    let app = create_secure_router(state, security).0;
    let origin = ("origin", "https://another.example");

    let status = send(
        &app,
        Method::POST,
        "/api/v1/actions/say",
        &[origin, ("authorization", "Bearer key")],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let status = send(&app, Method::POST, "/api/v1/actions/say", &[origin], "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn allowing_any_origin_is_still_a_choice_to_make() {
    let (_dir, state) = state_with_an_action();
    let security = SecurityConfig::development().with_cors_allow_any();
    let app = create_secure_router(state, security).0;

    let status = send(
        &app,
        Method::POST,
        "/api/v1/actions/say",
        &[("origin", "https://another.example")],
        "",
    )
    .await;

    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_refused_origin_is_recorded() {
    let trail = tempfile::NamedTempFile::new().expect("trail");
    let state = AppState::new().with_audit(Arc::new(AuditSink::file(trail.path()).expect("audit")));
    let app = common::plain_app(state);

    send(
        &app,
        Method::POST,
        "/api/v1/sessions",
        &[("origin", "https://another.example")],
        "",
    )
    .await;

    let text = std::fs::read_to_string(trail.path()).expect("read");
    let event: serde_json::Value = serde_json::from_str(text.trim()).expect("one line");
    assert_eq!(event["kind"], "denied", "{event}");
    assert_eq!(event["status"], 403, "{event}");
    assert_eq!(event["route"], "POST /api/v1/sessions", "{event}");
    assert_eq!(
        event["reason"], "origin-not-allowed:https://another.example",
        "{event}"
    );
}

/// A browser names no origin on the GET behind an image, a frame or a link, and
/// says where it came from instead.
#[tokio::test]
async fn a_request_the_browser_says_comes_from_elsewhere_is_refused() {
    let exposes = ExposeSet::parse(&["svc=http://127.0.0.1:1".to_string()]).expect("expose");
    let trail = tempfile::NamedTempFile::new().expect("trail");
    let state = AppState::new()
        .with_exposes(exposes)
        .with_audit(Arc::new(AuditSink::file(trail.path()).expect("audit")));
    let app = common::plain_app(state);
    let from = |site: &'static str, path: &'static str| {
        let app = app.clone();
        async move { send(&app, Method::GET, path, &[("sec-fetch-site", site)], "").await }
    };

    for site in ["cross-site", "same-site"] {
        for path in ["/api/v1", "/x/svc/do"] {
            assert_eq!(
                from(site, path).await,
                StatusCode::FORBIDDEN,
                "{site} {path}"
            );
        }
    }
    // The address typed, a bookmark, or the server's own page.
    for site in ["none", "same-origin"] {
        assert_eq!(from(site, "/api/v1").await, StatusCode::OK, "{site}");
        // Passed on: nothing listens where the service would be.
        assert_eq!(
            from(site, "/x/svc/do").await,
            StatusCode::BAD_GATEWAY,
            "{site}"
        );
    }

    let text = std::fs::read_to_string(trail.path()).expect("read");
    assert!(text.contains("fetch-site-not-allowed:cross-site"), "{text}");
}

/// A real server, because an upgrade needs a socket.
async fn spawn_server() -> SocketAddr {
    let (router, _keys, _limiter) =
        create_secure_router(AppState::new(), SecurityConfig::development());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        axum::serve(listener, service).await.expect("serve");
    });
    address
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_websocket_of_another_origin_is_not_opened() {
    let address = spawn_server().await;
    let upgrade = |origin: Option<String>| async move {
        let mut request = format!("ws://{address}/api/v1/ws")
            .into_client_request()
            .expect("request");
        if let Some(origin) = origin {
            request
                .headers_mut()
                .insert("origin", origin.parse().expect("origin"));
        }
        tokio_tungstenite::connect_async(request).await
    };

    for origin in ["https://another.example", "null"] {
        match upgrade(Some(origin.to_string())).await {
            Err(WsError::Http(response)) => {
                assert_eq!(response.status(), StatusCode::FORBIDDEN, "{origin}");
            }
            Err(other) => panic!("{origin}: {other}"),
            Ok(_) => panic!("{origin}: the socket was opened"),
        }
    }
    assert!(upgrade(None).await.is_ok());

    let (mut socket, _) = upgrade(Some(format!("http://{address}")))
        .await
        .expect("the server's own origin");
    socket
        .send(Message::text(r#"{"type":"execute","command":"echo own"}"#))
        .await
        .expect("send");
    let answered = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(frame) = socket.next().await {
            if let Message::Text(text) = frame.expect("frame") {
                if text.as_str().contains("\"result\"") {
                    return true;
                }
            }
        }
        false
    })
    .await;
    assert_eq!(answered, Ok(true));
}
