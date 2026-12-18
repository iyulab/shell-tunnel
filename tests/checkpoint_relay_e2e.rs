#![cfg(feature = "relay-client")]
//! Restoring a checkpoint through the relay.
//!
//! A restore starts only when the request that asks for it is the only work
//! under way, and one that comes through the relay is counted twice: by the
//! server, and by the relay client that is to hand its answer over.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use shell_tunnel::api::handlers::AppState;
use shell_tunnel::api::{self, ServerConfig};
use shell_tunnel::checkpoint::{Checkpoints, Settings};
use shell_tunnel::relay::client::{run, RelayClientConfig};
use shell_tunnel::relay::{relay_router, RelayConfig, RelayState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn call(relay: SocketAddr, method: &str, path: &str, body: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(relay).await.expect("connect");
    let request = format!(
        "{method} /d/laptop{path} HTTP/1.1\r\nHost: {relay}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.expect("read");
    let answer = String::from_utf8_lossy(&answer).into_owned();
    let status = answer
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("a status");
    // However the body was framed, the object in it is the same.
    let json = match (answer.find("{\""), answer.rfind('}')) {
        (Some(from), Some(to)) => serde_json::from_str(&answer[from..=to]).unwrap_or(Value::Null),
        _ => Value::Null,
    };
    (status, json)
}

async fn settled(relay: SocketAddr, id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let (_, summary) = call(relay, "GET", &format!("/api/v1/checkpoints/{id}"), "").await;
        if matches!(summary["state"].as_str(), Some("ready" | "failed")) {
            return summary;
        }
        assert!(Instant::now() < deadline, "never settled: {summary}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The flavour the program runs on: what is counted is let go from tasks on
/// other threads than the one that asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checkpoint_is_restored_through_the_relay() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("work");
    std::fs::create_dir(&root).expect("mkdir");
    std::fs::write(root.join("file"), b"saved").expect("write");
    let checkpoints = Checkpoints::open(Settings {
        root: root.clone(),
        store: dir.path().join("store"),
        keep: 5,
        max_bytes: 1024 * 1024,
        max_file_bytes: None,
    })
    .expect("open");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let relay = listener.local_addr().expect("addr");
    let router = relay_router(RelayState::new(RelayConfig::new(relay, "secret")));
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .expect("relay")
    });

    let state = AppState::new().with_checkpoints(checkpoints);
    let activity = state.activity.clone();
    let mut config = ServerConfig::new("127.0.0.1", 0).without_graceful_shutdown();
    config.security.rate_limit.trusted_hop_token = Some("hop".to_string());
    let listener = api::bind(&config).await.expect("bind");
    let local = listener.local_addr().expect("addr");
    tokio::spawn(api::serve_on(listener, config, state));
    tokio::spawn(run(
        RelayClientConfig {
            relay_url: format!("ws://{relay}"),
            enroll_token: "secret".to_string(),
            local,
            label: None,
            device_name: Some("laptop".to_string()),
            fingerprint: None,
            ca_file: None,
            events: None,
            serve_direct_requests: false,
            direct_events: None,
            local_hop_token: Some("hop".to_string()),
            activity: Some(activity),
        },
        None,
    ));
    let deadline = Instant::now() + Duration::from_secs(30);
    while call(relay, "GET", "/health", "").await.0 != 200 {
        assert!(Instant::now() < deadline, "never attached");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let (status, made) = call(relay, "POST", "/api/v1/checkpoints", "").await;
    assert_eq!(status, 202, "{made}");
    let id = made["id"].as_str().expect("id").to_string();
    settled(relay, &id).await;
    for round in 0..3 {
        std::fs::write(root.join("file"), format!("edited {round}")).expect("write");
        let path = format!("/api/v1/checkpoints/{id}/restore");
        let (status, answer) = call(relay, "POST", &path, &json!({}).to_string()).await;
        assert_eq!(status, 202, "{answer}");
        let summary = settled(relay, &id).await;
        assert_eq!(summary["restore"]["outcome"], "completed", "{summary}");
        assert_eq!(std::fs::read(root.join("file")).expect("read"), b"saved");
    }
}
