//! A relay behind a reverse proxy tells its callers apart only when it was told
//! to trust that proxy. Every connection here comes from 127.0.0.1, which is the
//! proxy; `X-Forwarded-For` is what it says. What is asserted does not depend on
//! which thread runs what, so the tests keep the default runtime.

#![cfg(feature = "relay-client")]

use std::net::SocketAddr;

use futures_util::{SinkExt, StreamExt};
use shell_tunnel::relay::protocol::{DeviceMessage, RelayMessage, PROTOCOL_VERSION};
use shell_tunnel::relay::proxy::{ProxyRequest, VIA_RELAY_CLIENT_HEADER};
use shell_tunnel::relay::{serve_relay_on, RelayConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

#[path = "common/port.rs"]
mod port;

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

const LIMIT: u32 = 10;

async fn start(trusted: &[&str]) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut config = RelayConfig::new(address, "secret")
        .with_trusted_proxies(trusted.iter().map(|ip| ip.parse().unwrap()).collect());
    config.rate_limit.max_requests = LIMIT;
    tokio::spawn(serve_relay_on(listener, config));
    address
}

async fn status(relay: SocketAddr, path: &str, forwarded_for: &str) -> u16 {
    let mut stream = tokio::net::TcpStream::connect(relay).await.unwrap();
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: r\r\nX-Forwarded-For: {forwarded_for}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer.split(' ').nth(1).unwrap().parse().unwrap()
}

/// Spend one caller's budget on a device that does not exist, each time with a
/// different address of the caller's own making in front of the real one.
async fn exhaust(relay: SocketAddr, caller: &str) {
    for n in 0..LIMIT {
        let claimed = format!("192.0.2.{n}, {caller}");
        assert_eq!(status(relay, "/d/nobody/health", &claimed).await, 502);
    }
    assert_eq!(status(relay, "/d/nobody/health", caller).await, 429);
}

async fn dial(relay: SocketAddr, path: &str, forwarded_for: &str) -> Socket {
    let mut request = format!("ws://{relay}{path}").into_client_request().unwrap();
    request
        .headers_mut()
        .insert("x-forwarded-for", forwarded_for.parse().unwrap());
    tokio_tungstenite::connect_async(request).await.unwrap().0
}

async fn say(socket: &mut Socket, message: &DeviceMessage) {
    let text = serde_json::to_string(message).unwrap();
    socket.send(Message::Text(text)).await.unwrap();
}

async fn heard(socket: &mut Socket) -> String {
    loop {
        if let Message::Text(text) = socket.next().await.unwrap().unwrap() {
            return text.to_string();
        }
    }
}

/// Enrol as `bench`; the connection, and the address the relay saw it at.
async fn enroll(
    relay: SocketAddr,
    forwarded_for: &str,
) -> (Socket, Option<String>, Option<String>) {
    let mut control = dial(relay, "/relay/v1/control", forwarded_for).await;
    let enroll = DeviceMessage::Enroll {
        enroll_token: "secret".into(),
        version: PROTOCOL_VERSION,
        label: None,
        device_name: Some("bench".into()),
    };
    say(&mut control, &enroll).await;
    match serde_json::from_str(&heard(&mut control).await).unwrap() {
        RelayMessage::Enrolled {
            reflexive_addr,
            attach_id,
            ..
        } => (control, reflexive_addr, attach_id),
        other => panic!("not enrolled: {other:?}"),
    }
}

#[tokio::test]
async fn callers_behind_a_trusted_proxy_have_a_budget_each() {
    let relay = start(&["127.0.0.1"]).await;
    exhaust(relay, "203.0.113.1").await;
    assert_eq!(status(relay, "/d/nobody/health", "203.0.113.2").await, 502);
}

/// The control, and the rule itself: the header is a claim unless the connection
/// comes from a proxy that was named.
#[tokio::test]
async fn the_header_changes_nothing_from_an_address_that_is_not_trusted() {
    for trusted in [&[][..], &["10.0.0.2"][..]] {
        let relay = start(trusted).await;
        exhaust(relay, "203.0.113.1").await;
        assert_eq!(status(relay, "/d/nobody/health", "203.0.113.2").await, 429);
        let relay = start(trusted).await;
        let (_control, seen, _) = enroll(relay, "203.0.113.1:4711").await;
        assert!(seen.unwrap().starts_with("127.0.0.1:"));
    }
}

/// What made this worth having: devices that share the proxy's address stay
/// attached while somebody guesses through it.
#[tokio::test]
async fn a_guesser_behind_the_proxy_does_not_shut_out_a_device() {
    let relay = start(&["127.0.0.1"]).await;
    exhaust(relay, "203.0.113.1").await;
    let (_control, seen, _) = enroll(relay, "198.51.100.7:4711").await;
    assert_eq!(seen.as_deref(), Some("198.51.100.7:4711"));
}

/// The budget given back is the one that was charged: a device that comes back
/// more often than the limit is never turned away.
#[tokio::test]
async fn a_device_that_proves_itself_is_refunded_under_its_own_address() {
    let relay = start(&["127.0.0.1"]).await;
    for port in 0..LIMIT + 2 {
        enroll(relay, &format!("198.51.100.7:{}", 5000 + port)).await;
    }
    assert_eq!(status(relay, "/d/nobody/health", "198.51.100.7").await, 502);
}

#[tokio::test]
async fn a_port_the_proxy_did_not_give_is_not_made_up() {
    let relay = start(&["127.0.0.1"]).await;
    let (_control, seen, _) = enroll(relay, "198.51.100.7").await;
    assert_eq!(seen, None);
}

#[tokio::test]
async fn a_device_is_told_the_caller_and_not_the_proxy() {
    let relay = start(&["127.0.0.1"]).await;
    let (_control, _, attach_id) = enroll(relay, "198.51.100.7:4711").await;
    let mut data = dial(relay, "/relay/v1/data", "198.51.100.7:4712").await;
    let attach = DeviceMessage::Attach {
        device_id: "bench".into(),
        enroll_token: "secret".into(),
        attach_id,
    };
    say(&mut data, &attach).await;
    let caller = tokio::spawn(async move {
        status(relay, "/d/bench/health", "192.0.2.1, 203.0.113.9:555").await
    });
    let request: ProxyRequest = serde_json::from_str(&heard(&mut data).await).unwrap();
    let client = request
        .headers
        .iter()
        .find(|(name, _)| name == VIA_RELAY_CLIENT_HEADER)
        .map(|(_, value)| value.as_str());
    assert_eq!(client, Some("203.0.113.9:555"));
    caller.abort();
}

struct Killed(std::process::Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The flag reaches the relay: through the binary, with its status page saying
/// where the device connects from.
#[tokio::test]
async fn the_flag_is_what_turns_it_on() {
    let dir = tempfile::tempdir().unwrap();
    let relay: SocketAddr = ([127, 0, 0, 1], port::free_in(23_900..23_950)).into();
    let panel: SocketAddr = ([127, 0, 0, 1], port::free_in(23_950..24_000)).into();
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_shell-tunnel"))
        .current_dir(dir.path())
        .args(["relay", "-H", "127.0.0.1", "--enroll-token", "secret"])
        .args(["-p", &relay.port().to_string()])
        .args(["--panel", &panel.port().to_string()])
        .args(["--trusted-proxy", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let _child = Killed(child);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while tokio::net::TcpStream::connect(relay).await.is_err() {
        assert!(
            std::time::Instant::now() < deadline,
            "the relay never came up"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (_control, seen, _) = enroll(relay, "198.51.100.7:4711").await;
    assert_eq!(seen.as_deref(), Some("198.51.100.7:4711"));
    let (_control, _, _) = enroll(relay, "198.51.100.8").await;
    let mut page = tokio::net::TcpStream::connect(panel).await.unwrap();
    page.write_all(b"GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut status = String::new();
    page.read_to_string(&mut status).await.unwrap();
    assert!(status.contains("\"198.51.100.8\""), "{status}");
}

#[test]
fn the_flag_is_refused_without_a_relay_and_for_what_is_not_an_address() {
    for (args, said) in [
        (&["--trusted-proxy", "127.0.0.1"][..], "--trusted-proxy"),
        (&["relay", "--trusted-proxy", "localhost"][..], "localhost"),
    ] {
        let run = std::process::Command::new(env!("CARGO_BIN_EXE_shell-tunnel"))
            .args(args)
            .output()
            .unwrap();
        assert!(!run.status.success());
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(stderr.contains(said), "{stderr}");
    }
}
