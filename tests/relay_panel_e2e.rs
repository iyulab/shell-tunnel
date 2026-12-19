//! The relay's status page, through the real binary on both sides: it shows a
//! device while it is attached and after it left, and it is not on the relay's
//! own address.

#![cfg(feature = "relay-client")]

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[path = "common/port.rs"]
mod port;

const BIN: &str = env!("CARGO_BIN_EXE_shell-tunnel");

struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(dir: &std::path::Path, args: &[&str]) -> Killed {
    Killed(
        Command::new(BIN)
            .current_dir(dir)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

fn get(port: u16, path: &str, host: &str) -> Option<(String, String)> {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    let (head, body) = raw.split_once("\r\n\r\n")?;
    Some((head.to_string(), body.to_string()))
}

/// The one device's entry, once it is as `wanted` says.
fn device_when(port: u16, wanted: impl Fn(&serde_json::Value) -> bool) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let status = get(port, "/status", "localhost")
            .and_then(|(_, body)| serde_json::from_str::<serde_json::Value>(&body).ok());
        if let Some(device) = status.as_ref().and_then(|s| s["devices"].get(0)) {
            if wanted(device) {
                return device.clone();
            }
        }
        assert!(Instant::now() < deadline, "never as wanted: {status:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn the_page_shows_a_device_and_remembers_it_after_it_left() {
    let dir = tempfile::tempdir().unwrap();
    let relay_port = port::free_in(23_800..23_850);
    let panel_port = port::free_in(23_850..23_900);
    let (relay, panel) = (relay_port.to_string(), panel_port.to_string());
    let _relay = start(
        dir.path(),
        &[
            "relay",
            "--host",
            "127.0.0.1",
            "--port",
            &relay,
            "--enroll-token",
            "st_panel_secret",
            "--public-base",
            "https://relay.example.com:443",
            "--panel",
            &panel,
        ],
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    while get(panel_port, "/status", "localhost").is_none() {
        assert!(Instant::now() < deadline, "the page never came up");
        std::thread::sleep(Duration::from_millis(100));
    }
    while get(relay_port, "/health", "localhost").is_none() {
        assert!(Instant::now() < deadline, "the relay never came up");
        std::thread::sleep(Duration::from_millis(100));
    }

    let device = start(
        dir.path(),
        &[
            "--relay",
            &format!("ws://127.0.0.1:{relay_port}"),
            "--enroll-token",
            "st_panel_secret",
            "--device-name",
            "bench",
            "--api-key",
            "st_panel_key",
        ],
    );
    let there = device_when(panel_port, |d| d["connected"] == true);
    assert_eq!(there["id"], "bench");
    assert_eq!(there["public_url"], "https://relay.example.com:443/d/bench");
    assert!(there["connections"][0]["ended"].is_null(), "{there}");

    drop(device);
    let gone = device_when(panel_port, |d| d["connected"] == false);
    assert_eq!(gone["id"], "bench");
    assert_eq!(gone["connections"][0]["ended"], "closed", "{gone}");

    let (head, page) = get(panel_port, "/", "localhost").unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(head.contains("frame-ancestors 'none'"), "{head}");
    assert!(page.contains("<title>Relay status</title>"));
    for secret in ["st_panel_secret", "st_panel_key"] {
        let (_, status) = get(panel_port, "/status", "localhost").unwrap();
        assert!(!status.contains(secret) && !page.contains(secret));
    }

    // A site that points its own name at this machine is not let in, and the
    // relay's address, which the world reaches, does not have the page.
    let (head, _) = get(panel_port, "/status", "attacker.example").unwrap();
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    for path in ["/", "/status"] {
        let (head, _) = get(relay_port, path, "localhost").unwrap();
        assert!(head.starts_with("HTTP/1.1 404"), "{path}: {head}");
    }
}

#[test]
fn the_page_is_refused_where_there_is_no_relay() {
    let out = Command::new(BIN)
        .args(["--panel", "23899"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(said.contains("--panel"), "{said}");
}
