//! A command run by the server does not inherit the server's own secrets.
//!
//! The server can be given its API key (`SHELL_TUNNEL_API_KEY`) and its enrol
//! token (`SHELL_TUNNEL_ENROLL_TOKEN`) in its environment, and every command it
//! starts inherits that environment. Without the removal in `src/process.rs`,
//! a named action or any program that prints its environment shows the key.
//! (This is about inheritance only: a command runs as the server's account and
//! can read the server's environment another way. No test here claims more.)
//!
//! This has to be a spawned server: the variable must be in the *server's*
//! environment, and setting it in this test process would race every other
//! test reading the environment.

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_shell-tunnel");

const API_KEY: &str = "st-test-api-key-4f1c9b7e";
const ENROLL_TOKEN: &str = "st-test-enrol-token-8d2a6c31";
/// A variable that is not a secret, read by the same command. Its value must
/// arrive: otherwise "the secret did not print" would also pass for a command
/// that never expanded anything.
const CONTROL: (&str, &str) = ("SHELL_TUNNEL_SECRET_ENV_CONTROL", "control-value-visible");

/// The server, and the folder its stderr is written to — read when it never
/// listens, so a failed bind is told apart from the behaviour under test.
struct Server {
    child: Child,
    dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A port nothing was listening on a moment ago — a check, not a reservation.
/// The window is distinct from the ones other test binaries walk.
fn free_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(23_000);
    loop {
        let port = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        assert!(port < 23_500, "no free port in the test window");
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

fn spawn_server(port: u16) -> Server {
    let dir = tempfile::tempdir().expect("tempdir");
    let stderr = std::fs::File::create(dir.path().join("stderr.log")).expect("stderr file");
    let child = Command::new(BIN)
        .current_dir(dir.path())
        .args(["--host", "127.0.0.1", "--port", &port.to_string()])
        .env("SHELL_TUNNEL_API_KEY", API_KEY)
        .env("SHELL_TUNNEL_ENROLL_TOKEN", ENROLL_TOKEN)
        .env(CONTROL.0, CONTROL.1)
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .expect("binary should start");
    Server { child, dir }
}

/// `POST /api/v1/execute` with `body`, returning the response body.
///
/// Waits for the server to accept rather than for a banner line: the banner
/// is printed before the bind (see CLAUDE.md, "a banner line is not a
/// listening port").
fn execute(server: &mut Server, port: u16, body: &str) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut stream = loop {
        match std::net::TcpStream::connect(("127.0.0.1", port)) {
            Ok(stream) => break stream,
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let status = server.child.try_wait();
                let stderr = std::fs::read_to_string(server.dir.path().join("stderr.log"))
                    .unwrap_or_default();
                panic!(
                    "server on port {port} never accepted a connection: {e}. Child status: {status:?}. Its stderr: {stderr}"
                )
            }
        }
    };
    let head = [
        "POST /api/v1/execute HTTP/1.1".to_string(),
        "Host: 127.0.0.1".to_string(),
        format!("Authorization: Bearer {API_KEY}"),
        "Content-Type: application/json".to_string(),
        format!("Content-Length: {}", body.len()),
        "Connection: close".to_string(),
    ]
    .join("\r\n");
    let request = format!("{head}\r\n\r\n{body}");
    stream.write_all(request.as_bytes()).expect("write request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let text = String::from_utf8_lossy(&raw);
    let (head, payload) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("no header/body split in {text:?}"));
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "execute was not answered 200: {text}"
    );
    serde_json::from_str(payload).unwrap_or_else(|e| panic!("body is not JSON ({e}): {payload}"))
}

/// A command line that prints each variable in brackets, in the platform's
/// shell (`cmd /c` or `/bin/sh -c`).
fn echo_command(names: &[&str]) -> String {
    let refs: String = names
        .iter()
        .map(|n| {
            if cfg!(windows) {
                format!("[%{n}%]")
            } else {
                format!("[${n}]")
            }
        })
        .collect();
    if cfg!(windows) {
        format!("echo {refs}")
    } else {
        // Quoted: unquoted, `[value]` is a glob, and a one-letter file name in
        // the working directory would replace it.
        format!("echo \"{refs}\"")
    }
}

#[test]
fn a_command_does_not_inherit_the_servers_secrets() {
    let port = free_port();
    let mut server = spawn_server(port);

    let command = echo_command(&[
        "SHELL_TUNNEL_API_KEY",
        "SHELL_TUNNEL_ENROLL_TOKEN",
        CONTROL.0,
    ]);
    let body = serde_json::json!({ "command": command }).to_string();
    let response = execute(&mut server, port, &body);
    let stdout = response["stdout"].as_str().expect("stdout is a string");

    assert!(
        stdout.contains(CONTROL.1),
        "the probe must expand an ordinary inherited variable, or the checks below prove nothing: {stdout:?}"
    );
    assert!(
        !stdout.contains(API_KEY),
        "the server's API key reached the command: {stdout:?}"
    );
    assert!(
        !stdout.contains(ENROLL_TOKEN),
        "the server's enrol token reached the command: {stdout:?}"
    );
}

#[test]
fn a_request_that_sets_the_variable_itself_still_gets_it() {
    let port = free_port();
    let mut server = spawn_server(port);

    let command = echo_command(&["SHELL_TUNNEL_API_KEY"]);
    let body = serde_json::json!({
        "command": command,
        "env": { "SHELL_TUNNEL_API_KEY": "set-by-the-request" },
    })
    .to_string();
    let response = execute(&mut server, port, &body);
    let stdout = response["stdout"].as_str().expect("stdout is a string");

    assert!(
        stdout.contains("set-by-the-request"),
        "a value the request names is the caller's own choice and must arrive: {stdout:?}"
    );
}
