//! `--log-file` through the real binary: the process is what chooses where its
//! log goes, so only a process can show that a line reached the file.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const KEY: &str = "log-file-test-key-5f0c";

struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn shell_tunnel(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_shell-tunnel"));
    command.current_dir(dir).args(args);
    command
}

/// The file's text once it holds `text`.
fn wait_for(path: &Path, text: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let log = std::fs::read_to_string(path).unwrap_or_default();
        if log.contains(text) {
            return log;
        }
        assert!(Instant::now() < deadline, "no {text:?} in {log:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The run ends by itself; a server that started instead is ended and fails.
fn refused(dir: &Path, args: &[&str]) -> Output {
    let mut child = shell_tunnel(dir, args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("binary should start");
    let deadline = Instant::now() + Duration::from_secs(60);
    while child.try_wait().expect("waitable").is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the server started instead of refusing {args:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().expect("output")
}

/// A port nothing is listening on.
fn free_port() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port().to_string()
}

/// `GET` with the key, retried until it is answered `200`: the server may not
/// be listening yet, and a device just attached may have no connection waiting.
fn call(port: &str, path: &str) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let answer = ask(port, path).unwrap_or_else(|e| e.to_string());
        if answer.starts_with("HTTP/1.1 200") {
            return;
        }
        assert!(Instant::now() < deadline, "{port}{path}: {answer}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn ask(port: &str, path: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(20)))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {KEY}\r\nConnection: close\r\n\r\n"
    )?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer)?;
    Ok(answer)
}

#[test]
fn a_gateways_log_reaches_the_file_and_stderr_without_its_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let stderr = std::fs::File::create(dir.path().join("stderr")).expect("create");
    let port = free_port();
    let _server = Killed(
        shell_tunnel(
            dir.path(),
            &[
                "-p",
                &port,
                "-k",
                KEY,
                "-l",
                "trace",
                "--log-file",
                "server.log",
            ],
        )
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .expect("binary should start"),
    );

    call(&port, "/api/v1");
    let log = wait_for(&dir.path().join("server.log"), "shell-tunnel v");
    assert!(!log.contains('\u{1b}'), "{log:?}");
    assert!(!log.contains(KEY), "the key is in the log: {log}");
    wait_for(&dir.path().join("stderr"), "shell-tunnel v");
}

/// The enrolment token crosses the wire here, at the level that logs the most:
/// a library that logged a request's headers would put it in all three files.
#[cfg(feature = "relay-client")]
#[test]
fn attaching_to_a_relay_is_logged_on_every_side_without_the_token() {
    let dir = tempfile::tempdir().expect("tempdir");
    let port = free_port();
    let url = format!("http://127.0.0.1:{port}");
    let start = |args: &[&str]| {
        Killed(
            shell_tunnel(dir.path(), args)
                .args(["--enroll-token", KEY, "-l", "trace"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("binary should start"),
        )
    };
    let _relay = start(&["relay", "-p", &port, "--log-file", "relay.log"]);
    let _device = start(&[
        "-p",
        "0",
        "-k",
        KEY,
        "--relay",
        &url,
        "--device-name",
        "box",
        "--log-file",
        "device.log",
    ]);
    wait_for(&dir.path().join("device.log"), "attached to relay");
    let through = free_port();
    let _connect = start(&[
        "connect",
        "-p",
        &through,
        "--relay",
        &url,
        "--peer",
        "box",
        "--log-file",
        "connect.log",
    ]);
    // Only the device can answer `200`: the key crossed the relay to get there.
    call(&through, "/d/box/api/v1");

    // Read after the call, so what the request put there is in them.
    wait_for(&dir.path().join("connect.log"), "\n");
    wait_for(&dir.path().join("relay.log"), "box");
    let leaks: Vec<String> = ["device", "connect", "relay"]
        .iter()
        .filter_map(|side| {
            let log = std::fs::read_to_string(dir.path().join(format!("{side}.log")));
            let log = log.expect("read");
            let line = log.lines().find(|line| line.contains(KEY))?;
            Some(format!("{side}: {line}"))
        })
        .collect();
    assert!(leaks.is_empty(), "{leaks:#?}");
}

#[test]
fn a_relays_log_reaches_the_file_without_its_enrolment_token() {
    let dir = tempfile::tempdir().expect("tempdir");
    let _relay = Killed(
        shell_tunnel(
            dir.path(),
            &[
                "relay",
                "-p",
                "0",
                "--enroll-token",
                KEY,
                "--no-rate-limit",
                "-l",
                "trace",
                "--log-file",
                "relay.log",
            ],
        )
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("binary should start"),
    );

    let log = wait_for(&dir.path().join("relay.log"), "WARN");
    assert!(!log.contains(KEY), "the token is in the log: {log}");
}

#[test]
fn a_log_file_that_cannot_be_used_ends_startup() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(dir.path().join("jail")).expect("mkdir");

    for (args, why) in [
        (vec!["--log-file", "missing/server.log"], "cannot be used"),
        (
            vec!["--log-file", "jail/server.log", "--fs-root", "jail"],
            "resolves inside --fs-root",
        ),
        (
            vec![
                "--log-file",
                "jail/server.log",
                "--checkpoint-root",
                "jail",
                "--checkpoint-store",
                "store",
                "--checkpoint-keep",
                "2",
                "--checkpoint-max-bytes",
                "1000000",
            ],
            "is inside --checkpoint-root",
        ),
        (
            vec!["--log-file", "same", "--audit-log", "./same"],
            "it is the audit trail",
        ),
        (
            vec!["--log-file", "shell-tunnel-audit.jsonl"],
            "it is the audit trail",
        ),
    ] {
        let args: Vec<&str> = ["-p", "0"].into_iter().chain(args).collect();
        let output = refused(dir.path(), &args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?}");
        assert!(stderr.contains("--log-file"), "{args:?}: {stderr}");
        assert!(stderr.contains(why), "{args:?}: {stderr}");
    }
    let left: Vec<_> = std::fs::read_dir(dir.path()).expect("read").collect();
    assert_eq!(left.len(), 1, "a refused start left files: {left:?}");
    assert_eq!(
        std::fs::read_dir(dir.path().join("jail"))
            .expect("read")
            .count(),
        0
    );
}
