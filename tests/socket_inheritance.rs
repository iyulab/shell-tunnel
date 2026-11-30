//! A process this program starts must not take the program's sockets with it.
//!
//! On Windows a child inherits every inheritable handle of its parent. A socket
//! created inheritable then lives as long as any command started while it was
//! open: closing it in the server sends nothing to the peer, and a listening
//! port stays bound after the server is gone. The flag is set where the async
//! runtime's I/O layer creates sockets, so this pins the behaviour against the
//! resolved dependency versions rather than against code in this crate.

use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpSocket, TcpStream};

/// A child that outlives every assertion below, started the way commands are.
struct Lingering(Child);

impl Lingering {
    fn start() -> Self {
        let mut command = if cfg!(windows) {
            let mut command = Command::new("ping");
            command.args(["-n", "120", "127.0.0.1"]);
            command
        } else {
            let mut command = Command::new("sleep");
            command.arg("120");
            command
        };
        Lingering(
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("the lingering child starts"),
        )
    }
}

impl Drop for Lingering {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Whether the peer of `stream` is seen to close within a few seconds.
async fn sees_the_close(stream: &mut TcpStream) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

/// Whether `address` can be listened on again within a few seconds.
///
/// Not judged on the first attempt. On Unix a process being started holds a
/// copy of its parent's descriptors between its fork and its exec, and the
/// other tests here start processes while this one runs. Such a copy is gone in
/// moments; an inherited one lasts as long as the child does.
async fn binds_again(address: SocketAddr) -> std::io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match TcpListener::bind(address).await {
            Ok(_) => return Ok(()),
            Err(error) if Instant::now() >= deadline => return Err(error),
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dialled_socket_closes_while_a_child_is_still_running() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dialled = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut accepted, _) = listener.accept().await.unwrap();

    let _child = Lingering::start();
    drop(dialled);

    assert!(
        sees_the_close(&mut accepted).await,
        "the child is holding the dialled socket open"
    );
}

/// A socket bound before it connects is made by a different path than a plain
/// connect; the relay control connection and direct connections use it.
#[tokio::test(flavor = "multi_thread")]
async fn a_socket_bound_before_connecting_closes_while_a_child_is_still_running() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let dialled = socket
        .connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut accepted, _) = listener.accept().await.unwrap();

    let _child = Lingering::start();
    drop(dialled);

    assert!(
        sees_the_close(&mut accepted).await,
        "the child is holding the bound socket open"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_socket_closes_while_a_child_is_still_running() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut dialled = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (accepted, _) = listener.accept().await.unwrap();

    let _child = Lingering::start();
    drop(accepted);

    assert!(
        sees_the_close(&mut dialled).await,
        "the child is holding the accepted socket open"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listening_port_is_free_again_while_a_child_is_still_running() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();

    let _child = Lingering::start();
    drop(listener);

    binds_again(address)
        .await
        .expect("the child is holding the listening port");
}
