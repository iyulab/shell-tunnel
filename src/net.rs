//! TCP connections that end when the machine at the other end is gone.
//!
//! A peer that loses power or its network sends nothing, not even a close. The
//! side that waits for it without anything of its own to send — an open
//! WebSocket, a connection kept for the next request — is never told, and keeps
//! the connection for as long as the process runs. Every connection made or
//! accepted here has the system ask instead (`SO_KEEPALIVE`). How soon is the
//! system's setting: after about two hours without traffic unless it was
//! changed, which is enough for what is lost not to add up.

use std::io;
use std::net::SocketAddr;

use tokio::net::{lookup_host, TcpListener, TcpSocket, TcpStream, ToSocketAddrs};

/// What tokio's own `TcpListener::bind` uses.
const BACKLOG: u32 = 1024;

/// A socket for `address` that asks after a silent peer.
pub(crate) fn socket_for(address: &SocketAddr) -> io::Result<TcpSocket> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_keepalive(true)?;
    Ok(socket)
}

/// As `TcpListener::bind`. A connection it accepts has the setting from it.
pub(crate) async fn listen(target: impl ToSocketAddrs) -> io::Result<TcpListener> {
    let mut failure = None;
    for address in lookup_host(target).await? {
        let listening = socket_for(&address).and_then(|socket| {
            // On Windows this lets a second program take a port that is in use.
            #[cfg(not(windows))]
            socket.set_reuseaddr(true)?;
            socket.bind(address)?;
            socket.listen(BACKLOG)
        });
        match listening {
            Ok(listener) => return Ok(listener),
            Err(e) => failure = Some(e),
        }
    }
    Err(failure.unwrap_or_else(no_address))
}

/// As `TcpStream::connect`.
pub(crate) async fn dial(target: impl ToSocketAddrs) -> io::Result<TcpStream> {
    let mut failure = None;
    for address in lookup_host(target).await? {
        match socket_for(&address) {
            Ok(socket) => match socket.connect(address).await {
                Ok(stream) => return Ok(stream),
                Err(e) => failure = Some(e),
            },
            Err(e) => failure = Some(e),
        }
    }
    Err(failure.unwrap_or_else(no_address))
}

fn no_address() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "could not resolve to any address",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asks_after_its_peer(stream: TcpStream) -> bool {
        let stream = stream.into_std().unwrap();
        TcpSocket::from_std_stream(stream).keepalive().unwrap()
    }

    #[tokio::test]
    async fn both_ends_ask_after_a_silent_peer() {
        let listener = listen("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (dialled, accepted) = tokio::join!(dial(address), listener.accept());
        assert!(asks_after_its_peer(dialled.unwrap()));
        assert!(asks_after_its_peer(accepted.unwrap().0));

        // The control: neither is so by itself.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (dialled, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        assert!(!asks_after_its_peer(dialled.unwrap()));
        assert!(!asks_after_its_peer(accepted.unwrap().0));
    }

    /// Windows: a command started while these are open does not keep them open.
    /// `tests/socket_inheritance.rs` has the same for sockets made by tokio's
    /// own calls, which these are not.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_child_does_not_hold_what_is_made_here() {
        use tokio::io::AsyncReadExt;
        let listener = listen("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (dialled, accepted) = tokio::join!(dial(address), listener.accept());
        let mut child = std::process::Command::new("ping")
            .args(["-n", "120", "127.0.0.1"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();

        drop(dialled.unwrap());
        let mut accepted = accepted.unwrap().0;
        let limit = std::time::Duration::from_secs(30);
        let seen = tokio::time::timeout(limit, accepted.read(&mut [0; 1])).await;
        drop((accepted, listener));
        let again = listen(address).await;
        let running = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let _ = child.wait();
        assert!(running, "the child has to outlive what is asserted");
        assert!(
            matches!(seen, Ok(Ok(0))),
            "the close was not seen: {seen:?}"
        );
        assert!(again.is_ok(), "the port is still held: {again:?}");
    }

    #[tokio::test]
    async fn a_port_in_use_is_refused() {
        let listener = listen("127.0.0.1:0").await.unwrap();
        let taken = listen(listener.local_addr().unwrap()).await;
        assert_eq!(taken.unwrap_err().kind(), io::ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn the_next_address_is_tried_when_one_refuses() {
        let listener = listen("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        // Port 0 is no port: no system connects to it, and all say so at once.
        let refusing: SocketAddr = "127.0.0.1:0".parse().unwrap();
        assert!(dial(&[refusing, address][..]).await.is_ok());
        assert!(dial(&[refusing][..]).await.is_err());
    }
}
