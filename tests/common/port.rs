//! A port for a server a test has to connect to.

use std::net::{SocketAddr, TcpStream};
use std::ops::Range;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

/// The next port of `window` that nothing is listening on.
///
/// No caller can hold the port for the server, which has to bind it, so this is
/// a check and not a reservation. What keeps it true for long enough: one test
/// binary never hands a number out twice, and the window is below the range
/// from which a system picks a port by itself (49152 and up on Windows and
/// macOS, 32768 and up on Linux). A binary uses one window.
pub fn free_in(window: Range<u16>) -> u16 {
    static HANDED_OUT: AtomicU16 = AtomicU16::new(0);
    loop {
        let port = window.start + HANDED_OUT.fetch_add(1, Ordering::Relaxed);
        assert!(
            window.contains(&port),
            "no free port in {window:?}; something is holding the whole window"
        );
        if is_free(port) {
            return port;
        }
    }
}

/// Asked by connecting, not by binding. A process being started holds copies of
/// this one's descriptors between `fork` and `exec`, and tests here start
/// processes in parallel, so a listener opened to try a port can outlive being
/// closed. For that moment the server under test is refused the port, or a
/// request reaches the copy, which nobody accepts on, and is reset.
fn is_free(port: u16) -> bool {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    // Windows tries a refused connection again for two seconds; a listener on
    // this machine answers at once, so there is no need to wait for that.
    TcpStream::connect_timeout(&address, Duration::from_millis(250)).is_err()
}
