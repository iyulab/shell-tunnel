//! The caller's address, where a reverse proxy stands in front of the relay.
//!
//! Every connection then comes from the proxy, and one address is what the rate
//! limiter counts, the status page shows and a device records for all of them.
//! The proxy knows better and says so in `X-Forwarded-For` — and so can anyone
//! else. The header is therefore read only on a connection from a proxy the
//! operator named, and only as far as such proxies vouch for it.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::Response;

const X_FORWARDED_FOR: &str = "x-forwarded-for";

/// Put the caller's address in place of the proxy's, for everything further in.
///
/// Outermost on the relay's router: the limiter and every handler take the
/// address from the same [`ConnectInfo`], so none of them can disagree.
pub(super) async fn caller_address(
    State(trusted): State<std::sync::Arc<[IpAddr]>>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| *peer);
    if let Some(peer) = peer {
        let caller = caller(peer, request.headers(), &trusted);
        request.extensions_mut().insert(ConnectInfo(caller));
    }
    next.run(request).await
}

/// The address as people read it: without a port where none is known.
pub(crate) fn shown(address: SocketAddr) -> String {
    match address.port() {
        0 => address.ip().to_string(),
        _ => address.to_string(),
    }
}

/// Each proxy appends the address it was reached from, so the list is read from
/// its end, and only while the entry before was written by a trusted proxy. What
/// stands further left is whatever the caller sent.
///
/// An entry that gives no port comes back with port 0: the address is known, and
/// the port is not.
fn caller(peer: SocketAddr, headers: &HeaderMap, trusted: &[IpAddr]) -> SocketAddr {
    let is_trusted = |address: SocketAddr| {
        let ip = address.ip().to_canonical();
        trusted.iter().any(|proxy| proxy.to_canonical() == ip)
    };
    let mut caller = peer;
    for value in headers.get_all(X_FORWARDED_FOR).iter().rev() {
        for entry in value.to_str().unwrap_or_default().rsplit(',') {
            if !is_trusted(caller) {
                return caller;
            }
            match parse(entry.trim()) {
                Some(address) => caller = address,
                None => return caller,
            }
        }
    }
    caller
}

/// `192.0.2.1`, `192.0.2.1:4711`, `2001:db8::1`, `[2001:db8::1]` or
/// `[2001:db8::1]:4711`: proxies write all of them. An IPv6 address with a port
/// and no brackets cannot be told from a longer address: it is read as one, or
/// not at all.
fn parse(entry: &str) -> Option<SocketAddr> {
    if let Ok(address) = entry.parse::<SocketAddr>() {
        return Some(address);
    }
    let bare = entry
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(entry);
    bare.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(peer: &str, headers: &[&str]) -> String {
        let mut map = HeaderMap::new();
        for value in headers {
            map.append(X_FORWARDED_FOR, value.parse().unwrap());
        }
        let trusted: Vec<IpAddr> = ["127.0.0.1", "10.0.0.2"]
            .iter()
            .map(|ip| ip.parse().unwrap())
            .collect();
        caller(peer.parse().unwrap(), &map, &trusted).to_string()
    }

    #[test]
    fn a_trusted_proxy_names_the_caller() {
        for (entry, expected) in [
            ("203.0.113.9", "203.0.113.9:0"),
            ("203.0.113.9:4711", "203.0.113.9:4711"),
            ("2001:db8::9", "[2001:db8::9]:0"),
            ("[2001:db8::9]", "[2001:db8::9]:0"),
            ("[2001:db8::9]:4711", "[2001:db8::9]:4711"),
        ] {
            assert_eq!(seen("127.0.0.1:5000", &[entry]), expected);
        }
        // A listener on `::` reports an IPv4 proxy in this form.
        assert_eq!(
            seen("[::ffff:127.0.0.1]:5000", &["203.0.113.9"]),
            "203.0.113.9:0"
        );
    }

    #[test]
    fn nobody_else_does() {
        assert_eq!(
            seen("198.51.100.1:5000", &["203.0.113.9"]),
            "198.51.100.1:5000"
        );
    }

    #[test]
    fn what_the_caller_put_in_the_header_itself_is_not_believed() {
        assert_eq!(
            seen("127.0.0.1:5000", &["192.0.2.66, 203.0.113.9"]),
            "203.0.113.9:0"
        );
        assert_eq!(
            seen("127.0.0.1:5000", &["192.0.2.66", "203.0.113.9"]),
            "203.0.113.9:0"
        );
        // Not even where it names a trusted proxy.
        assert_eq!(
            seen("127.0.0.1:5000", &["192.0.2.66, 127.0.0.1, 203.0.113.9"]),
            "203.0.113.9:0"
        );
    }

    #[test]
    fn a_chain_is_followed_through_the_proxies_that_are_trusted() {
        assert_eq!(
            seen("127.0.0.1:5000", &["192.0.2.66, 203.0.113.9, 10.0.0.2"]),
            "203.0.113.9:0"
        );
        // To its end, when all of them are: the first of them is the caller.
        assert_eq!(seen("127.0.0.1:5000", &["10.0.0.2"]), "10.0.0.2:0");
    }

    /// Not told apart from an address, so it is written down rather than right.
    #[test]
    fn an_ipv6_address_with_a_port_and_no_brackets_is_misread() {
        assert_eq!(
            seen("127.0.0.1:5000", &["2001:db8::9:4711"]),
            "[2001:db8::9:4711]:0"
        );
        assert_eq!(
            seen("127.0.0.1:5000", &["2001:db8::9:51000"]),
            "127.0.0.1:5000"
        );
    }

    #[test]
    fn a_header_that_is_missing_or_unreadable_leaves_the_last_address_known() {
        assert_eq!(seen("127.0.0.1:5000", &[]), "127.0.0.1:5000");
        for unreadable in ["", "unknown", "203.0.113.9, unknown", "203.0.113.9,"] {
            assert_eq!(seen("127.0.0.1:5000", &[unreadable]), "127.0.0.1:5000");
        }
        assert_eq!(seen("127.0.0.1:5000", &["junk, 10.0.0.2"]), "10.0.0.2:0");
    }
}
