//! What stands between a caller and the machine, on every request.
//!
//! - **API key authentication** — bearer tokens, scoped by capability
//!   ([`auth`], [`capability`]).
//! - **Rate limiting** — per-address sliding window ([`rate_limit`]).
//!
//! The filesystem routes have one more, [`crate::fs::FsRoot`]. The content of a
//! command is not looked at: a token that holds `exec` can run anything the
//! server's account can.
//!
//! ## Example
//!
//! ```rust
//! use shell_tunnel::security::{ApiKeyStore, RateLimiter};
//!
//! let auth = ApiKeyStore::default();
//! auth.add_key("my-secret-key");
//!
//! // 100 requests a minute for each address.
//! let limiter = RateLimiter::default();
//! ```

pub mod auth;
pub mod capability;
pub mod rate_limit;

// Re-export commonly used types
pub use auth::{auth_middleware, generate_api_key, ApiKeyStore, AuthConfig, TokenRecord};
pub use capability::{preset, CapabilitySet, KNOWN_CAPABILITIES, WILDCARD};
pub use rate_limit::{
    rate_limit_middleware, RateLimitCharge, RateLimitConfig, RateLimitDecision, RateLimitStats,
    RateLimiter, RELAY_HOP_HEADER,
};

/// The address of whoever made a request, as this server resolves it.
///
/// Put on the request once, by the outermost layer, so everything inside — the
/// authentication layer that names it in the audit trail, the body guard that
/// refuses an oversized request before authentication — reads one answer. That
/// answer is the TCP peer, except for a request that came through the relay and
/// carries this process's own relay marker, where it is the address the relay
/// reported (`relay::proxy::VIA_RELAY_CLIENT_HEADER`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAddr(pub String);

/// Put on a request, by the same layer, when it came through this process's own
/// relay client. That client counts the request as work of its own beside this
/// server's count, for as long as it takes to hand the answer over.
#[derive(Debug, Clone, Copy)]
pub struct ThroughRelay;

/// Compare secrets without leaking their contents through timing.
///
/// The token is short and comparisons are rare, but an early-exit `==` on a
/// shared secret is the kind of detail that is cheap to get right and awkward
/// to retrofit. Shared by the relay's enrol-token checks and the rate limiter's
/// relay-hop marker, which is why it lives here rather than in either.
pub(crate) fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
