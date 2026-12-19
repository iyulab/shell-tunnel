//! Device side of the relay: dialling out and serving what comes back.
//!
//! Compiled only with the `relay-client` feature. The reason is the same one
//! that keeps `self-update` optional: a WebSocket client and a TLS stack are
//! dead weight in a build that only listens on a local port.
//!
//! The device never accepts an inbound connection. It opens a control channel
//! to the relay, then opens one data connection per unit of pool capacity the
//! relay asks for, and replays each arriving request against its own local
//! server. That is what makes a machine behind NAT reachable without touching
//! a firewall.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

/// The device's side of a relay connection.
type WsStream = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

use super::protocol::{reject, DeviceMessage, RelayMessage, PROTOCOL_VERSION};
use super::proxy::{is_forwardable, ProxyRequest, ProxyResponse};
use super::replay::{ReplayError, ReplayEvent, ResponseReader};
use crate::error::ShellTunnelError;
use crate::security::RELAY_HOP_HEADER;
use crate::Result;

/// How often the device proves it is alive.
///
/// Under the 60s idle timeout that load balancers and reverse proxies commonly
/// default to, so an idle control channel is never reaped as dead.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// How long the control connection may carry nothing from the relay before
/// this device decides the relay is gone and attaches again.
///
/// Every heartbeat is acknowledged, so a live relay is never silent for more
/// than one interval. A heartbeat *write* succeeding proves nothing: on a
/// half-open connection — the relay's side gone, this side's socket still
/// `ESTABLISHED` — the kernel accepts the bytes and only gives up after its
/// own retransmission timeout, which consumers measured at 16 minutes and
/// longer, and once not at all in 13 hours. The device sat attached in its own
/// view while the relay answered `502 device is not connected`. Waiting for
/// what the relay *sends* is what notices. The same window the relay gives a
/// device before evicting it ([`super::HEARTBEAT_TIMEOUT`]), so neither side
/// gives up on the other first by a margin the other cannot see.
const RELAY_SILENCE_LIMIT: Duration = super::HEARTBEAT_TIMEOUT;

/// The pacing of one attachment's liveness checks — separate from the
/// constants only so a test can run the same loop in seconds.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Liveness {
    pub(crate) heartbeat: Duration,
    pub(crate) silence_limit: Duration,
    /// How long a data connection that has delivered a request header may take
    /// to deliver the body behind it.
    pub(crate) body_limit: Duration,
}

impl Liveness {
    pub(crate) const DEFAULT: Liveness = Liveness {
        heartbeat: HEARTBEAT_INTERVAL,
        silence_limit: RELAY_SILENCE_LIMIT,
        // The relay's own limit on the whole exchange: a body still arriving
        // after it belongs to a request the caller has been answered about.
        body_limit: super::proxy::REQUEST_TIMEOUT,
    };
}

/// Backoff bounds for reconnecting after the control channel drops.
const BACKOFF_MIN: Duration = Duration::from_secs(1);
/// Also `connect.rs`'s cooldown after a failed direct-connect attempt to a
/// peer — the same "how long before retrying this remote" question the
/// control-channel reconnect backoff already answers, reused rather than
/// inventing a second value for the same axis (Phase 3 plan §4.5).
pub(crate) const BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Settings for attaching to a relay.
#[derive(Debug, Clone)]
pub struct RelayClientConfig {
    /// Relay base URL, e.g. `wss://relay.example.com`.
    pub relay_url: String,
    /// Secret this relay expects from attaching devices.
    pub enroll_token: String,
    /// Local address of this device's own server.
    pub local: SocketAddr,
    /// Optional label shown in relay logs.
    pub label: Option<String>,
    /// Requested stable device name; without one the relay assigns a random id
    /// that changes on every reconnect.
    pub device_name: Option<String>,
    /// Expect exactly this certificate, identified by its SHA-256 fingerprint.
    ///
    /// The alternative to naming an authority, and the better fit for a
    /// self-signed relay: nothing has to be copied to the device but the string
    /// itself, and the certificate need not name the address being dialled,
    /// because the certificate *is* what was verified.
    pub fingerprint: Option<String>,
    /// Extra PEM certificate authority to trust, for a relay whose certificate
    /// is not signed by a public CA.
    ///
    /// Without this a private or self-signed relay certificate is refused —
    /// correctly, since the alternative is trusting whatever answers. Naming the
    /// authority keeps that check intact instead of disabling it.
    pub ca_file: Option<PathBuf>,
    /// Receives an [`AttachEvent`] for each attach outcome the relay answers:
    /// this device's public URL and the relay's version each time it enrolls
    /// (including after a reconnect), or the code of a refused enrolment.
    ///
    /// The client used to `println!` the URL itself, which put a piece of the
    /// binary's startup banner inside the library — so a consumer embedding
    /// this client got writes to stdout it never asked for, and the phrasing of
    /// a user-facing line lived somewhere no banner test looks. Reporting the
    /// event and leaving the wording to the caller keeps both where they
    /// belong; a `None` here attaches silently.
    ///
    /// Every enrolment is reported, not only the first: distinguishing "first
    /// attach" from "re-attached after a drop" is the caller's decision, and
    /// the client cannot make it without also deciding how each should read.
    pub events: Option<tokio::sync::mpsc::UnboundedSender<AttachEvent>>,
    /// Whether this process answers a `RelayMessage::DirectRequested` at all.
    ///
    /// An internal role distinction, not a user-facing toggle — this is not
    /// the `--no-direct` flag the Phase 3 plan considered and declined (every
    /// real device auto-participates, plan §4.5 decision P3-L1-2). It exists
    /// because `connect`'s own local proxy shares this same `run()` loop and
    /// attaches to the relay as a device in its own right (Phase 2); without
    /// this, another attached device could ask `connect`'s ephemeral identity
    /// to punch and pipe traffic into `connect`'s own listener, which routes
    /// straight back to the relay. `true` for a real device (`main.rs`'s
    /// plain `--relay` path); `false` for `connect` (`connect.rs::serve`).
    pub serve_direct_requests: bool,
    /// Reports the outcome of a direct-connect attempt this process asked
    /// `run()` to make (via the `direct_requests` parameter of
    /// [`run`]/[`attach`]) — a peer's direct socket becoming ready and
    /// pinned, or the attempt failing.
    ///
    /// `None` for a process that never asks for one — a real device only
    /// *answers* `DirectRequested`, it never sends `RequestDirect` itself, so
    /// this is always `None` on the plain `--relay` path and always `Some`
    /// on `connect`'s.
    pub direct_events: Option<tokio::sync::mpsc::UnboundedSender<super::direct::DirectEvent>>,
    /// Marker sent with every request replayed to `local`, so that server's
    /// rate limiter can tell this hop from a caller of its own.
    ///
    /// Every relayed request reaches the local server from this process, on
    /// loopback, so its limiter would otherwise count every relayed caller as
    /// one address — see `RateLimitConfig::trusted_hop_token`, which is the
    /// other half of the same secret. `None` sends nothing, and the local
    /// server then counts the hop like any client; `connect`'s local proxy
    /// never talks to a server of its own and leaves it unset.
    ///
    /// Set `activity` too when the local server keeps checkpoints: a restore
    /// asked for through a marked hop expects to be counted there as well, and
    /// is refused as `not-quiescent` when it is not.
    pub local_hop_token: Option<String>,
    /// The local server's count of work in flight, so that a response this
    /// client is still streaming to the relay counts as work.
    ///
    /// The local server's own count ends when its handler returns the
    /// response; the relay leg runs on after that, for as long as the relay
    /// takes the frames. An update that latched in between would restart the
    /// device under a response still being delivered. `None` counts nothing —
    /// `connect`'s local proxy serves no server of its own.
    pub activity: Option<std::sync::Arc<crate::api::activity::Activity>>,
}

impl RelayClientConfig {
    /// Build the control-channel URL.
    pub fn control_url(&self) -> String {
        format!("{}/relay/v1/control", self.base())
    }

    /// Build the data-connection URL.
    ///
    /// Deliberately carries no credentials: the device authenticates in the
    /// connection's first frame instead, because URLs end up in proxy and load
    /// balancer access logs.
    pub fn data_url(&self) -> String {
        format!("{}/relay/v1/data", self.base())
    }

    /// The host and port a dial actually goes to.
    ///
    /// The relay URL appears in the startup banner and nowhere else; the line
    /// that repeats on every retry never said where it was going, which left an
    /// operator with a failure and no target to check. Written out rather than
    /// parsed with a URL crate because `base` has already normalised the scheme
    /// and nothing beyond the authority is wanted here.
    pub fn dial_target(&self) -> String {
        let base = self.base();
        let (scheme, rest) = match base.split_once("://") {
            Some((scheme, rest)) => (scheme.to_string(), rest.to_string()),
            None => ("wss".to_string(), base.clone()),
        };
        let authority = rest.split('/').next().unwrap_or(&rest).to_string();
        // An IPv6 literal carries colons inside its brackets, so only a colon
        // after the closing bracket is a port.
        let has_port = match authority.rsplit_once(']') {
            Some((_, tail)) => tail.starts_with(':'),
            None => authority.contains(':'),
        };
        if has_port {
            authority
        } else {
            let implied = if scheme == "wss" { 443 } else { 80 };
            format!("{authority}:{implied}")
        }
    }

    /// Whether [`dial_target`](Self::dial_target) should be reached over TLS.
    pub fn is_tls(&self) -> bool {
        self.base().starts_with("wss://")
    }

    /// Normalise the relay URL to a WebSocket scheme without a trailing slash.
    ///
    /// Operators paste whatever they have — the `https://` they browse to, or
    /// the `wss://` from the docs — and both mean the same relay.
    fn base(&self) -> String {
        let trimmed = self.relay_url.trim_end_matches('/');
        match trimmed.split_once("://") {
            Some(("https", rest)) => format!("wss://{rest}"),
            Some(("http", rest)) => format!("ws://{rest}"),
            Some(_) => trimmed.to_string(),
            None => format!("wss://{trimmed}"),
        }
    }
}

/// This machine's short hostname, reduced to something usable as a routing key.
///
/// Used when no `--device-name` is given, so a device gets a URL that survives
/// restarts without the operator having to name every machine by hand. Read from
/// the environment first and from `hostname` only as a fallback, because the
/// environment variable is absent when running as a service on Unix.
pub fn default_device_name() -> Option<String> {
    #[cfg(windows)]
    const HOST_VAR: &str = "COMPUTERNAME";
    #[cfg(not(windows))]
    const HOST_VAR: &str = "HOSTNAME";

    let raw = std::env::var(HOST_VAR)
        .ok()
        .filter(|v| !v.trim().is_empty());
    let raw = raw.or_else(|| {
        let output = std::process::Command::new("hostname").output().ok()?;
        let name = String::from_utf8_lossy(&output.stdout).trim().to_string();
        (!name.is_empty()).then_some(name)
    })?;

    sanitize_device_name(&raw)
}

/// Reduce a hostname to the characters a routing key may contain.
///
/// Takes the short name (a FQDN's first label) and drops anything that would
/// need escaping in a URL path, rather than letting the relay reject a name the
/// user never chose.
fn sanitize_device_name(raw: &str) -> Option<String> {
    let short = raw.split('.').next().unwrap_or(raw);
    let cleaned: String = short
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Select the TLS backend once, before any `wss://` connection is made.
///
/// rustls 0.23 will not choose a crypto provider implicitly; without this the
/// first TLS handshake panics deep inside the library rather than returning an
/// error. Installing it explicitly (rather than relying on feature unification
/// to leave exactly one provider enabled) keeps that failure impossible no
/// matter what else ends up in the dependency graph.
pub(crate) fn install_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // An error here means a provider was already installed, which is fine.
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Attach to the relay and keep serving until the process ends.
///
/// Reconnects with exponential backoff: unlike a spawned tunnel, the device's
/// public URL is stable across reconnects (the relay keeps addressing it by the
/// same id), so recovering silently is the honest behaviour here.
///
/// `direct_requests` is this process's own channel for asking to try a
/// direct connection to a peer — `Some` only for `connect` (`connect.rs`
/// owns both ends: it keeps the sender, `run` consumes the receiver). A real
/// device never initiates one, only answers `RelayMessage::DirectRequested`
/// (gated by `config.serve_direct_requests`), so its call site passes `None`.
pub async fn run(
    config: RelayClientConfig,
    mut direct_requests: Option<tokio::sync::mpsc::UnboundedReceiver<String>>,
) -> Result<()> {
    install_crypto_provider();
    // Generated once per process, not per attach — a reconnect must not
    // invalidate a fingerprint a peer may still be holding from an earlier
    // `DirectReady` (plan §4.5).
    let identity = super::direct::DirectIdentity::generate()?;
    let mut backoff = BACKOFF_MIN;
    // The reason a dial failed is explained in full once, then referred to.
    //
    // Some of these explanations are long — the fingerprint mismatch prints
    // both values and where to copy from — and a device that cannot attach
    // retries forever. Repeating the whole thing every backoff turns the one
    // configuration that most needs reading into a wall of it. The condition
    // still repeats, so it is still visible; what stops repeating is the
    // paragraph explaining it.
    let mut explained: Option<String> = None;
    loop {
        match attach(&config, &identity, &mut direct_requests).await {
            Ok(AttachEnd::Closed) => {
                tracing::warn!(target: "relay-client", "relay connection closed; reconnecting");
                backoff = BACKOFF_MIN;
                explained = None;
            }
            // Not retried: reattaching would take the name back from the
            // process that now holds it, which would do the same in turn.
            Ok(AttachEnd::Superseded) => {
                return Err(ShellTunnelError::Superseded {
                    device_name: config.device_name.clone(),
                })
            }
            Err(e) => {
                let reason = e.to_string();
                let repeat = explained.as_deref() == Some(reason.as_str());
                tracing::warn!(
                    target: "relay-client",
                    "{}",
                    dial_failure_line(&reason, repeat, backoff)
                );
                if !repeat {
                    explained = Some(reason);
                }
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// What to log about a dial failure, given whether it has been explained once.
///
/// `explain_dial_failure` writes paragraphs — the fingerprint mismatch prints
/// both values and where to copy from — and a device that cannot attach retries
/// forever. Repeating the whole thing every backoff buries the one explanation
/// that most needs reading. Live-verified: a wrong fingerprint produced 47 lines
/// in six seconds before this, and 22 after, with the gap widening as the
/// backoff grows.
///
/// The repeat still names the condition and says when the next attempt is, so
/// the failure stays visible in a log tail; only the explanation stops.
fn dial_failure_line(reason: &str, already_explained: bool, backoff: Duration) -> String {
    if !already_explained {
        return format!("relay connection failed: {reason}");
    }
    let headline = reason.lines().next().unwrap_or(reason);
    format!(
        "relay connection failed again: {headline} (unchanged; retrying in {}s)",
        backoff.as_secs()
    )
}

/// What the relay answered to this client's enrolment, reported through
/// [`RelayClientConfig::events`].
///
/// A dial that never reached the relay (a refused connection, a TLS failure)
/// produces no event: the absence of one is how a caller tells "could not reach
/// the relay" from "the relay said no". A `superseded` rejection that arrives
/// on an attachment already running is not an event either; it ends that
/// attachment instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachEvent {
    /// The relay accepted this device.
    Enrolled {
        /// The URL the relay serves this device at.
        public_url: String,
        /// The relay's own version, or `None` when it predates reporting one.
        relay_version: Option<String>,
    },
    /// The relay refused the enrolment, with its machine-readable code
    /// (`bad-token`, `unsupported-version`, ...).
    Rejected { code: String },
}

/// How an attachment that enrolled successfully came to an end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttachEnd {
    /// The relay closed the channel, or the connection dropped. Worth
    /// reattaching.
    Closed,
    /// Another process attached under this device's name
    /// ([`reject::SUPERSEDED`]). Not worth reattaching — see `run`.
    Superseded,
}

/// One attachment: enroll, then serve pool requests until the channel drops.
///
/// Returns `Ok(AttachEnd::Closed)` when the relay closed the channel cleanly.
///
/// Dials the control connection through an explicitly bound local socket
/// (`direct::dial_with_local_port`) rather than letting
/// `tokio_tungstenite::connect_async_tls_with_config` pick an ephemeral port
/// itself — `local_port` below is that socket's port, and it is what every
/// direct-connect punch during this attachment reuses (cycle-132's spike:
/// bind-while-`ESTABLISHED` port reuse for a *different* remote holds on
/// Windows and Linux). A fresh attach after a reconnect gets a fresh port,
/// same as it would get a fresh ephemeral one before this change.
pub(crate) async fn attach(
    config: &RelayClientConfig,
    identity: &super::direct::DirectIdentity,
    direct_requests: &mut Option<tokio::sync::mpsc::UnboundedReceiver<String>>,
) -> Result<AttachEnd> {
    attach_paced(config, identity, direct_requests, Liveness::DEFAULT).await
}

/// [`attach`], with the liveness pacing given rather than the constants.
pub(crate) async fn attach_paced(
    config: &RelayClientConfig,
    identity: &super::direct::DirectIdentity,
    direct_requests: &mut Option<tokio::sync::mpsc::UnboundedReceiver<String>>,
    liveness: Liveness,
) -> Result<AttachEnd> {
    install_crypto_provider();
    // Built before the dial so the failure path can read what the verifier
    // recorded: a rejected certificate's fingerprint is the one thing an
    // operator needs and the one thing rustls cannot carry out in its error.
    let (tls, seen) = connector(config)?;
    let (tcp_stream, local_port) = super::direct::dial_with_local_port(&config.dial_target())
        .await
        .map_err(|e| ShellTunnelError::Tunnel(format!("cannot reach relay: {e}")))?;
    let upgrade = tokio_tungstenite::client_async_tls_with_config(
        config
            .control_url()
            .into_client_request()
            .map_err(|e| ShellTunnelError::Tunnel(format!("bad relay url: {e}")))?,
        tcp_stream,
        None,
        tls,
    );
    // A connection that was accepted and is never answered must end, or the
    // device waits on it for as long as the process lives.
    let (mut control, _) = tokio::time::timeout(liveness.silence_limit, upgrade)
        .await
        .map_err(|_| {
            ShellTunnelError::Tunnel(format!(
                "cannot reach relay: no answer to the upgrade within {:?}",
                liveness.silence_limit
            ))
        })?
        .map_err(|e| {
            let presented = seen.lock().ok().and_then(|s| s.clone());
            ShellTunnelError::Tunnel(explain_dial_failure(&e, config, presented.as_deref()))
        })?;

    let enroll = DeviceMessage::Enroll {
        enroll_token: config.enroll_token.clone(),
        version: PROTOCOL_VERSION,
        label: config.label.clone(),
        device_name: config.device_name.clone(),
    };
    send(&mut control, &enroll).await?;

    let first = tokio::time::timeout(liveness.silence_limit, recv(&mut control))
        .await
        .map_err(|_| {
            ShellTunnelError::Tunnel(format!(
                "the relay did not answer the enrolment within {:?}",
                liveness.silence_limit
            ))
        })??;
    let (device_id, attach_id, streams) = match first {
        RelayMessage::Enrolled {
            device_id,
            public_url,
            attach_id,
            relay_version,
            streams_responses,
            ..
        } => {
            // The only place a device's operator can read what the relay runs
            // — the relay does not publish it — and the first question when a
            // fix needs both halves at one version.
            tracing::info!(
                target: "relay-client",
                "attached to relay {} (relay version {})",
                config.relay_url,
                relay_version.as_deref().unwrap_or("older than 0.28.0 — it does not say")
            );
            if let Some(events) = &config.events {
                // A closed receiver means the caller stopped listening, which
                // is not this connection's problem: the device is enrolled and
                // has work to do either way.
                let _ = events.send(AttachEvent::Enrolled {
                    public_url: public_url.clone(),
                    relay_version: relay_version.clone(),
                });
            }
            (device_id, attach_id, streams_responses)
        }
        RelayMessage::Rejected { code, message } => {
            if let Some(events) = &config.events {
                let _ = events.send(AttachEvent::Rejected { code: code.clone() });
            }
            return Err(ShellTunnelError::Tunnel(format!(
                "relay refused this device ({code}): {message}"
            )));
        }
        other => {
            return Err(ShellTunnelError::Tunnel(format!(
                "unexpected first message from relay: {other:?}"
            )))
        }
    };

    let mut heartbeat = tokio::time::interval(liveness.heartbeat);
    heartbeat.tick().await; // the first tick is immediate
                            // When the relay last sent anything. Any message counts — an ack, a pool
                            // refill, a direct-connect answer — since each proves the far end is there.
    let mut last_heard = tokio::time::Instant::now();

    // Which peer this attachment is waiting on a `PeerReady`/`DirectUnavailable`
    // for, if any. Reset on every fresh `attach()` — a request pending across
    // a control-channel drop is simply lost, exactly like every other
    // in-flight state here (`spawn_data_connection`'s requests included), and
    // `connect.rs`'s own deadline on its `direct_events` wait is what turns a
    // lost request into a relay fallback rather than a hang.
    let mut pending_direct: Option<String> = None;

    // Nothing is ever sent on this. It is held for as long as this attachment
    // lives and dropped on every way out of this function, including the future
    // being dropped, which is what ends the wait of each data connection that
    // is still waiting for a request (see `serve_one`).
    let (attachment, _) = tokio::sync::watch::channel(());

    loop {
        tokio::select! {
            incoming = control.next() => {
                let Some(Ok(message)) = incoming else { return Ok(AttachEnd::Closed) };
                last_heard = tokio::time::Instant::now();
                let Message::Text(text) = message else { continue };
                match serde_json::from_str::<RelayMessage>(&text) {
                    Ok(RelayMessage::OpenData { count }) => {
                        for _ in 0..count {
                            spawn_data_connection(
                                config.clone(),
                                device_id.clone(),
                                attach_id.clone(),
                                streams,
                                liveness,
                                attachment.subscribe(),
                            );
                        }
                    }
                    Ok(RelayMessage::Rejected { code, .. }) if code == reject::SUPERSEDED => {
                        return Ok(AttachEnd::Superseded);
                    }
                    Ok(RelayMessage::HeartbeatAck) => {}
                    Ok(RelayMessage::DirectRequested { from, from_addr }) => {
                        if config.serve_direct_requests {
                            // Answer immediately, *before* punching — the
                            // requester cannot start its own simultaneous
                            // open until it has this fingerprint (plan §4.5:
                            // the original draft deadlocked by punching
                            // first).
                            send(&mut control, &DeviceMessage::DirectReady {
                                to: from.clone(),
                                fingerprint: Some(identity.fingerprint().to_string()),
                            }).await?;
                            spawn_direct_server_role(
                                identity.server_config(),
                                local_port,
                                from_addr,
                                config.local,
                            );
                        }
                    }
                    Ok(RelayMessage::PeerReady { from, from_addr, fingerprint }) => {
                        if pending_direct.as_deref() == Some(from.as_str()) {
                            pending_direct = None;
                            spawn_direct_client_role(
                                local_port,
                                from_addr,
                                fingerprint,
                                config.direct_events.clone(),
                            );
                        }
                    }
                    Ok(RelayMessage::DirectUnavailable { target, reason }) => {
                        if pending_direct.as_deref() == Some(target.as_str()) {
                            pending_direct = None;
                            if let Some(tx) = &config.direct_events {
                                let _ = tx.send(super::direct::DirectEvent::Failed(reason));
                            }
                        }
                    }
                    _ => continue,
                }
            }
            _ = heartbeat.tick() => {
                let silent = last_heard.elapsed();
                if silent >= liveness.silence_limit {
                    tracing::warn!(
                        target: "relay-client",
                        "relay has sent nothing for {}s, not even a heartbeat acknowledgement; treating the connection as gone and attaching again",
                        silent.as_secs()
                    );
                    return Ok(AttachEnd::Closed);
                }
                send(&mut control, &DeviceMessage::Heartbeat).await?;
            }
            Some(peer) = recv_direct_request(direct_requests) => {
                send(&mut control, &DeviceMessage::RequestDirect { target: peer.clone() }).await?;
                pending_direct = Some(peer);
            }
        }
    }
}

/// Await the next outgoing direct-connect request, or never resolve when
/// there is no such channel — letting this sit as one more
/// [`tokio::select!`] branch in [`attach`] without an `if let` around the
/// whole `select!` (which would have to duplicate the other two branches).
async fn recv_direct_request(
    rx: &mut Option<tokio::sync::mpsc::UnboundedReceiver<String>>,
) -> Option<String> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Server role: `from_addr` asked to reach this device directly. Punch
/// toward it from `local_port` (reused from the control connection, plan
/// §4.5), accept TLS with this process's own generated identity, then pipe
/// the socket to the local server exactly as an inbound connection would be
/// — no HTTP parsing needed on this side, `config.local` already speaks
/// plain HTTP/1.1 the same way `replay_locally`'s target always has.
fn spawn_direct_server_role(
    server_config: std::sync::Arc<rustls::ServerConfig>,
    local_port: u16,
    from_addr: String,
    local: SocketAddr,
) {
    tokio::spawn(async move {
        let Ok(target) = from_addr.parse::<SocketAddr>() else {
            tracing::debug!(target: "relay-client", "direct-requested peer address does not parse: {from_addr}");
            return;
        };
        let tcp = match super::direct::punch(local_port, target, super::direct::PUNCH_DEADLINE)
            .await
        {
            Ok(tcp) => tcp,
            Err(e) => {
                tracing::debug!(target: "relay-client", "direct punch to {from_addr} (server role) did not connect: {e}");
                return;
            }
        };
        let accepting = tokio_rustls::TlsAcceptor::from(server_config).accept(tcp);
        let mut tls = match super::direct::greeted(accepting).await {
            Ok(tls) => tls,
            Err(e) => {
                tracing::debug!(target: "relay-client", "direct TLS accept from {from_addr} failed: {e}");
                return;
            }
        };
        let mut upstream = match crate::net::dial(local).await {
            Ok(stream) => stream,
            Err(e) => {
                tracing::debug!(target: "relay-client", "direct socket from {from_addr}: local server unreachable: {e}");
                return;
            }
        };
        if let Err(e) = tokio::io::copy_bidirectional(&mut tls, &mut upstream).await {
            tracing::debug!(target: "relay-client", "direct socket from {from_addr} ended: {e}");
        }
    });
}

/// Client role: this process asked to reach `from_addr` and the peer answered.
/// Punch toward it from `local_port`, pin the peer's certificate by the
/// fingerprint it sent, and hand the finished TLS stream back to whoever
/// asked (`connect.rs`, via `events`) — or report why it did not work out.
///
/// A missing `fingerprint` is not attempted at all: an old relay on the path
/// drops the field on re-serialize, and the only correct response to "I
/// cannot verify what I would be connecting to" is to stay on the relay path
/// (protocol.rs's own safety invariant on `PeerReady`).
fn spawn_direct_client_role(
    local_port: u16,
    from_addr: String,
    fingerprint: Option<String>,
    events: Option<tokio::sync::mpsc::UnboundedSender<super::direct::DirectEvent>>,
) {
    tokio::spawn(async move {
        let fail = |reason: String| {
            if let Some(tx) = &events {
                let _ = tx.send(super::direct::DirectEvent::Failed(reason));
            }
        };
        let Some(fingerprint) = fingerprint else {
            fail(
                "the peer offered no certificate fingerprint (an old relay or device is on \
                 the path); staying on the relay path rather than connecting unpinned"
                    .to_string(),
            );
            return;
        };
        let Ok(target) = from_addr.parse::<SocketAddr>() else {
            fail(format!("peer address does not parse: {from_addr}"));
            return;
        };
        let expected = match crate::fingerprint::parse(&fingerprint) {
            Ok(v) => v,
            Err(e) => {
                fail(format!("peer sent a malformed fingerprint: {e}"));
                return;
            }
        };
        let tcp =
            match super::direct::punch(local_port, target, super::direct::PUNCH_DEADLINE).await {
                Ok(tcp) => tcp,
                Err(e) => {
                    fail(format!("no direct connection to {from_addr}: {e}"));
                    return;
                }
            };
        let (tls_config, _seen) = pinned_client_config(expected);
        let server_name =
            rustls::pki_types::ServerName::try_from(super::direct::DIRECT_SERVER_NAME)
                .expect("the placeholder direct-connect server name is a valid DNS name");
        let connecting = tokio_rustls::TlsConnector::from(tls_config).connect(server_name, tcp);
        match super::direct::greeted(connecting).await {
            Ok(tls) => {
                if let Some(tx) = &events {
                    let _ = tx.send(super::direct::DirectEvent::Connected(Box::new(tls)));
                }
            }
            Err(e) => fail(format!("direct TLS handshake with {from_addr} failed: {e}")),
        }
    });
}

/// Open one data connection and serve a single request on it.
fn spawn_data_connection(
    config: RelayClientConfig,
    device_id: String,
    attach_id: Option<String>,
    streams: bool,
    liveness: Liveness,
    attachment: tokio::sync::watch::Receiver<()>,
) {
    tokio::spawn(async move {
        let served = serve_one(
            &config, &device_id, attach_id, streams, liveness, attachment,
        );
        if let Err(e) = served.await {
            tracing::debug!(target: "relay-client", "data connection ended: {e}");
        }
    });
}

/// Data connections this device failed to open, by failure.
static DATA_FAILURES: super::throttle::Throttle =
    super::throttle::Throttle::new(super::throttle::REPORT_INTERVAL);

/// Say that a data connection could not be opened, once per failure per minute.
///
/// Only the opening: a failure *serving* a request is the caller's request
/// going wrong (a caller that gave up mid-download closes the data connection
/// under it), which is routine and stays a `debug!` in [`spawn_data_connection`].
/// A connection that cannot even be opened is what makes every request to this
/// device answer `503` — the relay asks for one only when it needs one — and
/// that was a `debug!` line too, except for the single case of a `429`. A device
/// whose replacements were failing for any other reason answered `503` for as
/// long as it lasted while its log said it was attached.
fn report_data_failure(failure: &str) {
    if let super::throttle::Report::Now { suppressed } = DATA_FAILURES.admit_now(failure) {
        tracing::warn!(
            target: "relay-client",
            "could not open a data connection to the relay: {failure}. Requests to this device answer 503 while none is waiting{}",
            super::throttle::repeats_note(suppressed)
        );
    }
}

/// What a failed dial of a data connection means, in the words an operator
/// needs. Pure, so the wording is tested without a network.
fn explain_data_failure(error: &tokio_tungstenite::tungstenite::Error) -> String {
    use tokio_tungstenite::tungstenite::Error;
    match error {
        // The control channel already says this out loud when *it* is turned
        // away (see `attach`); a data connection turned away the same way used
        // to say nothing, which left a device starving for replacement
        // connections with nothing at the default log level saying why.
        // Measured 2026-09-13: a caller sharing this device's outbound address
        // filled the relay's bucket with its own requests, and the replacements
        // were refused before the enrol token they carry could earn their
        // refund.
        Error::Http(response) if response.status() == 429 => "the relay answered HTTP 429, it is rate limiting this address — something sharing this machine's outbound address is spending the relay's per-address budget".to_string(),
        Error::Http(response) => format!("the relay refused the upgrade: HTTP {}", response.status()),
        Error::Io(e) => format!("could not connect: {e}"),
        Error::Tls(e) => format!("the TLS handshake failed: {e}"),
        other => format!("the handshake failed: {other}"),
    }
}

/// Open one data connection and tell the relay which device it belongs to.
///
/// Everything before the device starts *waiting* for a request: the dial, the
/// TLS handshake, the WebSocket upgrade, the attach frame. Bounded as a whole
/// by `deadline`, which is one the device already uses for the same question —
/// "has the relay stopped answering?" (see [`RELAY_SILENCE_LIMIT`]). This had no
/// bound at all: a path that accepts the connection and then answers nothing
/// left the task pending for as long as the operating system kept the socket.
async fn open_data_connection(
    config: &RelayClientConfig,
    device_id: &str,
    attach_id: Option<String>,
    deadline: Duration,
) -> std::result::Result<WsStream, String> {
    let url = config
        .data_url()
        .into_client_request()
        .map_err(|e| format!("bad relay url: {e}"))?;
    let tls = connector(config).map_err(|e| e.to_string())?.0;
    let dial = async {
        let tcp = crate::net::dial(config.dial_target())
            .await
            .map_err(|e| explain_data_failure(&e.into()))?;
        let (mut conn, _) = tokio_tungstenite::client_async_tls_with_config(
            url,
            tcp,
            // The other end of the same ceiling: this connection reads relayed
            // request bodies and writes response bodies, and both sides must
            // agree on the limit or the disagreement shows up as a truncation on
            // one of them. Declared rather than defaulted — see
            // `relay::MAX_RELAY_FRAME`. Struct literal rather than the builder
            // method: the field is public in every version this crate has
            // compiled against, while the builder arrived later.
            Some(tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
                max_frame_size: Some(crate::relay::MAX_RELAY_FRAME),
                ..Default::default()
            }),
            // The recorded certificate is not read here: a data connection only
            // opens after the control channel enrolled over the same TLS
            // configuration, so a pin that failed has already been reported once
            // by `attach` with both fingerprints in it.
            tls,
        )
        .await
        .map_err(|e| explain_data_failure(&e))?;
        let attach = DeviceMessage::Attach {
            device_id: device_id.to_string(),
            enroll_token: config.enroll_token.clone(),
            attach_id,
        };
        send(&mut conn, &attach)
            .await
            .map_err(|e| format!("could not send the attach frame: {e}"))?;
        Ok(conn)
    };
    match tokio::time::timeout(deadline, dial).await {
        Ok(result) => result,
        Err(_) => Err(format!("no answer from the relay within {deadline:?}")),
    }
}

/// Wait for one proxied request, replay it locally, return the response.
async fn serve_one(
    config: &RelayClientConfig,
    device_id: &str,
    attach_id: Option<String>,
    streams: bool,
    liveness: Liveness,
    mut attachment: tokio::sync::watch::Receiver<()>,
) -> Result<()> {
    let opened = open_data_connection(config, device_id, attach_id, liveness.silence_limit).await;
    let mut conn = match opened {
        Ok(conn) => conn,
        Err(failure) => {
            // Said here, not returned: `spawn_data_connection` would add its
            // `debug!` line and a failure to open is already reported in full.
            report_data_failure(&failure);
            return Ok(());
        }
    };

    // Waiting for a request has no deadline of its own: a pooled connection is
    // idle until a caller needs it. What bounds it is the attachment that asked
    // for it, since a path that died without a close never ends this read. Once
    // a request has arrived it runs to its end whatever becomes of the
    // attachment.
    let request: ProxyRequest = loop {
        let incoming = tokio::select! {
            // A request that has already arrived is served even if the
            // attachment ended along with it.
            biased;
            incoming = conn.next() => incoming,
            // Resolves only when the sending side is dropped, including when
            // that happened before this connection finished opening.
            _ = attachment.changed() => return Ok(()),
        };
        match incoming {
            Some(Ok(Message::Text(text))) => {
                break serde_json::from_str(&text)
                    .map_err(|e| ShellTunnelError::Tunnel(format!("bad request header: {e}")))?
            }
            Some(Ok(_)) => continue,
            _ => return Ok(()), // relay closed an idle connection; nothing to do
        }
    };

    // A WebSocket request never gets a body frame: the relay switches the
    // connection into a pipe instead, so this branch must not wait for one.
    if request.websocket {
        return pipe_websocket(conn, config, &request).await;
    }

    // A failed read is not an empty body. Treating the two alike would replay
    // the request locally without whatever it was carrying — a `PATCH` writing
    // an upload chunk would append nothing and answer as though it had. The
    // relay's own receive loop had the mirror image of this on the response
    // side, where it returned a truncated body under `200 OK`.
    //
    // The relay caps a request body at 8 MiB before forwarding, so nothing
    // reaching here should be large enough to fail the read. Correctness that
    // rests on an upstream limit is not a contract, and the cost of not relying
    // on it is one match arm.
    let arriving = tokio::time::timeout(liveness.body_limit, conn.next())
        .await
        .map_err(|_| {
            ShellTunnelError::Tunnel(format!(
                "the request body did not arrive within {:?}",
                liveness.body_limit
            ))
        })?;
    let body = match arriving {
        Some(Ok(Message::Binary(bytes))) => bytes.to_vec(),
        // No body frame at all: a GET, or the relay closed an idle connection.
        None | Some(Ok(Message::Close(_))) => Vec::new(),
        Some(Err(e)) => {
            return Err(ShellTunnelError::Tunnel(format!(
                "could not read the request body: {e}"
            )))
        }
        Some(Ok(_)) => Vec::new(),
    };

    // Held until the answer has been handed to the relay in full. Taken here,
    // before the local request takes its own, so there is no instant between
    // the two at which the server reads as idle. A latched server gets no
    // guard and the request goes ahead anyway: the local server refuses it
    // with its 503, which this client then relays like any answer.
    let _busy = config.activity.as_ref().and_then(|a| a.try_guard());

    if streams {
        return answer_streaming(
            &mut conn,
            config.local,
            config.local_hop_token.as_deref(),
            &request,
            body,
        )
        .await;
    }
    let answer = replay_locally(
        config.local,
        config.local_hop_token.as_deref(),
        &request,
        body,
    )
    .await;
    answer_whole(&mut conn, answer).await
}

/// Append one advice line, indented to sit under the failure text.
///
/// A helper rather than newlines inside each literal: `cargo fmt` folds a
/// backslash continuation into a run of spaces, and user-facing text in this
/// repository has shipped broken that way four times.
fn advise(message: &mut String, line: &str) {
    message.push_str("\n  ");
    message.push_str(line);
}

/// Proxy environment variables that are set on this machine.
///
/// Read only to *report* them. This client dials the relay directly and honours
/// none of these, which on a network that mandates a proxy is the whole reason
/// nothing connects — and the screen said nothing about it.
/// Both casings are checked because Unix tools disagree about which to use, and
/// the result is de-duplicated case-insensitively because Windows does not
/// distinguish them at all — without that, a single variable is reported as
/// `HTTPS_PROXY, https_proxy`, which reads as two problems. Found by running it.
fn proxy_env_set() -> Vec<&'static str> {
    let mut found: Vec<&'static str> = Vec::new();
    for name in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if !std::env::var_os(name).is_some_and(|value| !value.is_empty()) {
            continue;
        }
        if found.iter().any(|seen| seen.eq_ignore_ascii_case(name)) {
            continue;
        }
        found.push(name);
    }
    found
}

/// Turn a dial failure into something an operator can act on.
///
/// rustls reports certificate problems in its own vocabulary — `BadSignature`
/// says nothing about the far more likely cause, which is that the file passed
/// to `--relay-ca` is not the certificate this relay is currently serving.
///
/// Reaching the relay at all is the other half, and for a long time it was the
/// missing half: a device on a network that blocks outbound TCP repeated one
/// raw OS error forever, with no target, no classification, and no next step.
/// Certificate confusion happens once, when the configuration is first wrong;
/// failing to reach the relay happens every time a device is placed on a
/// constrained network, which is what this product is for.
///
/// An HTTP refusal is separated from both: the relay answered, so neither the
/// certificate advice nor the reachability advice applies, and the prefix says
/// refused rather than unreachable.
///
/// Reachability is classified from [`std::io::ErrorKind`], never from the
/// message: an OS error string is translated into the machine's own language,
/// so matching on its text works on the machine it was written on and nowhere
/// else. (The certificate branches below do match on text, but rustls writes
/// that text itself and does not localise it.)
fn explain_dial_failure(
    error: &tokio_tungstenite::tungstenite::Error,
    config: &RelayClientConfig,
    presented: Option<&str>,
) -> String {
    let text = error.to_string();
    let target = config.dial_target();

    // A refusal is not a failure to reach: the relay answered, and saying
    // "cannot reach relay" here sends an operator to firewalls and DNS for a
    // relay that is up and talking. Rate limiting is the case that matters,
    // because the device then retries in backoff and, without this, says
    // nothing about why or whether it will recover — four enrolments were
    // refused this way in the field and the console showed only the retries.
    if let tokio_tungstenite::tungstenite::Error::Http(response) = error {
        let status = response.status();
        let mut message = format!("relay refused this connection: HTTP {status}");
        if status == 429 {
            advise(
                &mut message,
                &format!("{target} is rate limiting this address, not rejecting this device."),
            );
            advise(
                &mut message,
                "This is transient and the device keeps retrying in backoff; it attaches",
            );
            advise(&mut message, "once the address is under the limit again.");
            advise(
                &mut message,
                "If it persists, something else is sharing this machine's outbound address",
            );
            advise(
                &mut message,
                "and spending the relay's per-address budget. Raise the relay's limit, or",
            );
            advise(&mut message, "give the device an address of its own.");
        } else {
            advise(&mut message, &format!("Dialling {target}."));
        }
        return message;
    }

    // A pin that did not match is neither a failure to reach nor a certificate
    // problem in the ordinary sense: the relay answered and the handshake got
    // as far as its certificate. Left to the branches below it surfaced as
    // `cannot reach relay: IO error: invalid peer certificate:
    // ApplicationVerificationFailure` — four wrappings ending in a rustls enum
    // name, never once saying `fingerprint`, and opening with a phrase that
    // sends an operator to firewalls and DNS. The value they typed is the
    // cause; both values belong in the message.
    if let Some(expected) = &config.fingerprint {
        if text.contains("ApplicationVerificationFailure") {
            let mut message = "relay certificate does not match --relay-fingerprint".to_string();
            advise(&mut message, &format!("pinned:      {expected}"));
            match presented {
                Some(actual) => advise(&mut message, &format!("relay sent:  {actual}")),
                None => advise(
                    &mut message,
                    "The certificate the relay sent could not be fingerprinted here.",
                ),
            }
            advise(
                &mut message,
                "The relay prints its own on the `Devices join with:` line of its banner.",
            );
            advise(
                &mut message,
                "A relay that regenerated its certificate has a new one, so a value copied",
            );
            advise(
                &mut message,
                "before that no longer matches. Retrying changes nothing until the pin or",
            );
            advise(&mut message, "that certificate does.");
            return message;
        }
    }

    let mut message = format!("cannot reach relay: {text}");

    if text.contains("BadSignature") || text.contains("UnknownIssuer") {
        let ca = config
            .ca_file
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "the system trust store".to_string());
        advise(
            &mut message,
            &format!("{ca} does not vouch for the certificate this relay is presenting."),
        );
        advise(
            &mut message,
            "A relay that regenerated its certificate, or a copy taken from a different",
        );
        advise(
            &mut message,
            "relay directory, both look like this. Copy the relay's current",
        );
        advise(
            &mut message,
            "shell-tunnel-cert.pem and pass it as --relay-ca.",
        );
    } else if text.contains("NotValidForName") {
        advise(
            &mut message,
            "The certificate does not cover the name being dialled.",
        );
        advise(
            &mut message,
            "Start the relay with --public-base for that name, after deleting",
        );
        advise(
            &mut message,
            "shell-tunnel-cert.pem and shell-tunnel-key.pem so it is regenerated.",
        );
    } else if let tokio_tungstenite::tungstenite::Error::Io(io) = error {
        match io.kind() {
            std::io::ErrorKind::TimedOut => {
                advise(&mut message, &format!("Nothing answered at {target}."));
                advise(
                    &mut message,
                    "The connection was not refused, it was swallowed — something between",
                );
                advise(
                    &mut message,
                    "this machine and that address is dropping it: a firewall, a route, or",
                );
                advise(&mut message, "an outbound policy.");
                advise(
                    &mut message,
                    "No shell-tunnel flag changes this. The next thing to check is whether",
                );
                advise(
                    &mut message,
                    "this machine can open *any* outbound connection to that port; if the",
                );
                advise(
                    &mut message,
                    "relay can be moved to a port the network already allows out, try that.",
                );
            }
            std::io::ErrorKind::ConnectionRefused => {
                advise(
                    &mut message,
                    &format!("{target} was reached, and nothing is listening on it."),
                );
                advise(
                    &mut message,
                    "The address and the route to it are fine, so this is the relay's end:",
                );
                advise(
                    &mut message,
                    "check that it is running, and that it bound the port being dialled.",
                );
            }
            // Everything else — name resolution among them, which has no
            // portable `ErrorKind` — still gets the target, which is the part
            // no failure used to carry.
            _ => advise(&mut message, &format!("Dialling {target}.")),
        }
    } else {
        advise(&mut message, &format!("Dialling {target}."));
    }

    let proxies = proxy_env_set();
    if !proxies.is_empty() {
        let (verb, pronoun) = if proxies.len() == 1 {
            ("is", "it")
        } else {
            ("are", "them")
        };
        advise(
            &mut message,
            &format!(
                "{} {verb} set, and this client does not use {pronoun}:",
                proxies.join(", ")
            ),
        );
        advise(
            &mut message,
            &format!("the relay at {target} is dialled directly. On a network that requires"),
        );
        advise(
            &mut message,
            "a proxy for outbound connections, that alone explains this.",
        );
    }

    message
}

/// Accepts one exact certificate and nothing else.
///
/// Deliberately the whole of the check: the presented certificate either has the
/// fingerprint the operator pinned or it does not. Name validity and chain
/// building are not consulted, because pinning already answers the question they
/// exist to answer — is this the peer I meant? A mistake here fails closed: an
/// unexpected certificate is rejected, never waved through.
#[derive(Debug)]
struct PinnedCertificate {
    expected: Vec<u8>,
    provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
    /// The fingerprint of whatever was presented, when it was not the pinned
    /// one.
    ///
    /// rustls answers a rejected certificate with one of its own enum variants
    /// and gives a custom verifier nowhere to attach a reason, so the value an
    /// operator needs — the one to copy if the relay is the one that changed —
    /// would otherwise be computed here and thrown away. Recording it beside
    /// the connector is what lets the dial failure name both numbers.
    seen: SeenCertificate,
}

/// Where a rejected certificate's fingerprint is left for the error message.
pub(crate) type SeenCertificate = std::sync::Arc<std::sync::Mutex<Option<String>>>;

impl rustls::client::danger::ServerCertVerifier for PinnedCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let presented = ring::digest::digest(&ring::digest::SHA256, end_entity.as_ref());
        if presented.as_ref() == self.expected.as_slice() {
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }

        if let Ok(mut seen) = self.seen.lock() {
            *seen = Some(crate::fingerprint::of_certificate(end_entity.as_ref()));
        }
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build a `ClientConfig` that trusts exactly one certificate, identified by
/// its already-parsed SHA-256 digest — the verifier [`send_to_relay`]'s relay
/// dial uses, and the same one a Phase 3 direct-connect dial pins the peer's
/// certificate with (`relay::direct`). Shared rather than duplicated: the
/// verification logic (`PinnedCertificate`) is the same "is this the exact
/// certificate I was told to expect?" question in both places, only the
/// fingerprint's origin differs (`--relay-fingerprint` vs. a `PeerReady`
/// message) — parsing and its error message stay with each caller so a
/// `--relay-fingerprint` typo and a malformed `PeerReady` fingerprint are
/// reported as what they actually are.
pub(crate) fn pinned_client_config(
    expected: Vec<u8>,
) -> (std::sync::Arc<rustls::ClientConfig>, SeenCertificate) {
    let seen: SeenCertificate = std::sync::Arc::new(std::sync::Mutex::new(None));
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| std::sync::Arc::new(rustls::crypto::ring::default_provider()));

    let tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(PinnedCertificate {
            expected,
            provider,
            seen: std::sync::Arc::clone(&seen),
        }))
        .with_no_client_auth();
    (std::sync::Arc::new(tls), seen)
}

/// Build the TLS trust configuration a relay dial calls for.
///
/// `None` means "use the default public-root trust" — [`connector`] passes
/// that straight through to `tokio_tungstenite::Connector`'s own default, but
/// [`send_to_relay`]'s raw TLS dial has no such default to fall through to,
/// so it must build one explicitly (see that function's [`default_tls_config`]).
fn tls_client_config(
    config: &RelayClientConfig,
) -> Result<(
    Option<std::sync::Arc<rustls::ClientConfig>>,
    SeenCertificate,
)> {
    if let Some(fingerprint) = &config.fingerprint {
        let expected = crate::fingerprint::parse(fingerprint)
            .map_err(|e| ShellTunnelError::Tunnel(format!("bad --relay-fingerprint: {e}")))?;
        let (tls, seen) = pinned_client_config(expected);
        return Ok((Some(tls), seen));
    }
    let seen: SeenCertificate = std::sync::Arc::new(std::sync::Mutex::new(None));

    let Some(path) = &config.ca_file else {
        return Ok((None, seen));
    };

    let pem = std::fs::read(path)
        .map_err(|e| ShellTunnelError::Tunnel(format!("cannot read CA {}: {e}", path.display())))?;
    let mut roots = rustls::RootCertStore::empty();
    let mut added = 0usize;
    for cert in rustls_pemfile_certs(&pem) {
        if roots.add(cert).is_ok() {
            added += 1;
        }
    }
    if added == 0 {
        return Err(ShellTunnelError::Tunnel(format!(
            "{} contains no usable certificate authority",
            path.display()
        )));
    }

    // Public roots stay trusted as well, so one flag does not turn a mixed fleet
    // into an all-or-nothing choice.
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok((Some(std::sync::Arc::new(tls)), seen))
}

/// Build the TLS connector this configuration calls for.
///
/// Returning `None` means "use the defaults", which is what a relay with a
/// publicly-signed certificate needs.
fn connector(
    config: &RelayClientConfig,
) -> Result<(Option<tokio_tungstenite::Connector>, SeenCertificate)> {
    let (tls, seen) = tls_client_config(config)?;
    Ok((tls.map(tokio_tungstenite::Connector::Rustls), seen))
}

/// Parse every certificate in a PEM blob, ignoring anything that is not one.
fn rustls_pemfile_certs(pem: &[u8]) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    let mut cursor = pem;
    rustls_pemfile::certs(&mut cursor)
        .filter_map(|cert| cert.ok())
        .collect()
}

/// Open the local WebSocket the request is really for, then join the two.
///
/// The relay has committed to a 101 with its own client already; this side
/// reports whether the device's server agreed, and if so the data connection
/// becomes a plain two-way pipe.
async fn pipe_websocket(
    mut conn: WsStream,
    config: &RelayClientConfig,
    request: &ProxyRequest,
) -> Result<()> {
    let local_url = format!("ws://{}{}", config.local, request.path);
    let mut builder = local_url
        .into_client_request()
        .map_err(|e| ShellTunnelError::Tunnel(format!("bad local websocket url: {e}")))?;

    // The capability token lives in these headers; without replaying them the
    // device's own auth would reject its own traffic.
    for (name, value) in &request.headers {
        if !is_forwardable(name)
            || name.eq_ignore_ascii_case("sec-websocket-key")
            // The relay answered the caller's upgrade without any extension, so
            // none was negotiated with it, and this client does not implement
            // them. Offering the caller's list to the local server would let it
            // compress frames that nothing on this leg can read.
            || name.eq_ignore_ascii_case("sec-websocket-extensions")
            || name.eq_ignore_ascii_case(RELAY_HOP_HEADER)
        {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            builder.headers_mut().insert(name, value);
        }
    }
    // Same marker as `replay_locally` adds, for the same reason: this upgrade
    // reaches the local server's limiter over the same loopback hop.
    if let Some(token) = &config.local_hop_token {
        if let Ok(value) = HeaderValue::from_str(token) {
            builder
                .headers_mut()
                .insert(HeaderName::from_static(RELAY_HOP_HEADER), value);
        }
    }

    let local = match tokio_tungstenite::connect_async(builder).await {
        Ok((socket, _)) => socket,
        Err(e) => {
            // Report the refusal so the relay can close its client cleanly
            // instead of leaving it waiting on a pipe that will never carry.
            tracing::debug!(target: "relay-client", "local websocket refused: {e}");
            let head = ProxyResponse {
                status: 502,
                headers: Vec::new(),
            };
            if let Ok(json) = serde_json::to_string(&head) {
                let _ = conn.send(Message::Text(json)).await;
            }
            let _ = conn.close(None).await;
            return Ok(());
        }
    };

    let head = ProxyResponse {
        status: 101,
        headers: Vec::new(),
    };
    let json = serde_json::to_string(&head)
        .map_err(|e| ShellTunnelError::Tunnel(format!("cannot encode response: {e}")))?;
    conn.send(Message::Text(json))
        .await
        .map_err(|_| ShellTunnelError::Tunnel("relay connection lost".to_string()))?;

    let (mut local_tx, mut local_rx) = local.split();
    let (mut relay_tx, mut relay_rx) = conn.split();

    loop {
        tokio::select! {
            from_relay = relay_rx.next() => {
                match from_relay {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(message)) => {
                        if local_tx.send(message).await.is_err() {
                            break;
                        }
                    }
                }
            }
            from_local = local_rx.next() => {
                match from_local {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(message)) => {
                        if relay_tx.send(message).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }

    let _ = local_tx.close().await;
    let _ = relay_tx.close().await;
    Ok(())
}

/// Replay a proxied request against the device's own server over a plain TCP
/// connection.
///
/// Written by hand rather than with an HTTP client crate: the destination is
/// always this process's own listener on loopback, and adding a client stack for
/// one localhost request would undo the point of the feature gate.
async fn replay_locally(
    local: SocketAddr,
    hop_token: Option<&str>,
    request: &ProxyRequest,
    body: Vec<u8>,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let (mut replayed, write_failed) = match start_replay(local, hop_token, request, body).await {
        Ok(started) => started,
        Err(refusal) => return refusal,
    };
    let mut head: Option<(u16, Vec<(String, String)>)> = None;
    let mut collected = Vec::new();
    while let Some(message) = replayed.recv().await {
        match message {
            Replayed::Events(events) => {
                for event in events {
                    match event {
                        ReplayEvent::Head { status, headers } => head = Some((status, headers)),
                        ReplayEvent::Body(bytes) => collected.extend_from_slice(&bytes),
                        ReplayEvent::End => {
                            let (status, headers) = head.unwrap_or((502, Vec::new()));
                            return (status, headers, collected);
                        }
                    }
                }
            }
            Replayed::Failed { error, answered } => {
                return replay_failure(error, answered, write_failed)
            }
        }
    }
    replay_failure(ReplayError::CutShort, true, write_failed)
}

/// What the reader of a replayed response reports.
enum Replayed {
    Events(Vec<ReplayEvent>),
    /// The response could not be read to its end. `answered` says whether any
    /// byte of it had arrived.
    Failed {
        error: ReplayError,
        answered: bool,
    },
}

/// The synthetic answer for a replay that did not complete.
///
/// A response cut short is never returned as what arrived of it: that is the
/// truncated-success shape this crate has already shipped once, on the relay's
/// side. The streaming path aborts instead of calling this, because there the
/// head may already be with the caller; here nothing has gone out yet.
fn replay_failure(
    error: ReplayError,
    answered: bool,
    write_failed: bool,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let reason = match (answered, write_failed, error) {
        (false, true, _) => "connection closed before an answer arrived".to_string(),
        (false, false, _) => "the local server closed the connection without answering".to_string(),
        (true, _, ReplayError::CutShort) => "response was cut short".to_string(),
        (true, _, ReplayError::Malformed(what)) => format!("response could not be read: {what}"),
    };
    bad_gateway(NO_ANSWER_CAME_BACK, reason)
}

/// Send `request` to the local server and start reading its answer.
///
/// Returns a receiver of what the answer's reader decodes, as it decodes it,
/// and whether writing the request failed. The write and the read run at once,
/// and the write stops as soon as any answer byte arrives — the same fix, for
/// the same reset, that [`write_and_read_http1`] documents.
async fn start_replay(
    local: SocketAddr,
    hop_token: Option<&str>,
    request: &ProxyRequest,
    body: Vec<u8>,
) -> std::result::Result<
    (tokio::sync::mpsc::Receiver<Replayed>, bool),
    (u16, Vec<(String, String)>, Vec<u8>),
> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let stream = match tokio::net::TcpStream::connect(local).await {
        Ok(stream) => stream,
        Err(e) => {
            return Err(bad_gateway(
                NOTHING_WAS_SENT,
                format!("local server unreachable: {e}"),
            ))
        }
    };

    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\ncontent-length: {}\r\n",
        request.method,
        request.path,
        local,
        body.len()
    );
    for (name, value) in &request.headers {
        // `content-length` is recomputed above; replaying the original would
        // contradict the body actually being sent. The hop marker is this
        // process's own, never a caller's: one arriving from outside is
        // dropped here so the only one the local server sees is the one added
        // below.
        if is_forwardable(name)
            && !name.eq_ignore_ascii_case("content-length")
            && !name.eq_ignore_ascii_case(RELAY_HOP_HEADER)
        {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    if let Some(token) = hop_token {
        head.push_str(&format!("{RELAY_HOP_HEADER}: {token}\r\n"));
    }
    head.push_str("\r\n");

    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let method = request.method.clone();
    let answered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader_answered = std::sync::Arc::clone(&answered);
    // Bounded, so a caller reading slowly slows this reader and, through TCP,
    // the local server — instead of the device holding the whole response.
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    // The write half, handed over once writing is done. Not half-closed — see
    // `write_and_read_http1` for the peer that abandons its answer on reading
    // EOF — and not dropped early either: it lives exactly as long as the
    // reader, which holds the receiving end.
    let (keep_tx, keep_rx) = tokio::sync::oneshot::channel::<WriteHalfOf>();
    tokio::spawn(async move {
        let _write_half = keep_rx;
        let mut reader = ResponseReader::for_method(&method);
        let mut buf = vec![0u8; 64 * 1024];
        let message = loop {
            match read_half.read(&mut buf).await {
                Ok(0) => {
                    break match reader.finish() {
                        Ok(events) => Replayed::Events(events),
                        Err(error) => Replayed::Failed {
                            error,
                            answered: reader_answered.load(std::sync::atomic::Ordering::Acquire),
                        },
                    }
                }
                Ok(n) => {
                    reader_answered.store(true, std::sync::atomic::Ordering::Release);
                    match reader.feed(&buf[..n]) {
                        Ok(events) if events.is_empty() => {}
                        Ok(events) => {
                            let done = events.last() == Some(&ReplayEvent::End);
                            if tx.send(Replayed::Events(events)).await.is_err() || done {
                                return;
                            }
                        }
                        Err(error) => {
                            break Replayed::Failed {
                                error,
                                answered: true,
                            }
                        }
                    }
                }
                Err(_) => {
                    break Replayed::Failed {
                        error: ReplayError::CutShort,
                        answered: reader_answered.load(std::sync::atomic::Ordering::Acquire),
                    }
                }
            }
        };
        let _ = tx.send(message).await;
    });

    let mut write_failed = write_half.write_all(head.as_bytes()).await.is_err();
    if !write_failed {
        for chunk in body.chunks(64 * 1024) {
            // A scheduling point per chunk, and a stop as soon as the peer has
            // answered — see `write_and_read_http1` for the reset both avoid.
            tokio::task::yield_now().await;
            if answered.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            if write_half.write_all(chunk).await.is_err() {
                write_failed = true;
                break;
            }
        }
    }
    let _ = keep_tx.send(write_half);
    Ok((rx, write_failed))
}

type WriteHalfOf = tokio::io::WriteHalf<tokio::net::TcpStream>;

/// Answer a relayed request frame by frame, as the local server answers it.
///
/// Used only toward a relay that said it passes frames on as they arrive
/// (`streams_responses` at enrolment). An older relay collects every frame
/// until the close with no total limit, which would let one large response
/// grow its memory without bound — so toward one, [`replay_locally`] answers
/// in a single frame, as before.
///
/// Once the head has gone out, a failure can only be shown by ending the
/// connection without the closing handshake: the relay then ends the caller's
/// body unfinished rather than complete.
async fn answer_streaming(
    conn: &mut WsStream,
    local: SocketAddr,
    hop_token: Option<&str>,
    request: &ProxyRequest,
    body: Vec<u8>,
) -> Result<()> {
    let (mut replayed, write_failed) = match start_replay(local, hop_token, request, body).await {
        Ok(started) => started,
        Err(refusal) => return answer_whole(conn, refusal).await,
    };
    let mut head_sent = false;
    while let Some(message) = replayed.recv().await {
        match message {
            Replayed::Events(events) => {
                for event in events {
                    match event {
                        ReplayEvent::Head { status, headers } => {
                            let json = serde_json::to_string(&ProxyResponse { status, headers })
                                .map_err(|e| {
                                    ShellTunnelError::Tunnel(format!("cannot encode response: {e}"))
                                })?;
                            conn.send(Message::Text(json))
                                .await
                                .map_err(|e| ShellTunnelError::Tunnel(e.to_string()))?;
                            head_sent = true;
                        }
                        ReplayEvent::Body(bytes) => {
                            conn.send(Message::Binary(bytes))
                                .await
                                .map_err(|e| ShellTunnelError::Tunnel(e.to_string()))?;
                        }
                        ReplayEvent::End => {
                            let _ = conn.close(None).await;
                            return Ok(());
                        }
                    }
                }
            }
            Replayed::Failed { error, answered } => {
                if head_sent {
                    return Err(ShellTunnelError::Tunnel(format!(
                        "local response ended early ({error:?}); abandoning the relayed body"
                    )));
                }
                return answer_whole(conn, replay_failure(error, answered, write_failed)).await;
            }
        }
    }
    if head_sent {
        return Err(ShellTunnelError::Tunnel(
            "local response reader stopped; abandoning the relayed body".into(),
        ));
    }
    answer_whole(
        conn,
        replay_failure(ReplayError::CutShort, true, write_failed),
    )
    .await
}

/// Answer with a whole response in one frame, and close.
async fn answer_whole(
    conn: &mut WsStream,
    (status, headers, body): (u16, Vec<(String, String)>, Vec<u8>),
) -> Result<()> {
    let json = serde_json::to_string(&ProxyResponse { status, headers })
        .map_err(|e| ShellTunnelError::Tunnel(format!("cannot encode response: {e}")))?;
    let _ = conn.send(Message::Text(json)).await;
    let _ = conn.send(Message::Binary(body)).await;
    let _ = conn.close(None).await;
    Ok(())
}

/// Write an HTTP/1.1 request head + body to `stream` and read its response,
/// generic over the transport (plain TCP and TLS, for
/// [`send_to_relay`]).
///
/// `head` must already end in `\r\n\r\n` and declare its own `content-length`
/// and `Connection: close` — this function does not build either. On any
/// failure the result is a synthetic 502 (`bad_gateway`), matching
/// `replay_locally`'s prior behaviour exactly: this extraction changes no
/// observable behaviour, only where the code lives.
///
/// `S: 'static + Send` because the read half runs on its own spawned task
/// (below) — `tokio::spawn` requires both, and a plain `TcpStream` and a
/// `tokio_rustls::client::TlsStream<TcpStream>` (this function's two callers)
/// both satisfy them.
///
/// Write and read run concurrently, and the write stops the instant any byte
/// of an answer has arrived:
///
/// A server that refuses a request on its body length answers *before* the
/// body has finished arriving and then closes. Writing on into a closed peer
/// draws a RST, and a RST discards whatever is still sitting unread in the
/// receive buffer — so a client that writes to completion and only then
/// reads loses the answer the server did send. That is how the device's
/// `413` reached callers as a synthetic `502`, sending an operator to check
/// whether the device was alive when what they needed was "split the
/// request". It reproduced as a race, not a constant: on loopback the write
/// usually finishes first, so roughly one attempt in ten lost it, while the
/// first attempt across a relay lost it outright.
///
/// Two halves of one fix, and neither alone is enough. Reading concurrently
/// gets the bytes into memory, where a later RST cannot reach them. Stopping
/// the write as soon as any arrive is what keeps the RST from being provoked
/// in the first place — with the write left running, the reader is racing a
/// reset that erases exactly what it came for.
///
/// Chunked so the check happens more than once, and so each chunk boundary
/// is a scheduling point where the reader can actually run.
async fn write_and_read_http1<S>(
    stream: S,
    head: String,
    body: Vec<u8>,
) -> (u16, Vec<(String, String)>, Vec<u8>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let answered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader_answered = std::sync::Arc::clone(&answered);
    let reader = tokio::spawn(async move {
        let mut raw = Vec::new();
        let mut buf = vec![0u8; 16 * 1024];
        let ok = loop {
            match read_half.read(&mut buf).await {
                Ok(0) => break true,
                Ok(n) => {
                    // Published before the bytes are appended so the writer
                    // stops at the earliest possible point; `raw` is read only
                    // after this task is joined, so no ordering is owed to it.
                    reader_answered.store(true, std::sync::atomic::Ordering::Release);
                    raw.extend_from_slice(&buf[..n]);
                }
                Err(_) => break false,
            }
        };
        (raw, ok)
    });

    let mut write_failed = write_half.write_all(head.as_bytes()).await.is_err();
    if !write_failed {
        for chunk in body.chunks(64 * 1024) {
            // Hand the runtime a scheduling point. `write_all` into a socket
            // with room in its send buffer completes without ever yielding, so
            // without this the reader is not polled until the whole body is
            // out — which is the very thing being fixed, and on a
            // current-thread runtime it does not get polled at all.
            tokio::task::yield_now().await;
            if answered.load(std::sync::atomic::Ordering::Acquire) {
                // The peer has already answered. Everything still unwritten
                // would only provoke the reset that erases that answer.
                break;
            }
            if write_half.write_all(chunk).await.is_err() {
                write_failed = true;
                break;
            }
        }
    }

    // Deliberately *not* half-closed. The reader reaches EOF anyway, because
    // the request head above asks for `Connection: close` and a well-behaved
    // peer closes once it has answered. Shutting the write side down instead
    // makes every request fail against a peer that does not serve a
    // half-closed connection — it reads EOF from the client and abandons the
    // response in progress, so the reader sees a clean close with zero bytes.
    // Verified: with the shutdown in place `/health` answered an empty-bodied
    // 502 on every call.
    let (raw, read_ok) = reader.await.unwrap_or_else(|_| (Vec::new(), false));
    drop(write_half);

    // Whatever arrived wins over either failure: an answer the peer actually
    // sent is more informative than this function's guess at why it stopped.
    if !raw.is_empty() {
        return parse_response(&raw);
    }
    if write_failed {
        return bad_gateway(
            NO_ANSWER_CAME_BACK,
            "connection closed before an answer arrived".to_string(),
        );
    }
    if !read_ok {
        return bad_gateway(NO_ANSWER_CAME_BACK, "response was cut short".to_string());
    }

    // Nothing failed and nothing arrived: the peer accepted the connection and
    // closed it cleanly without answering. This used to fall through to
    // `parse_response` on an empty buffer, which produced a `502` with **no
    // body and no content-type** — a refusal that declines to say anything at
    // all, which is worse than the wrong sentence the other two branches used
    // to carry, because there is nothing for a caller to even misread.
    bad_gateway(
        NO_ANSWER_CAME_BACK,
        "the local server closed the connection without answering".to_string(),
    )
}

/// Send one HTTP/1.1 request over an already-open stream and read exactly
/// its framed response, leaving the stream open for the next request.
///
/// Unlike [`write_and_read_http1`] — single-shot by design, it sends
/// `Connection: close` and reads to EOF, which is correct for a fresh dial
/// per request but cannot be reused — this is what a cached direct-connect
/// socket needs (`connect.rs`'s `DirectInner::cached`). Plan §5-7 requires
/// reuse "without renegotiation": re-punching and re-signaling through the
/// relay for every single fs request would cost two relay round trips and a
/// fresh TLS handshake per chunk, which is slower than the relay path this
/// exists to avoid, not merely wasteful.
///
/// Refuses anything it does not parse safely — no `content-length`,
/// `transfer-encoding` of any kind, or a malformed status line — by
/// returning `Err` with `body` handed back unconsumed, so the caller can
/// fall back to the relay path for that one request. This also means a
/// clean `Connection: close` from the peer on an otherwise-valid response is
/// treated the same as a real failure (the response is discarded and the
/// caller retries over the relay) — simpler than plumbing a
/// "answered-but-now-dead" outcome through for what is expected to be a rare
/// event (an idle keep-alive timeout on the peer's side), at the cost of one
/// wasted round trip when it happens.
pub(crate) async fn send_keepalive<S>(
    stream: &mut S,
    method: &str,
    path_and_query: &str,
    headers: &[(String, String)],
    body: Vec<u8>,
) -> std::result::Result<(u16, Vec<(String, String)>, Vec<u8>), Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    if body.len() > MAX_FORWARDED_BODY {
        return Err(body);
    }

    let mut head = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {}\r\ncontent-length: {}\r\n",
        super::direct::DIRECT_SERVER_NAME,
        body.len()
    );
    for (name, value) in headers {
        if is_forwardable(name) && !name.eq_ignore_ascii_case("content-length") {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str("\r\n");

    if stream.write_all(head.as_bytes()).await.is_err() {
        return Err(body);
    }
    if !body.is_empty() && stream.write_all(&body).await.is_err() {
        return Err(body);
    }

    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    let head_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() > MAX_FORWARDED_BODY {
            return Err(body);
        }
        match stream.read(&mut buf).await {
            Ok(0) => return Err(body),
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(_) => return Err(body),
        }
    };

    let head_text = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let mut lines = head_text.split("\r\n");
    let Some(status) = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
    else {
        return Err(body);
    };

    let mut resp_headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut peer_wants_close = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            // Chunked (or anything else) is not parsed here — refuse rather
            // than mis-read a framing this function does not understand.
            return Err(body);
        } else if name.eq_ignore_ascii_case("connection") && value.eq_ignore_ascii_case("close") {
            peer_wants_close = true;
        }
        resp_headers.push((name.to_string(), value.to_string()));
    }
    let (Some(content_length), false) = (content_length, peer_wants_close) else {
        return Err(body);
    };

    let body_start = head_end + 4;
    while raw.len() < body_start + content_length {
        if raw.len() > body_start + content_length {
            return Err(body); // cannot happen; guards against a parsing bug silently truncating
        }
        match stream.read(&mut buf).await {
            Ok(0) => return Err(body),
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(_) => return Err(body),
        }
    }

    Ok((
        status,
        resp_headers,
        raw[body_start..body_start + content_length].to_vec(),
    ))
}

/// Cap on a request or response body this function will build or read — the
/// same figure the relay itself enforces on the other side of this call
/// (`relay::MAX_RELAY_FRAME`), so a body this crate would refuse to relay
/// anyway is refused here before a socket is even opened.
const MAX_FORWARDED_BODY: usize = super::MAX_RELAY_FRAME;

/// Forward one HTTP request to the relay's own public `/d/<device>/...`
/// endpoint — the same endpoint an ordinary HTTP client could call directly.
///
/// Hand-rolled for the same reason [`replay_locally`] is: the destination is
/// named once per process (the relay this device is already attached to),
/// and pulling in an HTTP client crate for that would cost more than it
/// saves. `path_and_query` must already start with `/d/<device>` — this
/// function does not add the prefix, so a caller forwards the request's
/// original path unchanged.
pub(crate) async fn send_to_relay(
    config: &RelayClientConfig,
    method: &str,
    path_and_query: &str,
    headers: &[(String, String)],
    body: Vec<u8>,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    if body.len() > MAX_FORWARDED_BODY {
        return relay_unreachable(format!(
            "request body of {} bytes exceeds the relay's {} MiB ceiling",
            body.len(),
            MAX_FORWARDED_BODY / (1024 * 1024)
        ));
    }

    // `authority` keeps its port (needed for both the dial and a
    // correct `Host` header — `replay_locally` sends the full `local` the
    // same way, not a bare host); `bare_host` strips brackets/port for
    // `ServerName`, which rejects an IPv6 literal's `[...]` delimiters.
    let authority = config.dial_target();
    let host = bare_host(&authority);

    let mut head = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\ncontent-length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        if is_forwardable(name) && !name.eq_ignore_ascii_case("content-length") {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str("\r\n");

    let tcp = match crate::net::dial(&authority).await {
        Ok(stream) => stream,
        Err(e) => return relay_unreachable(format!("relay unreachable: {e}")),
    };

    if !config.is_tls() {
        let (status, headers, body) = write_and_read_http1(tcp, head, body).await;
        return cap_response_body(status, headers, body);
    }

    let (tls_config, _seen) = match tls_client_config(config) {
        Ok(pair) => pair,
        Err(e) => return relay_unreachable(format!("bad TLS configuration: {e}")),
    };
    let tls_config = tls_config.unwrap_or_else(default_tls_config);
    let connector = tokio_rustls::TlsConnector::from(tls_config);
    let server_name = match rustls::pki_types::ServerName::try_from(host.to_string()) {
        Ok(name) => name,
        Err(e) => return relay_unreachable(format!("bad relay host name: {e}")),
    };
    let tls_stream = match connector.connect(server_name, tcp).await {
        Ok(stream) => stream,
        Err(e) => return relay_unreachable(format!("TLS handshake with relay failed: {e}")),
    };
    let (status, headers, body) = write_and_read_http1(tls_stream, head, body).await;
    cap_response_body(status, headers, body)
}

/// Split `authority` (`host:port`, an IPv6 literal in brackets or not) into
/// its bare host — no brackets, no port — for a TLS `ServerName`, which
/// rejects both. Mirrors the bracket-aware check
/// [`RelayClientConfig::dial_target`] already uses to decide whether a port
/// is present, so a bracketed `[::1]:8443` and a plain `relay.example.com:443`
/// both resolve correctly.
fn bare_host(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    authority
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(authority)
}

/// The response `send_to_relay` reports when it could not reach the relay
/// itself — deliberately not [`bad_gateway`], whose text ("device could not
/// reach its local server") describes the opposite direction:
/// `replay_locally` is the device failing to reach *its own* local server,
/// while this is the connect process failing to reach *the relay*. Reusing
/// `bad_gateway`'s wording here would tell an operator to check the wrong
/// machine.
fn relay_unreachable(reason: String) -> (u16, Vec<(String, String)>, Vec<u8>) {
    // The 502 body below is deliberately generic, so this line is the only
    // place the actual cause is named. At `debug!` an operator saw the failure
    // and not the reason for it — the worst half of the pair to hide, and the
    // same silence `direct_or_fallback`'s cooldown paths were carrying. One
    // production caller (`connect.rs`'s forward path), one line per failed
    // request, and that request is already returning 502.
    //
    // `warn!`, not the `info!` the direct-fallback lines use: those describe a
    // request that still succeeded by another route, while this one is the
    // request failing. The reconnect loop in `run` already reports the same
    // underlying condition — a relay that cannot be reached — at `warn!`, and
    // one condition should not carry two severities.
    tracing::warn!(target: "connect", "{reason}");
    (
        502,
        vec![("content-type".to_string(), "text/plain".to_string())],
        b"connect could not reach the relay".to_vec(),
    )
}

/// The trust `connector`/`tls_client_config` fall back to when neither
/// `--relay-fingerprint` nor `--relay-ca` was given: the public root store,
/// same as `tokio_tungstenite::Connector`'s own implicit default that
/// [`connector`]'s `None` return relies on — spelled out here because a raw
/// [`tokio_rustls::TlsConnector`] has no such implicit default to fall
/// through to.
fn default_tls_config() -> std::sync::Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    std::sync::Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Refuse a response whose body would exceed [`MAX_FORWARDED_BODY`], the
/// same ceiling a request is checked against above — a relay-emitted answer
/// is subject to the same limit its own frame carries.
fn cap_response_body(
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    if body.len() > MAX_FORWARDED_BODY {
        return (
            502,
            vec![("content-type".to_string(), "text/plain".to_string())],
            b"relay response exceeded the forwarding ceiling".to_vec(),
        );
    }
    (status, headers, body)
}

/// Split a raw HTTP/1.1 response into status, headers, and body.
fn parse_response(raw: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .unwrap_or(raw.len());
    let (head, body) = raw.split_at(split);
    let head = String::from_utf8_lossy(head);
    let mut lines = head.lines();

    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(502);

    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
        .filter(|(name, _)| is_forwardable(name))
        .collect();

    (status, headers, body.to_vec())
}

/// What a caller is told when the device never got a connection to the server
/// it fronts. Nothing ran.
const NOTHING_WAS_SENT: &str = "device could not reach its local server";

/// What a caller is told when the device did connect and did send the request,
/// and then the exchange ended with nothing coming back.
///
/// Deliberately not [`NOTHING_WAS_SENT`], which is what both of these used to
/// say. The distinction is not pedantry — it is the difference between "nothing
/// happened" and **"the outcome is unknown"**, which is the only thing that
/// tells a caller whether repeating a request is safe. The device had reached
/// the server; the request may have been carried out in full and only the
/// answer lost.
const NO_ANSWER_CAME_BACK: &str = "device sent the request to its local server but got no answer";

/// The response to report when the device's own server could not answer.
///
/// `told` is the caller's half and is one of the two constants above; `reason`
/// is the operator's half and stays in the log, where it can name which of the
/// several ways this happened without turning into API surface.
fn bad_gateway(told: &str, reason: String) -> (u16, Vec<(String, String)>, Vec<u8>) {
    tracing::debug!(target: "relay-client", "{reason}");
    (
        502,
        vec![("content-type".to_string(), "text/plain".to_string())],
        told.as_bytes().to_vec(),
    )
}

async fn send<S>(socket: &mut S, message: &DeviceMessage) -> Result<()>
where
    S: SinkExt<Message> + Unpin,
{
    let json = serde_json::to_string(message)
        .map_err(|e| ShellTunnelError::Tunnel(format!("cannot encode message: {e}")))?;
    socket
        .send(Message::Text(json))
        .await
        .map_err(|_| ShellTunnelError::Tunnel("relay connection lost".to_string()))
}

async fn recv<S>(socket: &mut S) -> Result<RelayMessage>
where
    S: StreamExt<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + Unpin,
{
    loop {
        match socket.next().await {
            Some(Ok(Message::Text(text))) => {
                return serde_json::from_str(&text)
                    .map_err(|e| ShellTunnelError::Tunnel(format!("bad relay message: {e}")))
            }
            Some(Ok(_)) => continue,
            _ => {
                return Err(ShellTunnelError::Tunnel(
                    "relay closed the connection".to_string(),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(relay_url: &str) -> RelayClientConfig {
        RelayClientConfig {
            relay_url: relay_url.to_string(),
            enroll_token: "secret".to_string(),
            local: "127.0.0.1:3000".parse().unwrap(),
            label: None,
            device_name: None,
            fingerprint: None,
            ca_file: None,
            events: None,
            serve_direct_requests: true,
            direct_events: None,
            local_hop_token: None,
            activity: None,
        }
    }

    #[tokio::test]
    async fn write_and_read_http1_round_trips_over_a_plain_stream() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = tokio::io::AsyncReadExt::read(&mut socket, &mut buf)
                .await
                .unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).starts_with("GET /hello HTTP/1.1\r\n"));
            tokio::io::AsyncWriteExt::write_all(
                &mut socket,
                b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nhi",
            )
            .await
            .unwrap();
        });

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head =
            "GET /hello HTTP/1.1\r\nHost: x\r\nConnection: close\r\ncontent-length: 0\r\n\r\n"
                .to_string();
        let (status, headers, body) = write_and_read_http1(stream, head, Vec::new()).await;
        assert_eq!(status, 200);
        assert!(headers
            .iter()
            .any(|(n, v)| n == "content-length" && v == "2"));
        assert_eq!(body, b"hi");
    }

    #[tokio::test]
    async fn send_to_relay_reaches_a_plain_http_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = tokio::io::AsyncReadExt::read(&mut socket, &mut buf)
                .await
                .unwrap();
            let head = String::from_utf8_lossy(&buf[..n]);
            assert!(head.starts_with("GET /d/box1/api/v1/health HTTP/1.1\r\n"));
            tokio::io::AsyncWriteExt::write_all(
                &mut socket,
                b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nOK",
            )
            .await
            .unwrap();
        });

        let cfg = config(&format!("http://{addr}"));
        let (status, _headers, body) =
            send_to_relay(&cfg, "GET", "/d/box1/api/v1/health", &[], Vec::new()).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"OK");
    }

    #[tokio::test]
    async fn send_keepalive_leaves_the_stream_open_for_a_second_request() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            for _ in 0..2 {
                let mut buf = vec![0u8; 4096];
                let n = tokio::io::AsyncReadExt::read(&mut socket, &mut buf)
                    .await
                    .unwrap();
                assert!(n > 0, "the connection must still be open for request 2");
                tokio::io::AsyncWriteExt::write_all(
                    &mut socket,
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nOK",
                )
                .await
                .unwrap();
            }
        });

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (status, _headers, body) =
            send_keepalive(&mut stream, "GET", "/api/v1/health", &[], Vec::new())
                .await
                .expect("first request must succeed");
        assert_eq!(status, 200);
        assert_eq!(body, b"OK");

        // The whole point: the same stream, unconsumed, answers a second
        // request — no reconnect, no re-handshake.
        let (status, _headers, body) =
            send_keepalive(&mut stream, "GET", "/api/v1/health", &[], Vec::new())
                .await
                .expect("second request over the same stream must succeed");
        assert_eq!(status, 200);
        assert_eq!(body, b"OK");
    }

    #[tokio::test]
    async fn send_keepalive_refuses_chunked_encoding_and_hands_the_body_back() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await;
            tokio::io::AsyncWriteExt::write_all(
                &mut socket,
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nOK\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        });

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body = b"the original request body".to_vec();
        let err = send_keepalive(&mut stream, "POST", "/api/v1/fs/upload", &[], body.clone())
            .await
            .expect_err("chunked responses are not parsed on this path");
        assert_eq!(
            err, body,
            "the caller must get its exact body back to retry over the relay path"
        );
    }

    #[tokio::test]
    async fn send_keepalive_reports_failure_without_a_content_length() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await;
            tokio::io::AsyncWriteExt::write_all(&mut socket, b"HTTP/1.1 200 OK\r\n\r\n")
                .await
                .unwrap();
        });

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let result = send_keepalive(&mut stream, "GET", "/api/v1/health", &[], Vec::new()).await;
        assert!(result.is_err());
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn send_to_relay_reaches_a_tls_listener_with_a_pinned_fingerprint() {
        let _ = rustls::crypto::ring::default_provider().install_default();

        let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = issued.cert.der().to_vec();
        let key_der = issued.signing_key.serialize_der();
        let fingerprint = crate::fingerprint::of_certificate(&cert_der);

        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert_der)],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key_der).into(),
            )
            .expect("valid self-signed cert+key");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.expect("TLS handshake");
            let mut buf = vec![0u8; 4096];
            let n = tokio::io::AsyncReadExt::read(&mut tls, &mut buf)
                .await
                .unwrap();
            let head = String::from_utf8_lossy(&buf[..n]);
            assert!(
                head.starts_with("GET /d/box1/health HTTP/1.1\r\n"),
                "{head}"
            );
            tokio::io::AsyncWriteExt::write_all(
                &mut tls,
                b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nOK",
            )
            .await
            .unwrap();
        });

        let mut cfg = config(&format!("https://localhost:{}", addr.port()));
        cfg.fingerprint = Some(fingerprint);
        assert!(cfg.is_tls());

        let (status, _headers, body) =
            send_to_relay(&cfg, "GET", "/d/box1/health", &[], Vec::new()).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"OK");
    }

    #[test]
    fn a_fingerprint_is_what_the_connector_uses_when_given() {
        // Both configured: pinning is the stronger statement — it names the
        // certificate itself rather than something allowed to issue one.
        let config = RelayClientConfig {
            fingerprint: Some(crate::fingerprint::of_certificate(b"whatever")),
            ca_file: Some(PathBuf::from("unused.pem")),
            ..config("wss://relay.example.com")
        };
        // The CA file does not exist; reaching for it would fail here.
        assert!(matches!(connector(&config), Ok((Some(_), _))));
    }

    #[test]
    fn a_malformed_fingerprint_is_refused_before_dialling() {
        let config = RelayClientConfig {
            fingerprint: Some("sha256:not-a-real-digest".to_string()),
            ..config("wss://relay.example.com")
        };
        let err = match connector(&config) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("a malformed fingerprint must not produce a connector"),
        };
        assert!(err.contains("--relay-fingerprint"), "{err}");
    }

    #[test]
    fn a_certificate_mismatch_says_what_to_do_about_it() {
        use tokio_tungstenite::tungstenite::Error;

        let config = RelayClientConfig {
            ca_file: Some(PathBuf::from("copied-cert.pem")),
            ..config("wss://relay.example.com")
        };
        let error = Error::Io(std::io::Error::other(
            "invalid peer certificate: BadSignature",
        ));

        let message = explain_dial_failure(&error, &config, None);
        // "BadSignature" alone sends an operator looking at the wrong thing.
        assert!(message.contains("copied-cert.pem"), "{message}");
        assert!(message.contains("--relay-ca"), "{message}");
    }

    #[test]
    fn a_name_mismatch_points_at_public_base() {
        use tokio_tungstenite::tungstenite::Error;

        let error = Error::Io(std::io::Error::other(
            "invalid peer certificate: NotValidForName",
        ));
        let message = explain_dial_failure(&error, &config("wss://relay.example.com"), None);

        assert!(message.contains("--public-base"), "{message}");
    }

    /// A timeout must be classified from the error's *kind*, whatever language
    /// the operating system wrote its message in.
    ///
    /// This is the assertion that dies if anyone reaches for `text.contains`
    /// again. The message below is the one a Korean-locale Windows machine
    /// produced in the incident that prompted this branch — matching on the
    /// English words that are not in it would leave exactly the operators this
    /// message exists for reading a raw OS error and nothing else.
    #[test]
    fn a_timeout_is_recognised_from_its_kind_not_its_language() {
        use tokio_tungstenite::tungstenite::Error;

        // One line on purpose: a `\` continuation inside a string literal is
        // what has broken user-facing text here four times, and a test fixture
        // that silently loses a space is no better.
        let localised = "연결된 구성원으로부터 응답이 없어 연결하지 못했거나, 호스트로부터 응답이 없어 연결이 끊어 졌습니다. (os error 10060)";
        let error = Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            localised.to_string(),
        ));
        let message = explain_dial_failure(&error, &config("wss://relay.example.com:8443"), None);

        // Where it was going. The URL was only ever in the startup banner.
        assert!(message.contains("relay.example.com:8443"), "{message}");
        // And that the flags are not where to look next — the point the
        // incident turned on. An operator stares at their own arguments
        // because those are the only variable on screen.
        assert!(message.contains("No shell-tunnel flag"), "{message}");
        // The OS text is still there: it is the truth about that machine.
        assert!(message.contains("os error 10060"), "{message}");
        // Not mistaken for a certificate problem.
        assert!(!message.contains("--relay-ca"), "{message}");
    }

    /// Windows reports a connect timeout as `10060`, and the incident's console
    /// showed exactly that. Pinning the raw code proves the branch is reachable
    /// from what the OS actually produces, not only from a hand-made `ErrorKind`.
    #[test]
    #[cfg(windows)]
    fn the_os_code_from_the_incident_reaches_the_timeout_branch() {
        use tokio_tungstenite::tungstenite::Error;

        let error = Error::Io(std::io::Error::from_raw_os_error(10060));
        let message = explain_dial_failure(&error, &config("wss://relay.example.com:8443"), None);
        assert!(message.contains("Nothing answered at"), "{message}");
    }

    /// A repeated failure keeps the condition and drops the paragraph.
    ///
    /// Found by running it: the fingerprint explanation is eight lines, a
    /// device that cannot attach retries forever, and the first live run of
    /// that message produced 47 log lines in six seconds. Both halves are
    /// asserted — a repeat that dropped the reason entirely would be as bad in
    /// the other direction, leaving a log tail showing retries with no cause.
    #[test]
    fn a_repeated_dial_failure_stops_repeating_its_explanation() {
        let reason = "relay certificate does not match --relay-fingerprint\n  pinned:      sha256:aa\n  relay sent:  sha256:bb\n  The relay prints its own on its banner.";

        let first = dial_failure_line(reason, false, Duration::from_secs(1));
        assert!(
            first.contains("sha256:bb"),
            "the first says everything: {first}"
        );

        let again = dial_failure_line(reason, true, Duration::from_secs(8));
        assert!(
            !again.contains("sha256:bb"),
            "the repeat must not reprint the explanation: {again}"
        );
        assert!(
            again.contains("--relay-fingerprint"),
            "but it must still name the condition, or a log tail shows retries with no cause: {again}"
        );
        assert!(
            again.contains("8s"),
            "and when the next attempt is: {again}"
        );
    }

    /// A pin that did not match must say `--relay-fingerprint`, and both values.
    ///
    /// Pinning works — a wrong value is refused and the right one attaches,
    /// verified with a live relay either way. The diagnostic was the part that
    /// said nothing: `cannot reach relay: IO error: invalid peer certificate:
    /// ApplicationVerificationFailure`, four wrappings ending in a rustls enum
    /// name, never once naming the flag whose value caused it — and opening
    /// with a phrase that sends an operator to firewalls and DNS for a relay
    /// that answered and offered its certificate.
    #[test]
    fn a_mismatched_fingerprint_names_the_flag_and_both_values() {
        use tokio_tungstenite::tungstenite::Error;

        let pinned = crate::fingerprint::of_certificate(b"the one that was pinned");
        let served = crate::fingerprint::of_certificate(b"the one the relay sent");
        let config = RelayClientConfig {
            fingerprint: Some(pinned.clone()),
            ..config("wss://relay.example.com:8443")
        };
        let error = Error::Io(std::io::Error::other(
            "invalid peer certificate: ApplicationVerificationFailure",
        ));

        let message = explain_dial_failure(&error, &config, Some(&served));

        assert!(
            message.contains("--relay-fingerprint"),
            "the value an operator typed is the cause and must be named: {message}"
        );
        assert!(
            !message.contains("cannot reach relay"),
            "the relay was reached and offered a certificate: {message}"
        );
        assert!(message.contains(&pinned), "the pinned value: {message}");
        assert!(
            message.contains(&served),
            "the value to copy if the relay is what changed: {message}"
        );
        assert!(
            message.contains("Retrying changes nothing"),
            "the retry loop is silent, so the line has to say the wait is not the fix: {message}"
        );
    }

    /// The same rustls variant without a pin in force is somebody else's error.
    ///
    /// `--relay-ca` can produce it too, and blaming `--relay-fingerprint` for a
    /// flag the operator never passed would be its own wrong turn.
    #[test]
    fn a_verification_failure_without_a_pin_is_not_blamed_on_the_pin() {
        use tokio_tungstenite::tungstenite::Error;

        let error = Error::Io(std::io::Error::other(
            "invalid peer certificate: ApplicationVerificationFailure",
        ));
        let message = explain_dial_failure(&error, &config("wss://relay.example.com:8443"), None);

        assert!(
            !message.contains("--relay-fingerprint"),
            "no fingerprint was pinned, so it cannot be the cause: {message}"
        );
    }

    /// Being rate limited is not being unreachable, and must not read like it.
    ///
    /// The relay answered — it answered `429`. The device then retries in
    /// backoff and recovers on its own, so the console line has to say both
    /// that this is the relay's doing and that it is temporary. It used to say
    /// `cannot reach relay`, which sends an operator to firewalls and DNS for
    /// a relay that is up and talking to them.
    #[test]
    fn being_rate_limited_does_not_read_as_being_unreachable() {
        use tokio_tungstenite::tungstenite::{http::Response, Error};

        let response = Response::builder().status(429).body(None).unwrap();
        let message = explain_dial_failure(
            &Error::Http(response),
            &config("wss://relay.example.com:8443"),
            None,
        );

        assert!(
            !message.contains("cannot reach relay"),
            "the relay was reached: {message}"
        );
        assert!(message.contains("rate limiting"), "{message}");
        assert!(
            message.contains("transient") || message.contains("retrying"),
            "an operator must learn this recovers on its own: {message}"
        );
        assert!(
            message.contains("relay.example.com:8443"),
            "the target belongs in every dial failure: {message}"
        );
    }

    /// Refused and timed out mean different things and must not read the same.
    /// One says the relay is not there; the other says nothing between here and
    /// there will let a connection through.
    #[test]
    fn a_refusal_and_a_timeout_do_not_say_the_same_thing() {
        use tokio_tungstenite::tungstenite::Error;

        let refused = Error::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        let refused = explain_dial_failure(&refused, &config("wss://relay.example.com:8443"), None);
        let timed_out = Error::Io(std::io::Error::from(std::io::ErrorKind::TimedOut));
        let timed_out =
            explain_dial_failure(&timed_out, &config("wss://relay.example.com:8443"), None);

        assert!(refused.contains("nothing is listening"), "{refused}");
        assert!(timed_out.contains("swallowed"), "{timed_out}");
        assert_ne!(
            refused, timed_out,
            "the two must not collapse into one message"
        );
    }

    /// A relay URL with no port still names the port that will be dialled —
    /// the operator did not write it, so telling them the host alone leaves out
    /// the half that outbound policies act on.
    #[test]
    fn an_implied_port_is_spelled_out() {
        assert_eq!(
            config("wss://relay.example.com").dial_target(),
            "relay.example.com:443"
        );
        assert_eq!(
            config("http://relay.example.com").dial_target(),
            "relay.example.com:80"
        );
        assert_eq!(
            config("https://relay.example.com:8443/").dial_target(),
            "relay.example.com:8443"
        );
        // An IPv6 literal's own colons are not a port.
        assert_eq!(config("wss://[::1]").dial_target(), "[::1]:443");
        assert_eq!(config("wss://[::1]:9000").dial_target(), "[::1]:9000");
    }

    #[test]
    fn an_unrelated_failure_is_left_alone() {
        use tokio_tungstenite::tungstenite::Error;

        let error = Error::Io(std::io::Error::other("connection refused"));
        let message = explain_dial_failure(&error, &config("wss://relay.example.com"), None);

        assert!(message.contains("connection refused"), "{message}");
        assert!(!message.contains("--relay-ca"), "{message}");
    }

    #[test]
    fn a_hostname_becomes_a_usable_routing_key() {
        assert_eq!(
            sanitize_device_name("UJ-Book3").as_deref(),
            Some("UJ-Book3")
        );
        assert_eq!(
            sanitize_device_name("build_box").as_deref(),
            Some("build_box")
        );
        // A FQDN contributes only its short name; dots are not path-safe.
        assert_eq!(
            sanitize_device_name("box.example.com").as_deref(),
            Some("box")
        );
        // Anything left unusable is reported as absent rather than mangled into
        // a name the user never chose.
        assert_eq!(sanitize_device_name("!!!").as_deref(), None);
        assert_eq!(sanitize_device_name("").as_deref(), None);
        assert_eq!(sanitize_device_name(&"x".repeat(100)).unwrap().len(), 64);
    }

    #[test]
    fn this_machine_has_a_default_device_name() {
        // Every platform the project runs on can name itself somehow; a `None`
        // here would silently fall back to a random id that changes on reconnect.
        assert!(default_device_name().is_some());
    }

    #[test]
    fn https_urls_become_websocket_urls() {
        assert_eq!(
            config("https://relay.example.com").control_url(),
            "wss://relay.example.com/relay/v1/control"
        );
        assert_eq!(
            config("http://127.0.0.1:8443").control_url(),
            "ws://127.0.0.1:8443/relay/v1/control"
        );
    }

    #[test]
    fn websocket_urls_are_left_alone() {
        assert_eq!(
            config("wss://relay.example.com/").control_url(),
            "wss://relay.example.com/relay/v1/control"
        );
    }

    #[test]
    fn a_bare_host_defaults_to_the_secure_scheme() {
        assert_eq!(
            config("relay.example.com").control_url(),
            "wss://relay.example.com/relay/v1/control"
        );
    }

    #[test]
    fn data_urls_carry_no_credentials() {
        let url = config("wss://relay.example.com").data_url();
        assert_eq!(url, "wss://relay.example.com/relay/v1/data");
        // A secret in the URL would be written to proxy access logs.
        assert!(!url.contains("secret"), "{url}");
        assert!(!url.contains('?'), "{url}");
    }

    #[test]
    fn responses_are_split_into_status_headers_and_body() {
        let raw = b"HTTP/1.1 201 Created\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{\"ok\":true}";
        let (status, headers, body) = parse_response(raw);

        assert_eq!(status, 201);
        assert_eq!(body, b"{\"ok\":true}");
        assert!(headers.contains(&("content-type".to_string(), "application/json".to_string())));
        // Hop-by-hop headers belong to the local connection, not the response.
        assert!(
            !headers.iter().any(|(n, _)| n == "connection"),
            "{headers:?}"
        );
    }

    #[test]
    fn a_malformed_response_is_reported_as_a_bad_gateway() {
        let (status, _, _) = parse_response(b"garbage");
        assert_eq!(status, 502);
    }

    /// The two sentences a caller can get from a `502` here mean opposite
    /// things about whether the request ran, so nothing may collapse them.
    ///
    /// Both used to be the same string, and it was the *unreachable* one — so
    /// a request that had been delivered, and might have been carried out in
    /// full, was reported as one that never left. That is the reassuring
    /// direction: "nothing happened" is the answer a caller would rather hear,
    /// and it was the one being given without grounds.
    #[test]
    fn the_two_gateway_sentences_do_not_say_the_same_thing() {
        assert_ne!(NOTHING_WAS_SENT, NO_ANSWER_CAME_BACK);
        assert_eq!(NOTHING_WAS_SENT, "device could not reach its local server");
        assert_eq!(
            NO_ANSWER_CAME_BACK,
            "device sent the request to its local server but got no answer"
        );
    }

    /// A local server that accepts the connection and then closes without
    /// answering has been *reached*. Whatever the caller is told, it must not
    /// be that the device could not reach it.
    ///
    /// Drives `replay_locally` rather than asserting on the constant, because
    /// the path that used to be silent here is the one where nothing failed:
    /// the write succeeded, the read reached a clean EOF, and the buffer was
    /// empty. Which of the empty-buffer branches wins is timing (the peer's
    /// close may or may not beat the write), and the point of the fix is that
    /// they no longer disagree — so a race between them cannot make this flake.
    #[tokio::test]
    async fn a_local_server_that_closes_without_answering_is_not_called_unreachable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            drop(socket);
        });

        let request = ProxyRequest {
            method: "GET".to_string(),
            path: "/health".to_string(),
            headers: Vec::new(),
            websocket: false,
        };
        let (status, headers, body) = replay_locally(addr, None, &request, Vec::new()).await;

        assert_eq!(status, 502);
        assert_eq!(
            String::from_utf8_lossy(&body),
            "device sent the request to its local server but got no answer"
        );
        // A bodyless 502 was the old outcome of exactly this case; the
        // content-type is what says the body is meant to be read.
        assert!(
            headers.contains(&("content-type".to_string(), "text/plain".to_string())),
            "{headers:?}"
        );
    }

    /// A relay that enrolls the device and then sends nothing — no acks — is
    /// what a half-open connection looks like from the device: every write
    /// succeeds, nothing comes back. `ack` makes it acknowledge heartbeats
    /// instead, which is the live relay this must not be mistaken for.
    async fn relay_that_answers(ack: bool) -> String {
        use futures_util::{SinkExt, StreamExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(socket).await.unwrap();
            let _enroll = ws.next().await;
            let enrolled = serde_json::to_string(&RelayMessage::Enrolled {
                device_id: "d".into(),
                public_url: "http://relay/d/d".into(),
                reflexive_addr: None,
                attach_id: None,
                relay_version: None,
                streams_responses: false,
            })
            .unwrap();
            ws.send(Message::Text(enrolled)).await.unwrap();
            while let Some(Ok(_)) = ws.next().await {
                if ack {
                    let ack = serde_json::to_string(&RelayMessage::HeartbeatAck).unwrap();
                    if ws.send(Message::Text(ack)).await.is_err() {
                        return;
                    }
                }
            }
        });
        format!("ws://{addr}")
    }

    /// Twenty heartbeats to a silence limit. At six (600 ms) the acknowledging
    /// control failed once in a full-suite run on a loaded workstation — the
    /// test's single-thread runtime, which also runs the fake relay, was not
    /// scheduled for longer than the limit. The margin is bought in the ratio,
    /// not by loosening what either test asserts.
    const FAST: Liveness = Liveness {
        heartbeat: Duration::from_millis(100),
        silence_limit: Duration::from_millis(2000),
        body_limit: Duration::from_millis(500),
    };

    #[tokio::test]
    async fn a_relay_that_goes_silent_is_left_and_attached_to_again() {
        let identity = super::super::direct::DirectIdentity::generate().unwrap();
        let config = config(&relay_that_answers(false).await);
        let ended = tokio::time::timeout(
            Duration::from_secs(10),
            attach_paced(&config, &identity, &mut None, FAST),
        )
        .await
        .expect("a silent relay must not hold the device forever");
        assert_eq!(ended.unwrap(), AttachEnd::Closed);
    }

    /// The control for the test above: the same loop against a relay that
    /// acknowledges stays attached well past the silence limit.
    #[tokio::test]
    async fn a_relay_that_acknowledges_keeps_the_device_attached() {
        let identity = super::super::direct::DirectIdentity::generate().unwrap();
        let config = config(&relay_that_answers(true).await);
        let still_attached = tokio::time::timeout(
            FAST.silence_limit * 4,
            attach_paced(&config, &identity, &mut None, FAST),
        )
        .await;
        assert!(still_attached.is_err(), "ended: {still_attached:?}");
    }

    /// A relay that takes the TCP connection and then says nothing — the shape
    /// of a path that lost the flow after the handshake began.
    async fn relay_that_accepts_and_stays_silent() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });
        format!("http://{addr}")
    }

    /// A relay that completes the WebSocket upgrade and reads the attach frame.
    async fn relay_that_takes_data_connections() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(socket).await else {
                        return;
                    };
                    let _ = ws.next().await;
                    // Hold the connection open, waiting for a request that
                    // never comes, as a pooled one does.
                    while ws.next().await.is_some() {}
                });
            }
        });
        format!("http://{addr}")
    }

    /// The control connection had no bound on its own opening: a path that
    /// accepted the TCP connection and then lost the flow (a middlebox that
    /// forgot its state) left `attach` waiting on the upgrade for as long as the
    /// process lived — no log line, no retry, and every request to the device
    /// answering `502 device is not connected` until it was restarted. Both
    /// steps that wait on the relay now end at the silence limit, the bound the
    /// device already uses for «has the relay stopped answering».
    #[tokio::test]
    async fn a_relay_that_takes_the_connection_and_never_upgrades_it_is_given_up_on() {
        let identity = super::super::direct::DirectIdentity::generate().unwrap();
        let config = config(&relay_that_accepts_and_stays_silent().await);
        let ended = tokio::time::timeout(
            Duration::from_secs(10),
            attach_paced(&config, &identity, &mut None, FAST),
        )
        .await
        .expect("the attach must end at its own deadline, not at the operating system's");
        let failure = ended.expect_err("a relay that never answers is a failure");
        assert!(
            failure.to_string().contains("no answer to the upgrade"),
            "{failure}"
        );
    }

    /// The same, one step later: the upgrade completes and the relay reads the
    /// enrolment and never answers it.
    #[tokio::test]
    async fn a_relay_that_upgrades_and_never_answers_the_enrolment_is_given_up_on() {
        let identity = super::super::direct::DirectIdentity::generate().unwrap();
        // This fake reads one frame and then holds the connection, which is
        // exactly what a relay that stops responding after the upgrade does.
        let config = config(&relay_that_takes_data_connections().await);
        let ended = tokio::time::timeout(
            Duration::from_secs(10),
            attach_paced(&config, &identity, &mut None, FAST),
        )
        .await
        .expect("the attach must end at its own deadline, not at the operating system's");
        let failure = ended.expect_err("a relay that never answers is a failure");
        assert!(
            failure.to_string().contains("did not answer the enrolment"),
            "{failure}"
        );
    }

    #[tokio::test]
    async fn a_data_connection_the_relay_never_answers_gives_up_and_says_so() {
        let config = config(&relay_that_accepts_and_stays_silent().await);
        let deadline = Duration::from_millis(300);
        let opened = tokio::time::timeout(
            Duration::from_secs(10),
            open_data_connection(&config, "d", None, deadline),
        )
        .await
        .expect("the dial must end at its own deadline, not at the operating system's");
        let failure = opened.expect_err("a relay that never answers is a failure");
        assert!(
            failure.contains("no answer from the relay within"),
            "{failure}"
        );
    }

    /// The control for the test above: the same dial against a relay that does
    /// answer succeeds inside the same deadline, so the bound is not what
    /// failed it.
    #[tokio::test]
    async fn a_data_connection_the_relay_answers_opens_inside_the_deadline() {
        let config = config(&relay_that_takes_data_connections().await);
        let opened = open_data_connection(&config, "d", None, Duration::from_secs(10)).await;
        assert!(opened.is_ok(), "{:?}", opened.err());
    }

    /// What happened to one data connection of [`pooling_relay`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum DataSeen {
        Opened,
        Answered(u16),
        Closed,
    }

    /// What [`pooling_relay`] does with a data connection once it is attached.
    #[derive(Clone, Copy)]
    enum OnData {
        /// Nothing at all: a pooled connection, or one whose path died.
        Silent,
        /// A whole request.
        Request,
        /// A request header, and never the body behind it.
        HeaderOnly,
    }

    /// A relay that enrolls the device, asks it for `count` data connections
    /// and reports what happens to each. With `ack` the control channel stays
    /// alive; without it the device gives the attachment up at its silence
    /// limit. It never closes a data connection itself, so a close seen here is
    /// the device's.
    async fn pooling_relay(
        count: usize,
        ack: bool,
        on_data: OnData,
    ) -> (String, tokio::sync::mpsc::UnboundedReceiver<DataSeen>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(socket).await else {
                        return;
                    };
                    let Some(Ok(Message::Text(first))) = ws.next().await else {
                        return;
                    };
                    match serde_json::from_str::<DeviceMessage>(&first).unwrap() {
                        DeviceMessage::Enroll { .. } => {
                            for message in [
                                RelayMessage::Enrolled {
                                    device_id: "d".into(),
                                    public_url: "http://relay/d/d".into(),
                                    reflexive_addr: None,
                                    attach_id: None,
                                    relay_version: None,
                                    streams_responses: false,
                                },
                                RelayMessage::OpenData { count },
                            ] {
                                let json = serde_json::to_string(&message).unwrap();
                                ws.send(Message::Text(json)).await.unwrap();
                            }
                            while let Some(Ok(_)) = ws.next().await {
                                if ack {
                                    let ack =
                                        serde_json::to_string(&RelayMessage::HeartbeatAck).unwrap();
                                    if ws.send(Message::Text(ack)).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                        _ => {
                            let _ = tx.send(DataSeen::Opened);
                            if !matches!(on_data, OnData::Silent) {
                                let header = serde_json::to_string(&ProxyRequest {
                                    method: "GET".to_string(),
                                    path: "/health".to_string(),
                                    headers: Vec::new(),
                                    websocket: false,
                                })
                                .unwrap();
                                ws.send(Message::Text(header)).await.unwrap();
                                if let OnData::Request = on_data {
                                    ws.send(Message::Binary(Vec::new())).await.unwrap();
                                }
                            }
                            while let Some(Ok(message)) = ws.next().await {
                                if let Message::Text(text) = message {
                                    if let Ok(head) = serde_json::from_str::<ProxyResponse>(&text) {
                                        let _ = tx.send(DataSeen::Answered(head.status));
                                    }
                                }
                            }
                            let _ = tx.send(DataSeen::Closed);
                        }
                    }
                });
            }
        });
        (format!("ws://{addr}"), rx)
    }

    /// How long an event that is expected may take. Generous on purpose: it is
    /// reached only when the thing being waited for does not happen.
    const EVENTUALLY: Duration = Duration::from_secs(30);

    /// Collect reports into `seen` until `what` has been reported `n` times.
    async fn until(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<DataSeen>,
        seen: &mut Vec<DataSeen>,
        what: DataSeen,
        n: usize,
    ) {
        let end = tokio::time::Instant::now() + EVENTUALLY;
        while times(seen, what) < n {
            match tokio::time::timeout_at(end, rx.recv()).await {
                Ok(Some(next)) => seen.push(next),
                _ => panic!("expected {n} of {what:?}, saw {seen:?}"),
            }
        }
    }

    fn times(seen: &[DataSeen], what: DataSeen) -> usize {
        seen.iter().filter(|s| **s == what).count()
    }

    // The multi-thread flavor below is the one the binary runs on: these are
    // about what spawned connection tasks do while the attachment's own task
    // ends.

    /// A connection waiting for a request belongs to the attachment that asked
    /// for it. Left to wait after that attachment is gone, it holds its socket
    /// for the life of the process whenever the path died without a close, and a
    /// device that keeps reattaching runs out of file descriptors.
    #[tokio::test(flavor = "multi_thread")]
    async fn waiting_data_connections_close_when_the_attachment_ends() {
        let identity = super::super::direct::DirectIdentity::generate().unwrap();
        let (url, mut rx) = pooling_relay(4, false, OnData::Silent).await;
        let ended = tokio::time::timeout(
            EVENTUALLY,
            attach_paced(&config(&url), &identity, &mut None, FAST),
        )
        .await
        .expect("a silent relay must not hold the device forever");
        assert_eq!(ended.unwrap(), AttachEnd::Closed);

        until(&mut rx, &mut Vec::new(), DataSeen::Closed, 4).await;
    }

    /// The control for the test above: while the attachment lives, waiting
    /// connections are left alone well past the silence limit.
    #[tokio::test(flavor = "multi_thread")]
    async fn waiting_data_connections_stay_open_while_the_attachment_lives() {
        let identity = super::super::direct::DirectIdentity::generate().unwrap();
        let (url, mut rx) = pooling_relay(12, true, OnData::Silent).await;
        let config = config(&url);
        let mut none = None;
        let attached = attach_paced(&config, &identity, &mut none, FAST);
        let observed = async {
            let mut seen = Vec::new();
            until(&mut rx, &mut seen, DataSeen::Opened, 12).await;
            let settled = tokio::time::Instant::now() + FAST.silence_limit * 2;
            while let Ok(Some(next)) = tokio::time::timeout_at(settled, rx.recv()).await {
                seen.push(next);
            }
            seen
        };
        let seen = tokio::select! {
            ended = attached => panic!("the attachment ended: {ended:?}"),
            seen = observed => seen,
        };
        assert_eq!(times(&seen, DataSeen::Closed), 0, "{seen:?}");
    }

    /// A path that dies between a request's header and its body leaves the same
    /// connection waiting, with the request already begun.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_whose_body_never_arrives_is_given_up_on() {
        let identity = super::super::direct::DirectIdentity::generate().unwrap();
        let (url, mut rx) = pooling_relay(1, true, OnData::HeaderOnly).await;
        let config = config(&url);
        let mut none = None;
        let attached = attach_paced(&config, &identity, &mut none, FAST);
        let observed = async {
            let mut seen = Vec::new();
            until(&mut rx, &mut seen, DataSeen::Closed, 1).await;
            seen
        };
        let seen = tokio::select! {
            ended = attached => panic!("the attachment ended: {ended:?}"),
            seen = observed => seen,
        };
        assert_eq!(times(&seen, DataSeen::Answered(200)), 0, "{seen:?}");
    }

    /// Ending an attachment ends the waiting, not the work: a request that has
    /// arrived is answered even though the attachment that opened its
    /// connection is over.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_being_served_outlives_its_attachment() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await;
            // Answer only once the attachment is known to be over.
            let _ = released.await;
            let _ = tokio::io::AsyncWriteExt::write_all(
                &mut socket,
                b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nOK",
            )
            .await;
        });

        let identity = super::super::direct::DirectIdentity::generate().unwrap();
        let (url, mut rx) = pooling_relay(1, false, OnData::Request).await;
        let mut config = config(&url);
        config.local = local;
        let ended = tokio::time::timeout(
            EVENTUALLY,
            attach_paced(&config, &identity, &mut None, FAST),
        )
        .await
        .expect("a silent relay must not hold the device forever");
        assert_eq!(ended.unwrap(), AttachEnd::Closed);
        let _ = release.send(());

        until(&mut rx, &mut Vec::new(), DataSeen::Answered(200), 1).await;
    }

    #[test]
    fn a_failed_dial_is_explained_by_what_failed() {
        use tokio_tungstenite::tungstenite::{http, Error};
        let refused = |status: u16| {
            Error::Http(
                http::Response::builder()
                    .status(status)
                    .body(None)
                    .expect("a status and no body is a response"),
            )
        };
        let limited = explain_data_failure(&refused(429));
        assert!(
            limited.contains("429") && limited.contains("rate limiting"),
            "{limited}"
        );
        // Any other refusal says it was a refusal and what the relay answered —
        // not that the relay could not be reached.
        let other = explain_data_failure(&refused(500));
        assert!(
            other.contains("refused the upgrade") && other.contains("500"),
            "{other}"
        );
        let unreachable = explain_data_failure(&Error::Io(std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused,
        )));
        assert!(
            unreachable.starts_with("could not connect"),
            "{unreachable}"
        );
    }
}
