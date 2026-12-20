//! Self-hosted relay: reaching a device that dialled out to you.
//!
//! The relay is the alternative to a third-party tunnel. A device opens one
//! outbound WebSocket to it — no inbound port, no NAT configuration — and the
//! relay routes public traffic back down that connection.
//!
//! It runs from the same binary (`shell-tunnel relay`), so an operator never
//! has to match versions between two programs.
//!
//! What the relay deliberately does *not* do: interpret capability tokens.
//! Enrollment decides which devices may attach; the capability token in each
//! proxied request is forwarded to the device, which alone decides what it
//! allows. The relay is a router, not a second security boundary — and not a
//! blind one: a caller's TLS ends here, so the relay and whoever runs it see
//! those tokens and everything else that passes through.

#[cfg(feature = "relay-client")]
pub mod client;
#[cfg(feature = "relay-client")]
pub mod direct;
pub(crate) mod forwarded;
mod panel;
pub mod protocol;
pub mod proxy;
mod reachability;
pub mod registry;
// Not behind `relay-client`: `--expose` reads its upstream's answers with the
// same reader, in every build.
pub(crate) mod replay;
// Both ends say why a data connection did not come to anything, and both would
// otherwise say it once per retry.
pub(crate) mod throttle;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    body::Bytes,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, FromRequestParts, Request, State,
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{any, get},
    Extension, Router,
};
use futures_util::{SinkExt, StreamExt};

use crate::error::ShellTunnelError;
use crate::security::{
    constant_time_eq, generate_api_key, rate_limit_middleware, RateLimitCharge, RateLimitConfig,
    RateLimiter,
};
use protocol::{direct_unavailable, reject, DeviceMessage, RelayMessage, PROTOCOL_VERSION};
use proxy::{
    is_forwardable, split_device_path, ProxyRequest, ProxyResponse, POOL_WAIT, REQUEST_TIMEOUT,
    RESPONSE_IDLE_TIMEOUT, VIA_RELAY_CLIENT_HEADER, VIA_RELAY_FRAME_LIMIT_HEADER,
    VIA_RELAY_STREAMS_HEADER,
};
use registry::{Device, DeviceRegistry};

pub use registry::{DeviceRegistry as Registry, POOL_TARGET};

/// How long a device may go without a heartbeat before it is considered gone.
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(90);

/// How long to wait for the enrollment frame before dropping a connection.
const ENROLL_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest response body that can cross the relay, because a device sends one
/// as a single WebSocket frame.
///
/// This value is published — `docs/USAGE.md` §8 and §10 name it, and it is the
/// reason `fs/file` over a relay tells callers to use `Range`. It was not
/// declared anywhere until 0.21.1: it was `tungstenite`'s **default**
/// `max_frame_size`, which this crate never set, so a documented contract rested
/// on a dependency's default and a version bump could have moved it in silence.
/// The number is unchanged; what changed is who owns it.
///
/// Set on both ends, since the reader is what refuses: the relay reads device
/// responses, and a device reads relayed request bodies. [`MAX_BODY`] bounds the
/// request direction separately and more tightly.
pub const MAX_RELAY_FRAME: usize = 16 * 1024 * 1024;

/// Default interval between pool-recycle sweeps ([`RelayConfig::pool_recycle_interval`]).
///
/// A pooled data connection carries no traffic at all while it sits idle
/// waiting for a request — unlike the control channel, which proves itself
/// alive with a `Heartbeat` frame every 30 seconds specifically to stay under
/// the ~60s idle-close default common in NATs, firewalls and reverse proxies
/// (see `protocol::DeviceMessage::Heartbeat`). Nothing defends a pooled
/// connection the same way, so one can be silently dropped by any of those
/// and neither side finds out until a real request tries to use it and fails.
///
/// Recycling — closing every pooled connection and asking for replacements —
/// bounds a connection's maximum possible age at the sweep interval itself:
/// whatever is in the pool when a sweep runs is at most one interval old,
/// because the previous sweep already cleared everything older. 25s keeps
/// that bound under the same ~60s default with a similar margin to the
/// control channel's, using the same fix in the only form available to a
/// connection nothing is reading — replace it, rather than prove it is
/// alive over it. See [`registry::Device::recycle_idle_pool`].
pub const DEFAULT_POOL_RECYCLE_INTERVAL: Duration = Duration::from_secs(25);

/// Relay server settings.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Address to listen on.
    pub bind: SocketAddr,
    /// Secret a device must present to attach.
    pub enroll_token: String,
    /// Per-IP request limiting for this relay.
    ///
    /// The relay is the only place this can work for proxied traffic: a device
    /// replays requests to its own loopback listener, so *its* limiter sees
    /// 127.0.0.1 for every caller and cannot tell them apart. Here the real
    /// client address is still visible — behind a reverse proxy, only with
    /// [`RelayConfig::trusted_proxies`].
    pub rate_limit: RateLimitConfig,
    /// Serve HTTPS directly instead of relying on a reverse proxy.
    #[cfg(feature = "tls")]
    pub tls: Option<crate::tls::TlsFiles>,
    /// Public base URL of this relay, when the operator states it explicitly.
    ///
    /// Left unset, the relay derives it from each connection's `Host` (and
    /// `X-Forwarded-*`) headers, so a relay behind TLS termination still tells
    /// devices an address that actually works.
    pub public_base: Option<String>,
    /// How often idle pooled data connections are closed and replaced.
    ///
    /// Defaults to [`DEFAULT_POOL_RECYCLE_INTERVAL`]. Overridable mainly so a
    /// test can shrink it rather than waiting tens of seconds for a real sweep.
    pub pool_recycle_interval: Duration,
    /// Reverse proxies whose `X-Forwarded-For` says who is calling.
    ///
    /// Empty by default: the address of a connection is then its peer's, and
    /// the header is a caller's claim about itself. Whatever can connect from a
    /// listed address can name any caller — for a loopback address, every
    /// process on this machine.
    pub trusted_proxies: Vec<std::net::IpAddr>,
}

impl RelayConfig {
    /// Create a configuration with the given bind address and token.
    pub fn new(bind: SocketAddr, enroll_token: impl Into<String>) -> Self {
        Self {
            bind,
            enroll_token: enroll_token.into(),
            rate_limit: RateLimitConfig::default(),
            #[cfg(feature = "tls")]
            tls: None,
            public_base: None,
            pool_recycle_interval: DEFAULT_POOL_RECYCLE_INTERVAL,
            trusted_proxies: Vec::new(),
        }
    }

    /// Take the caller's address from `X-Forwarded-For` on connections from
    /// these addresses. See [`RelayConfig::trusted_proxies`].
    pub fn with_trusted_proxies(mut self, proxies: Vec<std::net::IpAddr>) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    /// Terminate TLS in-process using these files.
    #[cfg(feature = "tls")]
    pub fn with_tls(mut self, files: crate::tls::TlsFiles) -> Self {
        self.tls = Some(files);
        self
    }

    /// Turn per-IP request limiting off.
    pub fn without_rate_limit(mut self) -> Self {
        self.rate_limit.enabled = false;
        self
    }

    /// Set the public base URL advertised to devices.
    pub fn with_public_base(mut self, base: impl Into<String>) -> Self {
        self.public_base = Some(base.into().trim_end_matches('/').to_string());
        self
    }

    /// The operator-configured base with this relay's listen port filled in when
    /// the base named no port.
    ///
    /// A base written without a port (`https://relay.example.com`) means the
    /// scheme default to a browser, but an operator who bound 8443 and named no
    /// proxy meant *this* relay — so the listen port is the least-surprising
    /// fill, and every advertised URL then reaches something. An explicit port is
    /// intent and is left untouched, which is how a reverse proxy on 443 keeps a
    /// port-less base. `observed` bases are never touched here: they already name
    /// a reachable authority.
    pub fn resolved_public_base(&self) -> Option<String> {
        self.public_base.as_deref().map(|base| {
            public_base_port_hint(base, self.bind.port()).unwrap_or_else(|| base.to_string())
        })
    }

    /// The base URL to advertise, preferring what the operator configured.
    ///
    /// `observed` is what the connection itself says this relay is reachable at.
    /// Falling back to the bind address is a last resort — it is right only when
    /// nothing is in front of the relay.
    pub fn public_base_or(&self, observed: Option<String>) -> String {
        self.resolved_public_base()
            .or(observed)
            .unwrap_or_else(|| format!("http://{}", self.bind))
    }

    /// Public URL that routes to `device_id`.
    pub fn public_url_for(&self, device_id: &str, observed: Option<String>) -> String {
        format!("{}/d/{}", self.public_base_or(observed), device_id)
    }
}

/// The corrected `--public-base` to suggest when the stated base implies a
/// port nobody is listening on.
///
/// A base URL with no explicit port implies the scheme default, so when the
/// relay listens elsewhere every printed URL points at a port that only works
/// if a proxy or NAT forwards the default port to it. That setup is
/// legitimate and undetectable, so the correction is a suggestion for the
/// startup banner — the stated base is never rewritten silently. An explicit
/// port, even a mismatched one, is the operator stating intent.
pub fn public_base_port_hint(base: &str, listen_port: u16) -> Option<String> {
    let (scheme, rest) = base.split_once("://")?;
    let default_port: u16 = match scheme {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    if listen_port == default_port {
        return None;
    }
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    // The port separator is the colon after the host — for an IPv6 literal
    // that means after the closing bracket, not one inside it.
    let has_port = match authority.rfind(']') {
        Some(bracket) => authority[bracket..].contains(':'),
        None => authority.contains(':'),
    };
    if has_port {
        return None;
    }
    Some(format!(
        "{scheme}://{authority}:{listen_port}{}",
        &rest[authority_end..]
    ))
}

/// Shared relay state.
#[derive(Debug, Clone)]
pub struct RelayState {
    config: RelayConfig,
    devices: DeviceRegistry,
    /// The same limiter the middleware runs, reachable from the handlers.
    ///
    /// Not duplication: a device's routes are charged by the middleware and
    /// refunded by the handler once the enrolment token has been proven, and
    /// both have to be talking about one set of counters for that to mean
    /// anything.
    limiter: Arc<RateLimiter>,
    started: std::time::Instant,
}

impl RelayState {
    /// Create state for `config`.
    pub fn new(config: RelayConfig) -> Self {
        let limiter = Arc::new(RateLimiter::new(config.rate_limit.clone()));
        Self {
            config,
            devices: DeviceRegistry::new(),
            limiter,
            started: std::time::Instant::now(),
        }
    }

    /// The device registry.
    pub fn devices(&self) -> &DeviceRegistry {
        &self.devices
    }
}

/// Build the relay router.
///
/// Every route but `/health` is rate limited per client IP. Enrolment is the
/// reason: without a limit, a weak enrolment token can be guessed at line speed,
/// and the relay is the only place that sees who is asking.
///
/// A device's own routes are charged like anything else and then **refunded
/// once the enrolment token has been proven**, so the bucket accumulates only
/// attempts that failed or were abandoned. Without that refund the two kinds of
/// traffic share a budget, and the amount of device traffic is set by whoever
/// calls the device: the relay's one-data-connection-per-request model has the
/// device open a replacement socket for every proxied request, so public load
/// on an address could spend the budget a device on that address needs to stay
/// attached — and it did, refusing four enrolments in the field while the
/// device backed off in silence.
///
/// What the refund gives up, stated rather than left implicit: a holder of the
/// enrol token can now open connections without a per-address ceiling. That is
/// a trade this relay can afford because the token already grants attaching
/// connections for *any* device on it — the relay is single-tenant by design —
/// so a limit was never what stood between a token holder and the relay. The
/// pool bounds what those connections cost: a full pool closes the extra
/// socket rather than keeping it.
pub fn relay_router(state: RelayState) -> Router {
    let limiter = Arc::clone(&state.limiter);
    let trusted: Arc<[std::net::IpAddr]> = state.config.trusted_proxies.clone().into();

    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route("/relay/v1/control", get(control_handler))
        .route("/relay/v1/data", get(data_handler))
        .route("/relay/v1/devices", get(devices_handler))
        .route("/d/{*rest}", any(proxy_handler))
        .layer(axum::middleware::from_fn_with_state(
            limiter,
            rate_limit_middleware,
        ));
    // Outside the limiter, which counts by the address this settles.
    let router = if trusted.is_empty() {
        router
    } else {
        router.layer(axum::middleware::from_fn_with_state(
            trusted,
            forwarded::caller_address,
        ))
    };
    router.with_state(state)
}

/// Take the relay's listening socket, before anything is announced.
///
/// Separate from serving for the reason [`crate::api::bind`] is: a caller that
/// prints where the relay can be reached must be able to do it *after* the port
/// is actually held. Announcing first and binding second made two lines false at
/// once whenever the port was taken — a banner saying "listening on", a join
/// command for a relay that does not exist, and then the failure. The gateway
/// already had this split; the relay did not.
pub async fn bind_relay(config: &RelayConfig) -> crate::Result<tokio::net::TcpListener> {
    crate::net::listen(config.bind)
        .await
        .map_err(crate::error::ShellTunnelError::Io)
}

/// Run the relay server until shutdown, binding its socket first.
///
/// Kept for callers that have nothing to print between the two steps. A caller
/// that does — the binary, whose banner names the relay's address — should use
/// [`bind_relay`] and [`serve_relay_on`] so the announcement follows the bind.
pub async fn serve_relay(config: RelayConfig) -> crate::Result<()> {
    let listener = bind_relay(&config).await?;
    serve_relay_on(listener, config).await
}

/// Serve on an already-bound listener.
pub async fn serve_relay_on(
    listener: tokio::net::TcpListener,
    config: RelayConfig,
) -> crate::Result<()> {
    serve_relay_with_panel(listener, None, config).await
}

/// Take the status page's socket: this machine's loopback address, always.
pub async fn bind_panel(port: u16) -> std::io::Result<tokio::net::TcpListener> {
    crate::net::listen(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port))).await
}

/// [`serve_relay_on`], with the status page on a listener of its own.
///
/// The page asks for no credentials, so `panel` has to be a loopback address:
/// any other is refused. [`bind_panel`] makes one.
pub async fn serve_relay_with_panel(
    listener: tokio::net::TcpListener,
    panel: Option<tokio::net::TcpListener>,
    config: RelayConfig,
) -> crate::Result<()> {
    if let Some(address) = panel.as_ref().and_then(|p| p.local_addr().ok()) {
        if !address.ip().is_loopback() {
            return Err(ShellTunnelError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the status page is served on a loopback address only",
            )));
        }
    }
    let bind = config.bind;
    #[cfg(feature = "tls")]
    let tls = config.tls.clone();
    let pool_recycle_interval = config.pool_recycle_interval;
    let state = RelayState::new(config);
    let router = relay_router(state.clone());
    if let Some(panel) = panel {
        let page = panel::router(state.clone());
        tokio::spawn(async move {
            if let Err(error) = axum::serve(panel, page).await {
                tracing::warn!(target: "relay", %error, "the status page has stopped");
            }
        });
    }

    // A device that vanished without closing its socket looks identical to an
    // idle one, so entries are reaped on heartbeat staleness instead.
    let sweeper = state.devices().clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(HEARTBEAT_TIMEOUT / 3);
        loop {
            ticker.tick().await;
            for id in sweeper.evict_stale(HEARTBEAT_TIMEOUT) {
                tracing::info!(target: "relay", device_id = %id, "device evicted (no heartbeat)");
            }
        }
    });

    // A pooled data connection carries no traffic while idle, unlike the
    // control channel's heartbeat, so nothing here would otherwise notice one
    // quietly dying — a NAT entry expiring, a firewall reaping an idle
    // session — until a real request tried to use it and got a 502. See
    // `DEFAULT_POOL_RECYCLE_INTERVAL`.
    let recycler = state.devices().clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(pool_recycle_interval);
        loop {
            ticker.tick().await;
            let recycled = recycler.recycle_idle_pools().await;
            if recycled > 0 {
                tracing::debug!(target: "relay", recycled, "idle pool connections recycled");
            }
        }
    });

    // After the bind, not before: this line used to sit above it and said the
    // relay was listening on a port it had not tried to take yet.
    tracing::info!("relay listening on {}", bind);

    // Connection info is what the rate limiter keys on; without it every caller
    // would look identical.
    let service = router.into_make_service_with_connect_info::<SocketAddr>();

    #[cfg(feature = "tls")]
    if let Some(files) = tls {
        // Loaded before serving so a bad certificate stops startup rather than
        // failing every connection at handshake time.
        let config = crate::tls::acceptor(files.load()?);
        // Renewal should not require a restart.
        crate::tls::watch(files, config.clone());
        let std_listener = listener.into_std().map_err(ShellTunnelError::Io)?;
        return axum_server::from_tcp_rustls(std_listener, config)
            .map_err(ShellTunnelError::Io)?
            .serve(service)
            .await
            .map_err(|e| ShellTunnelError::Io(std::io::Error::other(e.to_string())));
    }

    axum::serve(listener, service)
        .await
        .map_err(|e| ShellTunnelError::Io(std::io::Error::other(e.to_string())))?;
    Ok(())
}

/// Whether `name` is usable as a routing key in `/d/<name>/…`.
///
/// Deliberately narrow: the name lands in a URL path, so anything that could
/// need escaping, traverse a path, or collide with the relay's own routes is
/// rejected rather than sanitized.
fn is_valid_device_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Work out how this relay was addressed, from the connection's own headers.
///
/// A relay behind TLS termination sees plain HTTP on a loopback port, so the
/// scheme and host it should advertise are only knowable from what the proxy
/// forwards.
fn observed_base(headers: &HeaderMap, tls: bool) -> Option<String> {
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(axum::http::header::HOST))
        .and_then(|value| value.to_str().ok())?;
    if host.is_empty() {
        return None;
    }
    // A proxy's own statement wins; failing that, the relay knows whether it
    // terminated TLS itself. Guessing `http` while serving HTTPS would advertise
    // a URL that the relay itself refuses.
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .map(|proto| proto.split(',').next().unwrap_or(proto).trim().to_string())
        .unwrap_or_else(|| if tls { "https" } else { "http" }.to_string());
    Some(format!("{scheme}://{host}"))
}

/// Whether this relay terminates TLS itself.
fn serves_tls(_state: &RelayState) -> bool {
    #[cfg(feature = "tls")]
    {
        _state.config.tls.is_some()
    }
    #[cfg(not(feature = "tls"))]
    {
        false
    }
}

/// Upgrade a device's outbound connection into the control channel.
async fn control_handler(
    ws: WebSocketUpgrade,
    State(state): State<RelayState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    charge: Option<Extension<RateLimitCharge>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let observed = observed_base(&headers, serves_tls(&state));
    let charge = charge.map(|Extension(charge)| charge);
    ws.on_upgrade(move |socket| control_session(socket, state, observed, peer, charge))
}

/// Enroll a device, then serve its heartbeats until the connection ends.
async fn control_session(
    socket: WebSocket,
    state: RelayState,
    observed: Option<String>,
    peer: SocketAddr,
    charge: Option<RateLimitCharge>,
) {
    let (mut sink, mut stream) = socket.split();

    // An unauthenticated peer must not be able to hold a connection open
    // indefinitely, so enrollment is bounded in time.
    let first = match tokio::time::timeout(ENROLL_TIMEOUT, stream.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => text,
        _ => return,
    };

    let enroll = match serde_json::from_str::<DeviceMessage>(&first) {
        Ok(DeviceMessage::Enroll {
            enroll_token,
            version,
            label,
            device_name,
        }) => (enroll_token, version, label, device_name),
        _ => {
            reject_and_close(
                &mut sink,
                reject::BAD_HANDSHAKE,
                "expected an enroll message",
            )
            .await;
            return;
        }
    };
    let (enroll_token, version, label, device_name) = enroll;

    if version != PROTOCOL_VERSION {
        reject_and_close(
            &mut sink,
            reject::UNSUPPORTED_VERSION,
            &format!("relay speaks protocol version {PROTOCOL_VERSION}"),
        )
        .await;
        return;
    }

    if !constant_time_eq(&enroll_token, &state.config.enroll_token) {
        // No detail about *why*: a device that guessed wrong learns nothing.
        // The slot stays spent, which is the whole point of charging first:
        // guesses are what the limit exists to slow down.
        tracing::debug!(target: "relay", "enrollment rejected: bad token");
        reject_and_close(&mut sink, reject::BAD_TOKEN, "enrollment refused").await;
        return;
    }

    // Proven. Give the slot back — see `relay_router`.
    if let Some(charge) = charge {
        state.limiter.refund(peer.ip(), charge);
    }

    // A named device keeps one URL across reconnects, which is what makes the
    // relay usable when whoever calls the device cannot read its console. An
    // unnamed one gets a random id, which nobody can guess but which changes
    // every time it attaches.
    let named = device_name.is_some();
    let device_id = match device_name {
        Some(name) if !is_valid_device_name(&name) => {
            reject_and_close(
                &mut sink,
                reject::BAD_DEVICE_NAME,
                "device names may use letters, digits, '-' and '_' (1-64 characters)",
            )
            .await;
            return;
        }
        // Re-attaching under an existing name replaces the old entry rather
        // than being refused: after a network drop the relay still holds a
        // connection it cannot know is dead, and refusing would lock the device
        // out until the heartbeat timeout expired. Only holders of the enrol
        // token can do this, which is the same trust level as attaching at all.
        Some(name) => name,
        None => generate_api_key(),
    };
    let public_url = state.config.public_url_for(&device_id, observed);
    let registry::DeviceHandles {
        device,
        mut refill_rx,
        mut signal_rx,
    } = state.devices.attach(&device_id, label.clone(), peer);
    tracing::info!(
        target: "relay",
        device_id = %device_id,
        label = label.as_deref().unwrap_or("-"),
        "device attached"
    );

    let enrolled = RelayMessage::Enrolled {
        device_id: device_id.clone(),
        public_url,
        // Port 0 is a proxy that named the address without its port.
        reflexive_addr: (peer.port() != 0).then(|| peer.to_string()),
        attach_id: Some(device.attach_id.clone()),
        relay_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        streams_responses: true,
    };
    if send_json(&mut sink, &enrolled).await.is_err() {
        state.devices.detach(&device);
        return;
    }

    // Fill the pool up front so the first request does not pay for a handshake.
    let fill = RelayMessage::OpenData {
        count: registry::POOL_TARGET,
    };
    if send_json(&mut sink, &fill).await.is_err() {
        state.devices.detach(&device);
        return;
    }

    // The control channel multiplexes nothing but coordination: device
    // heartbeats one way, pool-refill requests the other.
    loop {
        tokio::select! {
            incoming = stream.next() => {
                let Some(Ok(message)) = incoming else { break };
                match message {
                    Message::Text(text) => match serde_json::from_str::<DeviceMessage>(&text) {
                        Ok(DeviceMessage::Heartbeat) => {
                            device.touch();
                            if send_json(&mut sink, &RelayMessage::HeartbeatAck).await.is_err() {
                                break;
                            }
                        }
                        Ok(DeviceMessage::RequestDirect { target }) => {
                            let reason = direct_request_outcome(
                                &state.devices,
                                &device_id,
                                peer,
                                &target,
                            );
                            if let Some(reason) = reason {
                                if send_json(
                                    &mut sink,
                                    &RelayMessage::DirectUnavailable {
                                        target,
                                        reason: reason.into(),
                                    },
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                            }
                        }
                        Ok(DeviceMessage::DirectReady { to, fingerprint }) => {
                            if let Some(peer_device) = state.devices.get(&to) {
                                // Unlike `RequestDirect`, there is no clean way
                                // to notify the *original* requester here (its
                                // identity is not in scope) — a full or closed
                                // channel is a pre-existing protocol asymmetry
                                // left for a later phase, not solved here.
                                if let Err(err) = peer_device.signal(RelayMessage::PeerReady {
                                    from: device_id.clone(),
                                    from_addr: peer.to_string(),
                                    fingerprint,
                                }) {
                                    tracing::debug!(
                                        target: "relay",
                                        device_id = %to,
                                        error = ?err,
                                        "could not deliver peer-ready signal"
                                    );
                                }
                            }
                        }
                        // A second enrollment on an attached connection is a
                        // protocol error, not a re-key: ignore it rather than
                        // reassigning an id.
                        _ => continue,
                    },
                    Message::Close(_) => break,
                    _ => continue,
                }
            }
            refill = refill_rx.recv() => {
                if refill.is_none() {
                    break;
                }
                if send_json(&mut sink, &RelayMessage::OpenData { count: 1 }).await.is_err() {
                    break;
                }
            }
            signal = signal_rx.recv() => {
                let Some(msg) = signal else { break };
                if send_json(&mut sink, &msg).await.is_err() {
                    break;
                }
            }
            why = device.retired() => {
                match why {
                    registry::Retirement::Superseded => {
                        tracing::info!(
                            target: "relay",
                            device_id = %device_id,
                            "device replaced by a newer attachment under the same name"
                        );
                        let notice = RelayMessage::Rejected {
                            code: reject::SUPERSEDED.into(),
                            message: "another device attached under this name and now receives its requests".into(),
                        };
                        if send_json(&mut sink, &notice).await.is_ok() {
                            // Left open for the device to close: one that
                            // predates the code ignores it, and closing on it
                            // would make it reconnect and take the name back.
                            // Nothing it sends is acted on from here — the
                            // name, and everything routed by it, is no longer
                            // this session's.
                            drain_superseded(&mut stream, HEARTBEAT_TIMEOUT).await;
                        }
                    }
                    // Closed so the device reconnects: its connection may be
                    // perfectly healthy, and a heartbeat that arrived late is
                    // not a reason to stay unreachable.
                    registry::Retirement::Evicted => {}
                }
                break;
            }
        }
    }

    if state.devices.detach(&device) {
        tracing::info!(target: "relay", device_id = %device_id, "device detached");
    }
    if !named {
        state.devices.forget(&device_id);
    }
}

/// Wait for a superseded control session's device to close it, or to have sent
/// nothing for `silence`.
///
/// The bound is on silence and not on time held: a device that ignores the
/// notice goes on sending heartbeats and must stay held, while one whose path
/// is gone never closes anything.
async fn drain_superseded<S, E>(stream: &mut S, silence: Duration)
where
    S: futures_util::Stream<Item = std::result::Result<Message, E>> + Unpin,
{
    while let Ok(Some(Ok(message))) = tokio::time::timeout(silence, stream.next()).await {
        if matches!(message, Message::Close(_)) {
            break;
        }
    }
}

/// List the devices currently attached.
///
/// Authenticated with the enrolment token, because the answer is only useful to
/// whoever operates this relay — and the holder of that token can already do far
/// more than list: it can attach under any device's name and receive that
/// device's requests.
async fn devices_handler(State(state): State<RelayState>, headers: HeaderMap) -> Response {
    let presented = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or("");
    if !constant_time_eq(presented, &state.config.enroll_token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let base = state
        .config
        .public_base_or(observed_base(&headers, serves_tls(&state)));
    let devices: Vec<_> = state
        .devices
        .list()
        .into_iter()
        .map(|device| {
            let url = format!("{}/d/{}", base, device.id);
            // Serialised from the summary rather than field by field, so a
            // field added there cannot be silently missing here. The timing
            // fields are absent until a device has answered something.
            let mut entry = serde_json::to_value(&device)
                .unwrap_or_else(|_| serde_json::json!({ "id": device.id, "label": device.label }));
            if let Some(object) = entry.as_object_mut() {
                object.insert("public_url".to_string(), serde_json::Value::String(url));
            }
            entry
        })
        .collect();

    axum::Json(serde_json::json!({ "devices": devices })).into_response()
}

/// Accept a data connection and park it in its device's pool.
///
/// The connection authenticates itself in its first frame rather than in the
/// URL: query strings land in the access logs of the reverse proxies this relay
/// is meant to sit behind, so a token there would be written to disk in
/// plaintext on exactly the deployments that follow our own TLS advice.
async fn data_handler(
    ws: WebSocketUpgrade,
    State(state): State<RelayState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    charge: Option<Extension<RateLimitCharge>>,
) -> Response {
    let charge = charge.map(|Extension(charge)| charge);
    // The reader is what refuses an oversized frame, and this is the reader for
    // every response body a device sends. Stating the limit here rather than
    // inheriting `tungstenite`'s default is what makes the published ceiling
    // this crate's — see [`MAX_RELAY_FRAME`].
    ws.max_frame_size(MAX_RELAY_FRAME)
        .on_upgrade(move |socket| attach_data_connection(socket, state, peer, charge))
}

/// Read the attach frame, verify it, and hand the socket to the device's pool.
async fn attach_data_connection(
    mut socket: WebSocket,
    state: RelayState,
    peer: SocketAddr,
    charge: Option<RateLimitCharge>,
) {
    let first = tokio::time::timeout(ENROLL_TIMEOUT, socket.recv()).await;
    let Ok(Some(Ok(Message::Text(text)))) = first else {
        let _ = socket.close().await;
        return;
    };

    let Ok(DeviceMessage::Attach {
        device_id,
        enroll_token,
        attach_id,
    }) = serde_json::from_str::<DeviceMessage>(&text)
    else {
        let _ = socket.close().await;
        return;
    };

    if !constant_time_eq(&enroll_token, &state.config.enroll_token) {
        refuse_data_connection(peer, "bad-token", "the enrol token it presented is wrong");
        let _ = socket.close().await;
        return;
    }

    // Proven. Give the slot back — see `relay_router`. This is the route that
    // made the shared bucket a starvation risk rather than a curiosity: a
    // device opens one of these per proxied request, so its volume is set by
    // the public caller, not by the device.
    if let Some(charge) = charge {
        state.limiter.refund(peer.ip(), charge);
    }

    let Some(device) = state.devices.get(&device_id) else {
        refuse_data_connection(
            peer,
            "unknown-device",
            &format!("no device is attached as {device_id}"),
        );
        let _ = socket.close().await;
        return;
    };

    // Opened under an attachment that has since been replaced: joining this
    // pool would let the replaced process answer requests addressed to the
    // one that replaced it. Absent from a device that predates the field,
    // which is matched by name as before.
    if attach_id.is_some_and(|claimed| claimed != device.attach_id) {
        refuse_data_connection(
            peer,
            "replaced-attachment",
            &format!(
                "it was opened under an attachment of {device_id} that has since been replaced"
            ),
        );
        let _ = socket.close().await;
        return;
    }

    // A pool that is already full means the device over-supplied; closing the
    // extra socket is better than holding it open forever.
    if let Some(mut extra) = device.offer(socket).await {
        let _ = extra.close().await;
    }
}

/// Data connections the relay turned away, by reason.
static DATA_REFUSALS: throttle::Throttle = throttle::Throttle::new(throttle::REPORT_INTERVAL);

/// Say why a data connection was closed instead of pooled.
///
/// These were `debug!` lines. From the device's side a refusal is a socket that
/// opens and closes with nothing in between, so a pool that never fills had no
/// explanation anywhere at the default level — on either end. Throttled per
/// reason: a device retrying against the same refusal reports once a minute,
/// not once per request.
///
/// `reason` is the throttle key and must not vary per occurrence; `detail` may.
fn refuse_data_connection(peer: SocketAddr, reason: &str, detail: &str) {
    if let throttle::Report::Now { suppressed } = DATA_REFUSALS.admit_now(reason) {
        tracing::warn!(
            target: "relay",
            "refused a data connection from {}: {detail}{}",
            peer.ip(),
            throttle::repeats_note(suppressed)
        );
    }
}

/// Forward a public request to the addressed device and return its response.
///
/// **What this route costs the caller's rate-limit budget.** The limiter charges
/// every request on the way in, and this handler gives the slot back once the
/// request has turned out to be the kind the limit was never for. Kept — so
/// still accumulating against the address — are the two things the limit
/// exists to bound on this route (see [`relay_router`]): a miss on the device
/// name (`502 device is not connected`, the lookup §5 of the operating guide
/// calls discoverable), and a device answer of `401`/`403`, which is a
/// credential that did not work. Everything else is refunded after the
/// exchange: a caller talking to an attached device with a key it accepts is
/// spending nothing the limiter guards, and until this refund existed it was
/// capped at a hundred requests a minute — 26 MiB a minute at the relay's
/// default chunk size, where a single upload hit the ceiling every hundred
/// chunks. Worse, a device sharing the caller's address had its replacement
/// data connections refused by the same full bucket, before the enrol token
/// they carry could earn *their* refund, and every request to it answered
/// `503` until the window slid. A WebSocket upgrade keeps its slot: one socket
/// can carry any number of messages, so a slot per socket is already the
/// generous rate.
async fn proxy_handler(
    State(state): State<RelayState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    charge: Option<Extension<RateLimitCharge>>,
    request: Request,
) -> Response {
    let charge = charge.map(|Extension(charge)| charge);
    let path_and_query = request
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());

    // Both refusals below come before the body is read, so each reads it
    // first and throws it away — see `discard_body` for the reset otherwise.
    let Some((device_id, tail)) = split_device_path(&path_and_query) else {
        crate::api::router::discard_body(request.into_body()).await;
        return StatusCode::NOT_FOUND.into_response();
    };

    let Some(device) = state.devices.get(device_id) else {
        // The device is not attached: this is the relay reporting a missing
        // upstream, which is exactly what 502 means.
        crate::api::router::discard_body(request.into_body()).await;
        return (StatusCode::BAD_GATEWAY, "device is not connected").into_response();
    };

    let method = request.method().to_string();
    let mut headers: Vec<(String, String)> = request
        .headers()
        .iter()
        // A caller could set this header themselves trying to force the early
        // rejection this relay is about to add below; dropping any incoming
        // instance keeps exactly one, and it is always the relay's own.
        .filter(|(name, _)| {
            is_forwardable(name.as_str())
                && !name
                    .as_str()
                    .eq_ignore_ascii_case(VIA_RELAY_FRAME_LIMIT_HEADER)
                && !name.as_str().eq_ignore_ascii_case(VIA_RELAY_STREAMS_HEADER)
                && !name.as_str().eq_ignore_ascii_case(VIA_RELAY_CLIENT_HEADER)
        })
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|v| (name.as_str().to_string(), v.to_string()))
        })
        .collect();
    // Every request this relay forwards to a device travelled over this same
    // handler, so the marker is unconditional rather than limited to a
    // specific method or route — `download`'s early-rejection check is the
    // one consumer today, but the fact "this arrived via relay" is generic.
    headers.push((
        VIA_RELAY_FRAME_LIMIT_HEADER.to_string(),
        MAX_RELAY_FRAME.to_string(),
    ));
    headers.push((VIA_RELAY_STREAMS_HEADER.to_string(), "1".to_string()));
    // Who is asking, as this relay sees it: the one fact a device cannot know
    // about a request that reached it over a connection of its own making.
    headers.push((VIA_RELAY_CLIENT_HEADER.to_string(), peer.to_string()));

    // A WebSocket upgrade cannot be answered by buffering: the exchange has no
    // end until one side closes. Because one request already owns one data
    // connection for its lifetime, the same socket simply becomes the pipe —
    // the connection-per-request model pays off here rather than needing a
    // second mechanism.
    if is_websocket_upgrade(request.headers()) {
        let (mut parts, _) = request.into_parts();
        let upgrade = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
            Ok(upgrade) => upgrade,
            Err(rejection) => return rejection.into_response(),
        };
        let proxied = ProxyRequest {
            method,
            path: tail,
            headers,
            websocket: true,
        };
        return upgrade.on_upgrade(move |client| pipe_websocket(client, device, proxied));
    }

    let body = match axum::body::to_bytes(request.into_body(), MAX_BODY).await {
        Ok(body) => body,
        // Says which ceiling, because two different ones answer `413` on this
        // path — this one, and the device's own route limit behind it — and a
        // caller that cannot tell them apart cannot tell whether splitting the
        // request will help. It was a bodyless `413`: measured against a running
        // relay, `size_download: 0`. Its neighbour three lines down has carried
        // "no data connection available" since it was written; this line was the
        // only refusal here that said nothing.
        //
        // **No test asserts this string, and that is a finding rather than an
        // omission.** Delivery depends on the client: this refusal is answered
        // while the body is still arriving, and closing on top of the unread
        // remainder draws a reset that discards it. `curl` receives it every
        // time (measured: `size_download: 37`, the text below) because it polls
        // the socket between writes; no async client shape in this repo's tests
        // matches that. Measured on a 9 MiB body — a client that writes then
        // reads lost it in 36 of 40 runs, one writing from a spawned task lost
        // it in 40 of 40, and declaring the length while sending only a prefix
        // does not help either because `to_bytes` waits for the body rather
        // than refusing on the hint (20s timeout, every run). The string is
        // verified the way this repo verifies banner text — against a running
        // binary, quoted — and `USAGE.md` §10 documents the condition.
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body over the relay's ceiling",
            )
                .into_response()
        }
    };

    let Some(conn) = device.take(POOL_WAIT).await else {
        // The device is attached but has no spare connection. 503 with a
        // Retry-After is the honest answer: try again shortly — and the retry
        // it asks for should not be what fills the caller's bucket, so the
        // slot goes back here too.
        if let Some(charge) = charge {
            state.limiter.refund(peer.ip(), charge);
        }
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [("retry-after", "1")],
            "no data connection available",
        )
            .into_response();
    };

    // Timed from here, after the pool wait: what an operator asking "is this
    // device slow?" needs is the device's answer time, and queueing for a free
    // connection is the relay's own doing. Failures are recorded too — a device
    // that times out is the slowest kind, and leaving those out would make the
    // reported numbers look better the worse things got.
    let started = std::time::Instant::now();
    let outcome = tokio::time::timeout(
        REQUEST_TIMEOUT,
        forward(
            conn,
            ProxyRequest {
                method,
                path: tail,
                headers,
                websocket: false,
            },
            body,
        ),
    )
    .await;
    device.record_exchange(started.elapsed());

    let response = proxied_response(outcome, &device);
    let credential_refused = matches!(
        response.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    );
    if let (Some(charge), false) = (charge, credential_refused) {
        state.limiter.refund(peer.ip(), charge);
    }
    response
}

/// Turn a forwarded exchange's outcome into the response the caller gets.
fn proxied_response(
    outcome: std::result::Result<
        std::result::Result<Response, &'static str>,
        tokio::time::error::Elapsed,
    >,
    device: &Device,
) -> Response {
    match outcome {
        Ok(Ok(response)) => response,
        Ok(Err("response-frame-too-large")) => {
            tracing::debug!(
                target: "relay",
                device_id = %device.id,
                "proxy failed: response over the relay's frame limit"
            );
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "device's response exceeds the relay's {} MiB ceiling",
                    MAX_RELAY_FRAME / (1024 * 1024)
                ),
            )
                .into_response()
        }
        Ok(Err(reason)) => {
            tracing::debug!(target: "relay", device_id = %device.id, reason, "proxy failed");
            (StatusCode::BAD_GATEWAY, "device did not answer").into_response()
        }
        Err(_) => (StatusCode::GATEWAY_TIMEOUT, "device timed out").into_response(),
    }
}

/// Whether these headers ask to switch protocols to WebSocket.
pub(crate) fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let header_contains = |name: axum::http::HeaderName, needle: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.to_ascii_lowercase().contains(needle))
    };
    header_contains(axum::http::header::UPGRADE, "websocket")
        && header_contains(axum::http::header::CONNECTION, "upgrade")
}

/// Join a client's WebSocket to the device over one data connection.
///
/// The relay has already answered 101 by the time this runs — axum completes the
/// handshake before invoking the callback — so a device that then refuses simply
/// results in the client's socket closing.
async fn pipe_websocket(mut client: WebSocket, device: Arc<Device>, request: ProxyRequest) {
    let Some(mut conn) = device.take(POOL_WAIT).await else {
        tracing::debug!(target: "relay", device_id = %device.id, "no data connection for websocket");
        let _ = client.close().await;
        return;
    };

    let Ok(header) = serde_json::to_string(&request) else {
        let _ = client.close().await;
        return;
    };
    if conn.send(Message::Text(header.into())).await.is_err() {
        let _ = client.close().await;
        return;
    }

    // The device answers with the status its own server returned; anything but
    // a switch means the upgrade did not happen there.
    let switched = matches!(
        conn.recv().await,
        Some(Ok(Message::Text(ref text)))
            if serde_json::from_str::<ProxyResponse>(text)
                .map(|response| response.status == 101)
                .unwrap_or(false)
    );
    if !switched {
        let _ = client.close().await;
        let _ = conn.close().await;
        return;
    }

    // From here the two sockets are the same conversation: copy frames until
    // either end hangs up.
    loop {
        tokio::select! {
            from_client = client.recv() => {
                match from_client {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(message)) => {
                        if conn.send(message).await.is_err() {
                            break;
                        }
                    }
                }
            }
            from_device = conn.recv() => {
                match from_device {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(message)) => {
                        if client.send(message).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }

    let _ = client.close().await;
    let _ = conn.close().await;
}

/// Largest request body the relay will buffer before forwarding.
const MAX_BODY: usize = 8 * 1024 * 1024;

/// Whether a WebSocket read failed because the frame it was reading declared a
/// size over this connection's `max_frame_size` ([`MAX_RELAY_FRAME`]), rather
/// than for any other reason (a dropped connection, a protocol violation).
///
/// `axum::Error` only exposes this through `Display` — the underlying
/// `tungstenite::CapacityError::MessageTooLong` is not reachable by downcast,
/// because axum's WebSocket implementation and this crate's own
/// `tokio-tungstenite` dependency ([`client`]) resolve to *different major
/// versions* of the `tungstenite` crate, so `axum::Error::into_inner()` would
/// never downcast to a type this crate names. `MessageTooLong`'s wording
/// (`"Message too long: {size} > {max_size}"`) is a stable part of that
/// dependency's public `Display` contract across the versions in this tree —
/// checked directly against 0.24.0 and 0.28.0's source rather than assumed.
fn is_frame_too_large(err: &axum::Error) -> bool {
    err.to_string().contains("Message too long")
}

/// Drive one request/response exchange over a dedicated data connection.
///
/// Wire shape: request header (text) → request body (binary) → response header
/// (text) → response body (binary frames) → close.
async fn forward(
    mut conn: WebSocket,
    request: ProxyRequest,
    body: Bytes,
) -> Result<Response, &'static str> {
    let header = serde_json::to_string(&request).map_err(|_| "request-encode")?;
    conn.send(Message::Text(header.into()))
        .await
        .map_err(|_| "request-header-send")?;
    conn.send(Message::Binary(body))
        .await
        .map_err(|_| "request-body-send")?;

    let head: ProxyResponse = loop {
        match conn.recv().await {
            Some(Ok(Message::Text(text))) => {
                break serde_json::from_str(&text).map_err(|_| "response-decode")?
            }
            Some(Ok(_)) => continue,
            _ => return Err("response-header-missing"),
        }
    };

    // The first body frame is awaited before the response is committed, for
    // the one refusal that must still be a status: a frame over the WebSocket
    // message limit fails the *read*, and once the status line has gone out
    // the caller could only see a broken body. A device that sends its body as
    // one frame (every device before streaming) is therefore answered exactly
    // as before — whole, or `413` — and one that streams has its first chunk
    // within moments of its headers.
    //
    // A read error must never pass for the end of the body: `while let
    // Some(Ok(_))` once treated a failed read like a clean close and shipped a
    // truncated body under `200 OK`. Here it is `Err` before the commit, and
    // an aborted body after it.
    let first = loop {
        match conn.recv().await {
            Some(Ok(Message::Binary(chunk))) => break Some(chunk),
            Some(Ok(Message::Close(_))) | None => break None,
            Some(Ok(_)) => continue,
            Some(Err(err)) if is_frame_too_large(&err) => return Err("response-frame-too-large"),
            Some(Err(_)) => return Err("response-body-truncated"),
        }
    };

    let mut response = Response::builder().status(head.status);
    for (name, value) in head.headers {
        if is_forwardable(&name) {
            response = response.header(name, value);
        }
    }
    let body = match first {
        None => axum::body::Body::empty(),
        Some(first) => axum::body::Body::from_stream(response_frames(conn, first)),
    };
    response.body(body).map_err(|_| "response-build")
}

/// The rest of a response body, frame by frame, as it arrives.
///
/// Nothing is buffered: each binary frame becomes a body chunk the moment it
/// is read, so an event stream or a long download reaches the caller as the
/// device produces it. There is no total time limit — an event stream is long
/// by definition — only [`RESPONSE_IDLE_TIMEOUT`] between frames.
///
/// Every way the exchange can fail after the status went out ends the stream
/// with an error, which aborts the response rather than completing it: a
/// chunked body loses its terminating chunk, a sized one comes up short, and
/// either way the caller can tell. Completing it would be the truncated-`200`
/// defect `forward` already guards against before the commit.
fn response_frames(
    conn: WebSocket,
    first: Bytes,
) -> impl futures_util::Stream<Item = std::result::Result<Bytes, std::io::Error>> + Send {
    futures_util::stream::unfold((Some(first), Some(conn)), |(pending, conn)| async move {
        if let Some(chunk) = pending {
            return Some((Ok(chunk), (None, conn)));
        }
        let mut conn = conn?;
        loop {
            match tokio::time::timeout(RESPONSE_IDLE_TIMEOUT, conn.recv()).await {
                Ok(Some(Ok(Message::Binary(chunk)))) => {
                    return Some((Ok(chunk), (None, Some(conn))))
                }
                Ok(Some(Ok(Message::Close(_)))) | Ok(None) => return None,
                Ok(Some(Ok(_))) => continue,
                Ok(Some(Err(_))) => {
                    let error = std::io::Error::other("device connection failed mid-response");
                    return Some((Err(error), (None, None)));
                }
                Err(_) => {
                    let error = std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "device sent nothing for the relay's idle limit mid-response",
                    );
                    return Some((Err(error), (None, None)));
                }
            }
        }
    })
}

/// Send a rejection and close, best-effort.
async fn reject_and_close<S>(sink: &mut S, code: &str, message: &str)
where
    S: SinkExt<Message> + Unpin,
{
    let rejected = RelayMessage::Rejected {
        code: code.to_string(),
        message: message.to_string(),
    };
    let _ = send_json(sink, &rejected).await;
    let _ = sink.close().await;
}

/// Decide what a `RequestDirect` gets back, and signal the target when it is
/// going ahead.
///
/// Split out of the control loop for one reason: **inside it, none of this is
/// reachable from a test.** The loop needs a live WebSocket and, worse, an
/// observed peer address that a test cannot choose — every test in this repo
/// drives the relay over loopback, so the refusal below could never be
/// exercised in place. Here the caller passes both addresses and a registry,
/// which `attach` already lets a test populate with any address it likes.
///
/// Returns the reason to answer `DirectUnavailable` with, or `None` when the
/// target was signalled and the two sides are now expected to punch.
fn direct_request_outcome(
    devices: &registry::DeviceRegistry,
    requester_id: &str,
    requester_addr: SocketAddr,
    target: &str,
) -> Option<&'static str> {
    // A device asking to connect directly to itself: nothing to look up or
    // signal.
    if target == requester_id {
        return Some(direct_unavailable::SELF_TARGET);
    }
    let Some(peer_device) = devices.get(target) else {
        return Some(direct_unavailable::NO_SUCH_DEVICE);
    };
    // Port 0: a proxy in front of this relay named the address without its port,
    // which leaves the other side nothing to open.
    if requester_addr.port() == 0 || peer_device.reflexive_addr.port() == 0 {
        tracing::info!(
            target: "relay",
            device_id = %requester_id,
            peer_device_id = %target,
            "declined a direct connection: the proxy in front of this relay does not say which port a device connects from"
        );
        return Some(direct_unavailable::UNROUTABLE_PEER_ADDRESS);
    }
    // Refuse the pairs that cannot work before signalling anything. The relay
    // is the only party that sees both addresses, and a requester told now
    // spends one relay round trip instead of the whole punch deadline — every
    // time, since this answer does not change on a retry.
    if reachability::direct_is_impossible(requester_addr, peer_device.reflexive_addr) {
        tracing::info!(
            target: "relay",
            device_id = %requester_id,
            peer_device_id = %target,
            "declined a direct connection: these two devices are observed on addresses that cannot reach each other. A direct attempt is possible only when this relay sits outside both devices' networks"
        );
        return Some(direct_unavailable::UNROUTABLE_PEER_ADDRESS);
    }
    match peer_device.signal(RelayMessage::DirectRequested {
        from: requester_id.to_string(),
        from_addr: requester_addr.to_string(),
    }) {
        Ok(()) => None,
        Err(registry::SignalRefused::Full) => Some(direct_unavailable::PEER_BUSY),
        Err(registry::SignalRefused::Closed) => Some(direct_unavailable::PEER_GONE),
    }
}

/// Serialize and send one protocol message.
async fn send_json<S, T>(sink: &mut S, message: &T) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
    T: serde::Serialize,
{
    let json = serde_json::to_string(message).map_err(|_| ())?;
    sink.send(Message::Text(json.into())).await.map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A replaced device whose path is gone never closes its session, and the
    /// session would be held for the life of the relay.
    #[tokio::test(start_paused = true)]
    async fn a_superseded_session_that_goes_silent_is_ended() {
        let mut silent = futures_util::stream::pending::<std::result::Result<Message, ()>>();
        let ended = tokio::time::timeout(
            HEARTBEAT_TIMEOUT * 2,
            drain_superseded(&mut silent, HEARTBEAT_TIMEOUT),
        )
        .await;
        assert!(ended.is_ok(), "the session outlived the silence limit");
    }

    /// The control: a device that ignores the notice keeps sending heartbeats,
    /// and closing on it would send it back to take the name again. It is held
    /// for as long as it speaks, however long that is.
    #[tokio::test(start_paused = true)]
    async fn a_superseded_session_that_keeps_speaking_is_held() {
        let beat = HEARTBEAT_TIMEOUT / 3;
        let mut heartbeats = Box::pin(futures_util::stream::unfold((), move |()| async move {
            tokio::time::sleep(beat).await;
            Some((
                Ok::<_, ()>(Message::Text("{\"type\":\"heartbeat\"}".into())),
                (),
            ))
        }));
        let ended = tokio::time::timeout(
            HEARTBEAT_TIMEOUT * 20,
            drain_superseded(&mut heartbeats, HEARTBEAT_TIMEOUT),
        )
        .await;
        assert!(
            ended.is_err(),
            "a device that was still speaking was cut off"
        );
    }

    /// The refusal these cover cannot be reached through the control loop in a
    /// test: it needs the relay to observe one device on a private address and
    /// the other on a public one, and every relay a test starts here is reached
    /// over loopback. `attach` takes the observed address as an argument, which
    /// is what makes the pair constructible at this seam.
    fn registry_with(
        devices: &[(&str, &str)],
    ) -> (registry::DeviceRegistry, Vec<registry::DeviceHandles>) {
        let registry = registry::DeviceRegistry::new();
        let handles = devices
            .iter()
            .map(|(id, addr)| registry.attach(*id, None, addr.parse().expect("test address")))
            .collect();
        (registry, handles)
    }

    #[test]
    fn a_direct_request_between_addresses_that_cannot_reach_each_other_is_refused_without_signalling(
    ) {
        let (registry, mut handles) = registry_with(&[("target", "198.51.100.7:9000")]);
        let outcome = direct_request_outcome(
            &registry,
            "requester",
            "10.0.0.5:40000".parse().unwrap(),
            "target",
        );
        assert_eq!(outcome, Some(direct_unavailable::UNROUTABLE_PEER_ADDRESS));
        // The point of refusing here rather than after the fact: the target is
        // never woken, so neither side spends the punch deadline.
        assert!(handles[0].signal_rx.try_recv().is_err());
    }

    /// A proxy in front that names addresses without ports leaves nothing to dial.
    #[test]
    fn a_direct_request_is_refused_where_a_port_is_unknown() {
        for (requester, target) in [
            ("203.0.113.5:40000", "198.51.100.7:0"),
            ("203.0.113.5:0", "198.51.100.7:9000"),
        ] {
            let (registry, mut handles) = registry_with(&[("target", target)]);
            let outcome = direct_request_outcome(
                &registry,
                "requester",
                requester.parse().unwrap(),
                "target",
            );
            assert_eq!(outcome, Some(direct_unavailable::UNROUTABLE_PEER_ADDRESS));
            assert!(handles[0].signal_rx.try_recv().is_err());
        }
    }

    #[test]
    fn a_direct_request_between_two_public_addresses_signals_the_target() {
        let (registry, mut handles) = registry_with(&[("target", "198.51.100.7:9000")]);
        let outcome = direct_request_outcome(
            &registry,
            "requester",
            "203.0.113.5:40000".parse().unwrap(),
            "target",
        );
        assert_eq!(outcome, None);
        assert!(matches!(
            handles[0].signal_rx.try_recv(),
            Ok(RelayMessage::DirectRequested { from, from_addr })
                if from == "requester" && from_addr == "203.0.113.5:40000"
        ));
    }

    #[test]
    fn a_loopback_pair_is_still_signalled() {
        // Both sides private is not a refusal — and it is the shape every
        // relay test in this repository has, so a wider rule would silently
        // disable direct-connect for all of them.
        let (registry, mut handles) = registry_with(&[("target", "127.0.0.1:9000")]);
        let outcome = direct_request_outcome(
            &registry,
            "requester",
            "127.0.0.1:40000".parse().unwrap(),
            "target",
        );
        assert_eq!(outcome, None);
        assert!(handles[0].signal_rx.try_recv().is_ok());
    }

    #[test]
    fn the_other_refusals_are_unchanged_by_the_reachability_check() {
        let (registry, handles) = registry_with(&[("target", "198.51.100.7:9000")]);
        // Self-target is answered before any address is looked at — including
        // when the requester's own address would pair badly with its entry.
        assert_eq!(
            direct_request_outcome(
                &registry,
                "target",
                "10.0.0.5:40000".parse().unwrap(),
                "target"
            ),
            Some(direct_unavailable::SELF_TARGET)
        );
        assert_eq!(
            direct_request_outcome(
                &registry,
                "requester",
                "203.0.113.5:40000".parse().unwrap(),
                "absent"
            ),
            Some(direct_unavailable::NO_SUCH_DEVICE)
        );
        // A target whose control session has ended still reports that, rather
        // than being masked by the new check.
        drop(handles);
        assert_eq!(
            direct_request_outcome(
                &registry,
                "requester",
                "203.0.113.5:40000".parse().unwrap(),
                "target"
            ),
            Some(direct_unavailable::PEER_GONE)
        );
    }

    /// The refusal's log line is the only thing that tells an operator *why*
    /// direct will never work here, and it is quoted in `CHANGELOG.md`. Nothing
    /// else asserts on it: the refusal needs an asymmetric pair of observed
    /// addresses, which no test in this repo can produce through a real relay.
    /// So capture the rendering at the seam instead — a message written but
    /// never read back is exactly how this repo has shipped wrong user-facing
    /// text before.
    #[derive(Clone, Default)]
    struct CapturedLog(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLog {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log buffer").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl tracing_subscriber::fmt::MakeWriter<'_> for CapturedLog {
        type Writer = Self;
        fn make_writer(&self) -> Self {
            self.clone()
        }
    }

    #[test]
    fn the_declined_direct_connection_is_logged_with_both_devices_named() {
        let sink = CapturedLog::default();
        let subscriber = tracing_subscriber::fmt()
            // `logging::try_init` builds the real layer `.compact()` and
            // `.with_ansi(false)`; the timestamp is dropped here only because
            // it is the one part that cannot be asserted on.
            .compact()
            .with_ansi(false)
            .without_time()
            .with_writer(sink.clone())
            .finish();

        let (registry, _handles) = registry_with(&[("build-box", "198.51.100.7:9000")]);
        tracing::subscriber::with_default(subscriber, || {
            direct_request_outcome(
                &registry,
                "caller",
                "10.0.0.5:40000".parse().unwrap(),
                "build-box",
            )
        });

        let logged = String::from_utf8(sink.0.lock().expect("log buffer").clone())
            .expect("the line is utf-8");
        // One literal per line, concatenated — a `\` continuation inside a
        // string literal is folded by `cargo fmt` into a run of spaces, which
        // is how this repo has mangled user-facing text before.
        assert_eq!(
            logged.trim_end(),
            concat!(
                " INFO relay: declined a direct connection:",
                " these two devices are observed on addresses that cannot reach each other.",
                " A direct attempt is possible only when this relay sits outside both devices' networks",
                " device_id=caller peer_device_id=build-box",
            )
        );
    }

    fn config() -> RelayConfig {
        RelayConfig::new("127.0.0.1:0".parse().unwrap(), "secret")
    }

    #[test]
    fn a_portless_base_on_a_nondefault_port_gets_a_corrected_suggestion() {
        // The failure this pins down: `--public-base https://labs.example.com`
        // with the relay listening on 8443 printed join and device URLs that
        // imply port 443, which nobody was serving. The hint is the corrected
        // value to suggest — never applied silently, because a proxy or NAT
        // forwarding 443 -> 8443 makes the portless form legitimate.
        assert_eq!(
            public_base_port_hint("https://labs.example.com", 8443).as_deref(),
            Some("https://labs.example.com:8443")
        );
        assert_eq!(
            public_base_port_hint("http://relay.local", 8080).as_deref(),
            Some("http://relay.local:8080")
        );
    }

    #[test]
    fn a_base_matching_the_scheme_default_needs_no_hint() {
        assert_eq!(public_base_port_hint("https://labs.example.com", 443), None);
        assert_eq!(public_base_port_hint("http://relay.local", 80), None);
    }

    #[test]
    fn an_explicit_port_is_the_operator_stating_intent() {
        // Explicit ports are never second-guessed: a proxy may remap them.
        assert_eq!(
            public_base_port_hint("https://labs.example.com:8443", 8443),
            None
        );
        assert_eq!(
            public_base_port_hint("https://labs.example.com:9000", 8443),
            None
        );
        assert_eq!(
            public_base_port_hint("https://labs.example.com:443", 8443),
            None
        );
    }

    #[test]
    fn the_port_is_spliced_into_the_authority_not_the_tail() {
        // A base may carry a path prefix; the port belongs after the host.
        assert_eq!(
            public_base_port_hint("https://labs.example.com/relay", 8443).as_deref(),
            Some("https://labs.example.com:8443/relay")
        );
    }

    #[test]
    fn ipv6_literals_look_for_the_port_after_the_bracket() {
        assert_eq!(
            public_base_port_hint("https://[::1]", 8443).as_deref(),
            Some("https://[::1]:8443")
        );
        assert_eq!(public_base_port_hint("https://[::1]:8443", 8443), None);
    }

    #[test]
    fn an_unrecognized_scheme_is_left_alone() {
        assert_eq!(public_base_port_hint("ws://relay.local", 8443), None);
    }

    #[test]
    fn public_url_uses_the_device_path_prefix() {
        // Bound to the https default port, so no port is spliced in and the test
        // stays about the path prefix and the trailing-slash trim.
        let config = RelayConfig::new("127.0.0.1:443".parse().unwrap(), "secret")
            .with_public_base("https://relay.example.com/");
        assert_eq!(
            config.public_url_for("dev-1", None),
            "https://relay.example.com/d/dev-1"
        );
    }

    #[test]
    fn a_portless_base_inherits_the_listen_port() {
        // A안: the operator named the host but not the port and bound 8443 with
        // no proxy in sight, so every advertised URL uses 8443 — not the 443 a
        // bare `https://` would otherwise imply and nobody would be serving.
        let config = RelayConfig::new("0.0.0.0:8443".parse().unwrap(), "secret")
            .with_public_base("https://labs.example.com");
        assert_eq!(
            config.resolved_public_base().as_deref(),
            Some("https://labs.example.com:8443")
        );
        assert_eq!(
            config.public_url_for("dev-1", None),
            "https://labs.example.com:8443/d/dev-1"
        );
    }

    #[test]
    fn an_explicit_port_survives_resolution() {
        // A reverse proxy on 443 forwarding to 8443 keeps a base that names 443;
        // the stated port is intent and is never rewritten to the listen port.
        let config = RelayConfig::new("0.0.0.0:8443".parse().unwrap(), "secret")
            .with_public_base("https://labs.example.com:443");
        assert_eq!(
            config.resolved_public_base().as_deref(),
            Some("https://labs.example.com:443")
        );
    }

    #[test]
    fn resolution_leaves_a_default_port_base_alone() {
        // Listening on the scheme default means the bare base is already right.
        let config = RelayConfig::new("0.0.0.0:443".parse().unwrap(), "secret")
            .with_public_base("https://labs.example.com");
        assert_eq!(
            config.resolved_public_base().as_deref(),
            Some("https://labs.example.com")
        );
    }

    #[test]
    fn public_base_defaults_to_the_bind_address() {
        let config = RelayConfig::new("127.0.0.1:8443".parse().unwrap(), "secret");
        assert_eq!(
            config.public_url_for("d", None),
            "http://127.0.0.1:8443/d/d"
        );
    }

    #[test]
    fn an_observed_address_is_used_when_the_operator_configured_none() {
        let config = config();
        assert_eq!(
            config.public_url_for("dev-1", Some("https://relay.example.com".into())),
            "https://relay.example.com/d/dev-1"
        );
    }

    #[test]
    fn a_configured_base_wins_over_what_the_connection_observed() {
        let config = RelayConfig::new("127.0.0.1:443".parse().unwrap(), "secret")
            .with_public_base("https://canonical.example");
        assert_eq!(
            config.public_url_for("dev-1", Some("https://whatever.invalid".into())),
            "https://canonical.example/d/dev-1"
        );
    }

    #[test]
    fn the_forwarded_scheme_and_host_are_preferred_over_the_direct_host() {
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::HOST, "127.0.0.1:8443".parse().unwrap());
        assert_eq!(
            observed_base(&headers, false).as_deref(),
            Some("http://127.0.0.1:8443")
        );

        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        headers.insert("x-forwarded-host", "relay.example.com".parse().unwrap());
        assert_eq!(
            observed_base(&headers, false).as_deref(),
            Some("https://relay.example.com")
        );
    }

    #[test]
    fn a_proxy_chain_scheme_takes_the_first_entry() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::HOST,
            "relay.example.com".parse().unwrap(),
        );
        headers.insert("x-forwarded-proto", "https, http".parse().unwrap());
        assert_eq!(
            observed_base(&headers, false).as_deref(),
            Some("https://relay.example.com")
        );
    }

    #[test]
    fn no_host_header_means_nothing_observed() {
        assert!(observed_base(&HeaderMap::new(), false).is_none());
    }

    #[test]
    fn terminating_tls_makes_the_advertised_url_https() {
        // Advertising http:// while refusing plaintext would hand out a URL the
        // relay itself rejects.
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::HOST,
            "relay.example.com".parse().unwrap(),
        );
        assert_eq!(
            observed_base(&headers, true).as_deref(),
            Some("https://relay.example.com")
        );
    }

    #[test]
    fn device_names_must_be_url_path_safe() {
        assert!(is_valid_device_name("build-box"));
        assert!(is_valid_device_name("laptop_2"));
        assert!(is_valid_device_name("a"));

        assert!(!is_valid_device_name(""));
        assert!(!is_valid_device_name("has space"));
        assert!(!is_valid_device_name("../escape"));
        assert!(!is_valid_device_name("slash/inside"));
        assert!(!is_valid_device_name("querylike?x=1"));
        assert!(!is_valid_device_name(&"x".repeat(65)));
    }

    #[test]
    fn constant_time_eq_matches_equality() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));
        assert!(constant_time_eq("", ""));
    }
}
