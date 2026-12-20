//! API router configuration.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    extract::{
        connect_info::IntoMakeServiceWithConnectInfo, ConnectInfo, DefaultBodyLimit,
        FromRequestParts, MatchedPath, Request, State,
    },
    http::{header::AUTHORIZATION, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, get, post},
    Router,
};
use tokio::sync::mpsc::UnboundedSender;
use tower_http::{
    cors::{Any, CorsLayer},
    trace::TraceLayer,
};

use super::handlers::{
    api_info, create_session, delete_session, execute_command, execute_oneshot, get_session,
    health, list_sessions, AppState,
};
use super::websocket::{ws_handler, ws_oneshot_handler};
use crate::security::{
    rate_limit_middleware, ApiKeyStore, AuthConfig, CapabilitySet, ClientAddr, RateLimitConfig,
    RateLimiter, RELAY_HOP_HEADER,
};

/// Cross-Origin Resource Sharing (CORS) configuration.
///
/// CORS is a browser-enforced mechanism; non-browser clients (`curl`, SDKs)
/// ignore it entirely. shell-tunnel emits **no** permissive CORS headers by
/// default, which keeps a web page of another origin from reading responses and
/// from sending anything the browser asks permission for first.
///
/// That is not everything a page can send. A browser opens a WebSocket to any
/// origin, and sends some POSTs, without asking. With authentication off those
/// would be obeyed, so such a server refuses a request whose `Origin` is not its
/// own — see `origin_check_middleware`. With authentication on, the key decides:
/// a page cannot attach one to a request it was not given permission to make.
///
/// Note: neither defends against DNS rebinding (the attacker's name is resolved
/// to `127.0.0.1`, making the request same-origin); that is what
/// [`SecurityConfig::allowed_hosts`] checks.
#[derive(Debug, Clone, Default)]
pub struct CorsConfig {
    /// Allow any origin/method/header (restores the permissive `Any` behavior).
    /// Off by default; enable only for trusted browser-based UIs.
    pub allow_any: bool,
}

/// Security configuration for the server.
#[derive(Debug, Clone)]
pub struct SecurityConfig {
    /// Authentication configuration.
    pub auth: AuthConfig,
    /// Rate limiting configuration.
    pub rate_limit: RateLimitConfig,
    /// API keys to pre-register.
    pub api_keys: Vec<String>,
    /// Capabilities granted to the pre-registered keys and to the
    /// auto-generated fallback key.
    ///
    /// `None` (the default) means **full-control** (wildcard) — the backward-
    /// compatible behavior for a bare `--api-key` / `--require-auth` (spec §4).
    /// `Some(set)` issues fine-grained tokens scoped to that set (spec §9).
    pub capabilities: Option<CapabilitySet>,
    /// CORS configuration.
    pub cors: CorsConfig,
    /// Host names this server answers to, when it is worth checking.
    ///
    /// `None` disables the check. It is meant for a loopback-bound server, where
    /// DNS rebinding is the one attack CORS cannot stop: the attacker's name is
    /// rebound to `127.0.0.1`, so the browser considers the request same-origin
    /// and sends it. The `Host` header still carries the attacker's name, which
    /// is what this compares. A published server is deliberately reachable under
    /// a name we may not know, so the check does not apply there.
    pub allowed_hosts: Option<Vec<String>>,
    /// Keys that each carry their own scope, rather than `capabilities`.
    ///
    /// `api_keys` all share one capability set. A key here does not: it is how
    /// one server holds a person's `operator` key and a service's `action:*`
    /// key at once.
    pub named_tokens: Vec<NamedToken>,
}

/// A key registered with a scope of its own.
#[derive(Debug, Clone)]
pub struct NamedToken {
    /// The secret a caller presents.
    pub key: String,
    /// What the audit trail calls whoever presents it.
    pub label: String,
    /// What it may do.
    pub capabilities: CapabilitySet,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            auth: AuthConfig::disabled(), // Disabled by default for ease of use
            rate_limit: RateLimitConfig::default(),
            api_keys: Vec::new(),
            capabilities: None, // Full-control by default (legacy-compatible)
            cors: CorsConfig::default(), // Restrictive by default (no permissive CORS)
            allowed_hosts: None,
            named_tokens: Vec::new(),
        }
    }
}

/// Build a permissive CORS layer when `allow_any` is set, otherwise `None`.
///
/// Returning `None` means no CORS headers are emitted — the secure default.
fn cors_layer(cfg: &CorsConfig) -> Option<CorsLayer> {
    cfg.allow_any.then(|| {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods(Any)
            .allow_headers(Any)
    })
}

impl SecurityConfig {
    /// Create a secure configuration.
    pub fn secure() -> Self {
        Self {
            auth: AuthConfig::default(),
            rate_limit: RateLimitConfig::default(),
            api_keys: Vec::new(),
            capabilities: None,
            cors: CorsConfig::default(),
            allowed_hosts: None,
            named_tokens: Vec::new(),
        }
    }

    /// Create a development configuration (no auth, relaxed limits).
    pub fn development() -> Self {
        Self {
            auth: AuthConfig::disabled(),
            rate_limit: RateLimitConfig::relaxed(),
            api_keys: Vec::new(),
            capabilities: None,
            cors: CorsConfig::default(),
            allowed_hosts: None,
            named_tokens: Vec::new(),
        }
    }

    /// Register a key with a scope of its own; see [`NamedToken`].
    pub fn with_named_token(mut self, token: NamedToken) -> Self {
        self.named_tokens.push(token);
        self
    }

    /// Add an API key.
    pub fn with_api_key(mut self, key: impl Into<String>) -> Self {
        self.api_keys.push(key.into());
        self
    }

    /// Scope the issued tokens to a fine-grained capability set (spec §9).
    ///
    /// Applies to the pre-registered keys and to the auto-generated fallback
    /// key. Without this, tokens are full-control (legacy-compatible).
    pub fn with_capabilities(mut self, capabilities: CapabilitySet) -> Self {
        self.capabilities = Some(capabilities);
        self
    }

    /// Answer only to these host names.
    pub fn with_allowed_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_hosts = Some(hosts);
        self
    }

    /// Enable permissive (`Any`) CORS. Opt-in; only for trusted browser UIs.
    pub fn with_cors_allow_any(mut self) -> Self {
        self.cors.allow_any = true;
        self
    }
}

/// Register `key` into `store` with `capabilities` (fine-grained), or as a
/// legacy full-control key when `capabilities` is `None` (spec §4/§9).
fn register_key(store: &ApiKeyStore, key: &str, capabilities: &Option<CapabilitySet>) {
    match capabilities {
        Some(caps) => store.add_key_with_capabilities(key, caps.clone(), "configured"),
        None => store.add_key(key),
    }
}

/// Every route this server has, and nothing else — no layers, no state.
///
/// The one place the route table is written, built on by [`create_secure_router`],
/// which adds authentication, rate limiting, and the optional guards between
/// them and seals. Until 0.25.0 two constructors each spelled the table out
/// themselves, and the two copies could only be kept equal by reading both —
/// `RequiredCapability::for_route` below maps *matched-path strings*, so a route
/// present in one copy and not the other would authenticate in one router and 404
/// in the other, silently. There is now one constructor, so there is one
/// copy.
fn routes() -> Router<AppState> {
    // Session routes
    let session_routes = Router::new()
        .route("/", get(list_sessions).post(create_session))
        .route("/{id}", get(get_session).delete(delete_session))
        .route("/{id}/execute", post(execute_command))
        .route("/{id}/ws", any(ws_handler));

    // API v1 routes
    let api_v1 = Router::new()
        .route("/", get(api_info))
        .route("/execute", post(execute_oneshot))
        .route("/ws", any(ws_oneshot_handler))
        .route("/actions", get(super::actions::list_actions))
        .route("/actions/{id}", post(super::actions::run_action))
        .nest("/processes", process_routes())
        .nest("/checkpoints", checkpoint_routes())
        .nest("/fs", fs_routes())
        .nest("/sessions", session_routes);

    // Exposed services. The body limit is raised to the outermost layer's
    // ceiling so a request for a service is refused for size only there, the
    // same for every route; axum's 2 MiB default would otherwise cut in first.
    let expose_routes = Router::new()
        .route("/x/{name}", any(super::expose::proxy))
        // A catch-all matches one character or more, so the service's root
        // with its trailing slash needs a route of its own.
        .route("/x/{name}/", any(super::expose::proxy))
        .route("/x/{name}/{*rest}", any(super::expose::proxy))
        .route_layer(DefaultBodyLimit::max(crate::fs::MAX_CHUNK_SIZE));

    Router::new()
        .route("/health", get(health))
        .nest("/api/v1", api_v1)
        .merge(expose_routes)
}

/// Put the outermost guard on a router and give it its state.
///
/// The last step of the constructor, and the only place
/// [`drain_request_body_middleware`] is attached: it has to sit outside
/// everything that can refuse a request, so no refusal is answered with the
/// body still unread — an embedder serving the plain router answers a refusal
/// exactly as the secure one would. When this guard lived in each constructor
/// separately (0.24.0), adding it meant adding it twice, and a guard that
/// lives in one of two constructors is a guard nobody can rely on.
fn seal(router: Router<AppState>, state: AppState, hop_token: Option<Arc<str>>) -> Router {
    router
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state.activity),
            super::activity::activity_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state.audit),
            drain_request_body_middleware,
        ))
        // Outermost of all, so the body guard above and every layer under it
        // read the same answer to «who is asking».
        .layer(middleware::from_fn_with_state(
            hop_token,
            client_address_middleware,
        ))
        .with_state(state)
}

/// Settle the caller's address once and put it on the request as [`ClientAddr`].
///
/// The TCP peer, unless the request came through the relay: the relay sends the
/// address it saw the caller at in `VIA_RELAY_CLIENT_HEADER`, and that is
/// believed only when the request also carries this process's own relay marker —
/// the one `RateLimitConfig::trusted_hop_token` is. Over any other connection the
/// header is a caller describing itself, and it is discarded. It is taken off the
/// request in every case, so nothing past here can read a claim back.
///
/// The marker is read, not taken: the rate limiter, further in, is what removes it.
async fn client_address_middleware(
    State(hop_token): State<Option<Arc<str>>>,
    mut request: Request,
    next: Next,
) -> Response {
    let claimed = request
        .headers_mut()
        .remove(crate::relay::proxy::VIA_RELAY_CLIENT_HEADER);
    let over_own_relay_hop = match (&hop_token, request.headers().get(RELAY_HOP_HEADER)) {
        (Some(expected), Some(presented)) => presented
            .to_str()
            .is_ok_and(|presented| crate::security::constant_time_eq(presented, expected)),
        _ => false,
    };
    let reported = claimed
        .filter(|_| over_own_relay_hop)
        .and_then(|value| value.to_str().ok().map(str::to_owned))
        // Parsed rather than copied: the trail is a file people read, and a
        // header is whatever bytes the relay's caller put near it.
        .and_then(|text| text.parse::<std::net::SocketAddr>().ok())
        .map(crate::relay::forwarded::shown);
    let peer = request
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.to_string());
    if let Some(addr) = reported.or(peer) {
        request.extensions_mut().insert(ClientAddr(addr));
    }
    if over_own_relay_hop {
        request
            .extensions_mut()
            .insert(crate::security::ThroughRelay);
    }
    next.run(request).await
}

/// The capability a route requires (Phase A spec §3).
///
/// Declared here at the router layer — co-located with the route definitions,
/// which are the single source of truth for the matched-path strings this maps
/// against. Not a per-handler attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredCapability {
    /// No authentication at all (e.g. `/health`).
    Public,
    /// Authenticated only: any valid token passes, no specific capability
    /// required (spec §3 "인증만" tier, e.g. `GET /api/v1`).
    Authenticated,
    /// Requires a specific capability string (set membership, or wildcard).
    Capability(&'static str),
    /// Requires `action:<id>` for the action the path names, or `action:*`.
    ///
    /// Its own tier because the capability depends on the request, not only
    /// on the route: one route runs every action, and each action is granted
    /// separately.
    Action,
    /// Requires `expose:<name>` for the service the path names, or
    /// `expose:*` — with the key read from `X-Shell-Tunnel-Key`, not
    /// `Authorization`, which on these paths belongs to the service.
    Expose,
}

/// Map a matched route (`method` + axum [`MatchedPath`]) to its required
/// capability (spec §3 table).
///
/// Keyed on the **full nested** `MatchedPath` (confirmed against the real router
/// structure) plus the HTTP method, because one path can require different
/// capabilities per method (e.g. `GET /api/v1/sessions` = read, `POST` = manage).
///
/// Unknown routes fail **closed** to [`RequiredCapability::Authenticated`]: an
/// unmapped route still requires a valid token, never less than that.
pub fn required_capability(method: &Method, matched_path: &str) -> RequiredCapability {
    use RequiredCapability::{Authenticated, Capability, Public};

    // HEAD is GET without a body, and axum's `get()` serves it automatically, so
    // its authorization must equal GET's. Keyed separately below, every GET
    // route would need a twin HEAD arm — and a forgotten twin falls through to
    // the closed default `Authenticated`, which means any valid token, not the
    // capability GET requires. Normalising here is the one place it cannot be
    // forgotten. Matched as `&str` (rather than comparing `Method` values) so
    // the table below stays exactly as it reads for every other method.
    let method = match method.as_str() {
        "HEAD" => "GET",
        other => other,
    };

    match (method, matched_path) {
        (_, "/health") => Public,
        ("GET", "/api/v1") => Authenticated,
        ("POST", "/api/v1/execute") => Capability("exec"),
        (_, "/api/v1/ws") => Capability("exec"),
        ("GET", "/api/v1/sessions") => Capability("session.read"),
        ("POST", "/api/v1/sessions") => Capability("session.manage"),
        ("GET", "/api/v1/sessions/{id}") => Capability("session.read"),
        ("DELETE", "/api/v1/sessions/{id}") => Capability("session.manage"),
        ("POST", "/api/v1/sessions/{id}/execute") => Capability("exec"),
        // Starting a background process is `execute`'s power; reading,
        // feeding and ending one is no less.
        (_, path) if path == "/api/v1/processes" || path.starts_with("/api/v1/processes/") => {
            Capability("exec")
        }
        (_, "/api/v1/sessions/{id}/ws") => Capability("exec"),
        (_, "/api/v1/checkpoints" | "/api/v1/checkpoints/{id}") => {
            Capability(crate::checkpoint::CAPABILITY)
        }
        // Apart from saving: it replaces what is in the folder.
        (_, "/api/v1/checkpoints/{id}/restore") => {
            Capability(crate::checkpoint::RESTORE_CAPABILITY)
        }
        ("GET", "/api/v1/fs/list") => Capability("fs.read"),
        ("GET", "/api/v1/fs/stat") => Capability("fs.read"),
        ("GET", "/api/v1/fs/file") => Capability("fs.read"),
        ("DELETE", "/api/v1/fs/file") => Capability("fs.write"),
        ("PUT", "/api/v1/fs/file") => Capability("fs.write"),
        ("POST", "/api/v1/fs/mkdir") => Capability("fs.write"),
        ("POST", "/api/v1/fs/move") => Capability("fs.write"),
        ("POST", "/api/v1/fs/uploads") => Capability("fs.write"),
        ("GET", "/api/v1/fs/uploads/{id}") => Capability("fs.write"),
        ("PATCH", "/api/v1/fs/uploads/{id}") => Capability("fs.write"),
        ("POST", "/api/v1/fs/uploads/{id}/complete") => Capability("fs.write"),
        ("DELETE", "/api/v1/fs/uploads/{id}") => Capability("fs.write"),
        // Listing answers "what may this token run", so any token may ask; the
        // answer is filtered to that token's grant.
        ("GET", "/api/v1/actions") => Authenticated,
        ("POST", "/api/v1/actions/{id}") => RequiredCapability::Action,
        (_, "/x/{name}" | "/x/{name}/" | "/x/{name}/{*rest}") => RequiredCapability::Expose,
        _ => Authenticated,
    }
}

/// The longest raw request path an audit entry will carry, in bytes.
///
/// Only an *unmatched* path is recorded raw, and an unmatched path is whatever
/// the caller asked for — a probe can send four kilobytes of it and did, in the
/// measurement that set this number. A matched route is a router template and
/// is never truncated. The same log-flood worry already put the `tracing` line
/// beside this one at `debug`; the trail cannot be silenced by a log level, so
/// it needs the bound instead.
const MAX_AUDITED_PATH: usize = 256;

/// The `route` value for an audit entry.
///
/// A matched route is recorded as its template (`/api/v1/sessions/{id}`) so
/// that entries group rather than exploding into one bucket per id. An
/// unmatched path has no template, so the raw path is recorded: it is the only
/// thing that says *what was probed*, and probing is precisely what the trail
/// is asked about afterwards. Recording only the method left two different
/// probes with byte-identical entries — five distinct requests produced five
/// indistinguishable lines, confirmed against a running server, and a majority
/// of the `denied` entries on an internet-facing deployment were of that shape.
///
/// The caller passes `uri().path()`, never `path_and_query()`, and that is a
/// guarantee rather than a shortcut: a query string is caller-controlled too,
/// and `USAGE.md` §4 promises the trail never carries a credential. A probe of
/// `/nope?token=…` is recorded as `/nope` — confirmed by running it.
///
/// Truncation is marked with a suffix that begins with a space, which is not a
/// byte a request path can contain: a space terminates the request target, so
/// hyper answers `400` long before this function sees it. A caller therefore
/// cannot forge the marker by asking for a path that ends in it. (Raw control
/// bytes and invalid UTF-8 are refused at the same layer for the same kind of
/// reason, so this function is not where they need handling — measured, not
/// assumed, because "the parser surely rejects that" is the premise this
/// repository has been wrong about before.)
fn audited_route(method: &Method, matched: Option<&str>, raw_path: &str) -> String {
    let Some(template) = matched else {
        if raw_path.len() <= MAX_AUDITED_PATH {
            return format!("{method} {raw_path}");
        }
        // Back off to a character boundary; index 0 is always one, so this
        // terminates.
        let mut end = MAX_AUDITED_PATH;
        while !raw_path.is_char_boundary(end) {
            end -= 1;
        }
        return format!("{method} {} (truncated)", &raw_path[..end]);
    };
    format!("{method} {template}")
}

/// Scope-aware authentication + authorization middleware (spec §5).
///
/// 1. Resolve the route's required capability from `method` + `MatchedPath`.
/// 2. `Public` route or auth disabled → pass through.
/// 3. Extract the bearer token; look up its `TokenRecord` in the store.
///    Missing/invalid token → **401**.
/// 4. `Authenticated` route → any valid token passes. `Capability(c)` route →
///    the token's set must satisfy `c` (membership or wildcard), else **403**.
async fn capability_auth_middleware(
    State((store, audit)): State<(
        std::sync::Arc<ApiKeyStore>,
        std::sync::Arc<crate::audit::AuditSink>,
    )>,
    mut request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    // Auth disabled → open server (existing behavior).
    if !store.is_enabled() {
        return Ok(next.run(request).await);
    }

    let method = request.method().clone();
    // Owned so it can be used in the rejection logs after `request` is consumed.
    //
    // `None` and `Some("")` are not the same thing and are no longer flattened
    // together: a path the router did not match has no template, and the raw
    // path is the only description of it that exists. Authorization still sees
    // the empty string for it (`required_capability` fails closed on it), but
    // the audit entry does not.
    let matched = request
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_owned());
    let route = audited_route(&method, matched.as_deref(), request.uri().path());
    let required = required_capability(&method, matched.as_deref().unwrap_or_default());

    // Public routes (e.g. /health) skip auth entirely.
    if required == RequiredCapability::Public {
        return Ok(next.run(request).await);
    }

    // Extract the bearer token and resolve its capabilities.
    // Missing header, wrong prefix, or unregistered token → 401.
    //
    // An exposed service's path takes the key from its own header, bare:
    // `Authorization` there is the service's, passed through untouched, and is
    // never read as this server's key — a service credential that happened to
    // equal a key here must not be taken for one.
    let token = if required == RequiredCapability::Expose {
        request
            .headers()
            .get(crate::expose::KEY_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(|key| key.trim().to_string())
            .filter(|key| !key.is_empty())
    } else {
        request
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|header| store.extract_key(header))
    };

    let client = request
        .extensions()
        .get::<ClientAddr>()
        .map(|addr| addr.0.clone());
    // The identity carries the address to wherever a handler records an event.
    let identity = token
        .as_deref()
        .and_then(|t| store.identity(t))
        .map(|mut identity| {
            identity.client = client.clone();
            identity
        });

    let capabilities = match token.as_deref().and_then(|t| store.capabilities(t)) {
        Some(caps) => caps,
        None => {
            // Logged at debug to avoid a log-flood amplifier under probing; the
            // token value itself is never logged. `missing-token` = no/malformed
            // Authorization header, `invalid-token` = present but unregistered.
            let reason = if token.is_none() {
                "missing-token"
            } else {
                "invalid-token"
            };
            tracing::debug!(%method, path = %route, reason, "auth rejected (401)");
            // Probing is exactly what an audit trail is asked about afterwards,
            // so this layer's refusals are recorded as well as successes.
            //
            // "This layer's" is the whole claim, not modesty. Refusals that
            // happen after this middleware has let a request through — an
            // extractor turning away an unrecognised field, a malformed body, a
            // path parameter that will not parse, a body over a *route's* size
            // limit — record nothing, so the trail is not a complete list of
            // every refusal the server issued. `USAGE.md` §4 names that gap and
            // lists the measured cases; keep the two in step as the layer grows.
            //
            // One refusal happens *before* this layer and is recorded anyway:
            // `drain_request_body_middleware`, which is outside it on purpose
            // and would otherwise take requests out of this layer's reach —
            // and out of the trail — without a word of §4 changing.
            audit
                .record_async(
                    crate::audit::AuditEvent::new("denied")
                        .with_client_opt(client)
                        .with_route(route)
                        .with_denial(401, reason),
                )
                .await;
            return Err(StatusCode::UNAUTHORIZED);
        }
    };

    // Handlers record what actually ran, and need to know who asked.
    if let Some(identity) = identity.clone() {
        request.extensions_mut().insert(identity);
    }
    // And, for the action list, what the token may do.
    request.extensions_mut().insert(capabilities.clone());

    match required {
        // Already handled above, but keep the match exhaustive.
        RequiredCapability::Public => Ok(next.run(request).await),
        // Any valid token satisfies an authenticated-only route.
        RequiredCapability::Authenticated => Ok(next.run(request).await),
        // Specific capability: set membership (or wildcard) required, else 403.
        RequiredCapability::Action => {
            // The id as the handler will see it — decoded by the same
            // extractor — so the action authorized is the action that runs.
            let (mut parts, body) = request.into_parts();
            let id = axum::extract::Path::<String>::from_request_parts(&mut parts, &())
                .await
                .map(|axum::extract::Path(id)| id)
                .unwrap_or_default();
            let request = Request::from_parts(parts, body);
            if super::actions::may_run(&capabilities, &id) {
                return Ok(next.run(request).await);
            }
            // The id is the caller's text; bounded before it goes in the trail.
            let shown: String = id.chars().take(64).collect();
            audit
                .record_async(
                    crate::audit::AuditEvent::new("denied")
                        .with_identity(identity)
                        .with_route(route.clone())
                        .with_denial(403, format!("missing-capability:action:{shown}")),
                )
                .await;
            tracing::debug!(%method, path = %route, action = %shown, "authorization denied (403): action not granted");
            Err(StatusCode::FORBIDDEN)
        }
        RequiredCapability::Expose => {
            // The name as the handler will see it, by the same extractor.
            let (mut parts, body) = request.into_parts();
            let name = axum::extract::Path::<std::collections::HashMap<String, String>>::from_request_parts(
                &mut parts,
                &(),
            )
            .await
            .ok()
            .and_then(|axum::extract::Path(params)| params.get("name").cloned())
            .unwrap_or_default();
            let request = Request::from_parts(parts, body);
            if capabilities.satisfies(&crate::expose::capability_for(&name))
                || capabilities.satisfies(crate::expose::ANY_EXPOSE)
            {
                return Ok(next.run(request).await);
            }
            let shown: String = name.chars().take(64).collect();
            audit
                .record_async(
                    crate::audit::AuditEvent::new("denied")
                        .with_identity(identity)
                        .with_route(route.clone())
                        .with_denial(403, format!("missing-capability:expose:{shown}")),
                )
                .await;
            tracing::debug!(%method, path = %route, expose = %shown, "authorization denied (403): service not granted");
            Err(StatusCode::FORBIDDEN)
        }
        RequiredCapability::Capability(cap) => {
            if capabilities.satisfies(cap) {
                Ok(next.run(request).await)
            } else {
                audit
                    .record_async(
                        crate::audit::AuditEvent::new("denied")
                            .with_identity(identity)
                            .with_route(route.clone())
                            .with_denial(403, format!("missing-capability:{cap}")),
                    )
                    .await;
                tracing::debug!(
                    %method,
                    path = %route,
                    required = cap,
                    "authorization denied (403): insufficient capability"
                );
                Err(StatusCode::FORBIDDEN)
            }
        }
    }
}

/// Whether `header` names a host this server answers to.
///
/// Compared without the port, since the port is not what an attacker controls
/// in a rebinding attack, and a legitimate caller may reach the same server
/// through different ports.
pub(crate) fn host_is_allowed(header: Option<&str>, allowed: &[String]) -> bool {
    let Some(value) = header else {
        // HTTP/1.1 requires a Host header; its absence is not a shape any
        // ordinary client produces.
        return false;
    };

    let host = value
        .rsplit_once(':')
        .map_or(value, |(host, port)| {
            // Only strip a trailing port, not part of a bare IPv6 address.
            if port.chars().all(|c| c.is_ascii_digit()) {
                host
            } else {
                value
            }
        })
        .trim_matches(|c| c == '[' || c == ']');

    allowed
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(host))
}

/// Reject requests carrying a `Host` this server does not answer to.
/// The most of a refused request's body [`discard_body`] reads, and for how long.
///
/// The same ceiling the server's own body guard holds every request to
/// (`fs::MAX_CHUNK_SIZE`), and a time bound so a caller trickling a body
/// cannot hold the refusal open. Past either, the answer goes out with the
/// rest unread — the reset that may follow is accepted there, as it is for
/// a body over the ceiling.
pub(crate) const DISCARD_CEILING: usize = crate::fs::MAX_CHUNK_SIZE;
pub(crate) const DISCARD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// Read a refused request's body off the socket and throw it away.
///
/// A server that answers before consuming a request body and then closes
/// leaves unread bytes behind, and the OS answers those with a reset that
/// discards the response the caller has not read yet — the reason the
/// gateway reads every body before anything may refuse it
/// ([`drain_request_body_middleware`]). For a refusal made outside that guard
/// — the rate limiter, which on the gateway sits inside it and finds the body
/// already in memory, and the relay, which has no such guard — this is the
/// same logic at the point of refusal. Without it a throttled upload reached
/// its caller through a relay as a dropped connection instead of a `429` it
/// could wait out, and an upload to a device that had just gone away as one
/// instead of a `502`.
///
/// Discarded, not collected: refusing means holding nothing for the request,
/// so a refused caller costs this server bandwidth it was sending anyway and
/// no memory.
pub(crate) async fn discard_body(body: axum::body::Body) {
    use futures_util::StreamExt;

    let mut stream = body.into_data_stream();
    let mut read = 0usize;
    let _ = tokio::time::timeout(DISCARD_DEADLINE, async {
        while let Some(Ok(chunk)) = stream.next().await {
            read += chunk.len();
            if read > DISCARD_CEILING {
                break;
            }
        }
    })
    .await;
}

/// Read every request body off the socket before anything can refuse it.
///
/// A server that answers before consuming the request body leaves unread bytes
/// in flight, and closing on top of them makes the OS send a RST — which
/// discards whatever the client had not yet read, including the answer just
/// sent. That is not a hyper defect but its documented position
/// (`hyperium/hyper#3078`: "if you want to always read request bodies, you
/// would need to write that logic in your handler"), and this is that logic.
///
/// It was found from the other end. A body over a route's limit is refused
/// with `413`, and the device relaying that request lost the `413` and reported
/// a synthetic `502 device could not reach its local server` in **109 of 320
/// requests** on the multi-threaded runtime `main.rs` runs — measured on an
/// idle host, so not a load artefact. Five client-side variants were measured
/// against that baseline and the best still lost 55 of 320: the client cannot
/// win a race whose outcome the peer decides. Two more mechanisms were tried
/// and disproved by running them — `tokio::net::TcpStream::try_read` is not
/// driver-free (it answers from readiness the runtime has observed), and
/// `Expect: 100-continue` does not defer the body, because hyper 1.8 sends
/// `100 Continue` eagerly, before the handler that would refuse ever runs.
///
/// Placed outermost so it also covers a refusal by authentication, the rate
/// limiter, or the host check — every one of which answers without reading a
/// body.
///
/// **The ceiling is not new exposure.** [`crate::fs::MAX_CHUNK_SIZE`] is what
/// the chunk-upload route already accepts today, so the largest body this
/// server will hold is unchanged; what changes is that the other routes can now
/// hold one that big transiently before their own smaller limit refuses it. A
/// body past the ceiling is refused here without being read, which is the one
/// case that still ends in a RST — deliberately, because reading an unbounded
/// body to be polite is the denial of service the ceiling exists to prevent.
async fn drain_request_body_middleware(
    State(audit): State<Arc<crate::audit::AuditSink>>,
    request: Request,
    next: Next,
) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = match axum::body::to_bytes(body, crate::fs::MAX_CHUNK_SIZE).await {
        Ok(bytes) => bytes,
        Err(_) => {
            // Recorded, and the reason is specific to being outermost: this
            // refusal happens *before* the authentication layer, so a request
            // that would have been turned away there — and written to the trail
            // there — now never reaches it. Leaving this silent would shrink
            // what the trail covers without changing a word of what it claims,
            // which is the shape this repo keeps getting caught by. Probing is
            // exactly what a trail is asked about afterwards, and a body at the
            // ceiling is a probe worth having a line for.
            let route = format!("{} {}", parts.method, parts.uri.path());
            let client = parts
                .extensions
                .get::<ClientAddr>()
                .map(|addr| addr.0.clone());
            audit
                .record_async(
                    crate::audit::AuditEvent::new("denied")
                        .with_client_opt(client)
                        .with_route(route)
                        .with_denial(413, "body-over-ceiling"),
                )
                .await;
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds the server's ceiling",
            )
                .into_response();
        }
    };
    next.run(Request::from_parts(parts, axum::body::Body::from(bytes)))
        .await
}

/// Host-check refusals written to the trail, bounded: one entry a minute, with a
/// count of the ones it stands for.
///
/// This layer is outside the rate limiter and authentication, so anyone who can
/// reach the server can make it refuse a request for free — and an entry per
/// refusal would let them fill the trail, rotating the history it exists to keep
/// out of the file. The first refusal is recorded at once, as it is what shows
/// the attempt; the rest are counted into the next entry.
static HOST_REFUSALS: crate::relay::throttle::Throttle =
    crate::relay::throttle::Throttle::new(crate::relay::throttle::REPORT_INTERVAL);

async fn host_check_middleware(
    State((allowed, audit)): State<(Arc<Vec<String>>, Arc<crate::audit::AuditSink>)>,
    request: Request,
    next: Next,
) -> Result<Response, (StatusCode, String)> {
    let header = request
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|value| value.to_str().ok());

    if host_is_allowed(header, &allowed) {
        return Ok(next.run(request).await);
    }

    // Named explicitly: an operator hitting this from a container or behind a
    // proxy needs to know which name was refused and how to permit it.
    let seen = header.unwrap_or("(none)").to_string();
    tracing::debug!(host = %seen, "request refused: host not allowed");
    // A request that names a host this server does not answer to is what a DNS
    // rebinding attempt looks like — exactly what a trail is asked about
    // afterwards, and it left nothing. The host is the caller's text, so it is
    // bounded before it goes in.
    let shown: String = seen.chars().take(64).collect();
    if let crate::relay::throttle::Report::Now { suppressed } =
        HOST_REFUSALS.admit_now("host-not-allowed")
    {
        audit
            .record_async(
                crate::audit::AuditEvent::new("denied")
                    .with_client_opt(
                        request
                            .extensions()
                            .get::<ClientAddr>()
                            .map(|addr| addr.0.clone()),
                    )
                    .with_route(format!(
                        "{} {}",
                        request.method(),
                        request.uri().path().chars().take(256).collect::<String>()
                    ))
                    .with_denial(
                        403,
                        format!(
                            "host-not-allowed:{shown}{}",
                            crate::relay::throttle::repeats_note(suppressed)
                        ),
                    ),
            )
            .await;
    }
    Err((
        StatusCode::FORBIDDEN,
        format!(
            "host {seen} is not allowed; pass --allow-host {seen} to permit it
"
        ),
    ))
}

/// What the origin check needs: the trail, and how often to write to it.
struct OriginCheck {
    audit: Arc<crate::audit::AuditSink>,
    /// One entry a minute with a count of the rest, for the reason
    /// `HOST_REFUSALS` gives: anything that can reach the server could
    /// otherwise fill the trail for free.
    refusals: crate::relay::throttle::Throttle,
}

/// Refuse a request a browser says it is making for somewhere else.
///
/// Installed where authentication is off and no origin was allowed. A browser
/// names the page's origin in `Origin` on a WebSocket and on a cross-origin
/// POST. On the GET behind an image, a frame or a link it names none, and says
/// in `Sec-Fetch-Site` — which current browsers send to loopback addresses and
/// over HTTPS — whether the request comes from the same origin. A program that
/// is not a browser normally sends neither.
async fn origin_check_middleware(
    State(check): State<Arc<OriginCheck>>,
    request: Request,
    next: Next,
) -> Result<Response, (StatusCode, String)> {
    let Some((kind, value)) = made_elsewhere(request.headers()) else {
        return Ok(next.run(request).await);
    };

    // The caller's text, bounded before it goes anywhere.
    let shown: String = value.chars().take(64).collect();
    tracing::debug!(%kind, value = %shown, "request refused: made for another origin");
    if let crate::relay::throttle::Report::Now { suppressed } =
        check.refusals.admit_now("origin-not-allowed")
    {
        check
            .audit
            .record_async(
                crate::audit::AuditEvent::new("denied")
                    .with_client_opt(
                        request
                            .extensions()
                            .get::<ClientAddr>()
                            .map(|addr| addr.0.clone()),
                    )
                    .with_route(format!(
                        "{} {}",
                        request.method(),
                        request.uri().path().chars().take(256).collect::<String>()
                    ))
                    .with_denial(
                        403,
                        format!(
                            "{kind}:{shown}{}",
                            crate::relay::throttle::repeats_note(suppressed)
                        ),
                    ),
            )
            .await;
    }
    Err((
        StatusCode::FORBIDDEN,
        format!(
            "{kind}: {shown}. This server has authentication off, so it does not obey requests a browser makes for another origin; start it with --require-auth and send the key, or with --cors-allow-any to obey any page\n"
        ),
    ))
}

/// What in `headers` says a browser is making the request for another origin:
/// the header's kind of refusal, and its value.
fn made_elsewhere(headers: &axum::http::HeaderMap) -> Option<(&'static str, String)> {
    let text = |name: &str| {
        headers
            .get(name)
            .map(|value| value.to_str().unwrap_or("(unreadable)"))
    };
    if let Some(origin) = text("origin") {
        if !text("host").is_some_and(|host| is_own_origin(origin, host)) {
            return Some(("origin-not-allowed", origin.to_string()));
        }
    }
    // `none`: the person typed the address or followed their own bookmark.
    text("sec-fetch-site")
        .filter(|site| !matches!(*site, "same-origin" | "none"))
        .map(|site| ("fetch-site-not-allowed", site.to_string()))
}

/// Whether `origin`, as a browser names a page's, is the server addressed as
/// `host`: the same name and the same port, an absent port standing for the one
/// the origin's scheme implies.
fn is_own_origin(origin: &str, host: &str) -> bool {
    let (default_port, authority) = match origin.split_once("://") {
        Some(("http", authority)) => (80, authority),
        Some(("https", authority)) => (443, authority),
        // `null`, a file, an extension: not a page this server served.
        _ => return false,
    };
    let split = |authority: &str| -> Option<(String, u16)> {
        let (name, port) = match authority.rsplit_once(':') {
            // A bare IPv6 address has colons and no port after its bracket.
            Some((name, port)) if !port.contains(']') => (name, port.parse().ok()?),
            _ => (authority, default_port),
        };
        Some((name.to_ascii_lowercase(), port))
    };
    matches!((split(authority), split(host)), (Some(a), Some(b)) if a == b)
}

/// Headers a reverse proxy adds, in the order operators are likeliest to meet.
///
/// `Forwarded` is the standardised one; the two `X-` names predate it and are
/// what nginx, Apache, IIS and every cloud load balancer actually send.
const PROXY_HEADERS: [&str; 3] = ["x-forwarded-for", "x-real-ip", "forwarded"];

/// Say so, once, if a request arrives through a proxy while auth is off.
///
/// The posture this server picks is decided by its bind address: loopback is
/// read as "not reachable", and authentication, the `operator` scope and
/// automatic audit are all released on that reading. A reverse proxy breaks the
/// premise without changing the bind address — every request then appears to
/// come from `127.0.0.1` — so the server goes on believing it is private while
/// being as reachable as the proxy is. This product *recommends* that
/// arrangement: putting a reverse proxy in front is what its own error message
/// tells an operator to do when they ask a gateway for TLS.
///
/// Documentation already says this at each place the arrangement is suggested,
/// but documentation only protects whoever reads it. This is the observation
/// that needs no reading: a request carrying `X-Forwarded-For` is evidence,
/// arriving on the very path that matters, that something is in front.
///
/// Only ever a warning, which is what makes the forgeability of these headers
/// irrelevant: anyone who can reach an unauthenticated exec API has no use for
/// making it warn about itself. And only where auth is off — a server that
/// authenticates is behind a proxy on purpose and needs no telling.
///
/// The default is deliberately not changed. Loopback-means-no-auth is the
/// local-development experience, and trading it away is a product decision, not
/// one to slip in beside a warning.
async fn proxy_evidence_middleware(
    State((warned, audited)): State<(Arc<std::sync::atomic::AtomicBool>, bool)>,
    request: Request,
    next: Next,
) -> Response {
    use std::sync::atomic::Ordering;

    // The common case is the already-warned one; keep it to a single load.
    if !warned.load(Ordering::Relaxed) {
        if let Some(header) = PROXY_HEADERS
            .iter()
            .find(|name| request.headers().contains_key(**name))
        {
            // Whoever loses the race warned; the other stays quiet.
            if !warned.swap(true, Ordering::Relaxed) {
                // Written as separate calls, never one literal split with a
                // backslash: `cargo fmt` folds that into a line with a gap in
                // the middle, and it has shipped that way here four times.
                //
                // Each line asserts only what was checked. Whether the bind
                // address is loopback is not checked — a library consumer can
                // disable auth on any address — and whether a trail is being
                // written is read rather than assumed, because an operator who
                // passed --audit-log has one.
                tracing::warn!("A request arrived carrying {header}, which a reverse proxy adds.");
                tracing::warn!("Authentication is off on this server, so whatever reaches it can run commands — and something in front means that is wherever the proxy is reachable, not just this machine.");
                if !audited {
                    tracing::warn!(
                        "No audit trail is configured either, so none of it is being recorded."
                    );
                    tracing::warn!("Restart with --require-auth, and --audit-log <FILE> to keep a record. This warning is printed once.");
                } else {
                    tracing::warn!("Restart with --require-auth. This warning is printed once.");
                }
            }
        }
    }

    next.run(request).await
}

/// Create the API router with security enabled.
pub fn create_secure_router(
    state: AppState,
    security: SecurityConfig,
) -> (Router, Arc<ApiKeyStore>, Arc<RateLimiter>) {
    // Create security components
    let auth_store = Arc::new(ApiKeyStore::new(security.auth));
    // Read before the limiter takes its config: the same marker that exempts a
    // relay hop from the limit is what lets a relayed caller's address be believed.
    let hop_token: Option<Arc<str>> = security
        .rate_limit
        .trusted_hop_token
        .as_deref()
        .map(Arc::from);
    let rate_limiter = Arc::new(RateLimiter::new(security.rate_limit));

    // Register API keys with their configured capabilities.
    for key in &security.api_keys {
        register_key(&auth_store, key, &security.capabilities);
    }
    for token in &security.named_tokens {
        auth_store.add_key_with_capabilities(
            token.key.clone(),
            token.capabilities.clone(),
            token.label.clone(),
        );
    }

    let allowed_hosts = security.allowed_hosts.clone();

    // The shared route table, with the security layers on top
    let mut router = routes()
        .layer(middleware::from_fn_with_state(
            (Arc::clone(&auth_store), Arc::clone(&state.audit)),
            capability_auth_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&rate_limiter),
            rate_limit_middleware,
        ))
        .layer(TraceLayer::new_for_http());

    // Only where there is something to warn about: a server that authenticates
    // is behind whatever is in front of it on purpose.
    if !auth_store.is_enabled() {
        router = router.layer(middleware::from_fn_with_state(
            (
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
                state.audit.is_enabled(),
            ),
            proxy_evidence_middleware,
        ));
    }

    // Where there is no key to ask for, the page's own origin is what is left
    // to ask about.
    if !auth_store.is_enabled() && !security.cors.allow_any {
        router = router.layer(middleware::from_fn_with_state(
            Arc::new(OriginCheck {
                audit: Arc::clone(&state.audit),
                refusals: crate::relay::throttle::Throttle::new(
                    crate::relay::throttle::REPORT_INTERVAL,
                ),
            }),
            origin_check_middleware,
        ));
    }

    // Outermost, so a rebound request is refused before it reaches the token
    // store or the rate limiter's bookkeeping.
    if let Some(hosts) = allowed_hosts {
        router = router.layer(middleware::from_fn_with_state(
            (Arc::new(hosts), Arc::clone(&state.audit)),
            host_check_middleware,
        ));
    }

    // Permissive CORS only when explicitly opted in (default: restrictive).
    if let Some(cors) = cors_layer(&security.cors) {
        router = router.layer(cors);
    }

    (seal(router, state, hop_token), auth_store, rate_limiter)
}

/// Server configuration.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Host address to bind to.
    pub host: String,
    /// Port to listen on.
    pub port: u16,
    /// Security configuration.
    pub security: SecurityConfig,
    /// Enable graceful shutdown on SIGTERM/SIGINT.
    pub graceful_shutdown: bool,
    /// Where to report an API key this server generated for itself.
    ///
    /// [`serve_on`] generates one when authentication is on and no key was
    /// registered. It used to write that key to the log, which handed an
    /// embedding consumer a plaintext secret in whatever its logs go to. It now
    /// sends the key here instead: the library reports the fact, the caller
    /// decides where it goes — the arrangement
    /// [`crate::relay::client::RelayClientConfig`]'s `events` already uses.
    ///
    /// `None` leaves the key unreported, and [`serve_on`] warns when it lands
    /// there — a key nobody can read authenticates nobody. Register a key with
    /// [`SecurityConfig::with_api_key`] if you have one; set this if you want
    /// the generated one.
    ///
    /// The send happens before the listener starts accepting, and the channel
    /// is unbounded, so the key waits in it: spawn [`serve_on`] and receive
    /// afterwards. Nothing needs to be draining it first.
    pub generated_key: Option<UnboundedSender<String>>,
}

impl ServerConfig {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            security: SecurityConfig::default(),
            graceful_shutdown: true,
            generated_key: None,
        }
    }

    pub fn bind_address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Enable security with the given configuration.
    pub fn with_security(mut self, security: SecurityConfig) -> Self {
        self.security = security;
        self
    }

    /// Disable graceful shutdown.
    pub fn without_graceful_shutdown(mut self) -> Self {
        self.graceful_shutdown = false;
        self
    }

    /// Report a key this server generates for itself on `tx`.
    ///
    /// See [`ServerConfig::generated_key`] for when that happens and what
    /// leaving it unset costs.
    pub fn report_generated_key_to(mut self, tx: UnboundedSender<String>) -> Self {
        self.generated_key = Some(tx);
        self
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 3000,
            security: SecurityConfig::default(),
            graceful_shutdown: true,
            generated_key: None,
        }
    }
}

/// Start the API server.
pub async fn serve(config: ServerConfig) -> crate::Result<()> {
    serve_with_state(config, AppState::new()).await
}

/// Bind the API server's port without starting to serve.
///
/// Callers that need to know the port before traffic flows — anything binding
/// port 0, where the OS chooses — take the listener from here and hand it to
/// [`serve_on`]. Splitting bind from serve is what makes an ephemeral port
/// usable: the alternative is binding twice and racing whoever grabs it in
/// between.
pub async fn bind(config: &ServerConfig) -> crate::Result<tokio::net::TcpListener> {
    crate::net::listen(config.bind_address())
        .await
        .map_err(crate::error::ShellTunnelError::Io)
}

/// Start the API server with custom state.
pub async fn serve_with_state(config: ServerConfig, state: AppState) -> crate::Result<()> {
    let listener = bind(&config).await?;
    serve_on(listener, config, state).await
}

/// Serve on an already-bound listener.
pub async fn serve_on(
    listener: tokio::net::TcpListener,
    config: ServerConfig,
    state: AppState,
) -> crate::Result<()> {
    let addr = config.bind_address();

    // Create router with security
    let (router, auth_store, _rate_limiter) = create_secure_router(state, config.security.clone());

    // Log API key if auth is enabled and keys are registered
    if auth_store.is_enabled() {
        if auth_store.count() == 0 {
            // Generate and register a key if none provided, scoped to the
            // configured capabilities (full-control when unset).
            let key = crate::security::generate_api_key();
            register_key(&auth_store, &key, &config.security.capabilities);
            match &config.generated_key {
                Some(tx) => {
                    let _ = tx.send(key);
                }
                // Reported nowhere, and deliberately not logged: this used to
                // put a plaintext secret in the consumer's log. Saying so is
                // the difference between "the caller chose not to collect it"
                // and "the server is now holding a key nobody can present".
                None => tracing::warn!("authentication is on with no API key registered, so one was generated — but ServerConfig::generated_key is unset and the key is not logged, so nothing can read it. Register a key with SecurityConfig::with_api_key, or set that channel."),
            }
        }
        tracing::info!(
            "Authentication enabled with {} API key(s)",
            auth_store.count()
        );
    } else {
        tracing::warn!("Authentication is DISABLED - server is open to all requests");
    }

    let _ = addr;
    tracing::info!(
        "Starting shell-tunnel API server on {}",
        listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| config.bind_address())
    );

    // Create service with connection info for rate limiting
    let service: IntoMakeServiceWithConnectInfo<Router, SocketAddr> =
        router.into_make_service_with_connect_info::<SocketAddr>();

    if config.graceful_shutdown {
        // Serve with graceful shutdown
        axum::serve(listener, service)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .map_err(|e| {
                crate::error::ShellTunnelError::Io(std::io::Error::other(e.to_string()))
            })?;

        tracing::info!("Server shutdown complete");
    } else {
        // Serve without graceful shutdown
        axum::serve(listener, service).await.map_err(|e| {
            crate::error::ShellTunnelError::Io(std::io::Error::other(e.to_string()))
        })?;
    }

    Ok(())
}

/// Wait for shutdown signal (Ctrl+C or SIGTERM).
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("Failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            tracing::info!("Received Ctrl+C, initiating graceful shutdown...");
        }
        _ = terminate => {
            tracing::info!("Received SIGTERM, initiating graceful shutdown...");
        }
    }
}

/// Background-process routes (`super::processes`).
fn process_routes() -> Router<AppState> {
    use super::processes as p;
    Router::new()
        .route("/", get(p::list).post(p::start))
        .route("/{id}", get(p::get).delete(p::delete))
        .route("/{id}/output", get(p::output))
        .route("/{id}/stdin", post(p::stdin))
        .route("/{id}/signal", post(p::signal))
}

fn checkpoint_routes() -> Router<AppState> {
    use super::checkpoints as c;
    Router::new()
        .route("/", get(c::list).post(c::create))
        .route("/{id}", get(c::get).delete(c::delete))
        .route("/{id}/restore", post(c::restore))
}

/// Filesystem routes, shared by the plain and the secured router.
///
/// Built in one place so the two constructors cannot drift apart — a route
/// present in only one of them is reachable in only one deployment shape.
fn fs_routes() -> Router<AppState> {
    // The chunk-upload route carries request bodies up to `MAX_CHUNK_SIZE` (8
    // MiB) — well above axum-core's own default body limit (2 MiB, axum-core
    // 0.5.6's `DEFAULT_LIMIT`), which this app otherwise never overrides. A
    // client sending a chunk at the server's own advertised `chunk_size` (4
    // MiB default) would have it rejected before `append_chunk` ever ran.
    //
    // Raised only for this one path, via a merged sub-router, rather than
    // `.layer()` on the whole `fs_routes` router: the latter would also raise
    // the limit for `/list`, `/stat`, and `/file`, none of which need an 8
    // MiB body, and a limit set any higher up would reach `/api/v1/execute`
    // too. Set at the hard ceiling (`MAX_CHUNK_SIZE`) rather than the
    // *configured* `chunk_size`, so a chunk larger than configured but still
    // under the ceiling reaches `append_chunk`'s own `TooLarge` check and
    // gets a 413 with a machine-readable body — if axum's limit cut it off
    // first, the caller would get a bodyless 413 with no way to tell why.
    let upload_session_routes = Router::new()
        .route(
            "/uploads/{id}",
            get(super::fs::upload_status)
                .patch(super::fs::append_chunk)
                .delete(super::fs::cancel_upload),
        )
        .route_layer(DefaultBodyLimit::max(crate::fs::MAX_CHUNK_SIZE));

    Router::new()
        .route("/list", get(super::fs::list))
        .route("/stat", get(super::fs::stat))
        .route(
            "/file",
            get(super::fs::download)
                .delete(super::fs::delete_file)
                // Same raised limit as the chunk route, and for the same
                // reason: a body over axum's 2 MiB default must reach
                // `put_file`, whose own `413` names the limit and the upload
                // route. Layered on this one handler so `GET`/`DELETE` keep
                // the default.
                .put(axum::handler::Handler::layer(
                    super::fs_edit::put_file,
                    DefaultBodyLimit::max(crate::fs::MAX_CHUNK_SIZE),
                )),
        )
        .route("/mkdir", post(super::fs_edit::mkdir))
        .route("/move", post(super::fs_edit::move_entry))
        .route("/uploads", post(super::fs::create_upload))
        .merge(upload_session_routes)
        .route("/uploads/{id}/complete", post(super::fs::complete_upload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_server_config_default() {
        let config = ServerConfig::default();
        assert_eq!(config.host, "127.0.0.1");
        assert_eq!(config.port, 3000);
        assert_eq!(config.bind_address(), "127.0.0.1:3000");
        assert!(config.graceful_shutdown);
    }

    #[test]
    fn test_server_config_custom() {
        let config = ServerConfig::new("0.0.0.0", 8080);
        assert_eq!(config.bind_address(), "0.0.0.0:8080");
    }

    #[test]
    fn test_server_config_with_security() {
        let config = ServerConfig::new("0.0.0.0", 8080)
            .with_security(SecurityConfig::secure().with_api_key("test-key"));

        assert!(config.security.auth.enabled);
        assert_eq!(config.security.api_keys.len(), 1);
    }

    #[test]
    fn test_security_config_default() {
        let config = SecurityConfig::default();
        assert!(!config.auth.enabled); // Disabled by default
        assert!(config.rate_limit.enabled);
    }

    #[test]
    fn test_security_config_secure() {
        let config = SecurityConfig::secure();
        assert!(config.auth.enabled);
        assert!(config.rate_limit.enabled);
    }

    #[test]
    fn test_cors_restrictive_by_default() {
        assert!(!SecurityConfig::default().cors.allow_any);
        assert!(!SecurityConfig::secure().cors.allow_any);
        assert!(cors_layer(&CorsConfig::default()).is_none());
    }

    #[test]
    fn test_cors_allow_any_opt_in() {
        let config = SecurityConfig::development().with_cors_allow_any();
        assert!(config.cors.allow_any);
        assert!(cors_layer(&config.cors).is_some());
    }

    #[test]
    fn test_security_config_development() {
        let config = SecurityConfig::development();
        assert!(!config.auth.enabled);
        assert!(config.rate_limit.enabled);
    }

    #[test]
    fn test_router_creation() {
        let _router = create_secure_router(AppState::new(), SecurityConfig::development());
        // Router created successfully
    }

    #[test]
    fn test_required_capability_mapping() {
        use RequiredCapability::{Authenticated, Capability, Public};

        // Public + authenticated-only tiers.
        assert_eq!(required_capability(&Method::GET, "/health"), Public);
        assert_eq!(required_capability(&Method::GET, "/api/v1"), Authenticated);

        // exec routes (oneshot + session-scoped + WS).
        assert_eq!(
            required_capability(&Method::POST, "/api/v1/execute"),
            Capability("exec")
        );
        assert_eq!(
            required_capability(&Method::GET, "/api/v1/ws"),
            Capability("exec")
        );
        assert_eq!(
            required_capability(&Method::POST, "/api/v1/sessions/{id}/execute"),
            Capability("exec")
        );
        assert_eq!(
            required_capability(&Method::GET, "/api/v1/sessions/{id}/ws"),
            Capability("exec")
        );

        // read vs manage split on the same path, keyed by method.
        assert_eq!(
            required_capability(&Method::GET, "/api/v1/sessions"),
            Capability("session.read")
        );
        assert_eq!(
            required_capability(&Method::POST, "/api/v1/sessions"),
            Capability("session.manage")
        );
        assert_eq!(
            required_capability(&Method::GET, "/api/v1/sessions/{id}"),
            Capability("session.read")
        );
        assert_eq!(
            required_capability(&Method::DELETE, "/api/v1/sessions/{id}"),
            Capability("session.manage")
        );

        // Actions: listing needs only a token, running needs the action.
        assert_eq!(
            required_capability(&Method::GET, "/api/v1/actions"),
            Authenticated
        );
        assert_eq!(
            required_capability(&Method::POST, "/api/v1/actions/{id}"),
            RequiredCapability::Action
        );
    }

    #[test]
    fn test_required_capability_unknown_fails_closed() {
        // An unmapped route requires at least a valid token (never less).
        assert_eq!(
            required_capability(&Method::GET, "/api/v1/unknown"),
            RequiredCapability::Authenticated
        );
    }

    // A direct unit-level check of the `HEAD` normalisation lived here once,
    // hardcoding three fs paths. It is superseded by
    // `every_get_fs_route_authorizes_head_identically` in `tests/fs_api.rs`,
    // which derives the same check from the one authoritative route table
    // (shared with `every_fs_route_declares_a_capability`) instead of a
    // second, hand-maintained list that could drift from it.

    #[test]
    fn test_secure_router_creation() {
        let state = AppState::new();
        let security = SecurityConfig::secure().with_api_key("test-key");
        let (router, auth_store, rate_limiter) = create_secure_router(state, security);

        assert_eq!(auth_store.count(), 1);
        assert!(auth_store.is_valid("test-key"));
        assert!(rate_limiter.is_enabled());

        // Router should be created
        drop(router);
    }
}
