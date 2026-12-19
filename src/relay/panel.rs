//! The relay's status page: which devices are attached, and which were.
//!
//! It has a listener of its own, on loopback, and is not a route of the relay.
//! A page on the relay's address would share an origin with whatever a device
//! answers under `/d/<name>/…`, so a script from any device could read it, and
//! read a token typed into it. On its own port nothing else is served beside it,
//! and no token is needed: it shows names and times to whoever is on this
//! machine, and changes nothing.

use axum::extract::{Request, State};
use axum::http::{header, HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};

use super::RelayState;

const PAGE: &str = include_str!("panel.html");

/// The names a browser on this machine reaches the page by. Any other is a site
/// that had its own name point here, which the browser would let read the answer.
const HOSTS: [&str; 2] = ["localhost", "127.0.0.1"];

const HEADERS: [(HeaderName, &str); 4] = [
    (
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
    ),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::REFERRER_POLICY, "no-referrer"),
    (header::CACHE_CONTROL, "no-store"),
];

pub(super) fn router(state: RelayState) -> Router {
    Router::new()
        .route("/", get(|| async { Html(PAGE) }))
        .route("/status", get(status))
        .layer(axum::middleware::from_fn(guard))
        .with_state(state)
}

async fn guard(request: Request, next: Next) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    if !crate::api::router::host_is_allowed(host, &HOSTS.map(String::from)) {
        return (
            StatusCode::FORBIDDEN,
            "open this page as http://localhost on the relay's own machine",
        )
            .into_response();
    }
    let mut response = next.run(request).await;
    for (name, value) in HEADERS {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

async fn status(State(state): State<RelayState>) -> Json<serde_json::Value> {
    let base = state.config.resolved_public_base();
    let devices: Vec<_> = state
        .devices
        .status()
        .into_iter()
        .map(|device| {
            let mut entry = serde_json::json!(device);
            // Only where the operator stated the base: this request came over
            // loopback and says nothing of how the relay is reached.
            if let Some(base) = &base {
                entry["public_url"] = format!("{base}/d/{}", device.summary.id).into();
            }
            entry
        })
        .collect();
    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": state.started.elapsed().as_secs(),
        "public_url": base,
        "devices": devices,
    }))
}
