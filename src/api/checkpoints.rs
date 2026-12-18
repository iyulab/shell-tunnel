//! `/api/v1/checkpoints` — saving the configured folder, and reading and
//! removing what was saved.
//!
//! The store and the jobs live in `checkpoint`; these handlers translate HTTP
//! and record what was asked. Creating answers `202` at once: a large folder
//! takes longer than a relayed request may wait, so the caller polls.

use std::sync::Arc;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use super::fs::error_response;
use super::handlers::AppState;
use crate::audit::{AuditEvent, AuditSink, Identity};
use crate::checkpoint::{CheckpointError, FailureReason, Outcome, Restore, Summary};

type Caller = Option<axum::Extension<Identity>>;

const CREATE_ROUTE: &str = "POST /api/v1/checkpoints";
const DELETE_ROUTE: &str = "DELETE /api/v1/checkpoints/{id}";
const RESTORE_ROUTE: &str = "POST /api/v1/checkpoints/{id}/restore";

const CREATE: &str = "checkpoint.create";
const CREATE_REFUSED: &str = "checkpoint.create.refused";
const DELETE: &str = "checkpoint.delete";
const DELETE_REFUSED: &str = "checkpoint.delete.refused";
const RESTORE: &str = "checkpoint.restore";
const RESTORE_REFUSED: &str = "checkpoint.restore.refused";

/// The answer of a server that has no checkpoints.
fn not_enabled() -> Response {
    error_response(
        StatusCode::NOT_IMPLEMENTED,
        "checkpoints-not-enabled",
        "this server was started without --checkpoint-root",
    )
}

/// The status and identifier a refusal is answered and recorded with.
fn answer(error: &CheckpointError) -> (StatusCode, &'static str) {
    match error {
        CheckpointError::Busy => (StatusCode::CONFLICT, "checkpoint-busy"),
        CheckpointError::NotFound => (StatusCode::NOT_FOUND, "checkpoint-not-found"),
        CheckpointError::BadId => (StatusCode::BAD_REQUEST, "bad-id"),
        CheckpointError::LabelTooLong => (StatusCode::UNPROCESSABLE_ENTITY, "label-too-long"),
        CheckpointError::NotReady => (StatusCode::CONFLICT, "checkpoint-not-ready"),
        CheckpointError::OtherFolder => (StatusCode::CONFLICT, "checkpoint-of-another-folder"),
        CheckpointError::BadPath(_) => (StatusCode::UNPROCESSABLE_ENTITY, "bad-path"),
        CheckpointError::NoSuchPath(_) => (StatusCode::UNPROCESSABLE_ENTITY, "no-such-path"),
        CheckpointError::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "checkpoint-failed"),
    }
}

fn refusal(error: &CheckpointError) -> Response {
    let (status, code) = answer(error);
    error_response(status, code, &error.to_string())
}

/// Run a call that touches the disk off the async runtime.
///
/// What it did is recorded in `work` too, not after this returns: the work runs
/// to its end when the caller hangs up, and nothing after the `await` does.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, CheckpointError> + Send + 'static,
) -> Result<T, CheckpointError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|_| Err(CheckpointError::Io("the operation panicked".to_string())))
}

fn event(kind: &str, identity: Option<Identity>, route: &str) -> AuditEvent {
    AuditEvent::new(kind)
        .with_identity(identity)
        .with_route(route)
}

/// How a job ended, as the trail says it.
fn record_outcome(audit: &AuditSink, identity: Option<Identity>, done: &Summary, took: u64) {
    let reason = done.failure.as_ref().map(|f| f.reason);
    // Not fitting is a refusal of the request; anything else happened to it.
    let kind = match reason {
        Some(FailureReason::StoreFull) => CREATE_REFUSED,
        _ => CREATE,
    };
    let record = event(kind, identity, CREATE_ROUTE)
        .with_checkpoint(&done.id)
        .with_duration(took);
    let record = match reason {
        None => record.with_saved(done.files, done.bytes),
        Some(reason) => record.with_reason(match reason {
            FailureReason::StoreFull => "store-full",
            FailureReason::Interrupted => "interrupted",
            FailureReason::Io => "io",
            FailureReason::UnreadableRecord => "unreadable-record",
        }),
    };
    audit.record(record);
}

/// Body of `POST /api/v1/checkpoints`. The body may be left out.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCheckpoint {
    #[serde(default)]
    pub label: Option<String>,
}

/// Body of `POST /api/v1/checkpoints/{id}/restore`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreCheckpoint {
    #[serde(default)]
    pub dry_run: bool,
    /// Only these entries and what is under them.
    #[serde(default)]
    pub paths: Option<Vec<String>>,
}

/// What the body asks for. Nothing at all is the natural call, whatever type
/// the caller labelled it with. A body that is not what is asked for answers
/// with the status axum's own JSON extractor would give it.
fn requested<T>(body: &[u8]) -> Result<T, (StatusCode, String)>
where
    T: Default + serde::de::DeserializeOwned,
{
    if body.is_empty() {
        return Ok(T::default());
    }
    serde_json::from_slice(body).map_err(|e| {
        let status = if e.is_data() {
            StatusCode::UNPROCESSABLE_ENTITY
        } else {
            StatusCode::BAD_REQUEST
        };
        (status, e.to_string())
    })
}

pub async fn create(State(state): State<AppState>, identity: Caller, body: Bytes) -> Response {
    let Some(checkpoints) = state.checkpoints.clone() else {
        return not_enabled();
    };
    let identity = identity.map(|axum::Extension(id)| id);
    let label = match requested::<CreateCheckpoint>(&body) {
        Ok(request) => request.label,
        Err((status, why)) => return error_response(status, "invalid-body", &why),
    };
    let audit = Arc::clone(&state.audit);
    let caller = identity.clone();
    let started = Instant::now();
    let accepted = blocking(move || {
        let outcome = Arc::clone(&audit);
        let accepted = checkpoints.create(label, move |done| {
            let took = started.elapsed().as_millis() as u64;
            record_outcome(&outcome, caller, done, took);
        });
        if let Err(error) = &accepted {
            let (status, code) = answer(error);
            audit.record(
                event(CREATE_REFUSED, identity, CREATE_ROUTE).with_denial(status.as_u16(), code),
            );
        }
        accepted
    })
    .await;
    match accepted {
        Ok(summary) => (StatusCode::ACCEPTED, Json(summary)).into_response(),
        Err(error) => refusal(&error),
    }
}

/// How a restore ended, as the trail says it.
fn restored(identity: Option<Identity>, id: &str, done: &Restore, took: u64) -> AuditEvent {
    let record = event(RESTORE, identity, RESTORE_ROUTE)
        .with_checkpoint(id)
        .with_restored(done.dry_run, done.written, done.removed)
        .with_duration(took);
    match (done.outcome, &done.message) {
        (Outcome::Completed, _) => record,
        (Outcome::Failed, Some(_)) => record.with_reason("io"),
        (Outcome::Failed, None) => record.with_reason("damaged"),
    }
}

pub async fn restore(
    State(state): State<AppState>,
    identity: Caller,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let Some(checkpoints) = state.checkpoints.clone() else {
        return not_enabled();
    };
    let identity = identity.map(|axum::Extension(id)| id);
    let request = match requested::<RestoreCheckpoint>(&body) {
        Ok(request) => request,
        Err((status, why)) => return error_response(status, "invalid-body", &why),
    };
    if !request.dry_run {
        return error_response(
            StatusCode::NOT_IMPLEMENTED,
            "restore-not-available",
            "this version can only say what a restore would change; send \"dry_run\": true",
        );
    }
    let audit = Arc::clone(&state.audit);
    let caller = identity.clone();
    let started = Instant::now();
    let accepted = blocking(move || {
        let outcome = Arc::clone(&audit);
        let of = id.clone();
        let accepted = checkpoints.rehearse(&id, request.paths, move |done| {
            let took = started.elapsed().as_millis() as u64;
            outcome.record(restored(caller, &of, done, took));
        });
        if let Err(error) = &accepted {
            let (status, code) = answer(error);
            let mut record =
                event(RESTORE_REFUSED, identity, RESTORE_ROUTE).with_denial(status.as_u16(), code);
            // As for a removal: not an id this server made, not repeated.
            if *error != CheckpointError::BadId {
                record = record.with_checkpoint(id);
            }
            audit.record(record);
        }
        accepted
    })
    .await;
    match accepted {
        Ok(summary) => (StatusCode::ACCEPTED, Json(summary)).into_response(),
        Err(error) => refusal(&error),
    }
}

pub async fn list(State(state): State<AppState>) -> Response {
    let Some(checkpoints) = &state.checkpoints else {
        return not_enabled();
    };
    Json(serde_json::json!({ "checkpoints": checkpoints.list() })).into_response()
}

pub async fn get(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(checkpoints) = state.checkpoints.clone() else {
        return not_enabled();
    };
    match checkpoints.get(&id) {
        Ok(summary) => Json(summary).into_response(),
        Err(error) => refusal(&error),
    }
}

pub async fn delete(
    State(state): State<AppState>,
    identity: Caller,
    Path(id): Path<String>,
) -> Response {
    let Some(checkpoints) = state.checkpoints.clone() else {
        return not_enabled();
    };
    let identity = identity.map(|axum::Extension(id)| id);
    let audit = Arc::clone(&state.audit);
    let removed = blocking(move || {
        let removed = checkpoints.delete(&id);
        // An id of the wrong shape is whatever the caller sent; it is not
        // copied into the trail.
        let named = (removed != Err(CheckpointError::BadId)).then_some(id);
        let (kind, refused) = match &removed {
            Ok(()) => (DELETE, None),
            Err(error) => (DELETE_REFUSED, Some(answer(error))),
        };
        let mut record = event(kind, identity, DELETE_ROUTE);
        if let Some(id) = named {
            record = record.with_checkpoint(id);
        }
        if let Some((status, code)) = refused {
            record = record.with_denial(status.as_u16(), code);
        }
        audit.record(record);
        removed
    })
    .await;
    match removed {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refusal(&error),
    }
}
