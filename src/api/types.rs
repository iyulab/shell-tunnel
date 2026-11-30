//! API request and response types.

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::session::{SessionId, SessionState};

/// Request to create a new session.
///
/// **It carries nothing.** A session is an id the audit trail records against
/// and a place for streaming to attach; where a command runs and what it runs
/// with are decided per execute, by `ExecuteCommandRequest`.
///
/// This type once held `shell`, `working_dir` and `env`, and none of the three
/// ever reached a command — the execute path consults the session only for
/// whether it may run. Two of them were documented as taking effect. The type
/// stays (rather than the route dropping its body) so that sending them again
/// is refused by name instead of dropped: see `ExecuteCommandRequest` for why
/// every request type here is strict about field names.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CreateSessionRequest {}

/// Response for session creation.
#[derive(Debug, Clone, Serialize)]
pub struct CreateSessionResponse {
    /// The assigned session ID.
    pub session_id: u64,
    /// Human-readable session ID string.
    pub session_id_str: String,
}

impl CreateSessionResponse {
    pub fn new(id: SessionId) -> Self {
        Self {
            session_id: id.as_u64(),
            session_id_str: id.to_string(),
        }
    }
}

/// Response for session status query.
#[derive(Debug, Clone, Serialize)]
pub struct SessionStatusResponse {
    /// Session ID.
    pub session_id: u64,
    /// Whether a command is running in this session right now.
    ///
    /// The one thing `idle_seconds` cannot say: the executor touches the
    /// session when a command starts as well as when it ends, so a session two
    /// seconds into a command and one idle for two seconds report the same
    /// `idle_seconds`. The internal state machine is not published — it holds
    /// two more values this API can never return, and keeping it out means a
    /// state can be added without breaking a caller.
    pub running: bool,
    /// Last exit code (if available).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_exit_code: Option<i32>,
    /// Total commands executed.
    pub execution_count: u64,
    /// Idle duration in seconds.
    pub idle_seconds: f64,
}

impl SessionStatusResponse {
    pub fn from_session(session: &crate::session::Session) -> Self {
        Self {
            session_id: session.id.as_u64(),
            running: session.state == SessionState::Active,
            last_exit_code: session.context.last_exit_code(),
            execution_count: session.context.execution_count(),
            idle_seconds: session.idle_duration().as_secs_f64(),
        }
    }
}

/// Request to execute a command.
///
/// A misspelled field is refused rather than ignored, and that is a safety
/// property rather than pedantry. Every optional field on this API either asks
/// for something *safer* (`timeout_secs`, `dry_run` on the delete route) or
/// says *where* to act (`working_dir`). Serde's default is to drop a field it
/// does not recognise, which leaves the less safe default in place and reports
/// success — a caller who wrote `timeoutSecs` got no timeout and a
/// `timed_out: false` that looked like the command finished within one, and a
/// caller who wrote `workingDir` had their command run somewhere else entirely.
/// The same slip on `?dryRun=true` deleted the file it was asked to preview.
///
/// The refusal names the offending field and lists the accepted ones, so the
/// caller can fix it from the response alone.
///
/// Note for callers coming from `spawn`-style APIs: `command` is the whole
/// command line, and there is no `args` array. Sending one used to start a
/// bare shell and report `success: true` without ever running the command.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecuteCommandRequest {
    /// The command line to execute.
    pub command: String,
    /// Optional working directory override.
    #[serde(default)]
    pub working_dir: Option<String>,
    /// Optional environment variables.
    #[serde(default)]
    pub env: HashMap<String, String>,
    /// Timeout in seconds.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Cap on the output this response carries, in bytes.
    ///
    /// Omitted means the server default. A value above the server's ceiling is
    /// clamped rather than refused: the caller asked for "as much as possible",
    /// and `total_bytes` reports what the command actually produced either way.
    #[serde(default)]
    pub max_output_bytes: Option<u64>,
    /// Text written to the command's stdin, which is then closed.
    ///
    /// Omitted, stdin is empty — the command reads end-of-file at once, as it
    /// always has. Data passed this way never goes through the command line,
    /// so it needs no quoting. Text only: a JSON string cannot carry arbitrary
    /// bytes, and binary input goes to a background process's stdin route,
    /// which takes a raw body.
    #[serde(default)]
    pub stdin: Option<String>,
}

impl ExecuteCommandRequest {
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout_secs.map(Duration::from_secs)
    }

    /// The command this request asks for.
    ///
    /// One place, because the one-shot and session routes take the same body
    /// and each used to build the command by hand — a field added to one of
    /// those copies and not the other is a request field one route ignores.
    pub fn to_command(&self) -> crate::execution::Command {
        let mut cmd = crate::execution::Command::new(&self.command);
        if let Some(dir) = &self.working_dir {
            cmd = cmd.working_dir(dir);
        }
        if let Some(timeout) = self.timeout() {
            cmd = cmd.timeout(timeout);
        }
        if let Some(bytes) = self.max_output_bytes {
            cmd = cmd.max_output_bytes(bytes);
        }
        for (key, value) in &self.env {
            cmd = cmd.env(key, value);
        }
        if let Some(input) = &self.stdin {
            cmd = cmd.stdin(input.as_bytes());
        }
        cmd
    }
}

/// Response for command execution.
#[derive(Debug, Clone, Serialize)]
pub struct ExecuteCommandResponse {
    /// Whether execution was successful.
    pub success: bool,
    /// Exit code (if process completed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Cleaned output text: stdout and stderr together, in the order they
    /// arrived.
    pub output: String,
    /// Cleaned text from stdout alone.
    ///
    /// `stdout` and `stderr` are `output` split by the pipe each part came
    /// through — the same bytes, under the same cap — so a caller can tell a
    /// command's result from its diagnostics.
    pub stdout: String,
    /// Cleaned text from stderr alone. See `stdout`.
    pub stderr: String,
    /// Execution duration in milliseconds.
    pub duration_ms: u64,
    /// Whether the command timed out.
    pub timed_out: bool,
    /// Bytes the command produced, including any this response does not carry.
    ///
    /// Equal to the size of `output` unless `truncated` is set.
    pub total_bytes: u64,
    /// Whether `output` is a prefix of what the command produced.
    ///
    /// Always present, including when false: a caller must not have to infer
    /// completeness from the absence of a field.
    pub truncated: bool,
    /// Bytes of `stdin` the command's stdin accepted; present only when the
    /// request carried `stdin`.
    ///
    /// Less than the input's length when the command ended, or closed its
    /// stdin, before taking all of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdin_written: Option<u64>,
    /// The code page the text was read from, as `cp949` — present only when part
    /// of the command's output was not UTF-8 and was read as this machine's OEM
    /// code page instead (Windows). Absent when every byte was UTF-8, which is
    /// the usual case and always the case on Unix.
    ///
    /// A caller that sees it knows `output` was converted; the characters are
    /// the command's own, not replacements for ones that were lost.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_encoding: Option<String>,
    /// The deadline the command ran under, in seconds: the one asked for, held
    /// to the server's range, or the default.
    pub timeout_secs: u64,
    /// The cap on carried output the command ran under, in bytes, by the same
    /// rule.
    pub max_output_bytes: u64,
}

impl ExecuteCommandResponse {
    pub fn from_result(
        result: &crate::execution::ExecutionResult,
        command: &crate::execution::Command,
    ) -> Self {
        // Each stream is decoded from its own bytes — the result keeps them
        // apart — so the split text is read the same way the merged text was.
        let stdout = crate::output::decode_output(&result.stdout);
        let stderr = crate::output::decode_output(&result.stderr);
        let code_page = result.code_page.or(stdout.code_page).or(stderr.code_page);
        Self {
            success: result.exit_code.map(|c| c == 0).unwrap_or(false) && !result.timed_out,
            exit_code: result.exit_code,
            output: result.text_output.clone(),
            stdout: crate::output::OutputSanitizer::strip_ansi(stdout.text.as_bytes()),
            stderr: crate::output::OutputSanitizer::strip_ansi(stderr.text.as_bytes()),
            duration_ms: result.duration.as_millis() as u64,
            timed_out: result.timed_out,
            total_bytes: result.total_bytes,
            truncated: result.truncated,
            stdin_written: result.stdin_written,
            output_encoding: code_page.map(|page| format!("cp{page}")),
            timeout_secs: command.effective_timeout().as_secs(),
            max_output_bytes: command.effective_max_output_bytes(),
        }
    }
}

/// Generic API error response.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorResponse {
    /// Error code (e.g., "SESSION_NOT_FOUND").
    pub code: String,
    /// Human-readable error message.
    pub message: String,
    /// Additional details (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

impl ErrorResponse {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: impl Into<String>) -> Self {
        self.details = Some(details.into());
        self
    }

    pub fn session_not_found(id: &str) -> Self {
        Self::new("SESSION_NOT_FOUND", format!("Session '{}' not found", id))
    }

    pub fn invalid_state(state: SessionState) -> Self {
        Self::new(
            "INVALID_STATE",
            format!(
                "Session is in {:?} state and cannot execute commands",
                state
            ),
        )
    }

    pub fn internal_error(message: impl Into<String>) -> Self {
        Self::new("INTERNAL_ERROR", message)
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new("BAD_REQUEST", message)
    }
}

/// A message the server accepts from a WebSocket client.
///
/// Split from `WsServerMessage` because the two directions want opposite
/// strictness, and one shared type could only have one. Input is refused when
/// it carries a field this server does not know — `timeoutSecs` for
/// `timeout_secs` otherwise runs the command with no timeout at all and reports
/// `timed_out: false`, which reads as "finished within the limit". Output stays
/// permissive, so a client built against an older version of this crate keeps
/// working when a later server adds a field.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum WsClientMessage {
    /// Run a command and stream its output back.
    Execute {
        command: String,
        #[serde(default)]
        timeout_secs: Option<u64>,
        /// Text written to the command's stdin, which is then closed — as
        /// `stdin` on `POST /api/v1/execute`.
        #[serde(default)]
        stdin: Option<String>,
    },
    /// Connection health. The server answers `Ping` with `Pong`.
    Ping,
    Pong,
}

/// A message the server sends to a WebSocket client.
///
/// Deliberately *not* `deny_unknown_fields`: this is the type a consumer
/// deserialises the server's output with, and a new field on a later server
/// must not make an older consumer reject the whole message. The strictness
/// that fixes silently-dropped input belongs on `WsClientMessage` only.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsServerMessage {
    /// One chunk of a running command's output.
    Output {
        data: String,
        /// The pipe this chunk came through: `"stdout"` or `"stderr"`.
        ///
        /// Optional when read, so a consumer built on this type still accepts
        /// output from a server older than the field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stream: Option<String>,
        /// Whether this is the final chunk.
        #[serde(default)]
        is_final: bool,
    },
    /// Terminal result of an execution.
    ///
    /// Carries `total_bytes` but not `truncated`, unlike the REST response:
    /// every chunk reaches a streaming consumer as it arrives, so there is
    /// nothing here for a cap to discard. The figure is what a consumer needs
    /// to confirm it received the whole stream.
    Result {
        success: bool,
        exit_code: Option<i32>,
        duration_ms: u64,
        timed_out: bool,
        total_bytes: u64,
        /// Bytes of `stdin` the command's stdin accepted; present only when
        /// the `execute` message carried `stdin`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stdin_written: Option<u64>,
        /// The deadline the command ran under, in seconds. Optional when read,
        /// so a consumer built on this type still accepts an older server.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_secs: Option<u64>,
    },
    /// Error message.
    Error {
        code: String,
        message: String,
    },
    /// Connection health.
    Ping,
    Pong,
}

/// List sessions response.
#[derive(Debug, Clone, Serialize)]
pub struct ListSessionsResponse {
    /// Total number of sessions.
    pub count: usize,
    /// Session summaries.
    pub sessions: Vec<SessionSummary>,
}

/// Brief session summary for listing.
#[derive(Debug, Clone, Serialize)]
pub struct SessionSummary {
    pub session_id: u64,
    /// Whether a command is running in this session right now — see
    /// [`SessionStatusResponse::running`].
    pub running: bool,
    /// Last exit code (if available) — see
    /// [`SessionStatusResponse::last_exit_code`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_exit_code: Option<i32>,
    /// Total commands executed — see [`SessionStatusResponse::execution_count`].
    pub execution_count: u64,
    pub idle_seconds: f64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_session_request_default() {
        assert!(serde_json::from_str::<CreateSessionRequest>("{}").is_ok());
    }

    #[test]
    fn test_execute_command_request() {
        let json = r#"{"command": "echo hello", "timeout_secs": 30}"#;
        let req: ExecuteCommandRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.command, "echo hello");
        assert_eq!(req.timeout(), Some(Duration::from_secs(30)));
    }

    #[test]
    fn test_error_response_serialization() {
        let err = ErrorResponse::new("TEST_ERROR", "Test message");
        let json = serde_json::to_string(&err).unwrap();
        assert!(json.contains("TEST_ERROR"));
        assert!(json.contains("Test message"));
        assert!(!json.contains("details")); // skip_serializing_if
    }

    #[test]
    fn test_ws_message_execute() {
        let msg = WsClientMessage::Execute {
            command: "ls".to_string(),
            timeout_secs: Some(10),
            stdin: None,
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("execute"));
        assert!(json.contains("ls"));
    }

    #[test]
    fn test_ws_message_output() {
        let msg = WsServerMessage::Output {
            data: "hello\n".to_string(),
            stream: Some("stdout".to_string()),
            is_final: false,
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("output"));
        assert!(json.contains(r#""stream":"stdout""#));
    }

    /// A message from a server older than `stream` still parses.
    #[test]
    fn an_output_message_without_a_stream_still_parses() {
        let msg: WsServerMessage =
            serde_json::from_str(r#"{"type":"output","data":"x","is_final":false}"#).unwrap();
        assert!(matches!(msg, WsServerMessage::Output { stream: None, .. }));
    }

    // --- Unknown fields are refused, not dropped. ---
    //
    // Each of these asserts the *pair*: the correct spelling parses and the
    // near-miss is refused. Asserting only the refusal would pass just as well
    // against a type that refuses everything.

    #[test]
    fn execute_request_refuses_an_unknown_field() {
        let good = r#"{"command":"cd","working_dir":"/tmp","timeout_secs":1}"#;
        let req: ExecuteCommandRequest = serde_json::from_str(good).unwrap();
        assert_eq!(req.working_dir.as_deref(), Some("/tmp"));
        assert_eq!(req.timeout_secs, Some(1));

        // The two that ran wrong and reported success before this was strict.
        for bad in [
            r#"{"command":"cd","workingDir":"/tmp"}"#,
            r#"{"command":"cd","timeoutSecs":1}"#,
            // No `args` array exists on this API; sending one used to start a
            // bare shell and answer `success: true`.
            r#"{"command":"cmd","args":["/c","echo","hi"]}"#,
        ] {
            let err = serde_json::from_str::<ExecuteCommandRequest>(bad).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("unknown field"),
                "expected a refusal naming the field, got: {msg}"
            );
        }
    }

    /// Create carries no fields, so every field is an unknown one — including
    /// the three this type used to accept and drop on the floor.
    #[test]
    fn create_session_request_refuses_every_field() {
        for body in [
            r#"{"shell":"bash"}"#,
            r#"{"working_dir":"/tmp"}"#,
            r#"{"env":{"A":"b"}}"#,
            r#"{"workingDir":"/tmp"}"#,
        ] {
            assert!(
                serde_json::from_str::<CreateSessionRequest>(body).is_err(),
                "{body} was accepted"
            );
        }
    }

    #[test]
    fn ws_client_message_refuses_an_unknown_field() {
        let good = r#"{"type":"execute","command":"ls","timeout_secs":5}"#;
        assert!(serde_json::from_str::<WsClientMessage>(good).is_ok());

        let typo = r#"{"type":"execute","command":"ls","timeoutSecs":5}"#;
        let err = serde_json::from_str::<WsClientMessage>(typo).unwrap_err();
        assert!(err.to_string().contains("unknown field"));
    }

    /// The other half of the split: server output must stay permissive so a
    /// consumer built against this version keeps parsing a later server that
    /// added a field. Locking this down would trade one silent failure for
    /// another.
    #[test]
    fn ws_server_message_tolerates_an_unknown_field() {
        let from_a_later_server = r#"{"type":"result","success":true,"exit_code":0,
            "duration_ms":1,"timed_out":false,"total_bytes":0,"some_new_field":"x"}"#;
        assert!(serde_json::from_str::<WsServerMessage>(from_a_later_server).is_ok());
    }
}
