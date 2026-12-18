//! Logging initialization and configuration.
//!
//! # Why colour is off
//!
//! The layer below is built with `with_ansi(false)`, and that is not a style
//! choice. The `fmt` layer colours its output whenever `tracing-subscriber`'s
//! `ansi` feature is compiled in, and that default asks nothing about what is
//! downstream: it does not test whether stderr is a terminal, and on Windows
//! it does not enable the console's virtual-terminal mode either. Escapes
//! therefore reached every consumer of the logs — the file a service
//! definition redirects to, an agent reading the pipe, and consoles that
//! print them literally as `←[2m` in front of every line.
//!
//! Colour is switched off rather than made conditional, because the condition
//! cannot be answered honestly here. `IsTerminal` alone does not settle it on
//! Windows, where a console handle reports as a terminal whether or not it
//! will interpret an escape; answering it properly means enabling
//! virtual-terminal mode through the Win32 console API and falling back when
//! that fails — a direct platform dependency and a block of `unsafe` FFI,
//! bought for decoration on a headless gateway whose output is read by service
//! managers, log files and agents far more often than by a person. The one
//! surface an operator actually reads, the startup banner, is `println!` on
//! stdout and was never coloured.
//!
//! This is a rule about what this program writes, not about what it carries: a
//! command's own output is returned with whatever escapes the command wrote.
//!
//! `tests/main_startup_e2e.rs::the_log_stream_carries_no_ansi_escapes` is what
//! keeps this true. A record's *text* is identical either way, so only a real
//! process writing to a real pipe can tell the two apart — no unit test in
//! this module can.

use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::rotating::RotatingFile;
use tracing::{Level, Metadata};
use tracing_subscriber::{
    filter::filter_fn, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter,
};

/// Initialize the logging system with an explicit filter.
///
/// `filter` is an `EnvFilter` directive string (`info`, `shell_tunnel=debug`,
/// …). One that does not parse falls back to `shell_tunnel=info`, the same
/// default [`try_init`] uses when `RUST_LOG` is unset.
///
/// The binary calls this rather than [`try_init`], and that is not a
/// convenience. It used to hand its resolved level to the subscriber by
/// writing it into its own `RUST_LOG` first — and every command `execute`
/// starts inherits the server's environment, so each one ran with a
/// `RUST_LOG` the caller never set, and every Rust tool among them logged at
/// that level into the output the caller asked for. A filter passed as an
/// argument reaches the subscriber and nothing else.
///
/// Diagnostics go to stderr, which leaves stdout for the things a caller wants
/// to read: the public URL, the API key, the command to try. Sharing one stream
/// means `shell-tunnel --tunnel | grep "Public URL"` picks up log lines instead.
///
/// # Panics
///
/// Panics if called more than once, or if another tracing subscriber
/// has already been set.
pub fn init(filter: &str) {
    install(parse_filter(filter), None)
        .expect("logging is initialized once, before any other subscriber is set");
}

/// As [`init`], writing every line to the file at `path` as well as to stderr.
///
/// The file moves to `<path>.1` once it passes `max_bytes`; `None` never
/// rotates. `Err` is a file that cannot be opened, and nothing is initialized
/// then.
///
/// # Panics
///
/// As [`init`].
pub fn init_with_file(filter: &str, path: &Path, max_bytes: Option<u64>) -> io::Result<()> {
    let file = RotatingFile::open(path, max_bytes)?;
    install(parse_filter(filter), Some(LogFile::new(file)))
        .expect("logging is initialized once, before any other subscriber is set");
    Ok(())
}

/// The log file as the subscriber writes to it: one `write` per record.
#[derive(Clone)]
struct LogFile(Arc<Mutex<LogFileState>>);

struct LogFileState {
    file: RotatingFile,
    /// Whether the last write failed, so a full disk is said once and not once
    /// per record.
    failing: bool,
}

impl LogFile {
    fn new(file: RotatingFile) -> Self {
        Self(Arc::new(Mutex::new(LogFileState {
            file,
            failing: false,
        })))
    }
}

impl Write for LogFile {
    /// Always reports the record as taken. A log that cannot be written must
    /// not take the server down, and the subscriber could only `eprintln!` the
    /// error, which panics once stderr is closed.
    fn write(&mut self, record: &[u8]) -> io::Result<usize> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut problem = None;
        let written = state
            .file
            .append(record, |_, e| problem = Some(("rotate", e)));
        if let Err(e) = written {
            problem = Some(("write", e));
        }
        if let (Some((what, e)), false) = (&problem, state.failing) {
            let path = state.file.path().display();
            let _ = writeln!(io::stderr(), "cannot {what} the log file {path}: {e}");
        }
        state.failing = problem.is_some();
        Ok(record.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Try to initialize the logging system from the environment.
///
/// Filters by `RUST_LOG`, or `shell_tunnel=info` when it is unset or does not
/// parse. Returns `Err` if logging has already been initialized. This is the
/// entry point for a program embedding the library, which owns its own
/// environment; the binary uses [`init`].
pub fn try_init() -> Result<(), tracing_subscriber::util::TryInitError> {
    install(
        EnvFilter::try_from_default_env().unwrap_or_else(|_| default_filter()),
        None,
    )
}

fn parse_filter(filter: &str) -> EnvFilter {
    EnvFilter::try_new(filter).unwrap_or_else(|_| default_filter())
}

/// Leave out what the WebSocket library writes at `trace`, whatever the filter.
///
/// It writes every message whole there. A device's first message to a relay is
/// its enrolment token, and the ones after it carry callers' requests with
/// their keys. Its other levels say what happened without the content.
fn carries_no_message_bodies(metadata: &Metadata<'_>) -> bool {
    *metadata.level() != Level::TRACE || !metadata.target().starts_with("tungstenite")
}

fn default_filter() -> EnvFilter {
    EnvFilter::new("shell_tunnel=info")
}

/// The one place the subscriber is assembled. `init` and `try_init` used to
/// build the same layer separately, and a change to it had to be made twice —
/// the `with_ansi(false)` below is there because that is exactly what happened
/// once already.
fn install(
    filter: EnvFilter,
    file: Option<LogFile>,
) -> Result<(), tracing_subscriber::util::TryInitError> {
    tracing_subscriber::registry()
        .with(filter)
        .with(filter_fn(carries_no_message_bodies))
        .with(
            tracing_subscriber::fmt::layer()
                .compact()
                .with_ansi(false)
                .with_writer(io::stderr),
        )
        .with(file.map(|file| {
            tracing_subscriber::fmt::layer()
                .compact()
                .with_ansi(false)
                .with_writer(move || file.clone())
        }))
        .try_init()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A second `try_init` reports failure rather than panicking — the contract
    /// `init` turns back into a panic.
    ///
    /// Asserting on the *second* call is what makes this independent of test
    /// order: whether or not a subscriber was already set when this test began,
    /// one is certainly set after the first call, so the second must be `Err`.
    /// This used to call `try_init` twice and assert nothing at all, on the
    /// grounds that the first call's result depends on ordering — true of the
    /// first call, and the reason to check the second one instead.
    #[test]
    fn a_second_try_init_fails_instead_of_panicking() {
        let _ = try_init();
        assert!(
            try_init().is_err(),
            "a subscriber is set by now, so initializing again must report failure"
        );
    }

    /// A record is never split between the file and the one it was moved to,
    /// and only one earlier file is kept.
    #[test]
    fn the_log_file_rotates_between_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.log");
        let mut log = LogFile::new(RotatingFile::open(&path, Some(25)).unwrap());
        for n in 0..7 {
            log.write_all(format!("record {n}\n").as_bytes()).unwrap();
        }
        let read = |name: &str| std::fs::read_to_string(dir.path().join(name)).unwrap();
        assert_eq!(read("server.log"), "record 6\n");
        assert_eq!(read("server.log.1"), "record 4\nrecord 5\n");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn test_logging_works() {
        // Ensure we can emit log messages without panicking
        let _ = try_init();

        tracing::info!("test info message");
        tracing::debug!("test debug message");
        tracing::warn!("test warn message");
        tracing::error!("test error message");
        // If we get here without panicking, the test passes
    }
}
