//! Execution result types.

use std::time::Duration;

/// Result of command execution.
#[derive(Debug, Clone)]
pub struct ExecutionResult {
    /// The bytes the command wrote, as far as the cap kept them.
    pub raw_output: Vec<u8>,
    /// `raw_output` as text (see [`crate::output::decode_output`]), control
    /// characters and escape sequences included. For a display, strip them with
    /// [`crate::output::OutputSanitizer`].
    pub text_output: String,
    /// Exit code (if command completed).
    pub exit_code: Option<i32>,
    /// Execution duration.
    pub duration: Duration,
    /// Whether execution timed out.
    pub timed_out: bool,
    /// Bytes the command produced, including any this result did not keep.
    ///
    /// Counted as the output arrives rather than measured from `raw_output`,
    /// so it stays accurate once a cap has discarded the tail — which is the
    /// only situation where the two numbers differ, and exactly the situation
    /// a caller needs the real figure for.
    pub total_bytes: u64,
    /// Whether output was discarded because it exceeded the cap.
    pub truncated: bool,
    /// The part of `raw_output` that came from the command's stdout.
    ///
    /// `stdout` and `stderr` are the same kept bytes as `raw_output`, split by
    /// the pipe they arrived on: the cap is applied once, in arrival order,
    /// across both, so together they are exactly `raw_output`'s length.
    pub stdout: Vec<u8>,
    /// The part of `raw_output` that came from the command's stderr.
    pub stderr: Vec<u8>,
    /// Bytes of the command's input its stdin pipe accepted, when it was given
    /// input; `None` when it was not (stdin was empty).
    pub stdin_written: Option<u64>,
    /// The code page some of `text_output` was read from, when part of the
    /// output was not UTF-8 — `None` when all of it was (see
    /// [`crate::output::decode_output`]). Only the machine's OEM page is ever
    /// named, and only on Windows.
    pub code_page: Option<u32>,
}

impl ExecutionResult {
    /// Create a new execution result.
    ///
    /// `total_bytes` is taken from `raw_output` and `truncated` is false: a
    /// result built this way kept everything it was given. The executor, which
    /// is the only place that can discard output, sets both explicitly through
    /// [`Self::with_output_extent`].
    pub fn new(raw_output: Vec<u8>, text_output: String, duration: Duration) -> Self {
        let total_bytes = raw_output.len() as u64;
        Self {
            raw_output,
            text_output,
            exit_code: None,
            duration,
            timed_out: false,
            total_bytes,
            truncated: false,
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdin_written: None,
            code_page: None,
        }
    }

    /// Create a result indicating timeout.
    pub fn timeout(raw_output: Vec<u8>, text_output: String, duration: Duration) -> Self {
        let total_bytes = raw_output.len() as u64;
        Self {
            raw_output,
            text_output,
            exit_code: None,
            duration,
            timed_out: true,
            total_bytes,
            truncated: false,
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdin_written: None,
            code_page: None,
        }
    }

    /// Record how much output the command actually produced.
    ///
    /// Separate from the constructors because only the collecting loop knows
    /// the figure once a cap is in play — `raw_output.len()` is what was kept,
    /// not what was produced.
    pub fn with_output_extent(mut self, total_bytes: u64, truncated: bool) -> Self {
        self.total_bytes = total_bytes;
        self.truncated = truncated;
        self
    }

    /// Record the kept output split by the stream it arrived on.
    pub fn with_streams(mut self, stdout: Vec<u8>, stderr: Vec<u8>) -> Self {
        self.stdout = stdout;
        self.stderr = stderr;
        self
    }

    /// Record the code page the text was read from, if it was not UTF-8.
    pub fn with_code_page(mut self, code_page: Option<u32>) -> Self {
        self.code_page = code_page;
        self
    }

    /// Record how much of the command's input its stdin accepted.
    pub fn with_stdin_written(mut self, written: Option<u64>) -> Self {
        self.stdin_written = written;
        self
    }

    /// Set the exit code.
    pub fn with_exit_code(mut self, code: i32) -> Self {
        self.exit_code = Some(code);
        self
    }

    /// Check if command succeeded (exit code 0).
    pub fn success(&self) -> bool {
        self.exit_code == Some(0)
    }

    /// Check if command failed (non-zero exit code or timeout).
    pub fn failed(&self) -> bool {
        self.timed_out || matches!(self.exit_code, Some(c) if c != 0)
    }

    /// Get output as string, trimmed.
    pub fn output_trimmed(&self) -> &str {
        self.text_output.trim()
    }

    /// Get output lines.
    pub fn output_lines(&self) -> impl Iterator<Item = &str> {
        self.text_output.lines()
    }
}

impl Default for ExecutionResult {
    fn default() -> Self {
        Self {
            raw_output: Vec::new(),
            text_output: String::new(),
            exit_code: None,
            duration: Duration::ZERO,
            timed_out: false,
            total_bytes: 0,
            truncated: false,
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdin_written: None,
            code_page: None,
        }
    }
}

/// Streaming output chunk from execution.
#[derive(Debug, Clone)]
pub struct OutputChunk {
    /// Raw bytes.
    pub raw: Vec<u8>,
    /// This chunk decoded on its own (best effort): a character split across two
    /// chunks is not joined here. A consumer that needs the text of a stream
    /// feeds `raw` to a [`crate::output::OutputDecoder`] instead.
    pub text: String,
    /// Stream source.
    pub source: OutputSource,
}

/// The pipe a chunk of output arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputSource {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

impl OutputSource {
    /// The name the API uses for this stream: `"stdout"` or `"stderr"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

impl OutputChunk {
    /// Create a new output chunk.
    pub fn new(raw: Vec<u8>, source: OutputSource) -> Self {
        let text = crate::output::decode_output(&raw).text;
        Self { raw, text, source }
    }

    /// Create a stdout chunk.
    pub fn stdout(raw: Vec<u8>) -> Self {
        Self::new(raw, OutputSource::Stdout)
    }

    /// Create a stderr chunk.
    pub fn stderr(raw: Vec<u8>) -> Self {
        Self::new(raw, OutputSource::Stderr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_execution_result_new() {
        let result = ExecutionResult::new(
            b"hello\n".to_vec(),
            "hello\n".to_string(),
            Duration::from_millis(100),
        );

        assert_eq!(result.raw_output, b"hello\n");
        assert_eq!(result.text_output, "hello\n");
        assert_eq!(result.duration, Duration::from_millis(100));
        assert!(!result.timed_out);
        assert!(result.exit_code.is_none());
    }

    #[test]
    fn test_execution_result_success() {
        let result = ExecutionResult::default().with_exit_code(0);
        assert!(result.success());
        assert!(!result.failed());
    }

    #[test]
    fn test_execution_result_failed() {
        let result = ExecutionResult::default().with_exit_code(1);
        assert!(!result.success());
        assert!(result.failed());
    }

    #[test]
    fn test_execution_result_timeout() {
        let result = ExecutionResult::timeout(vec![], String::new(), Duration::from_secs(30));
        assert!(result.timed_out);
        assert!(result.failed());
    }

    #[test]
    fn test_output_trimmed() {
        let result = ExecutionResult::new(vec![], "  hello world  \n".to_string(), Duration::ZERO);
        assert_eq!(result.output_trimmed(), "hello world");
    }

    #[test]
    fn test_output_lines() {
        let result =
            ExecutionResult::new(vec![], "line1\nline2\nline3".to_string(), Duration::ZERO);
        let lines: Vec<_> = result.output_lines().collect();
        assert_eq!(lines, vec!["line1", "line2", "line3"]);
    }

    #[test]
    fn test_output_chunk_stdout() {
        let chunk = OutputChunk::stdout(b"test output".to_vec());
        assert_eq!(chunk.source, OutputSource::Stdout);
        assert_eq!(chunk.text, "test output");
    }

    #[test]
    fn test_output_chunk_stderr() {
        let chunk = OutputChunk::stderr(b"warning".to_vec());
        assert_eq!(chunk.source, OutputSource::Stderr);
        assert_eq!(chunk.source.as_str(), "stderr");
    }
}
