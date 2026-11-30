//! Requests refused before anything is started: a command line the shell would
//! not run as written, or a directory it cannot start in.
//!
//! These are the caller's to fix, which is why they are told apart from a
//! failure of the server. Started anyway, such a request answered either with a
//! success that had run something else, or with an I/O error that read as
//! "try again".

use std::fmt;
use std::path::Path;

/// Why a command cannot be run as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The command line holds nothing but whitespace.
    EmptyCommand,
    /// Windows only: the command line has more than one line. `cmd /c` runs the
    /// first and drops the rest, drops a lone carriage return and joins what
    /// stood on either side of it, or runs nothing at all of a block opened on
    /// one line — and exits 0 for most of these.
    MultilineCommand,
    /// The command line holds a NUL character.
    InvalidCommand,
    /// The working directory cannot be started in; the string says why.
    WorkingDirUnusable(String),
}

impl Refusal {
    /// The code `execute` and the WebSocket routes answer with.
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::EmptyCommand => "EMPTY_COMMAND",
            Refusal::MultilineCommand => "MULTILINE_COMMAND",
            Refusal::InvalidCommand => "INVALID_COMMAND",
            Refusal::WorkingDirUnusable(_) => "WORKING_DIR_UNUSABLE",
        }
    }

    /// The same code in the form the process routes use.
    pub fn slug(&self) -> &'static str {
        match self {
            Refusal::EmptyCommand => "empty-command",
            Refusal::MultilineCommand => "multiline-command",
            Refusal::InvalidCommand => "invalid-command",
            Refusal::WorkingDirUnusable(_) => "working-dir-unusable",
        }
    }

    /// Judge a command line meant for the platform shell. Touches nothing.
    pub(crate) fn of_command_line(line: &str) -> Result<(), Refusal> {
        let meant = line.trim();
        if meant.is_empty() {
            Err(Refusal::EmptyCommand)
        } else if line.contains('\0') {
            Err(Refusal::InvalidCommand)
        } else if cfg!(windows) && meant.contains(['\r', '\n']) {
            // Line breaks around a single line change nothing `cmd` runs.
            Err(Refusal::MultilineCommand)
        } else {
            Ok(())
        }
    }

    /// Judge the directory a command is to start in. Reads the filesystem, so
    /// it belongs on a thread that may block.
    pub(crate) fn of_working_dir(dir: &Path) -> Result<(), Refusal> {
        let why = match std::fs::metadata(dir) {
            Ok(found) if found.is_dir() => match enterable(dir) {
                Ok(()) => return Ok(()),
                Err(e) => e.to_string(),
            },
            Ok(_) => "is not a directory".to_string(),
            Err(e) => e.to_string(),
        };
        Err(Refusal::WorkingDirUnusable(format!(
            "{}: {why}",
            dir.display()
        )))
    }
}

/// Whether this account may enter the directory: looking up a name inside it
/// takes the same permission.
#[cfg(unix)]
fn enterable(dir: &Path) -> std::io::Result<()> {
    std::fs::metadata(dir.join(".")).map(drop)
}

/// Not judged here: there is no lookup that answers it, and a verbatim path
/// does not take a `.` component.
#[cfg(not(unix))]
fn enterable(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

impl std::error::Error for Refusal {}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::EmptyCommand => f.write_str("`command` is empty: there is nothing to run"),
            Refusal::MultilineCommand => f.write_str(
                "`command` has more than one line, which the Windows shell does not run as written; send one line (`&&` and `&` join commands), or write a script file and run that",
            ),
            Refusal::InvalidCommand => {
                f.write_str("`command` contains a NUL character, which a command line cannot carry")
            }
            Refusal::WorkingDirUnusable(why) => {
                write!(f, "`working_dir` cannot be used: {why}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_break_inside_the_command_matters_only_to_the_windows_shell() {
        let judged = Refusal::of_command_line("echo one\necho two");
        if cfg!(windows) {
            assert_eq!(judged, Err(Refusal::MultilineCommand));
        } else {
            assert_eq!(judged, Ok(()));
        }
    }

    #[test]
    fn line_breaks_around_one_command_are_not_a_second_command() {
        assert_eq!(Refusal::of_command_line("\r\necho one\r\n\r\n"), Ok(()));
    }
}
