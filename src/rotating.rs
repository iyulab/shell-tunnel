//! A file that is appended to and bounds itself: one generation is kept.
//!
//! Shared by the audit trail and the log file. Nothing here logs. The log file
//! is written from inside a `tracing` call, so a `tracing` call here would come
//! back to the lock its own writer holds.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// An append-only file that moves itself aside to `<path>.1` at a size.
#[derive(Debug)]
pub struct RotatingFile {
    path: PathBuf,
    max_bytes: Option<u64>,
    file: File,
    /// Bytes in the current file, tracked rather than stat-ed so rotation costs
    /// nothing per record.
    written: u64,
}

impl RotatingFile {
    /// Open `path` for appending, creating it if needed. `None` never rotates.
    pub(crate) fn open(path: &Path, max_bytes: Option<u64>) -> io::Result<Self> {
        let (file, written) = open_append(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            max_bytes,
            file,
            written,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Append one whole record, rotating first when it would not fit.
    ///
    /// Rotated before the write, so the limit bounds the file rather than being
    /// the point at which it is already over. A rotation that fails is told to
    /// `rotation_failed` and the record is still written where it can be.
    pub(crate) fn append(
        &mut self,
        record: &[u8],
        rotation_failed: impl FnOnce(&Path, io::Error),
    ) -> io::Result<()> {
        if let Some(limit) = self.max_bytes {
            if self.written > 0 && self.written + record.len() as u64 > limit {
                if let Err(e) = self.rotate() {
                    rotation_failed(&self.path, e);
                }
            }
        }
        self.file.write_all(record)?;
        self.written += record.len() as u64;
        Ok(())
    }

    /// Move the current file aside and start a fresh one.
    fn rotate(&mut self) -> io::Result<()> {
        let rotated = self.path.with_extension(match self.path.extension() {
            Some(ext) => format!("{}.1", ext.to_string_lossy()),
            None => "1".to_string(),
        });
        // Replaces the previous generation: one is kept, deliberately.
        std::fs::rename(&self.path, &rotated)?;
        (self.file, self.written) = open_append(&self.path)?;
        Ok(())
    }
}

/// Open a file for appending, reporting how much is already in it.
fn open_append(path: &Path) -> io::Result<(File, u64)> {
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let written = file.metadata().map(|m| m.len()).unwrap_or(0);
    Ok((file, written))
}
