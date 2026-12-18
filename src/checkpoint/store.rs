//! The store on disk.
//!
//! ```text
//! store.json                    marks the directory as a store
//! lock                          held while a process uses it
//! objects/<2 hex>/<64 hex>      file content, named by its SHA-256
//! checkpoints/<id>.json         one checkpoint's record
//! checkpoints/<id>.creating     a job that has not finished
//! checkpoints/<id>.restoring    a restore that has not finished
//! tmp/                          files being written
//! ```
//!
//! Everything appears under its final name by rename, after it was synced. The
//! store holds copies of the folder's files, so only this account may read it.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use super::{private, Failure, FailureReason, Kind, OpenError, Restore, State, Summary};

/// The version of the record and store layout this code writes and reads.
pub(super) const FORMAT: u32 = 1;

const MARKER: &str = "store.json";
const LOCK: &str = "lock";
const OBJECTS: &str = "objects";
const RECORDS: &str = "checkpoints";
const TMP: &str = "tmp";
const RECORD: &str = "json";
const UNFINISHED: &str = "creating";
const RESTORING: &str = "restoring";

/// What tells a file apart from its earlier self without reading it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Stamp {
    pub size: u64,
    /// Seconds and nanoseconds since the Unix epoch.
    pub modified: (i64, u32),
    /// When anything about the file last changed, in the same terms. Unlike
    /// the modification time, a program cannot casually set it back. Absent
    /// where the filesystem does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<(i64, i64)>,
    /// The number the filesystem knows the file by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<u64>,
}

/// The user and the group something belongs to.
pub(super) type Owner = (u32, u32);

/// Who may do what with a file or directory, as far as the system has it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Guard {
    /// Unix: the permissions, without the set-id and sticky bits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Unix. Not there in a record 0.37.0 wrote; what is brought back from one
    /// stays the server's account's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Owner>,
    /// Windows: see `access`. Not there in a record 0.37.0 wrote either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
    /// Windows: the security identifier a directory belongs to. It is not
    /// given back, only compared: an owner can always let themselves in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_sid: Option<String>,
}

/// One path in a checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(super) enum Entry {
    Dir {
        path: String,
        #[serde(flatten)]
        guard: Guard,
    },
    File {
        path: String,
        stamp: Stamp,
        #[serde(flatten)]
        guard: Guard,
        /// The content, in order. One object today; a list so that a file can
        /// be stored in pieces without changing the layout.
        objects: Vec<String>,
    },
    Link {
        path: String,
        target: String,
        kind: LinkKind,
    },
}

/// What kind of link. Only Windows tells them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum LinkKind {
    Symlink,
    /// Windows: a symbolic link to a directory.
    DirectorySymlink,
    /// Windows: a junction, which needs no privilege to make.
    Junction,
}

impl Entry {
    pub(super) fn path(&self) -> &str {
        match self {
            Entry::Dir { path, .. } | Entry::File { path, .. } | Entry::Link { path, .. } => path,
        }
    }

    pub(super) fn objects(&self) -> &[String] {
        match self {
            Entry::File { objects, .. } => objects,
            _ => &[],
        }
    }
}

/// A checkpoint as stored.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Record {
    pub format: u32,
    /// The folder it was taken of.
    pub root: String,
    pub summary: Summary,
    pub entries: Vec<Entry>,
}

/// A record as held in memory: without its entries, which stay on disk.
#[derive(Debug, Clone)]
pub(super) struct Held {
    pub summary: Summary,
    /// Whether this version can read the record, and so knows what it uses.
    pub readable: bool,
}

/// What the store holds.
#[derive(Debug, Default, Clone)]
pub(super) struct Shelf {
    pub records: Vec<Held>,
    pub objects: Objects,
}

/// Every object and its size, with their total kept as they come and go: it is
/// asked for before every file is read.
#[derive(Debug, Default, Clone)]
pub(super) struct Objects {
    sizes: HashMap<String, u64>,
    total: u64,
}

impl Objects {
    pub(super) fn insert(&mut self, hash: String, size: u64) {
        let replaced = self.sizes.insert(hash, size).unwrap_or(0);
        self.total = self.total - replaced + size;
    }

    pub(super) fn remove(&mut self, hash: &str) {
        self.total -= self.sizes.remove(hash).unwrap_or(0);
    }

    pub(super) fn contains(&self, hash: &str) -> bool {
        self.sizes.contains_key(hash)
    }

    /// Zero for an object that is not held.
    pub(super) fn size(&self, hash: &str) -> u64 {
        self.sizes.get(hash).copied().unwrap_or(0)
    }

    pub(super) fn total(&self) -> u64 {
        self.total
    }

    fn hashes(&self) -> impl Iterator<Item = &String> {
        self.sizes.keys()
    }
}

impl Shelf {
    pub(super) fn used(&self) -> u64 {
        self.objects.total()
    }

    /// While a record cannot be read, nothing can be shown to be unused.
    pub(super) fn has_unreadable(&self) -> bool {
        self.records.iter().any(|held| !held.readable)
    }
}

/// A store this process holds.
#[derive(Debug)]
pub(super) struct Store {
    dir: PathBuf,
    lock: File,
}

impl Store {
    /// Take `dir`, creating it when it is not there.
    pub(super) fn open(dir: &Path) -> Result<Self, OpenError> {
        let failed = |source| OpenError::Store {
            path: dir.to_path_buf(),
            source,
        };
        // Asked before anything is listed, created or changed.
        let must_be_ours = |path: PathBuf| match private::is_ours_if_present(&path) {
            Ok(true) => Ok(()),
            Ok(false) => Err(OpenError::Untrusted(path)),
            Err(e) => Err(failed(e)),
        };
        must_be_ours(dir.to_path_buf())?;
        let ours = dir.join(MARKER).is_file();
        if !ours {
            match fs::read_dir(dir) {
                Ok(mut entries) => {
                    if entries.next().is_some() {
                        return Err(OpenError::NotAStore(dir.to_path_buf()));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(failed(e)),
            }
        }
        private::create_dir(dir).map_err(failed)?;
        let dir = dir.canonicalize().map_err(failed)?;
        // Asked again of what is there now: another account may have made it
        // since the first look.
        must_be_ours(dir.clone())?;
        // Before anything goes in: what is made inside takes this on.
        private::restrict(&dir).map_err(failed)?;
        // Opening removes files from some of these, so none may lead elsewhere.
        for sub in [OBJECTS, RECORDS, TMP] {
            must_be_ours(dir.join(sub))?;
        }
        if let Ok(shards) = fs::read_dir(dir.join(OBJECTS)) {
            for shard in shards {
                must_be_ours(shard.map_err(failed)?.path())?;
            }
        }
        // Marked before anything else goes in, so that a start cut short still
        // leaves a directory the next one recognises.
        if !ours {
            private::file()
                .create(true)
                .truncate(true)
                .open(dir.join(MARKER))
                .and_then(|mut marker| {
                    writeln!(marker, "{{\"format\":{FORMAT}}}")?;
                    marker.sync_all()
                })
                .map_err(failed)?;
        }
        let lock = take_lock(&dir.join(LOCK)).map_err(|e| {
            if is_held_elsewhere(&e) {
                OpenError::InUse(dir.clone())
            } else {
                failed(e)
            }
        })?;
        let store = Self { dir, lock };
        for sub in [OBJECTS, RECORDS, TMP] {
            private::create_dir(&store.dir.join(sub)).map_err(failed)?;
        }
        Ok(store)
    }

    pub(super) fn dir(&self) -> &Path {
        &self.dir
    }

    fn record_path(&self, id: &str, extension: &str) -> PathBuf {
        self.dir.join(RECORDS).join(format!("{id}.{extension}"))
    }

    pub(super) fn object_path(&self, hash: &str) -> PathBuf {
        self.dir.join(OBJECTS).join(&hash[..2]).join(hash)
    }

    /// A new file under `tmp/`, readable by this account alone.
    pub(super) fn temporary(&self) -> io::Result<(PathBuf, File)> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = self.dir.join(TMP).join(name);
        let file = private::file().create_new(true).open(&path)?;
        Ok((path, file))
    }

    /// Write `bytes` at `path`, whole or not at all.
    fn place(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let (temporary, mut file) = self.temporary()?;
        let written = file
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| {
                drop(file);
                fs::rename(&temporary, path)
            });
        if written.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        written?;
        sync_parent(path)
    }

    /// Create the directory the object `hash` goes into.
    pub(super) fn make_shard(&self, hash: &str) -> io::Result<()> {
        private::create_dir(&self.dir.join(OBJECTS).join(&hash[..2]))
    }

    /// Give a synced temporary file its place as the object `hash`, in a
    /// directory that is there.
    pub(super) fn keep_object(&self, temporary: &Path, hash: &str) -> io::Result<()> {
        fs::rename(temporary, self.object_path(hash))
    }

    /// Make the names of newly stored objects durable.
    pub(super) fn sync_objects<'a>(
        &self,
        hashes: impl IntoIterator<Item = &'a String>,
    ) -> io::Result<()> {
        let shards: HashSet<PathBuf> = hashes
            .into_iter()
            .filter_map(|hash| self.object_path(hash).parent().map(Path::to_path_buf))
            .collect();
        for shard in &shards {
            sync_dir(shard)?;
        }
        if !shards.is_empty() {
            sync_dir(&self.dir.join(OBJECTS))?;
        }
        Ok(())
    }

    pub(super) fn remove_object(&self, hash: &str) -> io::Result<()> {
        ignore_missing(fs::remove_file(self.object_path(hash)))
    }

    /// Note that a job has started.
    pub(super) fn write_marker(&self, root: &Path, summary: &Summary) -> io::Result<()> {
        self.write(
            &self.record_path(&summary.id, UNFINISHED),
            &Record {
                format: FORMAT,
                root: root.display().to_string(),
                summary: summary.clone(),
                entries: Vec::new(),
            },
        )
    }

    /// Write a finished record and drop its job's marker.
    pub(super) fn write_record(&self, record: &Record) -> io::Result<()> {
        let id = &record.summary.id;
        self.write(&self.record_path(id, RECORD), record)?;
        ignore_missing(fs::remove_file(self.record_path(id, UNFINISHED)))
    }

    /// Note that a restore to `id` is about to change the folder, as what is to
    /// be said of it should it not finish.
    pub(super) fn begin_restore(&self, id: &str, begun: &Restore) -> io::Result<()> {
        self.write(&self.record_path(id, RESTORING), begun)
    }

    pub(super) fn end_restore(&self, id: &str) -> io::Result<()> {
        ignore_missing(fs::remove_file(self.record_path(id, RESTORING)))
    }

    /// The restores a previous process began and did not finish.
    pub(super) fn unfinished_restores(&self) -> io::Result<Vec<(String, Option<Restore>)>> {
        let mut found = Vec::new();
        for entry in fs::read_dir(self.dir.join(RECORDS))? {
            let path = entry?.path();
            let id = path.file_stem().and_then(|name| name.to_str());
            if let (Some(id), true) = (id, path.extension().is_some_and(|e| e == RESTORING)) {
                found.push((id.to_string(), read(&path).ok()));
            }
        }
        Ok(found)
    }

    /// Whether this account may make symbolic links. Windows reserves it.
    pub(super) fn can_make_links(&self) -> bool {
        #[cfg(windows)]
        {
            let probe = self.dir.join(TMP).join("link");
            let made = std::os::windows::fs::symlink_file("nowhere", &probe).is_ok();
            let _ = fs::remove_file(&probe);
            made
        }
        #[cfg(not(windows))]
        true
    }

    fn write(&self, path: &Path, record: &impl Serialize) -> io::Result<()> {
        let bytes = serde_json::to_vec(record).map_err(io::Error::other)?;
        self.place(path, &bytes)
    }

    pub(super) fn read_record(&self, id: &str) -> io::Result<Record> {
        read(&self.record_path(id, RECORD))
    }

    pub(super) fn remove_record(&self, id: &str) -> io::Result<()> {
        ignore_missing(fs::remove_file(self.record_path(id, RECORD)))?;
        ignore_missing(fs::remove_file(self.record_path(id, UNFINISHED)))
    }

    /// The objects the given records use.
    pub(super) fn used_by<'a>(
        &self,
        ids: impl IntoIterator<Item = &'a str>,
    ) -> io::Result<HashSet<String>> {
        let mut used = HashSet::new();
        for id in ids {
            for entry in self.read_record(id)?.entries {
                used.extend(entry.objects().iter().cloned());
            }
        }
        Ok(used)
    }

    /// Remove every object no record uses. Does nothing while a record cannot
    /// be read, and must not run while a job is storing objects.
    pub(super) fn sweep(&self, records: &[Held], objects: &mut Objects) -> io::Result<()> {
        if records.iter().any(|held| !held.readable) {
            return Ok(());
        }
        let used = self.used_by(records.iter().map(|held| held.summary.id.as_str()))?;
        let unused: Vec<String> = objects
            .hashes()
            .filter(|hash| !used.contains(*hash))
            .cloned()
            .collect();
        for hash in unused {
            self.remove_object(&hash)?;
            objects.remove(&hash);
        }
        Ok(())
    }

    /// Read what the store holds, after a process that may have died in the
    /// middle of writing it.
    pub(super) fn recover(&self) -> io::Result<Shelf> {
        for entry in fs::read_dir(self.dir.join(TMP))? {
            ignore_missing(fs::remove_file(entry?.path()))?;
        }

        let mut ids: HashMap<String, (bool, bool)> = HashMap::new();
        for entry in fs::read_dir(self.dir.join(RECORDS))? {
            let name = entry?.file_name();
            let Some((id, extension)) = name.to_str().and_then(|n| n.rsplit_once('.')) else {
                continue;
            };
            if super::check_id(id).is_err() {
                continue;
            }
            let found = ids.entry(id.to_string()).or_default();
            match extension {
                RECORD => found.0 = true,
                UNFINISHED => found.1 = true,
                _ => {}
            }
        }

        let mut records = Vec::new();
        for (id, (finished, unfinished)) in ids {
            if finished {
                records.push(self.held(&id));
                // The job got as far as its record; the marker is left over.
                ignore_missing(fs::remove_file(self.record_path(&id, UNFINISHED)))?;
            } else if unfinished {
                records.push(self.interrupted(&id)?);
            }
        }

        let mut objects = Objects::default();
        for shard in fs::read_dir(self.dir.join(OBJECTS))? {
            for object in fs::read_dir(shard?.path())? {
                let object = object?;
                if let Some(hash) = object.file_name().to_str() {
                    objects.insert(hash.to_string(), object.metadata()?.len());
                }
            }
        }

        self.sweep(&records, &mut objects)?;
        Ok(Shelf { records, objects })
    }

    /// A stored record, or a stand-in saying it cannot be read.
    fn held(&self, id: &str) -> Held {
        let path = self.record_path(id, RECORD);
        match read::<Record>(&path) {
            Ok(record) if record.format == FORMAT && record.summary.id == id => Held {
                summary: record.summary,
                readable: true,
            },
            other => {
                let why = match other {
                    Ok(record) => format!("it is written in format {}", record.format),
                    Err(e) => e.to_string(),
                };
                tracing::warn!("checkpoint record {} cannot be read: {why}; nothing is removed from the store until it is deleted", path.display());
                Held {
                    summary: stand_in(
                        id,
                        created_at(&path),
                        FailureReason::UnreadableRecord,
                        format!("this version cannot read the record: {why}"),
                    ),
                    readable: false,
                }
            }
        }
    }

    /// Turn the marker of a job that never finished into a failed record.
    fn interrupted(&self, id: &str) -> io::Result<Held> {
        let message = "the server stopped before the checkpoint finished".to_string();
        let marker = self.record_path(id, UNFINISHED);
        let record = match read::<Record>(&marker) {
            Ok(mut record) if record.format == FORMAT && record.summary.id == id => {
                record.summary.state = State::Failed;
                record.summary.failure = Some(Failure {
                    reason: FailureReason::Interrupted,
                    message,
                });
                record
            }
            _ => Record {
                format: FORMAT,
                root: String::new(),
                summary: stand_in(id, 0, FailureReason::Interrupted, message),
                entries: Vec::new(),
            },
        };
        self.write_record(&record)?;
        Ok(Held {
            summary: record.summary,
            readable: true,
        })
    }
}

fn stand_in(id: &str, created_at: u64, reason: FailureReason, message: String) -> Summary {
    Summary {
        id: id.to_string(),
        state: State::Failed,
        kind: Kind::Explicit,
        label: None,
        created_at,
        files: 0,
        bytes: 0,
        skipped: Vec::new(),
        failure: Some(Failure { reason, message }),
        restore: None,
    }
}

/// The start time of a record that does not parse as one of ours, if it says.
fn created_at(path: &Path) -> u64 {
    read::<serde_json::Value>(path)
        .ok()
        .and_then(|value| value["summary"]["created_at"].as_u64())
        .unwrap_or(0)
}

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    let bytes = fs::read(path)?;
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}

fn ignore_missing(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Open the lock file so that no second process can.
#[cfg(windows)]
fn take_lock(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    private::file()
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(path)
}

#[cfg(windows)]
fn is_held_elsewhere(error: &io::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    error.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
}

/// Open the lock file and lock it.
#[cfg(unix)]
fn take_lock(path: &Path) -> io::Result<File> {
    use std::os::fd::AsRawFd;
    let file = private::file().create(true).truncate(false).open(path)?;
    // SAFETY: the descriptor is open for the duration of the call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

#[cfg(unix)]
fn is_held_elsewhere(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::EWOULDBLOCK)
}

#[cfg(not(any(unix, windows)))]
fn take_lock(path: &Path) -> io::Result<File> {
    private::file().create(true).truncate(false).open(path)
}

#[cfg(not(any(unix, windows)))]
fn is_held_elsewhere(_error: &io::Error) -> bool {
    false
}

impl Drop for Store {
    fn drop(&mut self) {
        // Unlocked rather than left to the close: a process being spawned holds
        // a copy of every descriptor until it replaces itself, and that copy
        // would keep the lock taken.
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: the descriptor is open until this struct is gone.
            unsafe { libc::flock(self.lock.as_raw_fd(), libc::LOCK_UN) };
        }
        #[cfg(not(unix))]
        let _ = &self.lock;
    }
}

#[cfg(unix)]
fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

/// A directory cannot be opened for syncing here; the rename is journalled by
/// the filesystem.
#[cfg(not(unix))]
fn sync_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

fn sync_parent(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(parent) => sync_dir(parent),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_total_follows_the_objects_as_they_come_and_go() {
        let mut objects = Objects::default();
        objects.insert("a".to_string(), 3);
        objects.insert("b".to_string(), 4);
        assert_eq!(objects.total(), 7);
        objects.insert("a".to_string(), 3);
        assert_eq!(objects.total(), 7, "the same object counts once");
        objects.remove("a");
        objects.remove("missing");
        assert_eq!((objects.total(), objects.size("b")), (4, 4));
        assert!(!objects.contains("a"));
    }
}
