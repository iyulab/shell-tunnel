//! One checkpoint job.
//!
//! The folder is gone through once, storing whatever fits. If something did not
//! fit, older checkpoints are removed only when that is enough for all of it,
//! and what was left out is then read again and stored.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::beneath;
use super::store::{Entry, Guard, Held, Record, Stamp, FORMAT};
use super::walk::{walk, Found};
use super::{Failure, FailureReason, Inner, Kind, Progress, SkipReason, Skipped, State, Summary};
use crate::fs::sha256::Hasher;

/// A file whose modification time is this close to the previous checkpoint is
/// read again even when nothing about it looks different: the coarsest
/// filesystem time stamps move in steps of two seconds.
const RACY_MS: i128 = 2_000;

const READ_CHUNK: usize = 64 * 1024;

/// How many new objects are synced together, each held open until then, and on
/// how many threads. One at a time, waiting for the disk is most of the time a
/// first checkpoint of many small files takes.
const BATCH: usize = 64;
const SYNCERS: usize = 8;

/// How often a file that changes while being read is tried.
const ATTEMPTS: usize = 2;

/// Run the job and record how it ended.
///
/// `spared` is a checkpoint that is not removed to make room for this one.
pub(super) fn run(
    inner: &Inner,
    summary: &Summary,
    progress: &Progress,
    spared: Option<&str>,
) -> Summary {
    let mut job = Saving {
        spared,
        ..Saving::new(inner, progress)
    };
    match job.save(summary) {
        Ok(done) => done,
        Err(failure) => {
            job.discard();
            fail(inner, summary, failure)
        }
    }
}

/// What a checkpoint taken now would record and leave out, storing nothing.
pub(super) fn survey(inner: &Inner) -> Result<(Vec<Entry>, Vec<Skipped>), Failure> {
    let progress = Progress::default();
    let mut job = Saving {
        storing: false,
        ..Saving::new(inner, &progress)
    };
    let previous = job.previous()?;
    let mut seen = job.gather(&previous)?;
    seen.entries.sort_by(|a, b| a.path().cmp(b.path()));
    seen.skipped.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((seen.entries, seen.skipped))
}

/// Record a job that did not finish.
pub(super) fn fail(inner: &Inner, summary: &Summary, failure: Failure) -> Summary {
    let mut failed = summary.clone();
    failed.state = State::Failed;
    failed.failure = Some(failure);
    let record = Record {
        format: FORMAT,
        root: inner.root.display().to_string(),
        summary: failed.clone(),
        entries: Vec::new(),
    };
    // When even this cannot be written the marker stays, and the next start
    // reads it as interrupted.
    if let Err(e) = inner.store.write_record(&record) {
        tracing::warn!(
            "checkpoint {} failed and could not be recorded: {e}",
            failed.id
        );
    }
    let records = {
        let mut locked = inner.lock();
        locked.shelf.records.push(Held {
            summary: failed.clone(),
            readable: true,
        });
        locked.shelf.records.clone()
    };
    // Older failures make way; a failure never costs a good checkpoint.
    let older = removal_order(&records, &[&failed.id])
        .into_iter()
        .filter(|(_, state)| *state == State::Failed)
        .take(over_count(&records, inner.limits.keep));
    for (id, _) in older {
        forget(inner, &id);
    }
    failed
}

/// How many records there are past the number kept. One that cannot be read
/// takes no place: it must not push out a checkpoint that can be used.
fn over_count(records: &[Held], keep: usize) -> usize {
    records
        .iter()
        .filter(|held| held.readable)
        .count()
        .saturating_sub(keep)
}

/// Remove a record the limits no longer have room for. The job's own outcome is
/// already decided, so a removal that fails is reported and left.
fn forget(inner: &Inner, id: &str) {
    if let Err(e) = inner.forget(id) {
        tracing::warn!("checkpoint {id} could not be removed: {e}");
    }
}

/// How storing one file ended.
enum Captured {
    /// Its content is in the store.
    Held(Kept),
    /// It does not fit as things stand.
    NoRoom {
        hash: String,
        size: u64,
    },
    Skip(SkipReason),
}

/// A file whose content is stored.
struct Kept {
    stamp: Stamp,
    guard: Guard,
    hash: String,
}

/// The newest ready checkpoint of the same folder.
struct Previous {
    /// When it was started, in Unix milliseconds.
    taken: u64,
    /// Its entries by path.
    files: HashMap<String, Entry>,
}

struct Saving<'a> {
    inner: &'a Inner,
    progress: &'a Progress,
    /// Objects this job added, to be taken out again if it fails.
    added: Vec<String>,
    /// The last of them, written and not yet synced, so not yet in their place.
    waiting_for_disk: Vec<(Staged, String)>,
    /// The directories for objects this job has seen to.
    shards: HashSet<String>,
    /// Whether content goes into the store, or is only read and hashed.
    storing: bool,
    /// A checkpoint that stays whatever the limits say: the one being restored.
    spared: Option<&'a str>,
}

/// What going through the folder once found.
#[derive(Default)]
struct Gathered {
    entries: Vec<Entry>,
    skipped: Vec<Skipped>,
    /// Files that did not fit, and where they are.
    waiting: Vec<(String, PathBuf)>,
    /// The content they hold, and its size.
    needed: HashMap<String, u64>,
}

impl<'a> Saving<'a> {
    fn new(inner: &'a Inner, progress: &'a Progress) -> Self {
        Self {
            inner,
            progress,
            added: Vec::new(),
            waiting_for_disk: Vec::new(),
            shards: HashSet::new(),
            storing: true,
            spared: None,
        }
    }

    fn save(&mut self, summary: &Summary) -> Result<Summary, Failure> {
        let previous = self.previous()?;
        let Gathered {
            mut entries,
            mut skipped,
            waiting,
            needed,
        } = self.gather(&previous)?;

        if !waiting.is_empty() {
            self.settle()?;
            self.make_room(&entries, &needed)?;
            for (path, location) in waiting {
                match self.capture(&location)? {
                    Captured::Held(kept) => entries.push(self.entry(path, kept)),
                    // It grew since it was measured.
                    Captured::NoRoom { .. } => skipped.push(Skipped {
                        path,
                        reason: SkipReason::Unstable,
                    }),
                    Captured::Skip(reason) => skipped.push(Skipped { path, reason }),
                }
            }
        }

        entries.sort_by(|a, b| a.path().cmp(b.path()));
        skipped.sort_by(|a, b| a.path.cmp(&b.path));
        let mut done = summary.clone();
        done.state = State::Ready;
        done.files = self.progress.files.load(Ordering::Relaxed);
        done.bytes = self.progress.bytes.load(Ordering::Relaxed);
        done.skipped = skipped;

        // Every object is synced, their names next, and only then the record
        // that says they can be relied on.
        self.settle()?;
        self.inner.store.sync_objects(&self.added)?;
        self.inner.store.write_record(&Record {
            format: FORMAT,
            root: self.inner.root.display().to_string(),
            summary: done.clone(),
            entries,
        })?;
        self.inner.lock().shelf.records.push(Held {
            summary: done.clone(),
            readable: true,
        });
        self.keep_to_count(&done.id);
        Ok(done)
    }

    /// Go through the folder once.
    fn gather(&mut self, previous: &Option<Previous>) -> Result<Gathered, Failure> {
        let Gathered {
            mut entries,
            mut skipped,
            mut waiting,
            mut needed,
        } = Gathered::default();
        let root = self.inner.root.clone();
        walk(&root, &mut skipped, |found, skipped| {
            match found {
                Found::Dir { path, guard } => entries.push(Entry::Dir { path, guard }),
                Found::Link { path, target, kind } => {
                    entries.push(Entry::Link { path, target, kind })
                }
                Found::File {
                    path,
                    location,
                    meta,
                } => {
                    let captured = match self.unchanged(previous, &path, &location, &meta) {
                        Some(kept) => Captured::Held(kept),
                        None => self.capture(&location)?,
                    };
                    match captured {
                        Captured::Held(kept) => entries.push(self.entry(path, kept)),
                        Captured::NoRoom { hash, size } => {
                            needed.insert(hash, size);
                            waiting.push((path, location));
                        }
                        Captured::Skip(reason) => skipped.push(Skipped { path, reason }),
                    }
                }
            }
            Ok::<(), Stop>(())
        })
        .map_err(Failure::from)?;
        Ok(Gathered {
            entries,
            skipped,
            waiting,
            needed,
        })
    }

    fn entry(&self, path: String, kept: Kept) -> Entry {
        self.progress.files.fetch_add(1, Ordering::Relaxed);
        self.progress
            .bytes
            .fetch_add(kept.stamp.size, Ordering::Relaxed);
        Entry::File {
            path,
            stamp: kept.stamp,
            guard: kept.guard,
            objects: vec![kept.hash],
        }
    }

    /// The newest ready checkpoint, when it is of this folder.
    fn previous(&self) -> Result<Option<Previous>, Failure> {
        let newest = {
            let locked = self.inner.lock();
            locked
                .shelf
                .records
                .iter()
                .filter(|held| held.readable && held.summary.state == State::Ready)
                .map(|held| (held.summary.created_at, held.summary.id.clone()))
                .max()
        };
        let Some((taken, id)) = newest else {
            return Ok(None);
        };
        let record = self.inner.store.read_record(&id)?;
        if record.root != self.inner.root.display().to_string() {
            return Ok(None);
        }
        let files = record
            .entries
            .into_iter()
            .map(|entry| (entry.path().to_string(), entry))
            .collect();
        Ok(Some(Previous { taken, files }))
    }

    /// The previous checkpoint's content for a file that shows no sign of
    /// having changed since.
    fn unchanged(
        &self,
        previous: &Option<Previous>,
        path: &str,
        location: &Path,
        meta: &Metadata,
    ) -> Option<Kept> {
        let Previous { taken, files } = previous.as_ref()?;
        let Entry::File { stamp, objects, .. } = files.get(path)? else {
            return None;
        };
        #[cfg(windows)]
        let (now, guard) = {
            let (identity, guard) = beneath::identity_at(location)?;
            (stamp_of(meta, identity), guard)
        };
        #[cfg(not(windows))]
        let (now, guard) = {
            let _ = location;
            (stamp_of(meta), guard_of(meta))
        };
        let settled = modified_ms(&now) + RACY_MS < i128::from(*taken);
        let [hash] = objects.as_slice() else {
            return None;
        };
        let within_limit = now.size <= self.inner.limits.max_file_bytes;
        let stored = self.inner.lock().shelf.objects.contains(hash);
        (now == *stamp && settled && within_limit && stored).then(|| Kept {
            stamp: now,
            guard,
            hash: hash.clone(),
        })
    }

    /// Read one file into the store.
    fn capture(&mut self, location: &Path) -> Result<Captured, Stop> {
        for _ in 0..ATTEMPTS {
            if let Some(captured) = self.read_once(location, || ())? {
                return Ok(captured);
            }
        }
        Ok(Captured::Skip(SkipReason::Unstable))
    }

    /// `None` when the file changed while it was being read. `after_reading`
    /// runs between the last read and the check, which is where a test makes
    /// a file change.
    fn read_once(
        &mut self,
        location: &Path,
        after_reading: impl FnOnce(),
    ) -> Result<Option<Captured>, Stop> {
        let skip = |reason| Ok(Some(Captured::Skip(reason)));
        let mut source = match beneath::open_file(&self.inner.root, location) {
            Ok(source) => source,
            Err(reason) => return skip(reason),
        };
        let Ok(before) = source.metadata() else {
            return skip(SkipReason::Unreadable);
        };
        let started = stamp_of_open(&before, &source);
        if !before.is_file() {
            return skip(SkipReason::Unsupported);
        }
        #[cfg(unix)]
        if is_foreign_hard_link(&before, &self.inner.root) {
            return skip(SkipReason::ForeignHardLink);
        }
        let limit = self.inner.limits.max_file_bytes;
        if before.len() > limit {
            return skip(SkipReason::TooLarge);
        }

        // Written while hashing, unless it cannot fit anyway: what the store
        // holds, plus the file being written, stays within the limit.
        let room = {
            let locked = self.inner.lock();
            self.inner
                .limits
                .max_bytes
                .saturating_sub(locked.shelf.used())
        };
        let mut staged = if self.storing && before.len() <= room {
            Some(Staged::new(&self.inner.store)?)
        } else {
            None
        };

        let mut hasher = Hasher::new();
        let mut buffer = vec![0_u8; READ_CHUNK];
        let mut size = 0_u64;
        loop {
            let read = match source.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return skip(SkipReason::Unreadable),
            };
            size += read as u64;
            if size > limit {
                return skip(SkipReason::TooLarge);
            }
            hasher.update(&buffer[..read]);
            if size > room {
                staged = None;
            }
            if let Some(staged) = staged.as_mut() {
                staged.file.write_all(&buffer[..read])?;
            }
        }
        after_reading();

        let Ok(after) = source.metadata() else {
            return skip(SkipReason::Unreadable);
        };
        let stamp = stamp_of_open(&after, &source);
        if stamp != started || stamp.size != size {
            return Ok(None);
        }

        let Some(guard) = guard_of_open(&after, &source) else {
            return skip(SkipReason::Unreadable);
        };
        let hash = hasher.finish();
        let kept = Kept {
            stamp,
            guard,
            hash: hash.clone(),
        };
        if !self.storing || self.inner.lock().shelf.objects.contains(&hash) {
            return Ok(Some(Captured::Held(kept)));
        }
        let Some(staged) = staged else {
            return Ok(Some(Captured::NoRoom { hash, size }));
        };
        self.inner.lock().shelf.objects.insert(hash.clone(), size);
        self.added.push(hash.clone());
        self.waiting_for_disk.push((staged, hash));
        if self.waiting_for_disk.len() >= BATCH {
            self.settle()?;
        }
        Ok(Some(Captured::Held(kept)))
    }

    /// Put what was written in its place, once it is on disk: an object found
    /// there after a crash has to be whole.
    fn settle(&mut self) -> io::Result<()> {
        let batch = std::mem::take(&mut self.waiting_for_disk);
        sync_all(&batch)?;
        for (staged, hash) in batch {
            let shard = &hash[..2];
            if !self.shards.contains(shard) {
                self.inner.store.make_shard(&hash)?;
                self.shards.insert(shard.to_string());
            }
            staged.keep(&self.inner.store, &hash)?;
        }
        Ok(())
    }

    /// Remove older checkpoints until `needed` fits — or, when removing every
    /// one that may be removed would not be enough, none of them.
    fn make_room(
        &mut self,
        entries: &[Entry],
        needed: &HashMap<String, u64>,
    ) -> Result<(), Failure> {
        let shelf = self.inner.lock().shelf.clone();
        let required: u64 = needed
            .iter()
            .filter(|(hash, _)| !shelf.objects.contains(hash))
            .map(|(_, size)| size)
            .sum();
        let max = self.inner.limits.max_bytes;
        let full = || {
            Failure {
            reason: FailureReason::StoreFull,
            message: format!(
                "the checkpoint needs {required} more bytes than are free within the store's limit of {max}, and removing older checkpoints would not make enough room"
            ),
        }
        };
        // Nothing can be shown to be unused, so removing would free nothing.
        if shelf.has_unreadable() {
            return Err(full());
        }

        let mut holders: HashMap<String, usize> = HashMap::new();
        let mut uses: HashMap<String, HashSet<String>> = HashMap::new();
        for held in &shelf.records {
            let id = held.summary.id.clone();
            let used = self.inner.store.used_by([id.as_str()])?;
            for hash in &used {
                *holders.entry(hash.clone()).or_default() += 1;
            }
            uses.insert(id, used);
        }
        let job: HashSet<&str> = entries
            .iter()
            .flat_map(|entry| entry.objects())
            .map(String::as_str)
            .chain(needed.keys().map(String::as_str))
            .collect();

        let mut used = shelf.used();
        let mut chosen = Vec::new();
        let mut freed = Vec::new();
        let spared: Vec<&str> = self.spared.into_iter().collect();
        for id in removal_order(&shelf.records, &spared)
            .into_iter()
            .filter(|(_, state)| *state == State::Ready)
            .map(|(id, _)| id)
        {
            if used + required <= max {
                break;
            }
            for hash in uses.get(&id).into_iter().flatten() {
                let Some(count) = holders.get_mut(hash) else {
                    continue;
                };
                *count -= 1;
                if *count == 0 && !job.contains(hash.as_str()) {
                    used -= shelf.objects.size(hash);
                    freed.push(hash.clone());
                }
            }
            chosen.push(id);
        }
        if used + required > max {
            return Err(full());
        }

        for id in &chosen {
            self.inner.forget(id)?;
        }
        for hash in &freed {
            self.inner.store.remove_object(hash)?;
            self.inner.lock().shelf.objects.remove(hash);
        }
        Ok(())
    }

    /// Remove the oldest checkpoints past the number kept. The checkpoint is
    /// already saved, so a removal that fails is reported and left.
    fn keep_to_count(&self, newest: &str) {
        let records = self.inner.lock().shelf.records.clone();
        let over = over_count(&records, self.inner.limits.keep);
        if over == 0 {
            return;
        }
        let spared: Vec<&str> = self.spared.into_iter().chain([newest]).collect();
        for (id, _) in removal_order(&records, &spared).into_iter().take(over) {
            forget(self.inner, &id);
        }
        if let Err(e) = self.inner.sweep() {
            tracing::warn!("unused checkpoint content could not be removed: {e}");
        }
    }

    /// Take out what a failed job added.
    fn discard(&mut self) {
        self.waiting_for_disk.clear();
        for hash in self.added.drain(..) {
            match self.inner.store.remove_object(&hash) {
                Ok(()) => {
                    self.inner.lock().shelf.objects.remove(&hash);
                }
                Err(e) => tracing::warn!("checkpoint content could not be removed: {e}"),
            }
        }
    }
}

/// The checkpoints that may be removed, first to go first: failed ones, then
/// automatic ones, then the rest, each oldest first. The most recent explicit
/// checkpoint that is ready is not among them, nor is any of `spared`, nor a
/// record that cannot be read.
fn removal_order(records: &[Held], spared: &[&str]) -> Vec<(String, State)> {
    let latest_explicit = records
        .iter()
        .map(|held| &held.summary)
        .filter(|s| s.state == State::Ready && s.kind == Kind::Explicit)
        .max_by_key(|s| s.created_at)
        .map(|s| s.id.as_str());
    let mut candidates: Vec<&Summary> = records
        .iter()
        .filter(|held| held.readable)
        .map(|held| &held.summary)
        .filter(|s| Some(s.id.as_str()) != latest_explicit && !spared.contains(&s.id.as_str()))
        .collect();
    candidates.sort_by_key(|s| {
        let rank = match (s.state, s.kind) {
            (State::Failed, _) => 0,
            (_, Kind::Auto) => 1,
            (_, Kind::Explicit) => 2,
        };
        (rank, s.created_at)
    });
    candidates
        .into_iter()
        .map(|s| (s.id.clone(), s.state))
        .collect()
}

/// A temporary file that is removed unless it becomes an object.
struct Staged {
    path: PathBuf,
    file: File,
    kept: bool,
}

impl Staged {
    fn new(store: &super::store::Store) -> io::Result<Self> {
        let (path, file) = store.temporary()?;
        Ok(Self {
            path,
            file,
            kept: false,
        })
    }

    /// Only what is synced may be kept.
    fn keep(mut self, store: &super::store::Store, hash: &str) -> io::Result<()> {
        store.keep_object(&self.path, hash)?;
        self.kept = true;
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.kept {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Sync every file, several at a time, and answer with the first failure.
fn sync_all(batch: &[(Staged, String)]) -> io::Result<()> {
    let next = AtomicUsize::new(0);
    let sync = || -> io::Result<()> {
        while let Some((staged, _)) = batch.get(next.fetch_add(1, Ordering::Relaxed)) {
            staged.file.sync_all()?;
        }
        Ok(())
    };
    std::thread::scope(|threads| {
        // Where no thread can be had, this one does the rest by itself.
        let others: Vec<_> = (1..SYNCERS.min(batch.len()))
            .map_while(|_| std::thread::Builder::new().spawn_scoped(threads, sync).ok())
            .collect();
        let mut result = sync();
        for other in others {
            let ended = other.join();
            let ended = ended.unwrap_or_else(|_| Err(io::Error::other("syncing panicked")));
            result = result.and(ended);
        }
        result
    })
}

/// Why a job cannot go on: the store, or the folder itself, failed.
struct Stop(io::Error);

impl From<io::Error> for Stop {
    fn from(error: io::Error) -> Self {
        Stop(error)
    }
}

impl From<Stop> for Failure {
    fn from(stop: Stop) -> Self {
        Failure::from(stop.0)
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        let reason = if crate::fs::platform::is_out_of_space(&error) {
            FailureReason::StoreFull
        } else {
            FailureReason::Io
        };
        Failure {
            reason,
            message: error.to_string(),
        }
    }
}

/// The stamp of a file that is open.
fn stamp_of_open(meta: &Metadata, file: &File) -> Stamp {
    #[cfg(windows)]
    return stamp_of(meta, beneath::identity(file));
    #[cfg(not(windows))]
    {
        let _ = file;
        stamp_of(meta)
    }
}

fn stamp_of(meta: &Metadata, #[cfg(windows)] identity: beneath::Identity) -> Stamp {
    let modified = meta
        .modified()
        .ok()
        .map(|at| match at.duration_since(std::time::UNIX_EPOCH) {
            Ok(after) => (after.as_secs() as i64, after.subsec_nanos()),
            // Before 1970: whole seconds back, then forward by the rest.
            Err(before) => {
                let before = before.duration();
                let nanos = before.subsec_nanos();
                if nanos == 0 {
                    (-(before.as_secs() as i64), 0)
                } else {
                    (-(before.as_secs() as i64) - 1, 1_000_000_000 - nanos)
                }
            }
        })
        .unwrap_or((0, 0));
    #[cfg(unix)]
    let (changed, file) = {
        use std::os::unix::fs::MetadataExt;
        (Some((meta.ctime(), meta.ctime_nsec())), Some(meta.ino()))
    };
    #[cfg(windows)]
    let (changed, file) = identity;
    #[cfg(not(any(unix, windows)))]
    let (changed, file) = (None, None);
    Stamp {
        size: meta.len(),
        modified,
        changed,
        file,
    }
}

/// A file with another name elsewhere, owned by someone other than the owner
/// of the folder: whoever can write in the folder can make such a name for a
/// file they cannot read, and a server that can would copy it for them.
#[cfg(unix)]
fn is_foreign_hard_link(file: &Metadata, folder: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(folder).map_or(true, |folder| {
        foreign(file.nlink(), file.uid(), folder.uid())
    })
}

#[cfg(unix)]
fn foreign(names: u64, file_owner: u32, folder_owner: u32) -> bool {
    names > 1 && file_owner != folder_owner
}

fn modified_ms(stamp: &Stamp) -> i128 {
    i128::from(stamp.modified.0) * 1_000 + i128::from(stamp.modified.1 / 1_000_000)
}

#[cfg(unix)]
fn guard_of(meta: &Metadata) -> Guard {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    Guard {
        mode: Some(meta.permissions().mode() & 0o777),
        owner: Some((meta.uid(), meta.gid())),
        ..Guard::default()
    }
}

#[cfg(not(any(unix, windows)))]
fn guard_of(_meta: &Metadata) -> Guard {
    Guard::default()
}

/// `None` when the file would not say: recorded without it, it would come back
/// open to whoever its directory lets in.
#[cfg(windows)]
fn guard_of_open(_meta: &Metadata, file: &fs::File) -> Option<Guard> {
    Some(Guard {
        access: super::access::if_kept(file).ok()?,
        ..Guard::default()
    })
}

#[cfg(not(windows))]
fn guard_of_open(meta: &Metadata, _file: &fs::File) -> Option<Guard> {
    Some(guard_of(meta))
}

/// The same, of a directory.
#[cfg(windows)]
pub(super) fn guard_of_dir(_meta: &Metadata, location: &Path) -> Option<Guard> {
    beneath::dir_guard_at(location)
}

#[cfg(not(windows))]
pub(super) fn guard_of_dir(meta: &Metadata, _location: &Path) -> Option<Guard> {
    Some(guard_of(meta))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::{Checkpoints, Settings};

    fn held(id: &str, state: State, kind: Kind, created_at: u64) -> Held {
        Held {
            summary: Summary {
                id: id.to_string(),
                state,
                kind,
                label: None,
                created_at,
                files: 0,
                bytes: 0,
                skipped: Vec::new(),
                failure: None,
                restore: None,
            },
            readable: true,
        }
    }

    #[test]
    fn failed_then_automatic_then_oldest_go_and_the_latest_explicit_stays() {
        let mut records = vec![
            held("old", State::Ready, Kind::Explicit, 1),
            held("auto", State::Ready, Kind::Auto, 2),
            held("latest", State::Ready, Kind::Explicit, 3),
            held("newer-auto", State::Ready, Kind::Auto, 4),
            held("failed", State::Failed, Kind::Explicit, 5),
            held("unknown", State::Failed, Kind::Explicit, 0),
        ];
        records[5].readable = false;

        let order: Vec<String> = removal_order(&records, &["newer-auto"])
            .into_iter()
            .map(|(id, _)| id)
            .collect();

        assert_eq!(order, ["failed", "auto", "old"]);
    }

    /// A store of its own, with an empty folder at `work`.
    fn fixture(max_bytes: u64) -> (tempfile::TempDir, Checkpoints) {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("work");
        fs::create_dir(&root).expect("mkdir");
        let checkpoints = checkpoints_of(root, &dir, max_bytes);
        (dir, checkpoints)
    }

    fn checkpoints_of(root: PathBuf, dir: &tempfile::TempDir, max_bytes: u64) -> Checkpoints {
        Checkpoints::open(Settings {
            root,
            store: dir.path().join("store"),
            keep: 1,
            max_bytes,
            max_file_bytes: None,
        })
        .expect("open")
    }

    /// procfs reports a size of zero for files that hold something, which is
    /// the one deterministic way to have more arrive than was measured.
    #[cfg(target_os = "linux")]
    #[test]
    fn reading_stops_at_the_limit_whatever_the_file_said_its_size_was() {
        let dir = tempfile::tempdir().expect("tempdir");
        let checkpoints = checkpoints_of(PathBuf::from("/proc/self"), &dir, 1);
        let status = checkpoints.inner.root.join("status");
        let progress = Progress::default();
        let mut job = Saving::new(&checkpoints.inner, &progress);

        let read = job
            .read_once(&status, || ())
            .unwrap_or_else(|stop| panic!("{}", stop.0));

        assert!(matches!(read, Some(Captured::Skip(SkipReason::TooLarge))));
    }

    /// A link to a directory that needs no privilege to make.
    fn link_directory(target: &Path, link: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).expect("symlink");
        #[cfg(windows)]
        {
            let made = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .expect("mklink");
            assert!(made.status.success(), "{made:?}");
        }
    }

    /// What a walk listed as a file can be something else by the time it is
    /// opened: a directory on the way swapped for a link out of the folder.
    #[test]
    fn a_file_now_reached_through_a_link_is_not_read() {
        let (dir, checkpoints) = fixture(1024);
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).expect("mkdir");
        fs::write(outside.join("private"), b"private").expect("write");
        let root = checkpoints.inner.root.clone();
        link_directory(&outside, &root.join("swapped"));
        let progress = Progress::default();
        let mut job = Saving::new(&checkpoints.inner, &progress);

        let read = job
            .read_once(&root.join("swapped").join("private"), || ())
            .unwrap_or_else(|stop| panic!("{}", stop.0));

        assert!(matches!(read, Some(Captured::Skip(SkipReason::Unstable))));
        assert!(checkpoints.inner.lock().shelf.objects.total() == 0);
    }

    #[test]
    fn a_file_now_replaced_by_a_link_is_not_read() {
        let (dir, checkpoints) = fixture(1024);
        fs::write(dir.path().join("private"), b"private").expect("write");
        let root = checkpoints.inner.root.clone();
        let target = dir.path().join("private");
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, root.join("swapped")).expect("symlink");
        // Needs developer mode or the privilege to make links, as the tree
        // removal tests do.
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(target, root.join("swapped")).expect("symlink");
        let progress = Progress::default();
        let mut job = Saving::new(&checkpoints.inner, &progress);

        let read = job
            .read_once(&root.join("swapped"), || ())
            .unwrap_or_else(|stop| panic!("{}", stop.0));

        assert!(matches!(read, Some(Captured::Skip(SkipReason::Unstable))));
        assert!(checkpoints.inner.lock().shelf.objects.total() == 0);
    }

    #[cfg(unix)]
    #[test]
    fn only_another_owners_file_with_a_second_name_is_foreign() {
        assert!(foreign(2, 0, 1000));
        assert!(!foreign(1, 0, 1000), "a file with one name is the folder's");
        assert!(!foreign(2, 1000, 1000), "links among one owner's files");
    }

    #[test]
    fn a_file_that_changes_while_it_is_read_is_not_taken_as_read() {
        let (dir, checkpoints) = fixture(1024);
        let file = checkpoints.inner.root.join("log");
        fs::write(&file, b"one").expect("write");
        let progress = Progress::default();
        let mut job = Saving::new(&checkpoints.inner, &progress);

        let torn = job
            .read_once(&file, || fs::write(&file, b"one two").expect("append"))
            .unwrap_or_else(|stop| panic!("{}", stop.0));

        assert!(torn.is_none());
        assert!(checkpoints.inner.lock().shelf.objects.total() == 0);
        assert_eq!(
            fs::read_dir(dir.path().join("store/tmp"))
                .expect("tmp")
                .count(),
            0
        );
    }
}
