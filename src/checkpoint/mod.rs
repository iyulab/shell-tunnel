//! Checkpoints: a folder's tree saved into a store, so that it can be brought
//! back to a point a caller chose.
//!
//! The folder and the store are fixed when the server starts. Content is kept
//! once per distinct file content, named by its SHA-256; a checkpoint is a
//! record listing what each path held. A record says `ready` only after every
//! object it names is on disk.
//!
//! Going back to one saves the folder first, so that it can be undone, and
//! changes nothing that was not saved.
//!
//! One job at a time. Whatever could not be saved is listed on the checkpoint
//! rather than left out in silence.
//!
//! Two limits bound the store, both chosen by the operator: how many
//! checkpoints are kept, and how many bytes of content. Older checkpoints are
//! removed to stay within them — failed ones first, then automatic ones, then
//! the oldest — but the most recent explicit one is never removed to make
//! room, and nothing is removed for a checkpoint that would not fit anyway.

#[cfg(windows)]
mod access;
mod beneath;
mod create;
mod place;
mod private;
mod restore;
mod store;
mod walk;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

use store::{Entry, Record, Shelf, Store};

/// What a token must hold to take, read and remove checkpoints.
pub const CAPABILITY: &str = "checkpoint";

/// What a token must hold to bring the folder back to one.
pub const RESTORE_CAPABILITY: &str = "checkpoint.restore";

/// What the operator chose at startup.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The folder checkpoints are taken of.
    pub root: PathBuf,
    /// Where they are kept; outside `root` and not containing it.
    pub store: PathBuf,
    /// How many checkpoints are kept.
    pub keep: usize,
    /// How many bytes of file content the store holds.
    pub max_bytes: u64,
    /// The largest file a checkpoint includes. `None`: whatever fits the store.
    pub max_file_bytes: Option<u64>,
}

/// Why checkpoints could not be set up.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("{0} must be at least 1: at zero every checkpoint would be refused")]
    ZeroLimit(&'static str),
    #[error("the folder {} cannot be used: {source}", path.display())]
    Root {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("the store {} and the folder {} overlap; the store must be outside the folder and not contain it", store.display(), root.display())]
    Overlap { root: PathBuf, store: PathBuf },
    #[error("{} holds other files; the store must be an empty directory or one this server made", .0.display())]
    NotAStore(PathBuf),
    #[error("{} is a link, or belongs to another account; the store must be a directory of this server's own", .0.display())]
    Untrusted(PathBuf),
    #[error("the store {} is in use by another process", .0.display())]
    InUse(PathBuf),
    #[error("the store {} cannot be used: {source}", path.display())]
    Store {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// The longest label a checkpoint takes, in characters.
///
/// A label is repeated in every listing and kept in the record, which the
/// limit on saved content does not count.
pub const MAX_LABEL_CHARS: usize = 200;

/// Why a request about a checkpoint was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CheckpointError {
    #[error("a checkpoint job is already running; wait for it to finish")]
    Busy,
    #[error("no checkpoint with that id; it may have been deleted, or removed to stay within the limits")]
    NotFound,
    #[error("that is not a checkpoint id")]
    BadId,
    #[error("a label is at most {MAX_LABEL_CHARS} characters")]
    LabelTooLong,
    #[error("that checkpoint is not ready, so there is nothing to restore")]
    NotReady,
    #[error("that checkpoint was taken of another folder")]
    OtherFolder,
    #[error("{0:?} is not a path inside the folder; name it relative to the folder, with / between the names")]
    BadPath(String),
    #[error("{0:?} is neither in the checkpoint nor in the folder")]
    NoSuchPath(String),
    #[error("the store could not be used: {0}")]
    Io(String),
}

/// Where a checkpoint is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Creating,
    Ready,
    Failed,
    /// Ready, and a restore to it is running. Never stored.
    Restoring,
}

/// Who asked for a checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A caller asked for it.
    Explicit,
    /// The server took it on its own before changing the folder.
    Auto,
}

/// Why a checkpoint failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    /// It does not fit within the store's limit, or the disk is full.
    StoreFull,
    /// The server stopped before it finished.
    Interrupted,
    /// The folder or the store could not be read or written.
    Io,
    /// Its record was written by a version this one cannot read, or is damaged.
    UnreadableRecord,
}

/// How a checkpoint failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    pub reason: FailureReason,
    pub message: String,
}

/// Why a path is not in a checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// Larger than the per-file limit.
    TooLarge,
    /// It kept changing while it was being read.
    Unstable,
    /// It could not be opened or listed. For a directory, nothing under it is
    /// in the checkpoint.
    Unreadable,
    /// Not a file, directory or link: a pipe, a socket, a device.
    Unsupported,
    /// Its name, or a link's target, is not valid Unicode.
    NotUtf8,
    /// The staging folder of uploads in progress.
    UploadStaging,
    /// Unix: a file with a second name elsewhere, owned by someone other than
    /// the folder's owner.
    ForeignHardLink,
}

/// One path a checkpoint does not hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skipped {
    /// Relative to the folder, with `/` separators.
    pub path: String,
    pub reason: SkipReason,
}

/// What a caller sees of one checkpoint. Content hashes are never part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub id: String,
    pub state: State,
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// When it was started, in Unix milliseconds. No two share a value.
    pub created_at: u64,
    /// Files saved — while `creating`, saved so far.
    pub files: u64,
    /// Their total size.
    pub bytes: u64,
    /// What is not in it, sorted by path.
    pub skipped: Vec<Skipped>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<Failure>,
    /// The last restore to it, once that has ended. A dry run is forgotten when
    /// the server stops.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore: Option<Restore>,
}

/// How a restore ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Everything but what is `kept` is as the checkpoint has it.
    #[default]
    Completed,
    /// Some of it is not; see `failed` and `message`.
    Failed,
    /// It was cut short, and how far it got is not known: the counts and lists
    /// are empty.
    Interrupted,
}

/// What a restore did — or, for a dry run, would do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Restore {
    pub outcome: Outcome,
    pub dry_run: bool,
    /// The checkpoint taken of the folder first. Restoring that one undoes this
    /// restore. A dry run takes none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_checkpoint_id: Option<String>,
    /// Files, directories and links put in place.
    pub written: u64,
    /// Files, directories and links taken away. One that changes kind is
    /// counted in both.
    pub removed: u64,
    /// What was left as it is, sorted by path.
    pub kept: Vec<Kept>,
    /// What should have changed and could not, sorted by path.
    pub failed: Vec<Failed>,
    /// Why nothing was done, or that it was cut short.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Why a restore leaves a path as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeptReason {
    /// It is there now and a checkpoint could not hold it, so changing it
    /// could not be undone. For a directory, this goes for all it holds.
    CannotBeSaved,
    /// The checkpoint lists it as something it could not hold.
    NotInCheckpoint,
    /// A directory that has something kept in it.
    HoldsKept,
    /// What should be its directory is something else, which was not among the
    /// paths asked for.
    ParentNotADirectory,
    /// Windows: a symbolic link, which this server's account may not make.
    LinkPrivilege,
    /// A directory that is someone else's than when it was saved, and that this
    /// server cannot give back: they could open what is put into it. This goes
    /// for all it holds.
    BelongsToAnother,
}

/// One path a restore leaves as it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kept {
    /// Relative to the folder, with `/` separators.
    pub path: String,
    pub reason: KeptReason,
}

/// Why a path could not be restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailedReason {
    /// The store no longer has its content whole.
    Damaged,
    /// It is not what it was when the folder was saved first, so there is no
    /// copy of what is there now.
    Changed,
    /// Another program has it open.
    InUse,
    /// The server's account may not change it.
    Denied,
    /// A directory that has something in it that was not removed.
    NotEmpty,
    /// Reading or writing failed in some other way.
    Io,
}

/// One path a restore could not bring back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failed {
    /// Relative to the folder, with `/` separators.
    pub path: String,
    pub reason: FailedReason,
}

/// The limits in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Limits {
    pub keep: usize,
    pub max_bytes: u64,
    pub max_file_bytes: u64,
}

/// How full the store is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Usage {
    pub checkpoints: usize,
    /// Bytes of file content held. Records are not counted.
    pub bytes: u64,
}

/// The folder, the store, the limits and how full it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub root: String,
    pub store: String,
    pub limits: Limits,
    pub usage: Usage,
}

/// What a running job has saved so far.
#[derive(Debug, Default)]
struct Progress {
    files: AtomicU64,
    bytes: AtomicU64,
}

/// What holds the one job slot.
#[derive(Debug)]
enum Slot {
    Creating {
        summary: Box<Summary>,
        progress: Arc<Progress>,
    },
    Deleting,
    /// The id of the checkpoint being restored to.
    Restoring(String),
}

#[derive(Debug)]
struct Locked {
    shelf: Shelf,
    slot: Option<Slot>,
}

type Task = Box<dyn FnOnce() + Send>;

#[derive(Debug)]
struct Inner {
    store: Store,
    /// The folder, canonical.
    root: PathBuf,
    limits: Limits,
    /// Whether this account may make symbolic links.
    can_link: bool,
    locked: Mutex<Locked>,
    /// The worker's queue; the thread starts with the first job.
    worker: Mutex<Option<Sender<Task>>>,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, Locked> {
        // A panic elsewhere leaves nothing half-updated that matters here: the
        // records on disk are what a restart reads, and each is written whole.
        self.locked.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Note that a checkpoint is being taken, under an id of its own.
    fn start(
        &self,
        shelf: &Shelf,
        kind: Kind,
        label: Option<String>,
    ) -> Result<Summary, CheckpointError> {
        let newest = shelf.records.iter().map(|h| h.summary.created_at).max();
        let summary = Summary {
            id: new_id().map_err(CheckpointError::Io)?,
            state: State::Creating,
            kind,
            label,
            created_at: now_ms().max(newest.map_or(0, |at| at + 1)),
            files: 0,
            bytes: 0,
            skipped: Vec::new(),
            failure: None,
            restore: None,
        };
        self.store
            .write_marker(&self.root, &summary)
            .map_err(|e| CheckpointError::Io(e.to_string()))?;
        Ok(summary)
    }

    /// The same, for the checkpoint a restore takes while it holds the slot.
    fn start_auto(&self) -> Result<Summary, CheckpointError> {
        let locked = self.lock();
        self.start(&locked.shelf, Kind::Auto, None)
    }

    /// Remove one record. Its content stays until [`Self::sweep`].
    fn forget(&self, id: &str) -> std::io::Result<()> {
        self.store.remove_record(id)?;
        self.lock().shelf.records.retain(|h| h.summary.id != id);
        Ok(())
    }

    /// Remove the content no record uses. Only the holder of the job slot may
    /// call this, and not while its job is still storing content.
    fn sweep(&self) -> std::io::Result<()> {
        // Worked on a copy, so that `get` and `list` are not held up while the
        // records are read and the files removed.
        let mut shelf = self.lock().shelf.clone();
        let swept = self.store.sweep(&shelf.records, &mut shelf.objects);
        self.lock().shelf.objects = shelf.objects;
        swept
    }
}

/// A server's checkpoints. Cloning shares them.
#[derive(Debug, Clone)]
pub struct Checkpoints {
    inner: Arc<Inner>,
}

impl Checkpoints {
    /// Take the store, check the settings, and mark whatever a previous
    /// process left unfinished as interrupted.
    pub fn open(settings: Settings) -> Result<Self, OpenError> {
        for (name, value) in [
            ("the number of checkpoints kept", settings.keep as u64),
            ("the store's byte limit", settings.max_bytes),
            (
                "the per-file byte limit",
                settings.max_file_bytes.unwrap_or(settings.max_bytes),
            ),
        ] {
            if value == 0 {
                return Err(OpenError::ZeroLimit(name));
            }
        }
        let root_error = |source| OpenError::Root {
            path: settings.root.clone(),
            source,
        };
        let root = settings.root.canonicalize().map_err(root_error)?;
        if !root.is_dir() {
            return Err(root_error(std::io::Error::other("not a directory")));
        }
        let store_error = |source| OpenError::Store {
            path: settings.store.clone(),
            source,
        };
        // Decided before the store is created, so a refused path leaves
        // nothing behind inside the folder.
        if is_within(&settings.store, &root).map_err(store_error)?
            || is_within(&root, &settings.store).map_err(store_error)?
        {
            return Err(OpenError::Overlap {
                root: settings.root.clone(),
                store: settings.store.clone(),
            });
        }
        let store = Store::open(&settings.store)?;
        let mut shelf = store.recover().map_err(store_error)?;
        finish_restores(&store, &root, &mut shelf).map_err(store_error)?;
        let limits = Limits {
            keep: settings.keep,
            max_bytes: settings.max_bytes,
            max_file_bytes: settings
                .max_file_bytes
                .unwrap_or(settings.max_bytes)
                .min(settings.max_bytes),
        };
        Ok(Self {
            inner: Arc::new(Inner {
                can_link: store.can_make_links(),
                store,
                root,
                limits,
                locked: Mutex::new(Locked { shelf, slot: None }),
                worker: Mutex::new(None),
            }),
        })
    }

    /// Reserve the job slot for a new checkpoint. Nothing is saved until
    /// [`Job::run`]; a job dropped without running reads as interrupted.
    pub fn begin(&self, label: Option<String>) -> Result<Job, CheckpointError> {
        if label
            .as_ref()
            .is_some_and(|label| label.chars().count() > MAX_LABEL_CHARS)
        {
            return Err(CheckpointError::LabelTooLong);
        }
        let mut locked = self.inner.lock();
        if locked.slot.is_some() {
            return Err(CheckpointError::Busy);
        }
        let summary = self.inner.start(&locked.shelf, Kind::Explicit, label)?;
        let progress = Arc::new(Progress::default());
        locked.slot = Some(Slot::Creating {
            summary: Box::new(summary.clone()),
            progress: Arc::clone(&progress),
        });
        Ok(Job {
            inner: Arc::clone(&self.inner),
            summary,
            progress,
            finished: false,
        })
    }

    /// Start a checkpoint on the worker thread and answer at once. `done` is
    /// told how it ended, after the job slot is free again.
    pub fn create(
        &self,
        label: Option<String>,
        done: impl FnOnce(&Summary) + Send + 'static,
    ) -> Result<Summary, CheckpointError> {
        let job = self.begin(label)?;
        let accepted = job.summary.clone();
        self.submit(Box::new(move || done(&job.run())))?;
        Ok(accepted)
    }

    /// Work out on the worker thread what a restore would change, and answer at
    /// once. The folder and the store stay as they are; the result is on the
    /// checkpoint when its state is `ready` again. `done` is told it first.
    ///
    /// `paths` limits it to those entries and what is under them.
    pub fn rehearse(
        &self,
        id: &str,
        paths: Option<Vec<String>>,
        done: impl FnOnce(&Restore) + Send + 'static,
    ) -> Result<Summary, CheckpointError> {
        let (running, record) = self.reserve_restore(id, paths.as_deref())?;
        let accepted = self.get(id)?;
        self.submit(Box::new(move || {
            let result = restore::rehearse(&running.inner, &record, paths.as_deref());
            done(&result);
            running.finish(result);
        }))?;
        Ok(accepted)
    }

    /// Bring the folder back to a checkpoint on the worker thread, and answer
    /// at once. The folder is saved first, as a checkpoint of its own.
    ///
    /// `close` is called once the restore is sure to start but for it, and what
    /// it answers with is held while the folder changes: it keeps everything
    /// else that this server runs out of the folder, or refuses. `done` is told
    /// the result before the checkpoint's state is `ready` again.
    pub fn restore<G: Send + 'static, E: From<CheckpointError>>(
        &self,
        id: &str,
        paths: Option<Vec<String>>,
        close: impl FnOnce() -> Result<G, E>,
        done: impl FnOnce(&Restore) + Send + 'static,
    ) -> Result<Summary, E> {
        let (mut running, record) = self.reserve_restore(id, paths.as_deref())?;
        let accepted = self.get(id)?;
        let closed = close()?;
        self.submit(Box::new(move || {
            let result = restore::run(&mut running, record, paths.as_deref());
            // Open again before the caller can see that it is over.
            drop(closed);
            done(&result);
            running.finish(result);
        }))?;
        Ok(accepted)
    }

    /// Hold the job slot for a restore to `id` and read what it holds.
    fn reserve_restore(
        &self,
        id: &str,
        paths: Option<&[String]>,
    ) -> Result<(Restoring, Record), CheckpointError> {
        check_id(id)?;
        if paths.is_some_and(<[String]>::is_empty) {
            return Err(CheckpointError::BadPath(String::new()));
        }
        for path in paths.into_iter().flatten() {
            check_path(path)?;
        }
        let running = Restoring::reserve(&self.inner, id)?;
        let record = self
            .inner
            .store
            .read_record(id)
            .map_err(|e| CheckpointError::Io(e.to_string()))?;
        if record.root != self.inner.root.display().to_string() {
            return Err(CheckpointError::OtherFolder);
        }
        for path in paths.into_iter().flatten() {
            if !is_recorded(&record, path) && !is_there(&self.inner.root, path) {
                return Err(CheckpointError::NoSuchPath(path.clone()));
            }
        }
        Ok((running, record))
    }

    /// Hand a task to the one worker thread, starting it if need be.
    ///
    /// A thread of its own: reading a large tree would otherwise hold a slot of
    /// the blocking pool that `execute` and the file API share.
    fn submit(&self, task: Task) -> Result<(), CheckpointError> {
        let mut worker = self.inner.worker.lock().unwrap_or_else(|e| e.into_inner());
        let queue = match worker.as_ref() {
            Some(queue) => queue,
            None => {
                let (queue, tasks) = channel::<Task>();
                std::thread::Builder::new()
                    .name("checkpoint".to_string())
                    .spawn(move || {
                        for task in tasks {
                            // A job that panics records itself as interrupted
                            // while unwinding; the next one still has a worker.
                            let _ = catch_unwind(AssertUnwindSafe(task));
                        }
                    })
                    .map_err(|e| CheckpointError::Io(e.to_string()))?;
                worker.insert(queue)
            }
        };
        queue
            .send(task)
            .map_err(|_| CheckpointError::Io("the checkpoint worker has stopped".to_string()))
    }

    /// Every checkpoint, newest first.
    pub fn list(&self) -> Vec<Summary> {
        let locked = self.inner.lock();
        let mut all: Vec<Summary> = locked
            .shelf
            .records
            .iter()
            .map(|held| locked.shown(held))
            .collect();
        if let Some(running) = locked.running() {
            all.push(running);
        }
        all.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
        all
    }

    /// One checkpoint.
    pub fn get(&self, id: &str) -> Result<Summary, CheckpointError> {
        check_id(id)?;
        let locked = self.inner.lock();
        if let Some(running) = locked.running().filter(|running| running.id == id) {
            return Ok(running);
        }
        locked
            .shelf
            .records
            .iter()
            .find(|held| held.summary.id == id)
            .map(|held| locked.shown(held))
            .ok_or(CheckpointError::NotFound)
    }

    /// Remove one checkpoint and the content only it used.
    pub fn delete(&self, id: &str) -> Result<(), CheckpointError> {
        check_id(id)?;
        {
            let mut locked = self.inner.lock();
            if locked.slot.is_some() {
                return Err(CheckpointError::Busy);
            }
            if !locked.shelf.records.iter().any(|h| h.summary.id == id) {
                return Err(CheckpointError::NotFound);
            }
            locked.slot = Some(Slot::Deleting);
        }
        // The slot keeps jobs out while the content is being collected.
        let result = self.inner.forget(id).and_then(|()| self.inner.sweep());
        self.inner.lock().slot = None;
        result.map_err(|e| CheckpointError::Io(e.to_string()))
    }

    /// Whether a job holds the slot.
    pub fn is_busy(&self) -> bool {
        self.inner.lock().slot.is_some()
    }

    /// The folder, the store, the limits and how full it is.
    pub fn report(&self) -> Report {
        let locked = self.inner.lock();
        Report {
            root: displayable(&self.inner.root),
            store: displayable(self.inner.store.dir()),
            limits: self.inner.limits,
            usage: Usage {
                checkpoints: locked.shelf.records.len(),
                bytes: locked.shelf.used(),
            },
        }
    }
}

impl Locked {
    /// A stored checkpoint as callers see it.
    fn shown(&self, held: &store::Held) -> Summary {
        let mut summary = held.summary.clone();
        if matches!(&self.slot, Some(Slot::Restoring(id)) if *id == summary.id) {
            summary.state = State::Restoring;
            // Not this one's result.
            summary.restore = None;
        }
        summary
    }

    /// The checkpoint being created, with what it has saved so far.
    fn running(&self) -> Option<Summary> {
        match &self.slot {
            Some(Slot::Creating { summary, progress }) => {
                let mut running = Summary::clone(summary);
                running.files = progress.files.load(Ordering::Relaxed);
                running.bytes = progress.bytes.load(Ordering::Relaxed);
                Some(running)
            }
            _ => None,
        }
    }
}

/// A reserved job slot.
#[derive(Debug)]
pub struct Job {
    inner: Arc<Inner>,
    summary: Summary,
    progress: Arc<Progress>,
    finished: bool,
}

impl Job {
    /// The id of the checkpoint being created.
    pub fn id(&self) -> &str {
        &self.summary.id
    }

    /// Save the folder, on this thread, and say how it ended.
    pub fn run(mut self) -> Summary {
        let summary = create::run(&self.inner, &self.summary, &self.progress, None);
        self.finish();
        summary
    }

    fn finish(&mut self) {
        self.finished = true;
        self.inner.lock().slot = None;
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if !self.finished {
            create::fail(
                &self.inner,
                &self.summary,
                Failure {
                    reason: FailureReason::Interrupted,
                    message: "the checkpoint was abandoned before it finished".to_string(),
                },
            );
            self.finish();
        }
    }
}

/// The job slot, held for a restore and given back however it ends.
struct Restoring {
    inner: Arc<Inner>,
    id: String,
    /// What to say of it should it not finish, once it may have changed the
    /// folder.
    begun: Option<Restore>,
    finished: bool,
}

impl Restoring {
    fn reserve(inner: &Arc<Inner>, id: &str) -> Result<Self, CheckpointError> {
        let mut locked = inner.lock();
        if locked.slot.is_some() {
            return Err(CheckpointError::Busy);
        }
        match locked.shelf.records.iter().find(|h| h.summary.id == id) {
            None => return Err(CheckpointError::NotFound),
            Some(held) if held.summary.state != State::Ready => {
                return Err(CheckpointError::NotReady)
            }
            Some(_) => {}
        }
        locked.slot = Some(Slot::Restoring(id.to_string()));
        Ok(Self {
            inner: Arc::clone(inner),
            id: id.to_string(),
            begun: None,
            finished: false,
        })
    }

    /// Put the result on the checkpoint in the step that frees the slot: a
    /// caller that sees it `ready` again sees this restore, not the last one.
    fn finish(mut self, result: Restore) {
        self.conclude(Some(result));
    }

    fn conclude(&mut self, result: Option<Restore>) {
        let mut locked = self.inner.lock();
        if let Some(held) = locked
            .shelf
            .records
            .iter_mut()
            .find(|held| held.summary.id == self.id)
        {
            if result.is_some() {
                held.summary.restore = result;
            }
        }
        locked.slot = None;
        drop(locked);
        self.finished = true;
    }
}

impl Drop for Restoring {
    fn drop(&mut self) {
        // After `finish` the slot may already be another job's.
        if !self.finished {
            let begun = self.begun.take();
            self.conclude(begun);
        }
    }
}

/// Say of every restore a previous process did not finish that it was cut short,
/// and remove the file it was writing.
fn finish_restores(store: &Store, root: &Path, shelf: &mut Shelf) -> std::io::Result<()> {
    for (id, begun) in store.unfinished_restores()? {
        let held = shelf.records.iter_mut().find(|h| h.summary.id == id);
        if let (Some(held), Some(begun)) = (held.filter(|h| h.readable), begun) {
            let mut record = store.read_record(&id)?;
            if let (Some(mark), true) = (
                &begun.auto_checkpoint_id,
                record.root == root.display().to_string(),
            ) {
                if let Err(e) = restore::reclaim(root, mark) {
                    tracing::warn!("the folder could not be searched for what a restore left: {e}");
                }
            }
            record.summary.restore = Some(begun);
            store.write_record(&record)?;
            held.summary.restore = record.summary.restore;
        }
        store.end_restore(&id)?;
    }
    Ok(())
}

/// Only the form a checkpoint lists paths in, so that a path means one thing.
fn check_path(path: &str) -> Result<(), CheckpointError> {
    let plain = path
        .split('/')
        .all(|name| !matches!(name, "" | "." | "..") && !name.contains('\0'));
    // Each would be read as more than one name, or as another drive.
    let foreign = cfg!(windows) && path.contains(['\\', ':']);
    if plain && !foreign {
        Ok(())
    } else {
        Err(CheckpointError::BadPath(path.to_string()))
    }
}

/// Whether the checkpoint says anything about `path`.
fn is_recorded(record: &Record, path: &str) -> bool {
    let skipped = record.summary.skipped.iter().map(|s| s.path.as_str());
    record
        .entries
        .iter()
        .map(Entry::path)
        .chain(skipped)
        .any(|known| known == path)
}

/// Whether `path` is in the folder, reached through no link.
fn is_there(root: &Path, path: &str) -> bool {
    let mut at = root.to_path_buf();
    let mut names = path.split('/').peekable();
    while let Some(name) = names.next() {
        at.push(name);
        match std::fs::symlink_metadata(&at) {
            Ok(meta) if names.peek().is_none() || meta.is_dir() => {}
            _ => return false,
        }
    }
    true
}

/// Whether `inner` is `outer` or lies under it. Neither has to exist.
pub fn is_within(inner: &Path, outer: &Path) -> std::io::Result<bool> {
    let inner = settle(inner)?;
    let outer = settle(outer)?;
    Ok(inner.starts_with(&outer) || inner.ancestors().any(|a| same_entry(a, &outer)))
}

/// A path with whatever part of it exists resolved, and the rest as written.
fn settle(path: &Path) -> std::io::Result<PathBuf> {
    let absolute = std::env::current_dir()?.join(path);
    let mut existing = absolute.as_path();
    let mut rest = Vec::new();
    loop {
        match existing.canonicalize() {
            Ok(found) => {
                return Ok(rest.iter().rev().fold(found, |acc, part| acc.join(part)));
            }
            Err(error) => {
                let (Some(parent), Some(Component::Normal(name))) =
                    (existing.parent(), existing.components().next_back())
                else {
                    return Err(error);
                };
                rest.push(name);
                existing = parent;
            }
        }
    }
}

/// Whether two existing paths are one entry, however each was spelled — a
/// case-insensitive filesystem or a bind mount gives one directory two names.
#[cfg(unix)]
fn same_entry(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

/// `canonicalize` already answers with the name on disk here.
#[cfg(not(unix))]
fn same_entry(_a: &Path, _b: &Path) -> bool {
    false
}

/// A path as an operator would write it, without Windows' `\\?\` prefix.
fn displayable(path: &Path) -> String {
    let rendered = path.display().to_string();
    rendered
        .strip_prefix(r"\\?\")
        .map(str::to_string)
        .unwrap_or(rendered)
}

const ID_PREFIX: &str = "cp-";
const ID_BYTES: usize = 8;

/// Random, so an id is never reused — not after a deletion, not after a
/// restart.
fn new_id() -> Result<String, String> {
    let mut bytes = [0_u8; ID_BYTES];
    getrandom::fill(&mut bytes).map_err(|e| format!("no random bytes for an id: {e}"))?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{ID_PREFIX}{hex}"))
}

/// An id becomes a file name, so only the shape this server makes is accepted.
fn check_id(id: &str) -> Result<(), CheckpointError> {
    let well_formed = id.strip_prefix(ID_PREFIX).is_some_and(|hex| {
        hex.len() == ID_BYTES * 2 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    if well_formed {
        Ok(())
    } else {
        Err(CheckpointError::BadId)
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
