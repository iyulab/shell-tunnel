//! The checkpoint store: what a checkpoint records, what it leaves out, what
//! it removes to stay within its limits, and what it refuses to start with.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};
use shell_tunnel::checkpoint::{
    CheckpointError, Checkpoints, FailureReason, OpenError, Settings, SkipReason, Skipped, State,
    Summary,
};
use tempfile::TempDir;

const ROOMY: u64 = 1024 * 1024;

/// A working folder and a place for the store, side by side.
struct Fixture {
    dir: TempDir,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("work")).expect("mkdir work");
        Self { dir }
    }

    fn root(&self) -> PathBuf {
        self.dir.path().join("work")
    }

    fn store(&self) -> PathBuf {
        self.dir.path().join("store")
    }

    fn settings(&self, keep: usize, max_bytes: u64) -> Settings {
        Settings {
            root: self.root(),
            store: self.store(),
            keep,
            max_bytes,
            max_file_bytes: None,
        }
    }

    fn open(&self, keep: usize, max_bytes: u64) -> Checkpoints {
        Checkpoints::open(self.settings(keep, max_bytes)).expect("open")
    }

    fn write(&self, name: &str, content: &[u8]) {
        let path = self.root().join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, content).expect("write");
    }

    /// Every stored object's name, sorted.
    fn objects(&self) -> Vec<String> {
        let mut names = Vec::new();
        let Ok(shards) = fs::read_dir(self.store().join("objects")) else {
            return names;
        };
        for shard in shards {
            for object in fs::read_dir(shard.expect("shard").path()).expect("read shard") {
                names.push(
                    object
                        .expect("object")
                        .file_name()
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
        names.sort();
        names
    }
}

fn digest(content: &[u8]) -> String {
    Sha256::digest(content)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn digests(contents: &[&[u8]]) -> Vec<String> {
    let mut names: Vec<String> = contents.iter().map(|c| digest(c)).collect();
    names.sort();
    names
}

fn take(checkpoints: &Checkpoints) -> Summary {
    checkpoints.begin(None).expect("begin").run()
}

fn ready(checkpoints: &Checkpoints) -> Summary {
    let summary = take(checkpoints);
    assert_eq!(summary.state, State::Ready, "{:?}", summary.failure);
    summary
}

/// What the store recorded about each path of a checkpoint.
fn entry(fx: &Fixture, summary: &Summary, path: &str) -> serde_json::Value {
    let record = fx.store().join("checkpoints").join(&summary.id);
    let text = fs::read_to_string(record.with_extension("json")).expect("record");
    let record: serde_json::Value = serde_json::from_str(&text).expect("json");
    let entries = record["entries"].as_array().expect("entries");
    let found = entries.iter().find(|entry| entry["path"] == path);
    found.unwrap_or_else(|| panic!("{path} in {text}")).clone()
}

fn ids(checkpoints: &Checkpoints) -> Vec<String> {
    checkpoints.list().into_iter().map(|s| s.id).collect()
}

fn skipped(path: &str, reason: SkipReason) -> Skipped {
    Skipped {
        path: path.to_string(),
        reason,
    }
}

/// Copy a store as it lies on disk, which is what a process that died would
/// leave behind. The lock file stays out: its holder is the thing that died.
fn copy_store(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("mkdir");
    for entry in fs::read_dir(from).expect("read") {
        let entry = entry.expect("entry");
        if entry.file_name() == "lock" {
            continue;
        }
        let target = to.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_store(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy");
        }
    }
}

#[test]
fn a_checkpoint_stores_each_file_under_the_hash_of_its_content() {
    let fx = Fixture::new();
    fx.write("a.txt", b"alpha");
    fx.write("deep/er/b.bin", b"bravo!");
    fs::create_dir(fx.root().join("empty")).expect("mkdir");
    let checkpoints = fx.open(5, ROOMY);

    let summary = checkpoints
        .begin(Some("before the change".to_string()))
        .expect("begin")
        .run();

    assert_eq!(summary.state, State::Ready, "{:?}", summary.failure);
    assert_eq!(summary.label.as_deref(), Some("before the change"));
    assert_eq!(summary.files, 2);
    assert_eq!(summary.bytes, 11);
    assert!(summary.skipped.is_empty(), "{:?}", summary.skipped);
    assert_eq!(fx.objects(), digests(&[b"alpha", b"bravo!"]));
    let alpha = digest(b"alpha");
    assert_eq!(
        fs::read(fx.store().join("objects").join(&alpha[..2]).join(&alpha)).expect("object"),
        b"alpha"
    );
    assert_eq!(checkpoints.get(&summary.id).expect("get"), summary);
}

#[test]
fn identical_content_is_stored_once_and_counted_per_file() {
    let fx = Fixture::new();
    fx.write("one", b"same");
    fx.write("two", b"same");
    let checkpoints = fx.open(5, ROOMY);

    let summary = ready(&checkpoints);

    assert_eq!((summary.files, summary.bytes), (2, 8));
    assert_eq!(fx.objects(), digests(&[b"same"]));
    assert_eq!(checkpoints.report().usage.bytes, 4);
}

#[test]
fn what_a_checkpoint_cannot_hold_is_listed() {
    let fx = Fixture::new();
    fx.write("small", b"ok");
    fx.write("big", &[7_u8; 100]);
    fx.write(".shell-tunnel-uploads/half.part", b"half");
    fx.write("deep/.shell-tunnel-uploads/other.part", b"more");
    let mut settings = fx.settings(5, ROOMY);
    settings.max_file_bytes = Some(99);
    let checkpoints = Checkpoints::open(settings).expect("open");

    let summary = ready(&checkpoints);

    assert_eq!(
        summary.skipped,
        vec![
            skipped(".shell-tunnel-uploads", SkipReason::UploadStaging),
            skipped("big", SkipReason::TooLarge),
            skipped("deep/.shell-tunnel-uploads", SkipReason::UploadStaging),
        ]
    );
    assert_eq!(summary.files, 1);
    assert_eq!(fx.objects(), digests(&[b"ok"]));
}

#[test]
fn only_one_job_runs_at_a_time() {
    let fx = Fixture::new();
    fx.write("a", b"a");
    let checkpoints = fx.open(5, ROOMY);
    let earlier = ready(&checkpoints);
    assert!(!checkpoints.is_busy());

    let job = checkpoints.begin(None).expect("begin");

    assert!(checkpoints.is_busy());
    assert_eq!(
        checkpoints.get(job.id()).expect("get").state,
        State::Creating
    );
    assert!(matches!(
        checkpoints.begin(None),
        Err(CheckpointError::Busy)
    ));
    assert_eq!(checkpoints.delete(&earlier.id), Err(CheckpointError::Busy));
    let done = job.run();
    assert_eq!(done.state, State::Ready);
    assert!(!checkpoints.is_busy());
    checkpoints.delete(&earlier.id).expect("delete");
}

#[test]
fn a_job_run_on_the_worker_reports_when_it_is_done() {
    let fx = Fixture::new();
    fx.write("a", b"a");
    let checkpoints = fx.open(5, ROOMY);
    let (told, hears) = std::sync::mpsc::channel();

    let accepted = checkpoints
        .create(None, move |summary| {
            told.send(summary.clone()).expect("send");
        })
        .expect("create");

    assert_eq!(accepted.state, State::Creating);
    let done = hears
        .recv_timeout(Duration::from_secs(60))
        .expect("the worker finishes");
    assert_eq!(done.id, accepted.id);
    assert_eq!(done.state, State::Ready);
    assert!(
        !checkpoints.is_busy(),
        "the slot is free before the caller is told"
    );
}

#[test]
fn a_job_abandoned_before_running_reads_as_interrupted() {
    let fx = Fixture::new();
    let checkpoints = fx.open(5, ROOMY);

    let id = {
        let job = checkpoints.begin(None).expect("begin");
        job.id().to_string()
    };

    assert!(!checkpoints.is_busy());
    let summary = checkpoints.get(&id).expect("get");
    assert_eq!(summary.state, State::Failed);
    assert_eq!(
        summary.failure.map(|f| f.reason),
        Some(FailureReason::Interrupted)
    );
}

#[test]
fn reopening_after_an_unfinished_job_reads_it_as_interrupted() {
    let fx = Fixture::new();
    fx.write("kept", b"kept");
    let checkpoints = fx.open(5, ROOMY);
    let earlier = ready(&checkpoints);
    let job = checkpoints
        .begin(Some("cut off".to_string()))
        .expect("begin");
    // An object the unfinished job got as far as storing.
    let orphan = digest(b"orphan");
    let shard = fx.store().join("objects").join(&orphan[..2]);
    fs::create_dir_all(&shard).expect("mkdir");
    fs::write(shard.join(&orphan), b"orphan").expect("write");
    let after_crash = fx.dir.path().join("store-after-crash");
    copy_store(&fx.store(), &after_crash);

    let mut settings = fx.settings(5, ROOMY);
    settings.store = after_crash.clone();
    let reopened = Checkpoints::open(settings).expect("reopen");

    let summary = reopened.get(job.id()).expect("get");
    assert_eq!(summary.state, State::Failed);
    assert_eq!(summary.label.as_deref(), Some("cut off"));
    assert_eq!(
        summary.failure.map(|f| f.reason),
        Some(FailureReason::Interrupted)
    );
    assert_eq!(
        reopened.get(&earlier.id).expect("earlier").state,
        State::Ready
    );
    assert!(!after_crash
        .join("objects")
        .join(&orphan[..2])
        .join(&orphan)
        .exists());
    assert_eq!(reopened.report().usage.bytes, 4);
}

#[test]
fn checkpoints_survive_a_restart_newest_first() {
    let fx = Fixture::new();
    fx.write("a", b"1");
    let (first, second) = {
        let checkpoints = fx.open(5, ROOMY);
        (ready(&checkpoints), ready(&checkpoints))
    };

    let checkpoints = fx.open(5, ROOMY);

    assert_eq!(ids(&checkpoints), vec![second.id.clone(), first.id.clone()]);
    assert!(second.created_at > first.created_at);
    assert_eq!(checkpoints.get(&first.id).expect("get"), first);
}

#[test]
fn deleting_keeps_content_another_checkpoint_uses() {
    let fx = Fixture::new();
    fx.write("shared", b"shared");
    fx.write("changing", b"old");
    let checkpoints = fx.open(5, ROOMY);
    let first = ready(&checkpoints);
    fx.write("changing", b"newer");
    let second = ready(&checkpoints);

    checkpoints.delete(&first.id).expect("delete");

    assert_eq!(ids(&checkpoints), vec![second.id]);
    assert_eq!(fx.objects(), digests(&[b"shared", b"newer"]));
    assert_eq!(
        checkpoints.delete(&first.id),
        Err(CheckpointError::NotFound)
    );
}

#[test]
fn an_id_that_is_not_one_is_refused_without_touching_the_disk() {
    let fx = Fixture::new();
    let checkpoints = fx.open(5, ROOMY);

    for bad in ["", "..", "../store", "cp-XYZ", "cp-0123456789abcde", "a/b"] {
        assert_eq!(checkpoints.get(bad), Err(CheckpointError::BadId), "{bad:?}");
        assert_eq!(
            checkpoints.delete(bad),
            Err(CheckpointError::BadId),
            "{bad:?}"
        );
    }
    assert_eq!(
        checkpoints.get("cp-0123456789abcdef"),
        Err(CheckpointError::NotFound)
    );
}

#[test]
fn past_the_count_limit_the_oldest_goes() {
    let fx = Fixture::new();
    let checkpoints = fx.open(2, ROOMY);
    fx.write("a", b"1");
    let _first = ready(&checkpoints);
    fx.write("a", b"22");
    let second = ready(&checkpoints);
    fx.write("a", b"333");

    let third = ready(&checkpoints);

    assert_eq!(ids(&checkpoints), vec![third.id, second.id]);
    assert_eq!(fx.objects(), digests(&[b"22", b"333"]));
}

#[test]
fn older_checkpoints_make_room_by_bytes() {
    let fx = Fixture::new();
    let checkpoints = fx.open(5, 25);
    fx.write("a", &[1_u8; 10]);
    let _first = ready(&checkpoints);
    fx.write("a", &[2_u8; 10]);
    let second = ready(&checkpoints);
    fx.write("a", &[3_u8; 10]);

    let third = ready(&checkpoints);

    assert_eq!(ids(&checkpoints), vec![third.id, second.id]);
    assert_eq!(fx.objects(), digests(&[&[2_u8; 10], &[3_u8; 10]]));
    assert!(checkpoints.report().usage.bytes <= 25);
}

#[test]
fn the_most_recent_checkpoint_is_not_removed_to_make_room() {
    let fx = Fixture::new();
    let checkpoints = fx.open(5, 25);
    fx.write("a", &[1_u8; 10]);
    let first = ready(&checkpoints);
    fx.write("a", &[2_u8; 10]);
    fx.write("b", &[3_u8; 10]);
    fx.write("c", &[4_u8; 10]);

    let second = take(&checkpoints);

    assert_eq!(second.state, State::Failed);
    assert_eq!(
        second.failure.as_ref().map(|f| f.reason),
        Some(FailureReason::StoreFull)
    );
    assert_eq!(ids(&checkpoints), vec![second.id, first.id]);
    assert_eq!(
        fx.objects(),
        digests(&[&[1_u8; 10]]),
        "what the failed job stored is gone and what was there stays"
    );
}

#[test]
fn a_job_that_cannot_fit_removes_nothing_older() {
    let fx = Fixture::new();
    let checkpoints = fx.open(5, 25);
    fx.write("a", &[1_u8; 10]);
    let first = ready(&checkpoints);
    fx.write("a", &[2_u8; 10]);
    let second = ready(&checkpoints);
    fx.write("a", &[3_u8; 10]);
    fx.write("b", &[4_u8; 10]);
    fx.write("c", &[5_u8; 10]);

    let third = take(&checkpoints);

    assert_eq!(
        third.failure.map(|f| f.reason),
        Some(FailureReason::StoreFull)
    );
    assert_eq!(
        ids(&checkpoints),
        vec![third.id, second.id, first.id],
        "removing the older one would not have been enough, so it stays"
    );
    assert_eq!(fx.objects(), digests(&[&[1_u8; 10], &[2_u8; 10]]));
}

#[test]
fn content_already_stored_needs_no_room() {
    let fx = Fixture::new();
    let checkpoints = fx.open(5, 10);
    fx.write("a", &[1_u8; 10]);
    let first = ready(&checkpoints);
    fx.write("copy", &[1_u8; 10]);

    let second = ready(&checkpoints);

    assert_eq!(ids(&checkpoints), vec![second.id, first.id]);
    assert_eq!(second.files, 2);
}

#[test]
fn failed_records_do_not_pile_up_or_push_out_good_ones() {
    let fx = Fixture::new();
    let checkpoints = fx.open(2, 10);
    fx.write("a", &[1_u8; 10]);
    let good = ready(&checkpoints);
    fx.write("b", &[2_u8; 10]);
    let _first_failure = take(&checkpoints);
    let last_failure = take(&checkpoints);

    assert_eq!(ids(&checkpoints), vec![last_failure.id, good.id.clone()]);

    fs::remove_file(fx.root().join("b")).expect("remove");
    let next = ready(&checkpoints);
    assert_eq!(
        ids(&checkpoints),
        vec![next.id, good.id],
        "the failed record goes before any good one"
    );
}

#[test]
fn a_same_size_rewrite_that_keeps_a_recent_mtime_is_still_seen() {
    let fx = Fixture::new();
    let checkpoints = fx.open(5, ROOMY);
    let stamp = SystemTime::now();
    let put = |content: &[u8]| {
        fx.write("a", content);
        fs::File::options()
            .write(true)
            .open(fx.root().join("a"))
            .expect("open")
            .set_modified(stamp)
            .expect("set mtime");
    };
    put(b"before");
    ready(&checkpoints);
    put(b"after!");

    ready(&checkpoints);

    assert_eq!(fx.objects(), digests(&[b"before", b"after!"]));
}

/// An old modification time is no proof: a program can set it back. What it
/// cannot set back is when the file last changed.
#[test]
fn a_same_size_rewrite_that_puts_an_old_mtime_back_is_still_seen() {
    let fx = Fixture::new();
    let checkpoints = fx.open(5, ROOMY);
    let old = SystemTime::now() - Duration::from_secs(3_600);
    let put = |content: &[u8]| {
        fx.write("a", content);
        let file = fs::File::options().write(true).open(fx.root().join("a"));
        file.expect("open").set_modified(old).expect("set mtime");
    };
    put(b"before");
    ready(&checkpoints);
    put(b"after!");

    ready(&checkpoints);

    assert_eq!(fx.objects(), digests(&[b"before", b"after!"]));
}

/// Reading a file, which every checkpoint does, must not make it look changed:
/// it would be read again each time, or never hold still long enough to save.
#[test]
fn reading_a_file_does_not_change_what_is_recorded_of_it() {
    let fx = Fixture::new();
    fx.write("a", b"content");
    let checkpoints = fx.open(5, ROOMY);
    let first = entry(&fx, &ready(&checkpoints), "a");
    fs::read(fx.root().join("a")).expect("read");

    let second = entry(&fx, &ready(&checkpoints), "a");

    assert_eq!(first["stamp"], second["stamp"]);
    assert!(first["stamp"]["changed"].is_array(), "{first}");
    assert!(first["stamp"]["file"].is_u64(), "{first}");
}

#[test]
fn a_summary_names_no_content_hash() {
    let fx = Fixture::new();
    fx.write("a", b"secret-bearing content");
    let checkpoints = fx.open(5, ROOMY);

    let summary = ready(&checkpoints);

    let text = serde_json::to_string(&(&summary, checkpoints.report())).expect("json");
    assert!(!text.contains(&digest(b"secret-bearing content")), "{text}");
}

#[test]
fn a_record_this_version_cannot_read_is_shown_and_its_content_kept() {
    let fx = Fixture::new();
    fx.write("a", b"old");
    let id = {
        let checkpoints = fx.open(5, ROOMY);
        ready(&checkpoints).id
    };
    let record = fx.store().join("checkpoints").join(format!("{id}.json"));
    let text = fs::read_to_string(&record).expect("read");
    fs::write(&record, text.replace("\"format\":1", "\"format\":999")).expect("write");

    let checkpoints = fx.open(5, ROOMY);

    let summary = checkpoints.get(&id).expect("listed");
    assert_eq!(summary.state, State::Failed);
    assert_eq!(
        summary.failure.map(|f| f.reason),
        Some(FailureReason::UnreadableRecord)
    );
    fx.write("a", b"new");
    let next = ready(&checkpoints);
    checkpoints.delete(&next.id).expect("delete");
    assert_eq!(
        fx.objects(),
        digests(&[b"old", b"new"]),
        "while a record cannot be read, nothing it might use is removed"
    );
    checkpoints.delete(&id).expect("delete the unreadable one");
    assert!(fx.objects().is_empty());
}

#[test]
fn a_record_that_cannot_be_read_does_not_cost_a_good_one_its_place() {
    let fx = Fixture::new();
    fx.write("a", b"a");
    let (damaged, good) = {
        let checkpoints = fx.open(2, ROOMY);
        (ready(&checkpoints).id, ready(&checkpoints).id)
    };
    let record = fx
        .store()
        .join("checkpoints")
        .join(format!("{damaged}.json"));
    fs::write(&record, b"{").expect("write");
    let checkpoints = fx.open(2, ROOMY);

    let next = ready(&checkpoints);

    assert_eq!(ids(&checkpoints), vec![next.id, good, damaged]);
}

#[cfg(windows)]
#[test]
fn a_junction_is_recorded_and_never_followed() {
    let fx = Fixture::new();
    let outside = fx.dir.path().join("outside");
    fs::create_dir(&outside).expect("mkdir");
    fs::write(outside.join("private"), b"private").expect("write");
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(fx.root().join("junction"))
        .arg(&outside)
        .output()
        .expect("mklink");
    assert!(made.status.success(), "{made:?}");
    let checkpoints = fx.open(5, ROOMY);

    let summary = ready(&checkpoints);

    assert_eq!(summary.files, 0, "{summary:?}");
    assert!(fx.objects().is_empty());
    // Not recorded as a symbolic link: making one of those takes a privilege
    // the server may not have.
    assert_eq!(entry(&fx, &summary, "junction")["kind"], "junction");
}

fn refused(settings: Settings) -> OpenError {
    match Checkpoints::open(settings) {
        Ok(_) => panic!("expected a refusal"),
        Err(error) => error,
    }
}

#[test]
fn a_store_that_overlaps_the_folder_is_refused_before_anything_is_created() {
    let fx = Fixture::new();

    let mut inside = fx.settings(5, ROOMY);
    inside.store = fx.root().join("nested/store");
    assert!(matches!(refused(inside), OpenError::Overlap { .. }));
    assert!(!fx.root().join("nested").exists());

    let mut same = fx.settings(5, ROOMY);
    same.store = fx.root();
    assert!(matches!(refused(same), OpenError::Overlap { .. }));

    let mut around = fx.settings(5, ROOMY);
    around.store = fx.dir.path().to_path_buf();
    assert!(matches!(refused(around), OpenError::Overlap { .. }));
}

#[test]
fn limits_that_would_refuse_every_checkpoint_are_refused() {
    let fx = Fixture::new();
    assert!(matches!(
        refused(fx.settings(0, ROOMY)),
        OpenError::ZeroLimit(_)
    ));
    assert!(matches!(
        refused(fx.settings(5, 0)),
        OpenError::ZeroLimit(_)
    ));
    let mut settings = fx.settings(5, ROOMY);
    settings.max_file_bytes = Some(0);
    assert!(matches!(refused(settings), OpenError::ZeroLimit(_)));
}

#[test]
fn a_folder_that_is_not_there_is_refused() {
    let fx = Fixture::new();
    let mut settings = fx.settings(5, ROOMY);
    settings.root = fx.dir.path().join("missing");
    assert!(matches!(refused(settings), OpenError::Root { .. }));
}

#[test]
fn a_directory_holding_something_else_is_not_taken_as_a_store() {
    let fx = Fixture::new();
    let mine = fx.store().join("tmp").join("keep.me");
    fs::create_dir_all(mine.parent().expect("parent")).expect("mkdir");
    fs::write(&mine, b"not yours").expect("write");

    assert!(matches!(
        refused(fx.settings(5, ROOMY)),
        OpenError::NotAStore(_)
    ));

    assert!(mine.exists());
}

#[test]
fn one_store_serves_one_process_at_a_time() {
    let fx = Fixture::new();
    let first = fx.open(5, ROOMY);

    assert!(matches!(
        refused(fx.settings(5, ROOMY)),
        OpenError::InUse(_)
    ));

    drop(first);
    fx.open(5, ROOMY);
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

#[test]
fn a_store_that_is_a_link_is_refused() {
    let fx = Fixture::new();
    let elsewhere = fx.dir.path().join("elsewhere");
    fs::create_dir(&elsewhere).expect("mkdir");
    link_directory(&elsewhere, &fx.store());

    assert!(matches!(
        refused(fx.settings(5, ROOMY)),
        OpenError::Untrusted(_)
    ));

    assert_eq!(fs::read_dir(&elsewhere).expect("read").count(), 0);
}

/// Opening a store empties `tmp/` and removes unused objects, so a directory in
/// it that leads elsewhere would have files removed there.
#[test]
fn a_directory_of_the_store_that_is_a_link_is_refused_and_nothing_there_is_removed() {
    for swapped in ["tmp", "objects", "checkpoints", "objects/ab"] {
        let fx = Fixture::new();
        drop(fx.open(5, ROOMY));
        let elsewhere = fx.dir.path().join("elsewhere");
        fs::create_dir(&elsewhere).expect("mkdir");
        let precious = elsewhere.join("precious");
        fs::write(&precious, b"precious").expect("write");
        let place = swapped
            .split('/')
            .fold(fx.store(), |path, name| path.join(name));
        if place.exists() {
            fs::remove_dir(&place).expect("empty so far");
        }
        link_directory(&elsewhere, &place);

        let error = refused(fx.settings(5, ROOMY));

        assert!(
            matches!(error, OpenError::Untrusted(_)),
            "{swapped}: {error}"
        );
        assert!(precious.exists(), "{swapped}");
    }
}

/// The security descriptor of `path` in its textual form.
#[cfg(windows)]
fn descriptor(path: &Path, scratch: &Path) -> String {
    let saved = scratch.join("acl.txt");
    let done = std::process::Command::new("icacls")
        .arg(path)
        .arg("/save")
        .arg(&saved)
        .output()
        .expect("icacls");
    assert!(done.status.success(), "{done:?}");
    // Written as UTF-16.
    let bytes = fs::read(saved).expect("read");
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// A folder everyone may read passes that on to whatever is made inside it; a
/// store holds copies of files that may not have been theirs to read.
#[cfg(windows)]
#[test]
fn the_store_does_not_inherit_who_may_read_it() {
    const EVERYONE: &str = ";;;WD)";
    let fx = Fixture::new();
    let granted = std::process::Command::new("icacls")
        .arg(fx.dir.path())
        .args(["/grant", "*S-1-1-0:(OI)(CI)R"])
        .output()
        .expect("icacls");
    assert!(granted.status.success(), "{granted:?}");
    fx.write("a", b"a");
    let checkpoints = fx.open(5, ROOMY);
    ready(&checkpoints);

    let hash = digest(b"a");
    let object = fx.store().join("objects").join(&hash[..2]).join(&hash);
    assert!(
        descriptor(&fx.root(), fx.dir.path()).contains(EVERYONE),
        "the control: a folder made here does inherit it"
    );
    for path in [fx.store(), object] {
        let text = descriptor(&path, fx.dir.path());
        assert!(!text.contains(EVERYONE), "{}: {text}", path.display());
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn a_link_is_recorded_and_never_followed() {
        let fx = Fixture::new();
        let outside = fx.dir.path().join("outside");
        fs::create_dir(&outside).expect("mkdir");
        fs::write(outside.join("private"), b"private").expect("write");
        symlink(&outside, fx.root().join("to-dir")).expect("symlink");
        symlink(outside.join("private"), fx.root().join("to-file")).expect("symlink");
        let checkpoints = fx.open(5, ROOMY);

        let summary = ready(&checkpoints);

        assert_eq!(summary.files, 0);
        assert!(summary.skipped.is_empty(), "{:?}", summary.skipped);
        assert!(fx.objects().is_empty());
    }

    /// Brought back with default permissions, a private file would become
    /// readable by everyone.
    #[test]
    fn who_may_read_a_file_or_a_directory_is_recorded() {
        let fx = Fixture::new();
        fx.write("private/key", b"key");
        let set = |name: &str, mode| {
            fs::set_permissions(fx.root().join(name), fs::Permissions::from_mode(mode))
                .expect("chmod");
        };
        set("private/key", 0o4710);
        set("private", 0o700);
        let checkpoints = fx.open(5, ROOMY);

        let summary = ready(&checkpoints);

        assert_eq!(entry(&fx, &summary, "private")["mode"], 0o700);
        // Not the set-user-id bit.
        assert_eq!(entry(&fx, &summary, "private/key")["mode"], 0o710);
    }

    #[test]
    fn a_pipe_a_foreign_name_and_a_closed_file_are_listed() {
        let fx = Fixture::new();
        fx.write("closed", b"closed");
        fs::set_permissions(fx.root().join("closed"), fs::Permissions::from_mode(0o000))
            .expect("chmod");
        fx.write("shut/inside", b"inside");
        fs::set_permissions(fx.root().join("shut"), fs::Permissions::from_mode(0o000))
            .expect("chmod");
        let fifo = fx.root().join("pipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(made.success());
        let foreign = std::ffi::OsStr::from_bytes(b"bad-\xff-name");
        // Some filesystems refuse such a name outright; there is nothing to
        // list where none can exist.
        let has_foreign = fs::write(fx.root().join(foreign), b"x").is_ok();
        let privileged = fs::read(fx.root().join("closed")).is_ok();
        let checkpoints = fx.open(5, ROOMY);

        let summary = take(&checkpoints);

        fs::set_permissions(fx.root().join("shut"), fs::Permissions::from_mode(0o700))
            .expect("chmod back");
        assert_eq!(summary.state, State::Ready, "{:?}", summary.failure);
        let mut expected = vec![skipped("pipe", SkipReason::Unsupported)];
        if !privileged {
            expected.push(skipped("closed", SkipReason::Unreadable));
            expected.push(skipped("shut", SkipReason::Unreadable));
        }
        if has_foreign {
            expected.push(skipped("bad-\u{fffd}-name", SkipReason::NotUtf8));
        }
        expected.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(summary.skipped, expected);
    }

    #[test]
    fn what_is_stored_is_readable_by_this_account_alone() {
        let fx = Fixture::new();
        fx.write("a", b"a");
        let checkpoints = fx.open(5, ROOMY);

        let summary = ready(&checkpoints);

        let mode = |path: PathBuf| fs::metadata(path).expect("stat").permissions().mode() & 0o777;
        let hash = digest(b"a");
        let shard = fx.store().join("objects").join(&hash[..2]);
        assert_eq!(mode(fx.store()), 0o700);
        assert_eq!(mode(shard.clone()), 0o700);
        assert_eq!(mode(shard.join(hash)), 0o600);
        assert_eq!(
            mode(
                fx.store()
                    .join("checkpoints")
                    .join(format!("{}.json", summary.id))
            ),
            0o600
        );
    }
}
