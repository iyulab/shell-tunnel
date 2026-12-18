//! Bringing the folder back to a checkpoint, or saying what that would change.
//!
//! The folder as it is now is recorded by the same rules a checkpoint follows,
//! and the two records are compared. Whatever either of them could not hold is
//! left alone and listed: nothing of which there is no copy may be removed.
//!
//! So a restore starts by taking a checkpoint, changes only what that one
//! holds, and reads each file once more before it goes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::path::Path;

use super::place::{self, Parent};
use super::store::{Entry, Guard, LinkKind, Record, Store};
use super::walk::{walk, Found};
use super::{
    create, private, Failed, FailedReason, Inner, Kept, KeptReason, Outcome, Progress, Restore,
    Restoring, Skipped, State,
};

/// The changes that turn one record into another.
#[derive(Debug, Default)]
pub(super) struct Plan<'a> {
    /// What to put in place, in path order.
    pub write: Vec<&'a Entry>,
    /// What to take away, in path order. A path in both lists changes kind.
    pub remove: Vec<&'a Entry>,
    pub kept: Vec<Kept>,
}

/// What this server could bring back. A difference it could not undo is not
/// counted as one.
#[derive(Debug, Clone, Copy)]
pub(super) struct Able {
    pub links: bool,
    pub owners: bool,
}

impl Able {
    fn of(inner: &Inner) -> Self {
        Self {
            links: inner.can_link,
            owners: place::can_give(),
        }
    }
}

/// Say what a restore would do, changing neither the folder nor the store.
pub(super) fn rehearse(inner: &Inner, target: &Record, paths: Option<&[String]>) -> Restore {
    let mut result = Restore {
        dry_run: true,
        ..Restore::default()
    };
    let (now, left_out) = match create::survey(inner) {
        Ok(seen) => seen,
        Err(failure) => {
            result.outcome = Outcome::Failed;
            result.message = Some(failure.message);
            return result;
        }
    };
    let plan = compare(
        &now,
        &left_out,
        &target.entries,
        &target.summary.skipped,
        paths,
        Able::of(inner),
    );
    result.failed = damaged(&plan, &inner.store);
    if !result.failed.is_empty() {
        result.outcome = Outcome::Failed;
    }
    result.written = (plan.write.len() - result.failed.len()) as u64;
    result.removed = plan.remove.len() as u64;
    result.kept = plan.kept;
    result
}

/// Bring the folder back to `target`, after saving it as it is.
pub(super) fn run(
    running: &mut Restoring,
    mut target: Record,
    paths: Option<&[String]>,
) -> Restore {
    let inner = std::sync::Arc::clone(&running.inner);
    let mut result = Restore::default();
    let id = target.summary.id.clone();
    let before = match save_first(&inner, &id, &mut result) {
        Ok(before) => before,
        Err(why) => return stopped(result, format!("{why}; nothing was changed")),
    };
    let plan = compare(
        &before.entries,
        &before.summary.skipped,
        &target.entries,
        &target.summary.skipped,
        paths,
        Able::of(&inner),
    );
    // Asked of everything before anything changes: not starting is better than
    // a folder that is half one thing and half the other.
    result.failed = damaged(&plan, &inner.store);
    if !result.failed.is_empty() {
        let why = "the store no longer holds all of the content whole; nothing was changed";
        return stopped(result, why.to_string());
    }
    let begun = Restore {
        outcome: Outcome::Interrupted,
        message: Some(
            "it was cut short, so the folder may be partly changed; restore auto_checkpoint_id to undo it, or this checkpoint again to finish it"
                .to_string(),
        ),
        ..result.clone()
    };
    if let Err(e) = inner.store.begin_restore(&id, &begun) {
        return stopped(
            result,
            format!("the store could not be written: {e}; nothing was changed"),
        );
    }
    running.begun = Some(begun);

    apply(&inner, &plan, &before.entries, &mut result);
    result.kept = plan.kept;

    // Kept with the checkpoint, so that it can still be read after a restart.
    target.summary.restore = Some(result.clone());
    let recorded = inner
        .store
        .write_record(&target)
        .and_then(|()| inner.store.end_restore(&id));
    if let Err(e) = recorded {
        tracing::warn!("the result of restoring checkpoint {id} could not be recorded: {e}");
    }
    result
}

fn stopped(mut result: Restore, why: String) -> Restore {
    result.outcome = Outcome::Failed;
    result.message = Some(why);
    result
}

/// Take the checkpoint that makes a restore to `target` reversible, sparing
/// `target` itself whatever the limits say.
fn save_first(inner: &Inner, target: &str, result: &mut Restore) -> Result<Record, String> {
    let started = inner.start_auto().map_err(|e| e.to_string())?;
    result.auto_checkpoint_id = Some(started.id.clone());
    let saved = create::run(inner, &started, &Progress::default(), Some(target));
    if saved.state != State::Ready {
        let why = saved.failure.map(|f| f.message).unwrap_or_default();
        return Err(format!("the folder could not be saved first: {why}"));
    }
    inner
        .store
        .read_record(&started.id)
        .map_err(|e| format!("the folder was saved, but that cannot be read back: {e}"))
}

/// The files whose content the store no longer has whole.
fn damaged(plan: &Plan<'_>, store: &Store) -> Vec<Failed> {
    let mut whole: HashSet<&str> = HashSet::new();
    let is_whole = |hash: &String| {
        File::open(store.object_path(hash))
            .and_then(|mut object| place::copy(&mut object, &mut std::io::sink()))
            .is_ok_and(|found| found == *hash)
    };
    let mut failed = Vec::new();
    for entry in &plan.write {
        for hash in entry.objects() {
            if whole.contains(hash.as_str()) {
                continue;
            }
            if is_whole(hash) {
                whole.insert(hash);
                continue;
            }
            failed.push(Failed {
                path: entry.path().to_string(),
                reason: FailedReason::Damaged,
            });
            break;
        }
    }
    failed
}

/// Carry the plan out. `now` is the folder as it was just saved.
fn apply(inner: &Inner, plan: &Plan<'_>, now: &[Entry], result: &mut Restore) {
    let mark = result.auto_checkpoint_id.clone().unwrap_or_default();
    let mut hand = Hand {
        root: &inner.root,
        mark: &mark,
        at: None,
    };
    let mut failed: BTreeMap<&str, FailedReason> = BTreeMap::new();
    let going: HashSet<&str> = plan.remove.iter().map(|e| e.path()).collect();
    let staying: HashMap<&str, &Entry> = now
        .iter()
        .map(|entry| (entry.path(), entry))
        .filter(|(path, _)| !going.contains(path))
        .collect();

    // Unix: what is in a directory changes only if its owner may write to it.
    // Those that go, or get other permissions anyway, are opened up first.
    let kept_dirs = plan.write.iter().filter_map(|e| staying.get(e.path()));
    let mut dirs: Vec<&Entry> = plan.remove.iter().chain(kept_dirs).copied().collect();
    dirs.sort_by_key(|entry| entry.path());
    for entry in dirs {
        if let Entry::Dir { path, guard } = entry {
            let Some(mode) = guard.mode else { continue };
            if mode & 0o700 != 0o700 {
                let open = Guard {
                    mode: Some(mode | 0o700),
                    ..guard.clone()
                };
                // What this would have made possible fails by itself.
                let _ = hand.at(path, |parent, name| parent.set_dir_guard(name, &open));
            }
        }
    }

    // What is in a directory comes after it, so backwards is from the inside
    // out.
    for entry in plan.remove.iter().rev() {
        let removed = hand.at(entry.path(), |parent, name| match entry {
            Entry::Dir { .. } => parent.remove_dir(name),
            Entry::File { .. } => parent.remove_file(name, only_object(entry)?),
            Entry::Link { target, .. } => parent.remove_link(name, target),
        });
        match removed {
            Ok(()) => result.removed += 1,
            Err(reason) => {
                failed.insert(entry.path(), reason);
            }
        }
    }

    let mut guards = Vec::new();
    for entry in &plan.write {
        // It would be in a directory that others may still be able to open.
        let above = ancestors(entry.path()).find_map(|path| failed.get(path).copied());
        if let Some(reason) = above {
            failed.entry(entry.path()).or_insert(reason);
            continue;
        }
        let there = staying.get(entry.path()).copied();
        let written = hand.at(entry.path(), |parent, name| match entry {
            Entry::Dir { guard, .. } if there.is_some() => parent.take_back_dir(name, guard),
            Entry::Dir { guard, .. } => parent.make_dir(name, guard),
            Entry::Link { target, kind, .. } => parent.make_link(name, target, *kind),
            Entry::File { guard, objects, .. } => {
                let replacing = there.map(only_object).transpose()?;
                parent.put_file(name, replacing, guard, &mut |file| {
                    fill(&inner.store, objects, file)
                })
            }
        });
        match (written, entry) {
            (Ok(()), Entry::Dir { guard, .. }) => guards.push((entry.path(), guard)),
            (Ok(()), _) => result.written += 1,
            (Err(reason), _) => {
                // Why it could not make way says more than that it did not.
                failed.entry(entry.path()).or_insert(reason);
            }
        }
    }

    // Last, and from the inside out: one that may not be written to could not
    // have been filled.
    for (path, guard) in guards.into_iter().rev() {
        let set = hand.at(path, |parent, name| parent.set_dir_guard(name, guard));
        match set {
            Ok(()) => result.written += 1,
            Err(reason) => {
                failed.insert(path, reason);
            }
        }
    }

    if !failed.is_empty() {
        result.outcome = Outcome::Failed;
    }
    result.failed = failed
        .into_iter()
        .map(|(path, reason)| Failed {
            path: path.to_string(),
            reason,
        })
        .collect();
}

/// The directory last worked in, held until work moves to another.
struct Hand<'a> {
    root: &'a Path,
    mark: &'a str,
    at: Option<(String, Parent)>,
}

impl Hand<'_> {
    fn at(
        &mut self,
        path: &str,
        work: impl FnOnce(&Parent, &str) -> Result<(), FailedReason>,
    ) -> Result<(), FailedReason> {
        let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
        if !matches!(&self.at, Some((held, _)) if held == directory) {
            // Let go first: the next step may be to remove it.
            self.at = None;
            let parent = Parent::hold(self.root, directory, self.mark)?;
            self.at = Some((directory.to_string(), parent));
        }
        match &self.at {
            Some((_, parent)) => work(parent, name),
            None => Err(FailedReason::Io),
        }
    }
}

/// The hash a file is checked against before it goes.
fn only_object(entry: &Entry) -> Result<&str, FailedReason> {
    match entry.objects() {
        [hash] => Ok(hash),
        _ => Err(FailedReason::Io),
    }
}

/// Write the content, making sure it still is what was saved.
fn fill(store: &Store, objects: &[String], file: &mut File) -> Result<(), FailedReason> {
    for hash in objects {
        let mut object = File::open(store.object_path(hash)).map_err(|_| FailedReason::Damaged)?;
        if place::copy(&mut object, file)? != *hash {
            return Err(FailedReason::Damaged);
        }
    }
    Ok(())
}

/// Remove the file a restore that was cut short was writing.
pub(super) fn reclaim(root: &Path, mark: &str) -> std::io::Result<()> {
    let part = place::part_name(mark);
    let mut left = Vec::new();
    walk(root, &mut Vec::new(), |found, _| {
        if let Found::File { path, .. } = found {
            if path.rsplit('/').next() == Some(&part) {
                left.push(path);
            }
        }
        Ok::<(), std::io::Error>(())
    })?;
    let mut hand = Hand {
        root,
        mark,
        at: None,
    };
    for path in left {
        if let Err(reason) = hand.at(&path, |parent, name| parent.discard(name)) {
            tracing::warn!(
                "{path}, left by a restore that was cut short, could not be removed: {reason:?}"
            );
        }
    }
    Ok(())
}

/// Compare the folder `now` with `target`, each given with what it left out,
/// within `paths` when there are any. Where symbolic links cannot be made, one
/// that would change is left alone: neither it nor its going could be undone.
pub(super) fn compare<'a>(
    now: &'a [Entry],
    now_left_out: &[Skipped],
    target: &'a [Entry],
    target_left_out: &[Skipped],
    paths: Option<&[String]>,
    able: Able,
) -> Plan<'a> {
    let in_scope = |path: &str| paths.map_or(true, |all| all.iter().any(|p| covers(p, path)));
    // A path left out also stands for everything under it.
    let touches_scope =
        |path: &str| in_scope(path) || paths.is_some_and(|all| all.iter().any(|p| covers(path, p)));
    let by_path = |entries: &'a [Entry]| -> HashMap<&'a str, &'a Entry> {
        entries.iter().map(|e| (e.path(), e)).collect()
    };
    let (present, wanted) = (by_path(now), by_path(target));

    let mut kept: BTreeMap<String, KeptReason> = BTreeMap::new();
    for entry in now
        .iter()
        .chain(target)
        .filter(|e| !able.links && is_symlink(e))
    {
        let path = entry.path();
        let stays = matches!((present.get(path), wanted.get(path)),
            (Some(a), Some(b)) if same(a, b, able));
        if in_scope(path) && !stays {
            kept.insert(path.to_string(), KeptReason::LinkPrivilege);
        }
    }
    for entry in target.iter().filter(|e| touches_scope(e.path())) {
        let current = present.get(entry.path()).copied();
        if current.is_some_and(|current| belongs_to_another(current, entry, able)) {
            kept.insert(entry.path().to_string(), KeptReason::BelongsToAnother);
        }
    }
    for (left_out, reason) in [
        (target_left_out, KeptReason::NotInCheckpoint),
        // Last, so that it is the reason given for a path in both.
        (now_left_out, KeptReason::CannotBeSaved),
    ] {
        for skipped in left_out.iter().filter(|s| touches_scope(&s.path)) {
            kept.insert(skipped.path.clone(), reason);
        }
    }
    let left_alone: BTreeSet<String> = kept.keys().cloned().collect();
    let is_left_alone = |path: &str| {
        std::iter::once(path)
            .chain(ancestors(path))
            .any(|p| left_alone.contains(p))
    };
    // Directories that cannot go, because something under them stays.
    let holding: BTreeSet<&str> = left_alone.iter().flat_map(|p| ancestors(p)).collect();

    let mut write: BTreeMap<&str, &Entry> = BTreeMap::new();
    let mut remove: BTreeMap<&str, &Entry> = BTreeMap::new();

    for entry in now.iter().filter(|e| in_scope(e.path())) {
        let path = entry.path();
        if wanted.contains_key(path) || is_left_alone(path) {
            continue;
        }
        if holding.contains(path) && matches!(entry, Entry::Dir { .. }) {
            kept.insert(path.to_string(), KeptReason::HoldsKept);
        } else {
            remove.insert(path, entry);
        }
    }

    for entry in target.iter().filter(|e| in_scope(e.path())) {
        let path = entry.path();
        if is_left_alone(path) {
            continue;
        }
        let current = present.get(path).copied();
        if current.is_some_and(|current| same(current, entry, able)) {
            continue;
        }
        // Asked for by itself: the directories it goes into may be gone, or be
        // something else that nobody asked to have replaced.
        let above: Vec<&str> = ancestors(path).filter(|p| !in_scope(p)).collect();
        let in_the_way = above.iter().any(|p| {
            present
                .get(p)
                .is_some_and(|e| !matches!(e, Entry::Dir { .. }))
        });
        if in_the_way {
            kept.insert(path.to_string(), KeptReason::ParentNotADirectory);
            continue;
        }
        if let Some(current) = current.filter(|current| must_go_first(current, entry)) {
            if holding.contains(path) && matches!(current, Entry::Dir { .. }) {
                kept.insert(path.to_string(), KeptReason::HoldsKept);
                continue;
            }
            remove.insert(path, current);
        }
        for parent in above {
            if let (None, Some(directory)) = (present.get(parent), wanted.get(parent)) {
                write.insert(parent, directory);
            }
        }
        write.insert(path, entry);
    }

    Plan {
        write: write.into_values().collect(),
        remove: remove.into_values().collect(),
        kept: kept
            .into_iter()
            .map(|(path, reason)| Kept { path, reason })
            .collect(),
    }
}

fn is_symlink(entry: &Entry) -> bool {
    matches!(entry, Entry::Link { kind, .. } if *kind != LinkKind::Junction)
}

/// Whether `path` is `above` or lies under it.
fn covers(above: &str, path: &str) -> bool {
    path.strip_prefix(above)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The directories `path` lies in, nearest first, the folder itself left out.
fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    path.rmatch_indices('/').map(|(at, _)| &path[..at])
}

/// Whether a path already is what the checkpoint says. When a file was last
/// changed is not part of it.
fn same(now: &Entry, target: &Entry, able: Able) -> bool {
    match (now, target) {
        (Entry::Dir { guard: a, .. }, Entry::Dir { guard: b, .. }) => guarded_alike(a, b, able),
        (
            Entry::File {
                guard: a,
                objects: held,
                ..
            },
            Entry::File {
                guard: b, objects, ..
            },
        ) => guarded_alike(a, b, able) && held == objects,
        (
            Entry::Link {
                target: a, kind: x, ..
            },
            Entry::Link {
                target: b, kind: y, ..
            },
        ) => a == b && x == y,
        _ => false,
    }
}

/// Whether a directory is someone else's than when it was saved and stays it.
/// Whoever that is could open what is put into it, whatever it is set to.
fn belongs_to_another(now: &Entry, target: &Entry, able: Able) -> bool {
    fn differ<T: PartialEq>(a: Option<T>, b: Option<T>) -> bool {
        a.is_some() && b.is_some() && a != b
    }
    let (Entry::Dir { guard: now, .. }, Entry::Dir { guard: target, .. }) = (now, target) else {
        return false;
    };
    let user = |guard: &Guard| guard.owner.map(|(user, _)| user);
    let another = differ(user(now), user(target))
        || differ(now.owner_sid.as_ref(), target.owner_sid.as_ref());
    another && !able.owners && !private::belongs_to_us(now)
}

/// What the checkpoint does not say is no difference. What cannot be told of
/// what is there now is one.
fn guarded_alike(now: &Guard, target: &Guard, able: Able) -> bool {
    fn alike<T: PartialEq>(now: &Option<T>, target: &Option<T>) -> bool {
        target.is_none() || now == target
    }
    now.mode == target.mode
        && (!able.owners || alike(&now.owner, &target.owner))
        && alike(&now.access, &target.access)
}

/// Whether what is there has to be removed first: a file is replaced in one
/// step and a directory keeps what it holds, anything else has to make way.
fn must_go_first(now: &Entry, target: &Entry) -> bool {
    !matches!(
        (now, target),
        (Entry::Dir { .. }, Entry::Dir { .. }) | (Entry::File { .. }, Entry::File { .. })
    )
}

#[cfg(test)]
mod tests {
    use super::super::store::{LinkKind, Stamp};
    use super::super::SkipReason;
    use super::*;

    fn mode(mode: u32) -> Guard {
        Guard {
            mode: Some(mode),
            ..Guard::default()
        }
    }

    fn dir(path: &str) -> Entry {
        Entry::Dir {
            path: path.to_string(),
            guard: mode(0o755),
        }
    }

    fn file(path: &str, content: &str) -> Entry {
        Entry::File {
            path: path.to_string(),
            stamp: Stamp {
                size: content.len() as u64,
                modified: (0, 0),
                changed: None,
                file: None,
            },
            guard: mode(0o644),
            objects: vec![content.to_string()],
        }
    }

    fn link(path: &str, target: &str) -> Entry {
        Entry::Link {
            path: path.to_string(),
            target: target.to_string(),
            kind: LinkKind::Symlink,
        }
    }

    fn left_out(path: &str, reason: SkipReason) -> Skipped {
        Skipped {
            path: path.to_string(),
            reason,
        }
    }

    type Seen = (Vec<String>, Vec<String>, Vec<(String, KeptReason)>);

    fn plan(
        now: &[Entry],
        now_left_out: &[Skipped],
        target: &[Entry],
        target_left_out: &[Skipped],
        paths: Option<&[&str]>,
    ) -> Seen {
        let paths: Option<Vec<String>> =
            paths.map(|all| all.iter().map(|p| p.to_string()).collect());
        let plan = compare(
            now,
            now_left_out,
            target,
            target_left_out,
            paths.as_deref(),
            Able {
                links: true,
                owners: true,
            },
        );
        let names = |entries: &[&Entry]| entries.iter().map(|e| e.path().to_string()).collect();
        (
            names(&plan.write),
            names(&plan.remove),
            plan.kept.into_iter().map(|k| (k.path, k.reason)).collect(),
        )
    }

    fn seen(write: &[&str], remove: &[&str], kept: &[(&str, KeptReason)]) -> Seen {
        let names = |all: &[&str]| all.iter().map(|p| p.to_string()).collect();
        (
            names(write),
            names(remove),
            kept.iter().map(|(p, r)| (p.to_string(), *r)).collect(),
        )
    }

    #[test]
    fn what_differs_is_written_what_is_new_is_removed_and_the_rest_stays() {
        let now = [
            dir("d"),
            file("d/same", "a"),
            file("d/edited", "b"),
            file("new", "c"),
        ];
        let target = [
            dir("d"),
            file("d/edited", "old"),
            file("d/gone", "g"),
            file("d/same", "a"),
        ];
        assert_eq!(
            plan(&now, &[], &target, &[], None),
            seen(&["d/edited", "d/gone"], &["new"], &[])
        );
    }

    #[test]
    fn permissions_count_as_a_difference() {
        let closed = Entry::Dir {
            path: "d".to_string(),
            guard: mode(0o700),
        };
        assert_eq!(
            plan(&[dir("d")], &[], &[closed], &[], None),
            seen(&["d"], &[], &[])
        );
    }

    /// A directory someone else made in place of the one that was saved would
    /// let them at what is put back into it.
    #[test]
    fn belonging_to_someone_else_is_a_difference_where_it_can_be_undone() {
        let of = |user| {
            [Entry::Dir {
                path: "d".to_string(),
                guard: Guard {
                    owner: Some((user, user)),
                    ..mode(0o700)
                },
            }]
        };
        let (now, target) = (of(1), of(2));
        let written = |owners| {
            let able = Able {
                links: true,
                owners,
            };
            compare(&now, &[], &target, &[], None, able).write.len()
        };
        assert_eq!((written(true), written(false)), (1, 0));
        assert_eq!(
            plan(&[dir("d")], &[], &target, &[], None).0.len(),
            1,
            "the mode alone"
        );
    }

    /// Nor is anything put into a directory its new owner could open again.
    #[test]
    fn a_directory_that_became_someone_elses_is_left_alone_with_all_it_holds() {
        // What a server that cannot give anything back would do.
        let told = |now: &[Entry], target: &[Entry], paths: Option<&[String]>| -> Seen {
            let able = Able {
                links: true,
                owners: false,
            };
            let plan = compare(now, &[], target, &[], paths, able);
            let names = |all: &[&Entry]| all.iter().map(|e| e.path().to_string()).collect();
            let kept = plan.kept.into_iter().map(|k| (k.path, k.reason));
            (names(&plan.write), names(&plan.remove), kept.collect())
        };
        let of = |owner, owner_sid: Option<&str>| {
            let guard = Guard {
                owner,
                owner_sid: owner_sid.map(str::to_string),
                ..mode(0o700)
            };
            let path = "d".to_string();
            vec![Entry::Dir { path, guard }, file("f", "new")]
        };
        let (one, another) = (4_000_000_001, 4_000_000_002);
        for (now, mut target) in [
            (of(Some((another, 1)), None), of(Some((one, 1)), None)),
            (
                of(None, Some("S-1-5-21-1-2-3-1002")),
                of(None, Some("S-1-5-21-1-2-3-1001")),
            ),
        ] {
            target.push(file("d/inside", "x"));
            let left = [("d", KeptReason::BelongsToAnother)];
            assert_eq!(told(&now, &target, None), seen(&[], &[], &left));
            let inside = ["d/inside".to_string()];
            assert_eq!(
                told(&now, &target, Some(&inside)),
                seen(&[], &[], &left),
                "asked for by itself"
            );
            let same = told(&target[..1], &target, None);
            assert_eq!(same, seen(&["d/inside", "f"], &[], &[]), "still theirs");
        }
    }

    #[test]
    fn a_path_that_changed_kind_is_removed_and_written() {
        let now = [
            dir("a"),
            file("a/inside", "x"),
            file("b", "y"),
            link("l", "1"),
        ];
        let target = [
            file("a", "z"),
            dir("b"),
            file("b/inside", "w"),
            link("l", "2"),
        ];
        assert_eq!(
            plan(&now, &[], &target, &[], None),
            seen(
                &["a", "b", "b/inside", "l"],
                &["a", "a/inside", "b", "l"],
                &[]
            )
        );
    }

    /// There would be no copy of it to go back to.
    #[test]
    fn what_cannot_be_saved_now_is_left_alone_with_the_directories_it_is_in() {
        let now = [dir("new"), dir("new/deep"), file("new/small", "x")];
        let big = [left_out("new/deep/big", SkipReason::TooLarge)];
        assert_eq!(
            plan(&now, &big, &[], &[], None),
            seen(
                &[],
                &["new/small"],
                &[
                    ("new", KeptReason::HoldsKept),
                    ("new/deep", KeptReason::HoldsKept),
                    ("new/deep/big", KeptReason::CannotBeSaved),
                ]
            )
        );
        let grown = [left_out("f", SkipReason::TooLarge)];
        assert_eq!(
            plan(&[], &grown, &[file("f", "x")], &[], None),
            seen(&[], &[], &[("f", KeptReason::CannotBeSaved)]),
            "nor is it overwritten"
        );
    }

    /// The checkpoint said it could not hold it, not that it was absent.
    #[test]
    fn what_the_checkpoint_could_not_hold_is_not_taken_as_absent() {
        let now = [dir("closed"), file("closed/a", "x"), file("big", "y")];
        let target_left_out = [
            left_out("big", SkipReason::TooLarge),
            left_out("closed", SkipReason::Unreadable),
            left_out("lost", SkipReason::TooLarge),
        ];
        assert_eq!(
            plan(&now, &[], &[dir("closed")], &target_left_out, None),
            seen(
                &[],
                &[],
                &[
                    ("big", KeptReason::NotInCheckpoint),
                    ("closed", KeptReason::NotInCheckpoint),
                    ("lost", KeptReason::NotInCheckpoint),
                ]
            )
        );
    }

    #[test]
    fn a_directory_holding_something_kept_is_not_replaced_by_a_file() {
        let now_left_out = [left_out("a/pipe", SkipReason::Unsupported)];
        assert_eq!(
            plan(&[dir("a")], &now_left_out, &[file("a", "x")], &[], None),
            seen(
                &[],
                &[],
                &[
                    ("a", KeptReason::HoldsKept),
                    ("a/pipe", KeptReason::CannotBeSaved),
                ]
            )
        );
    }

    #[test]
    fn only_the_paths_asked_for_change_and_missing_parents_come_with_them() {
        let now = [dir("ab"), file("ab/x", "1"), file("other", "1")];
        let target = [dir("a"), dir("a/b"), file("a/b/x", "2"), file("a/y", "2")];
        assert_eq!(
            plan(&now, &[], &target, &[], Some(&["a/b"])),
            seen(&["a", "a/b", "a/b/x"], &[], &[])
        );
        assert_eq!(
            plan(&now, &[], &target, &[], Some(&["ab"])),
            seen(&[], &["ab", "ab/x"], &[]),
            "a name that only starts alike is another path"
        );
    }

    /// Removing one could not be undone either.
    #[test]
    fn where_links_cannot_be_made_one_that_would_change_is_left_alone() {
        let now = [
            dir("d"),
            link("d/new", "x"),
            file("f", "1"),
            link("same", "x"),
        ];
        let target = [link("f", "x"), link("same", "x")];
        let plan = compare(
            &now,
            &[],
            &target,
            &[],
            None,
            Able {
                links: false,
                owners: false,
            },
        );
        assert!(plan.write.is_empty() && plan.remove.is_empty(), "{plan:?}");
        let kept: Vec<_> = plan
            .kept
            .iter()
            .map(|k| (k.path.as_str(), k.reason))
            .collect();
        assert_eq!(
            kept,
            [
                ("d", KeptReason::HoldsKept),
                ("d/new", KeptReason::LinkPrivilege),
                ("f", KeptReason::LinkPrivilege),
            ]
        );
    }

    #[test]
    fn a_parent_nobody_asked_to_replace_stays() {
        let now = [file("a", "in the way")];
        let target = [dir("a"), file("a/x", "1")];
        assert_eq!(
            plan(&now, &[], &target, &[], Some(&["a/x"])),
            seen(&[], &[], &[("a/x", KeptReason::ParentNotADirectory)])
        );
    }

    #[test]
    fn a_path_under_something_left_out_is_listed_by_what_was_left_out() {
        let now = [dir("closed")];
        let now_left_out = [left_out("closed", SkipReason::Unreadable)];
        let target = [dir("closed"), file("closed/x", "1")];
        assert_eq!(
            plan(&now, &now_left_out, &target, &[], Some(&["closed/x"])),
            seen(&[], &[], &[("closed", KeptReason::CannotBeSaved)])
        );
    }
}
