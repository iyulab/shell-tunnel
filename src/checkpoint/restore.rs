//! What bringing the folder back to a checkpoint would change.
//!
//! The folder as it is now is recorded by the same rules a checkpoint follows,
//! and the two records are compared. Whatever either of them could not hold is
//! left alone and listed: nothing of which there is no copy may be removed.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::store::{Entry, Objects, Record};
use super::{create, Failed, FailedReason, Inner, Kept, KeptReason, Outcome, Restore, Skipped};

/// The changes that turn one record into another.
#[derive(Debug, Default)]
pub(super) struct Plan<'a> {
    /// What to put in place, in path order.
    pub write: Vec<&'a Entry>,
    /// What to take away, in path order. A path in both lists changes kind.
    pub remove: Vec<&'a Entry>,
    pub kept: Vec<Kept>,
}

/// Say what a restore would do, changing neither the folder nor the store.
pub(super) fn rehearse(inner: &Inner, target: &Record, paths: Option<&[String]>) -> Restore {
    let mut result = Restore {
        outcome: Outcome::Completed,
        dry_run: true,
        written: 0,
        removed: 0,
        kept: Vec::new(),
        failed: Vec::new(),
        message: None,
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
    );
    result.failed = damaged(&plan, &inner.lock().shelf.objects);
    if !result.failed.is_empty() {
        result.outcome = Outcome::Failed;
    }
    result.written = (plan.write.len() - result.failed.len()) as u64;
    result.removed = plan.remove.len() as u64;
    result.kept = plan.kept;
    result
}

/// The files whose content the store no longer has whole.
fn damaged(plan: &Plan<'_>, objects: &Objects) -> Vec<Failed> {
    plan.write
        .iter()
        .filter_map(|entry| match entry {
            Entry::File {
                path,
                stamp,
                objects: names,
                ..
            } => {
                let held: u64 = names.iter().map(|hash| objects.size(hash)).sum();
                let whole = names.iter().all(|hash| objects.contains(hash)) && held == stamp.size;
                (!whole).then(|| Failed {
                    path: path.clone(),
                    reason: FailedReason::Damaged,
                })
            }
            _ => None,
        })
        .collect()
}

/// Compare the folder `now` with `target`, each given with what it left out,
/// within `paths` when there are any.
pub(super) fn compare<'a>(
    now: &'a [Entry],
    now_left_out: &[Skipped],
    target: &'a [Entry],
    target_left_out: &[Skipped],
    paths: Option<&[String]>,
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
        if current.is_some_and(|current| same(current, entry)) {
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
fn same(now: &Entry, target: &Entry) -> bool {
    match (now, target) {
        (Entry::Dir { mode: a, .. }, Entry::Dir { mode: b, .. }) => a == b,
        (
            Entry::File {
                mode: a,
                objects: held,
                ..
            },
            Entry::File {
                mode: b, objects, ..
            },
        ) => a == b && held == objects,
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

    fn dir(path: &str) -> Entry {
        Entry::Dir {
            path: path.to_string(),
            mode: Some(0o755),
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
            mode: Some(0o644),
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
        let plan = compare(now, now_left_out, target, target_left_out, paths.as_deref());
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
            mode: Some(0o700),
        };
        assert_eq!(
            plan(&[dir("d")], &[], &[closed], &[], None),
            seen(&["d"], &[], &[])
        );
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
