//! Going through the folder. Links are recorded, never followed.

use std::fs::Metadata;
use std::path::{Path, PathBuf};

use super::beneath::{self, Seen};
use super::store::{Guard, LinkKind};
use super::{SkipReason, Skipped};

/// Something to be recorded.
pub(super) enum Found {
    Dir {
        path: String,
        guard: Guard,
    },
    File {
        path: String,
        location: PathBuf,
        meta: Metadata,
    },
    Link {
        path: String,
        target: String,
        kind: LinkKind,
    },
}

/// Visit everything under `root`, in name order within each directory, naming
/// each entry relative to it. What cannot be recorded goes into `skipped`.
///
/// Fails only when `root` itself cannot be listed, or when `visit` does.
pub(super) fn walk<E>(
    root: &Path,
    skipped: &mut Vec<Skipped>,
    mut visit: impl FnMut(Found, &mut Vec<Skipped>) -> Result<(), E>,
) -> Result<(), E>
where
    E: From<std::io::Error>,
{
    // A stack rather than recursion: the depth is whatever the folder holds,
    // and this runs on a thread with a fixed stack.
    let mut pending = vec![(root.to_path_buf(), String::new())];
    while let Some((directory, prefix)) = pending.pop() {
        let listing = std::fs::read_dir(&directory)
            .and_then(|entries| entries.collect::<std::io::Result<Vec<_>>>());
        let mut entries = match listing {
            Ok(entries) => entries,
            Err(e) if prefix.is_empty() => return Err(e.into()),
            Err(_) => {
                skipped.push(Skipped {
                    path: prefix,
                    reason: SkipReason::Unreadable,
                });
                continue;
            }
        };
        // Swapped for a link while it was being listed: those names are not
        // the folder's.
        let Some(listed) = beneath::Listed::open(root, &directory) else {
            if prefix.is_empty() {
                return Err(std::io::Error::other("the folder was moved").into());
            }
            skipped.push(Skipped {
                path: prefix,
                reason: SkipReason::Unstable,
            });
            continue;
        };
        entries.sort_by_key(|entry| entry.file_name());

        let mut below = Vec::new();
        for entry in entries {
            let name = entry.file_name();
            let utf8 = name.to_str();
            let shown = utf8
                .map(str::to_string)
                .unwrap_or_else(|| name.to_string_lossy().into_owned());
            let path = if prefix.is_empty() {
                shown
            } else {
                format!("{prefix}/{shown}")
            };
            let mut skip = |path, reason| skipped.push(Skipped { path, reason });
            // Never recorded under an altered name: bringing it back would
            // create a different file.
            if utf8.is_none() {
                skip(path, SkipReason::NotUtf8);
                continue;
            }
            let location = entry.path();
            let seen = std::fs::symlink_metadata(&location)
                .and_then(|meta| Ok((listed.check(&location, &meta)?, meta)));
            let meta = match seen {
                Ok((Seen::Same, meta)) => meta,
                Ok((Seen::Replaced, _)) => {
                    skip(path, SkipReason::Unstable);
                    continue;
                }
                // Not in the folder, so there is nothing to say about it.
                Ok((Seen::Gone, _)) => continue,
                Ok((Seen::Elsewhere, _)) => {
                    skip(prefix.clone(), SkipReason::Unstable);
                    break;
                }
                Err(_) => {
                    skip(path, SkipReason::Unreadable);
                    continue;
                }
            };
            let kind = meta.file_type();
            if kind.is_symlink() {
                match listed.read_link(&location) {
                    Ok(target) => match target.to_str() {
                        Some(target) => visit(
                            Found::Link {
                                path,
                                target: target.to_string(),
                                kind: link_kind(&location, &meta),
                            },
                            skipped,
                        )?,
                        None => skip(path, SkipReason::NotUtf8),
                    },
                    Err(_) => skip(path, SkipReason::Unreadable),
                }
            } else if kind.is_dir() {
                if utf8 == Some(crate::fs::UPLOAD_DIR) {
                    skip(path, SkipReason::UploadStaging);
                    continue;
                }
                // Who may enter it is part of what protects all it holds.
                let Some(guard) = super::create::guard_of_dir(&meta, &location) else {
                    skip(path, SkipReason::Unreadable);
                    continue;
                };
                let listed_as = path.clone();
                visit(
                    Found::Dir {
                        path: listed_as,
                        guard,
                    },
                    skipped,
                )?;
                below.push((location, path));
            } else if kind.is_file() {
                visit(
                    Found::File {
                        path,
                        location,
                        meta,
                    },
                    skipped,
                )?;
            } else {
                skip(path, SkipReason::Unsupported);
            }
        }
        pending.extend(below.into_iter().rev());
    }
    Ok(())
}

#[cfg(windows)]
fn link_kind(location: &Path, meta: &Metadata) -> LinkKind {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    if meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY == 0 {
        LinkKind::Symlink
    } else if beneath::is_junction(location) {
        LinkKind::Junction
    } else {
        LinkKind::DirectorySymlink
    }
}

#[cfg(not(windows))]
fn link_kind(_location: &Path, _meta: &Metadata) -> LinkKind {
    LinkKind::Symlink
}
