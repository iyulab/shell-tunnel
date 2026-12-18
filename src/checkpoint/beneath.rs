//! Opening what was listed, and not what has since been put in its place.
//!
//! Whoever can write inside the folder can swap a directory for a link while a
//! checkpoint is going through it. A server running as a more privileged
//! account than that writer would then copy a file from outside the folder into
//! the store, and bring it back inside on a restore.

use std::fs::File;
use std::path::Path;

use super::SkipReason;

/// Open the file at `location`, which lies under `root` (canonical), reaching
/// it through no link.
pub(super) fn open_file(root: &Path, location: &Path) -> Result<File, SkipReason> {
    match imp::open(root, location) {
        Ok(Some(file)) => Ok(file),
        Ok(None) => Err(SkipReason::Unstable),
        Err(_) => Err(SkipReason::Unreadable),
    }
}

/// Open the directory at `directory` the same way. `None` when a step of the
/// path is a link, or not a directory.
#[cfg(unix)]
pub(super) fn open_dir(root: &Path, directory: &Path) -> std::io::Result<Option<File>> {
    imp::walk_down(root, directory, libc::O_DIRECTORY)
}

/// Where what `file` holds is, in the form `canonicalize` gives.
#[cfg(windows)]
pub(super) fn final_path(file: &File) -> std::io::Result<std::path::PathBuf> {
    imp::final_path(file)
}

/// Whether `directory` is still reached from `root` through no link. Asked after
/// listing it: names read through a swapped directory are not the folder's.
pub(super) fn is_inside(root: &Path, directory: &Path) -> bool {
    imp::is_inside(root, directory)
}

/// When a file last changed, as seconds and nanoseconds since the Unix epoch,
/// and the number the filesystem knows it by.
#[cfg(windows)]
pub(super) type Identity = (Option<(i64, i64)>, Option<u64>);

/// What tells the file at `location` apart from its earlier self, beyond its
/// size and modification time. Nothing when it cannot be asked.
#[cfg(windows)]
pub(super) fn identity_at(location: &Path) -> Identity {
    imp::open_to_ask(location).map_or((None, None), |file| imp::identity(&file))
}

/// The same, of a file already open.
#[cfg(windows)]
pub(super) fn identity(file: &File) -> Identity {
    imp::identity(file)
}

/// Whether the link at `location` is a junction and not a symbolic link.
#[cfg(windows)]
pub(super) fn is_junction(location: &Path) -> bool {
    imp::open_to_ask(location).is_ok_and(|link| imp::is_junction(&link))
}

#[cfg(unix)]
mod imp {
    use std::ffi::CString;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::{Component, Path};

    /// `Ok(None)` when a step of the path is now a link, or no longer the kind
    /// of thing it was.
    pub(super) fn open(root: &Path, location: &Path) -> io::Result<Option<File>> {
        // Not waiting on a pipe that took the file's place.
        walk_down(root, location, libc::O_NONBLOCK)
    }

    pub(super) fn is_inside(root: &Path, directory: &Path) -> bool {
        matches!(walk_down(root, directory, libc::O_DIRECTORY), Ok(Some(_)))
    }

    /// Open `location` one component at a time, each relative to the directory
    /// just opened and none of them followed if it is a link.
    pub(super) fn walk_down(
        root: &Path,
        location: &Path,
        last: libc::c_int,
    ) -> io::Result<Option<File>> {
        let outside = || io::Error::other("the path is not inside the folder");
        let relative = location.strip_prefix(root).map_err(|_| outside())?;
        let mut at = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(root)?;
        let mut parts = relative.components().peekable();
        while let Some(part) = parts.next() {
            let Component::Normal(name) = part else {
                return Err(outside());
            };
            let name = CString::new(name.as_bytes()).map_err(|_| outside())?;
            let kind = if parts.peek().is_some() {
                libc::O_DIRECTORY
            } else {
                last
            };
            let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | kind;
            // SAFETY: the directory descriptor is open and the name is a
            // NUL-terminated string that outlives the call.
            let descriptor = unsafe { libc::openat(at.as_raw_fd(), name.as_ptr(), flags) };
            if descriptor < 0 {
                let error = io::Error::last_os_error();
                return match error.raw_os_error() {
                    Some(libc::ELOOP) | Some(libc::ENOTDIR) => Ok(None),
                    _ => Err(error),
                };
            }
            // SAFETY: a descriptor `openat` just returned, owned by nothing else.
            at = unsafe { File::from_raw_fd(descriptor) };
        }
        Ok(Some(at))
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::OsString;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Storage::FileSystem::{
        FileAttributeTagInfo, FileBasicInfo, FileIdInfo, GetFileInformationByHandleEx,
        GetFinalPathNameByHandleW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
        FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO,
        FILE_INFO_BY_HANDLE_CLASS, FILE_READ_ATTRIBUTES, SECURITY_IDENTIFICATION,
    };

    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

    /// Open what is at `location` itself, link or not, only to ask about it.
    pub(super) fn open_to_ask(location: &Path) -> io::Result<File> {
        OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(location)
    }

    pub(super) fn identity(file: &File) -> super::Identity {
        // 100 ns steps between 1601, where Windows counts from, and 1970.
        const TO_UNIX_EPOCH: i64 = 116_444_736_000_000_000;
        // Zero is how a filesystem that keeps no such time answers.
        let changed = ask::<FILE_BASIC_INFO>(file, FileBasicInfo)
            .map(|info| info.ChangeTime)
            .filter(|at| *at != 0)
            .map(|at| {
                let at = at - TO_UNIX_EPOCH;
                (at.div_euclid(10_000_000), at.rem_euclid(10_000_000) * 100)
            });
        let number = ask::<FILE_ID_INFO>(file, FileIdInfo).map(|info| {
            let id = info.FileId.Identifier;
            let (low, high) = id.split_at(8);
            // NTFS leaves the upper half zero; where it is used, both count.
            let half = |bytes: &[u8]| bytes.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b));
            half(low) ^ half(high).rotate_left(32)
        });
        (changed, number)
    }

    pub(super) fn is_junction(link: &File) -> bool {
        ask::<FILE_ATTRIBUTE_TAG_INFO>(link, FileAttributeTagInfo)
            .is_some_and(|info| info.ReparseTag == IO_REPARSE_TAG_MOUNT_POINT)
    }

    /// One of the plain structures `GetFileInformationByHandleEx` fills. `T`
    /// has to be the one `class` stands for.
    fn ask<T: Copy + Default>(file: &File, class: FILE_INFO_BY_HANDLE_CLASS) -> Option<T> {
        let mut info = T::default();
        // SAFETY: the handle is open, and the buffer is a `T` of the size said.
        let answered = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                class,
                std::ptr::addr_of_mut!(info).cast(),
                std::mem::size_of::<T>() as u32,
            )
        };
        (answered != 0).then_some(info)
    }

    /// `Ok(None)` when what was opened is somewhere other than `location`: the
    /// handle is asked where it ended up, so nothing can change in between.
    pub(super) fn open(_root: &Path, location: &Path) -> io::Result<Option<File>> {
        let mut file = open_as(location, FILE_FLAG_OPEN_REPARSE_POINT)?;
        let meta = file.metadata()?;
        if meta.file_type().is_symlink() {
            return Ok(None);
        }
        // Not a link but held by a filter — a file kept elsewhere until it is
        // asked for. Its content comes from opening it the ordinary way.
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            file = open_as(location, 0)?;
        }
        Ok((final_path(&file)? == location).then_some(file))
    }

    /// Whatever answers at `location` may learn who is asking and no more: a
    /// link can lead to a pipe whose other end would act as the server.
    fn open_as(location: &Path, flags: u32) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(location)
    }

    pub(super) fn is_inside(_root: &Path, directory: &Path) -> bool {
        directory
            .canonicalize()
            .is_ok_and(|found| found == directory)
    }

    /// The path of what `file` holds, in the form `canonicalize` gives.
    pub(super) fn final_path(file: &File) -> io::Result<PathBuf> {
        let mut buffer = vec![0_u16; 512];
        loop {
            // SAFETY: the handle is open, and the buffer is as long as said.
            let length = unsafe {
                GetFinalPathNameByHandleW(
                    file.as_raw_handle(),
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    0,
                )
            } as usize;
            if length == 0 {
                return Err(io::Error::last_os_error());
            }
            if length < buffer.len() {
                return Ok(PathBuf::from(OsString::from_wide(&buffer[..length])));
            }
            buffer.resize(length + 1, 0);
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use std::fs::File;
    use std::io;
    use std::path::Path;

    pub(super) fn open(_root: &Path, location: &Path) -> io::Result<Option<File>> {
        File::open(location).map(Some)
    }

    pub(super) fn is_inside(_root: &Path, _directory: &Path) -> bool {
        true
    }
}
