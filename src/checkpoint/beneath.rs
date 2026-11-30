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

/// Whether `directory` is still reached from `root` through no link. Asked after
/// listing it: names read through a swapped directory are not the folder's.
pub(super) fn is_inside(root: &Path, directory: &Path) -> bool {
    imp::is_inside(root, directory)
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
    fn walk_down(root: &Path, location: &Path, last: libc::c_int) -> io::Result<Option<File>> {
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
        GetFinalPathNameByHandleW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        SECURITY_IDENTIFICATION,
    };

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
    fn final_path(file: &File) -> io::Result<PathBuf> {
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
