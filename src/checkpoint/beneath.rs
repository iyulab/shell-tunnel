//! Opening what was listed, and not what has since been put in its place.
//!
//! Whoever can write inside the folder can swap a directory for a link while a
//! checkpoint is going through it. A server running as a more privileged
//! account than that writer would then copy a file from outside the folder into
//! the store, and bring it back inside on a restore.

use std::fs::{File, Metadata};
use std::path::{Path, PathBuf};

#[cfg(windows)]
use super::store::Guard;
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

/// What became of a name that was listed.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Seen {
    /// It is in the directory, and is what it was taken for.
    Same,
    /// It is in the directory, and is something else by now.
    #[cfg_attr(not(unix), allow(dead_code))]
    Replaced,
    /// The directory has nothing by that name.
    Gone,
    /// It was reached through a link, so its name is not the folder's to tell.
    #[cfg_attr(unix, allow(dead_code))]
    Elsewhere,
}

/// A directory reached through no link, opened after it was listed. The names
/// were read through its path, which may have led elsewhere for a moment; each
/// is asked of this before anything is recorded under it.
pub(super) struct Listed(imp::Listed);

impl Listed {
    /// `None` when `directory` is not reached from `root` without a link.
    pub(super) fn open(root: &Path, directory: &Path) -> Option<Self> {
        imp::Listed::open(root, directory).map(Self)
    }

    /// Whether what `meta` was read from, at `location`, is in here.
    pub(super) fn check(&self, location: &Path, meta: &Metadata) -> std::io::Result<Seen> {
        self.0.check(location, meta)
    }

    /// Where the link at `location`, in here, leads.
    pub(super) fn read_link(&self, location: &Path) -> std::io::Result<PathBuf> {
        self.0.read_link(location)
    }
}

/// When a file last changed, as seconds and nanoseconds since the Unix epoch,
/// and the number the filesystem knows it by.
#[cfg(windows)]
pub(super) type Identity = (Option<(i64, i64)>, Option<u64>);

/// What tells the file at `location` apart from its earlier self, beyond its
/// size and modification time, and who may do what with it. `None` when it
/// cannot be asked.
#[cfg(windows)]
pub(super) fn identity_at(location: &Path) -> Option<(Identity, Guard)> {
    let file = imp::open_to_ask_all(location).ok()?;
    let guard = Guard {
        access: super::access::if_kept(&file).ok()?,
        ..Guard::default()
    };
    Some((imp::identity(&file), guard))
}

/// Who may do what with the directory at `location`, and whose it is. `None`
/// when it cannot be asked.
#[cfg(windows)]
pub(super) fn dir_guard_at(location: &Path) -> Option<Guard> {
    let directory = imp::open_to_ask_all(location).ok()?;
    if imp::final_path(&directory).ok()? != location {
        return None;
    }
    let Some(access) = super::access::if_kept(&directory).ok()? else {
        return Some(Guard::default());
    };
    Some(Guard {
        access: Some(access),
        owner_sid: Some(super::private::owner_of(&directory).ok()?),
        ..Guard::default()
    })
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
    use std::ffi::{CString, OsString};
    use std::fs::{File, Metadata, OpenOptions};
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Component, Path, PathBuf};

    use super::Seen;

    /// `Ok(None)` when a step of the path is now a link, or no longer the kind
    /// of thing it was.
    pub(super) fn open(root: &Path, location: &Path) -> io::Result<Option<File>> {
        // Not waiting on a pipe that took the file's place.
        walk_down(root, location, libc::O_NONBLOCK)
    }

    pub(super) struct Listed(File);

    impl Listed {
        pub(super) fn open(root: &Path, directory: &Path) -> Option<Self> {
            let held = walk_down(root, directory, libc::O_DIRECTORY);
            held.ok().flatten().map(Self)
        }

        pub(super) fn check(&self, location: &Path, meta: &Metadata) -> io::Result<Seen> {
            let name = last_name(location)?;
            let mut found = MaybeUninit::<libc::stat>::uninit();
            // SAFETY: the descriptor is open, the name NUL-terminated, and the
            // buffer a `stat`.
            let answer = unsafe {
                libc::fstatat(
                    self.0.as_raw_fd(),
                    name.as_ptr(),
                    found.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if answer != 0 {
                let error = io::Error::last_os_error();
                return match error.kind() {
                    io::ErrorKind::NotFound => Ok(Seen::Gone),
                    _ => Err(error),
                };
            }
            // SAFETY: filled, as the call succeeded.
            let found = unsafe { found.assume_init() };
            // Their types differ between systems.
            #[allow(clippy::unnecessary_cast)]
            let same = (found.st_dev as u64, found.st_ino as u64) == (meta.dev(), meta.ino());
            Ok(if same { Seen::Same } else { Seen::Replaced })
        }

        pub(super) fn read_link(&self, location: &Path) -> io::Result<PathBuf> {
            let name = last_name(location)?;
            let mut buffer = vec![0_u8; 256];
            loop {
                // SAFETY: the descriptor is open, the name NUL-terminated and
                // the buffer as long as said.
                let length = unsafe {
                    libc::readlinkat(
                        self.0.as_raw_fd(),
                        name.as_ptr(),
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                    )
                };
                let Ok(length) = usize::try_from(length) else {
                    return Err(io::Error::last_os_error());
                };
                if length < buffer.len() {
                    buffer.truncate(length);
                    return Ok(OsString::from_vec(buffer).into());
                }
                // Full, so it may have been cut short.
                buffer.resize(buffer.len() * 2, 0);
            }
        }
    }

    fn last_name(location: &Path) -> io::Result<CString> {
        let name = location.file_name().unwrap_or_default();
        CString::new(name.as_bytes()).map_err(io::Error::other)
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
    use std::fs::{File, Metadata, OpenOptions};
    use std::io;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Storage::FileSystem::{
        FileAttributeTagInfo, FileBasicInfo, FileIdInfo, GetFileInformationByHandleEx,
        GetFinalPathNameByHandleW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
        FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO,
        FILE_INFO_BY_HANDLE_CLASS, FILE_READ_ATTRIBUTES, READ_CONTROL, SECURITY_IDENTIFICATION,
    };

    use super::Seen;

    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

    /// Nothing is held: a handle says where what it opened is, so asking each
    /// entry is enough.
    pub(super) struct Listed;

    impl Listed {
        pub(super) fn open(_root: &Path, directory: &Path) -> Option<Self> {
            let found = directory.canonicalize().ok()?;
            (found == directory).then_some(Self)
        }

        pub(super) fn check(&self, location: &Path, meta: &Metadata) -> io::Result<Seen> {
            // A file is asked the same when it is opened to be read.
            if meta.is_file() {
                return Ok(Seen::Same);
            }
            let found = open_to_ask(location).and_then(|entry| final_path(&entry));
            match found {
                Ok(found) if found == location => Ok(Seen::Same),
                Ok(_) => Ok(Seen::Elsewhere),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Seen::Gone),
                Err(e) => Err(e),
            }
        }

        pub(super) fn read_link(&self, location: &Path) -> io::Result<PathBuf> {
            let target = std::fs::read_link(location)?;
            if final_path(&open_to_ask(location)?)? != location {
                return Err(io::Error::other("the link is somewhere else"));
            }
            Ok(target)
        }
    }

    /// Open what is at `location` itself, link or not, only to ask about it.
    pub(super) fn open_to_ask(location: &Path) -> io::Result<File> {
        open_for(location, FILE_READ_ATTRIBUTES)
    }

    /// The same, when it is also asked who may do what with it.
    pub(super) fn open_to_ask_all(location: &Path) -> io::Result<File> {
        open_for(location, FILE_READ_ATTRIBUTES | READ_CONTROL)
    }

    fn open_for(location: &Path, access: u32) -> io::Result<File> {
        OpenOptions::new()
            .access_mode(access)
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
    use std::fs::{File, Metadata};
    use std::io;
    use std::path::{Path, PathBuf};

    use super::Seen;

    pub(super) struct Listed;

    impl Listed {
        pub(super) fn open(_root: &Path, _directory: &Path) -> Option<Self> {
            Some(Self)
        }

        pub(super) fn check(&self, _location: &Path, _meta: &Metadata) -> io::Result<Seen> {
            Ok(Seen::Same)
        }

        pub(super) fn read_link(&self, location: &Path) -> io::Result<PathBuf> {
            std::fs::read_link(location)
        }
    }

    pub(super) fn open(_root: &Path, location: &Path) -> io::Result<Option<File>> {
        File::open(location).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(target: &Path, at: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, at).expect("symlink");
        #[cfg(windows)]
        {
            let made = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .args([at, target])
                .output()
                .expect("mklink");
            assert!(made.status.success(), "{made:?}");
        }
    }

    /// A directory that was listed while it was a link and is itself again when
    /// it is looked at, or the other way round: nothing of what the link led to
    /// is told.
    #[test]
    fn names_listed_through_a_link_are_not_taken_for_the_folders_own() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().canonicalize().expect("canonicalize");
        let (root, outside) = (base.join("root"), base.join("outside"));
        let at = root.join("sub");
        std::fs::create_dir_all(&at).expect("mkdir");
        std::fs::create_dir_all(outside.join("private")).expect("mkdir");
        std::fs::create_dir(at.join("own")).expect("mkdir");
        link(&base, &outside.join("leads"));
        let listed = Listed::open(&root, &at).expect("inside");
        let look = |name: &str| {
            let location = at.join(name);
            let meta = std::fs::symlink_metadata(&location).expect("meta");
            listed.check(&location, &meta).expect("asked")
        };
        assert_eq!(look("own"), Seen::Same);

        std::fs::rename(&at, root.join("aside")).expect("rename");
        link(&outside, &at);

        assert!(matches!(look("private"), Seen::Gone | Seen::Elsewhere));
        assert!(matches!(look("leads"), Seen::Gone | Seen::Elsewhere));
        assert!(listed.read_link(&at.join("leads")).is_err());
        assert!(Listed::open(&root, &at).is_none());
    }

    #[test]
    fn a_links_target_is_read_whole() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonicalize");
        // Around the length first asked for, where one read may be cut short.
        for length in [1, 120, 180] {
            let target = root.join("t".repeat(length));
            std::fs::create_dir(&target).expect("mkdir");
            let at = root.join(format!("link{length}"));
            link(&target, &at);
            let listed = Listed::open(&root, &root).expect("inside");
            let read = listed.read_link(&at).expect("read");
            assert_eq!(read, std::fs::read_link(&at).expect("read"));
        }
    }
}
