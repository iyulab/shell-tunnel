//! Changing what is in the folder, one entry at a time.
//!
//! Everything goes through the directory the entry is in, held so that it stays
//! the directory it was: a path swapped for a link after the folder was read
//! must not send a write, or a removal, somewhere else.
//!
//! What is replaced or removed is read again first. Only the content the
//! caller names may go, because only of that is there a copy.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use super::store::{Guard, LinkKind};
use super::FailedReason;
use crate::fs::sha256::Hasher;

type Done = Result<(), FailedReason>;

/// A directory of the folder, held while entries in it are changed.
pub(super) struct Parent {
    held: imp::Held,
}

impl Parent {
    /// Hold the directory at `path` (relative to `root`, `/` between names;
    /// empty for `root` itself). `mark` names what this restore puts beside an
    /// entry while it works.
    pub(super) fn hold(root: &Path, path: &str, mark: &str) -> Result<Self, FailedReason> {
        imp::Held::new(root, &locate(root, path), mark).map(|held| Self { held })
    }

    /// Put a file in place, in one step, with what `fill` writes. `replacing`
    /// is the hash of the file that is there, or `None` when nothing is.
    pub(super) fn put_file(
        &self,
        name: &str,
        replacing: Option<&str>,
        guard: &Guard,
        fill: &mut dyn FnMut(&mut File) -> Done,
    ) -> Done {
        self.held.put_file(name, replacing, guard, fill)
    }

    pub(super) fn make_dir(&self, name: &str, guard: &Guard) -> Done {
        self.held.make_dir(name, guard)
    }

    pub(super) fn make_link(&self, name: &str, target: &str, kind: LinkKind) -> Done {
        self.held.make_link(name, target, kind)
    }

    /// Remove the file whose content hashes to `hash`, and no other.
    pub(super) fn remove_file(&self, name: &str, hash: &str) -> Done {
        self.held.remove_file(name, hash)
    }

    /// Remove the link to `target`, and no other.
    pub(super) fn remove_link(&self, name: &str, target: &str) -> Done {
        self.held.remove_link(name, target)
    }

    /// Remove a directory that is empty.
    pub(super) fn remove_dir(&self, name: &str) -> Done {
        self.held.remove_dir(name)
    }

    /// Give a directory that stays back to whom it belonged, and close it to
    /// everyone else until it gets its mode: what goes into it next may be
    /// protected by nothing but the directory.
    pub(super) fn take_back_dir(&self, name: &str, guard: &Guard) -> Done {
        self.held.take_back_dir(name, guard)
    }

    /// Set who may do what with a directory, once everything is in it.
    pub(super) fn set_dir_guard(&self, name: &str, guard: &Guard) -> Done {
        self.held.set_dir_guard(name, guard)
    }

    /// Remove what an interrupted restore left beside an entry.
    pub(super) fn discard(&self, name: &str) -> Done {
        self.held.discard(name)
    }
}

/// Whether this server can give a file to someone else: only root can.
pub(super) fn can_give() -> bool {
    #[cfg(unix)]
    // SAFETY: takes nothing and cannot fail.
    return unsafe { libc::geteuid() } == 0;
    #[cfg(not(unix))]
    false
}

/// The name of a file being written, before it takes the place it is for.
pub(super) fn part_name(mark: &str) -> String {
    format!(".shell-tunnel-restore-{mark}.part")
}

/// Where a recorded path is. Joined name by name: `/` separates nothing in the
/// form Windows' canonical paths have.
pub(super) fn locate(root: &Path, path: &str) -> PathBuf {
    let names = path.split('/').filter(|name| !name.is_empty());
    names.fold(root.to_path_buf(), |at, name| at.join(name))
}

/// Copy `from` into `into`, answering with the hash of what was copied.
pub(super) fn copy(from: &mut File, into: &mut dyn Write) -> io::Result<String> {
    let mut hasher = Hasher::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return Ok(hasher.finish()),
            Ok(read) => {
                hasher.update(&buffer[..read]);
                into.write_all(&buffer[..read])?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

fn hash_of(file: &mut File) -> io::Result<String> {
    copy(file, &mut io::sink())
}

#[cfg(unix)]
mod imp {
    use std::ffi::CString;
    use std::fs::File;
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    use super::{hash_of, part_name, Done};
    use crate::checkpoint::beneath;
    use crate::checkpoint::store::{Guard, LinkKind};
    use crate::checkpoint::FailedReason;

    impl From<io::Error> for FailedReason {
        fn from(error: io::Error) -> Self {
            match error.raw_os_error() {
                Some(libc::EACCES | libc::EPERM | libc::EROFS) => Self::Denied,
                Some(libc::EBUSY | libc::ETXTBSY) => Self::InUse,
                Some(libc::ENOTEMPTY) => Self::NotEmpty,
                Some(libc::EEXIST | libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::EISDIR) => {
                    Self::Changed
                }
                _ => Self::Io,
            }
        }
    }

    /// Every call below names one entry relative to this descriptor, so it does
    /// not matter what becomes of the path that led here.
    pub(super) struct Held {
        dir: File,
        part: String,
    }

    fn c_name(name: &str) -> io::Result<CString> {
        CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
    }

    fn checked(answer: libc::c_int) -> io::Result<()> {
        if answer == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    impl Held {
        pub(super) fn new(root: &Path, directory: &Path, mark: &str) -> Result<Self, FailedReason> {
            let dir = beneath::open_dir(root, directory)?.ok_or(FailedReason::Changed)?;
            Ok(Self {
                dir,
                part: part_name(mark),
            })
        }

        fn open(&self, name: &str, flags: libc::c_int) -> io::Result<File> {
            let name = c_name(name)?;
            let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            // SAFETY: the descriptor is open and the name NUL-terminated; the
            // mode is read only when the flags create the file.
            let fd = unsafe {
                libc::openat(
                    self.dir.as_raw_fd(),
                    name.as_ptr(),
                    flags,
                    0o600 as libc::c_uint,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: just returned by `openat`, owned by nothing else.
            Ok(unsafe { File::from_raw_fd(fd) })
        }

        /// What is at `name` itself, link or not.
        fn look(&self, name: &str) -> io::Result<libc::stat> {
            let name = c_name(name)?;
            let mut found = MaybeUninit::<libc::stat>::uninit();
            // SAFETY: the buffer is a `stat`, and is read only once filled.
            unsafe {
                checked(libc::fstatat(
                    self.dir.as_raw_fd(),
                    name.as_ptr(),
                    found.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                ))?;
                Ok(found.assume_init())
            }
        }

        fn unlink(&self, name: &str, flags: libc::c_int) -> io::Result<()> {
            let name = c_name(name)?;
            // SAFETY: the descriptor is open and the name NUL-terminated.
            checked(unsafe { libc::unlinkat(self.dir.as_raw_fd(), name.as_ptr(), flags) })
        }

        /// The file at `name`, once its content was found to be `hash` and it
        /// was found to be at `name` still.
        fn verified(&self, name: &str, hash: &str) -> Result<File, FailedReason> {
            // Not waiting on a pipe that took the file's place.
            let mut file = self.open(name, libc::O_RDONLY | libc::O_NONBLOCK)?;
            let before = file.metadata()?;
            if !before.is_file() || hash_of(&mut file)? != hash {
                return Err(FailedReason::Changed);
            }
            let stamp = |m: &std::fs::Metadata| (m.size(), m.ctime(), m.ctime_nsec());
            if stamp(&file.metadata()?) != stamp(&before) {
                return Err(FailedReason::Changed);
            }
            let there = self.look(name)?;
            // Their types differ between systems.
            #[allow(clippy::unnecessary_cast)]
            let found = (there.st_dev as u64, there.st_ino as u64);
            if found != (before.dev(), before.ino()) {
                return Err(FailedReason::Changed);
            }
            Ok(file)
        }

        pub(super) fn put_file(
            &self,
            name: &str,
            replacing: Option<&str>,
            guard: &Guard,
            fill: &mut dyn FnMut(&mut File) -> Done,
        ) -> Done {
            let mut part = self.open(&self.part, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
            let result = self.fill_and_place(&mut part, name, replacing, guard, fill);
            if result.is_err() {
                let _ = self.unlink(&self.part, 0);
            }
            result
        }

        fn fill_and_place(
            &self,
            part: &mut File,
            name: &str,
            replacing: Option<&str>,
            guard: &Guard,
            fill: &mut dyn FnMut(&mut File) -> Done,
        ) -> Done {
            fill(part)?;
            match replacing {
                Some(hash) => {
                    self.verified(name, hash)?;
                }
                None => match self.look(name) {
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                    Err(e) => return Err(e.into()),
                    Ok(_) => return Err(FailedReason::Changed),
                },
            }
            give(part, guard);
            set_mode(part, guard)?;
            let (from, to) = (c_name(&self.part)?, c_name(name)?);
            let dir = self.dir.as_raw_fd();
            // SAFETY: the descriptor is open and both names NUL-terminated.
            checked(unsafe { libc::renameat(dir, from.as_ptr(), dir, to.as_ptr()) })?;
            Ok(())
        }

        pub(super) fn make_dir(&self, name: &str, guard: &Guard) -> Done {
            let c = c_name(name)?;
            // Closed to others until it has the mode it is meant to have.
            // SAFETY: the descriptor is open and the name NUL-terminated.
            checked(unsafe { libc::mkdirat(self.dir.as_raw_fd(), c.as_ptr(), 0o700) })?;
            let made = self.open(name, libc::O_RDONLY | libc::O_DIRECTORY)?;
            give(&made, guard);
            Ok(())
        }

        pub(super) fn make_link(&self, name: &str, target: &str, _kind: LinkKind) -> Done {
            let (name, target) = (c_name(name)?, c_name(target)?);
            // SAFETY: the descriptor is open and both strings NUL-terminated.
            checked(unsafe {
                libc::symlinkat(target.as_ptr(), self.dir.as_raw_fd(), name.as_ptr())
            })?;
            Ok(())
        }

        pub(super) fn remove_file(&self, name: &str, hash: &str) -> Done {
            self.verified(name, hash)?;
            Ok(self.unlink(name, 0)?)
        }

        pub(super) fn remove_link(&self, name: &str, target: &str) -> Done {
            let c = c_name(name)?;
            // One byte more than expected, so that a longer target shows.
            let mut buffer = vec![0_u8; target.len() + 1];
            // SAFETY: the descriptor is open, the name NUL-terminated and the
            // buffer as long as said.
            let length = unsafe {
                libc::readlinkat(
                    self.dir.as_raw_fd(),
                    c.as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if length < 0 {
                // `EINVAL`: there is something there, and it is not a link.
                let error = io::Error::last_os_error();
                return Err(match error.raw_os_error() {
                    Some(libc::EINVAL) => FailedReason::Changed,
                    _ => error.into(),
                });
            }
            if &buffer[..length as usize] != target.as_bytes() {
                return Err(FailedReason::Changed);
            }
            Ok(self.unlink(name, 0)?)
        }

        pub(super) fn remove_dir(&self, name: &str) -> Done {
            match self.unlink(name, libc::AT_REMOVEDIR) {
                // Some systems say that a directory is not empty this way.
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Err(FailedReason::NotEmpty),
                other => Ok(other?),
            }
        }

        pub(super) fn take_back_dir(&self, name: &str, guard: &Guard) -> Done {
            let directory = self.open(name, libc::O_RDONLY | libc::O_DIRECTORY)?;
            // In this order: whoever owns it could open it again.
            give(&directory, guard);
            Ok(directory.set_permissions(PermissionsExt::from_mode(0o700))?)
        }

        pub(super) fn set_dir_guard(&self, name: &str, guard: &Guard) -> Done {
            let directory = self.open(name, libc::O_RDONLY | libc::O_DIRECTORY)?;
            Ok(set_mode(&directory, guard)?)
        }

        pub(super) fn discard(&self, name: &str) -> Done {
            Ok(self.unlink(name, 0)?)
        }
    }

    /// Hand what was made to whom it belonged when it was saved, and to nobody
    /// else: the owner of the directory, or of what took its place since, may
    /// not be one who could read it. Only root can, so a refusal is no failure;
    /// the group alone can also be given by one who is in it.
    fn give(made: &File, guard: &Guard) {
        let Some((user, group)) = guard.owner else {
            return;
        };
        let made = made.as_raw_fd();
        // SAFETY: the descriptor is open; `MAX` leaves the user as it is.
        unsafe {
            if libc::fchown(made, user, group) != 0 {
                libc::fchown(made, libc::uid_t::MAX, group);
            }
        }
    }

    fn set_mode(made: &File, guard: &Guard) -> io::Result<()> {
        let Some(mode) = guard.mode else {
            return Ok(());
        };
        let group = made.metadata()?.gid();
        let mode = mode_under(mode, guard.owner.map(|(_, group)| group), group);
        made.set_permissions(PermissionsExt::from_mode(mode))
    }

    /// What `mode` allowed the group `meant` is not for the group it has now to
    /// have, when that is another: its members were among the others.
    pub(super) fn mode_under(mode: u32, meant: Option<u32>, now: u32) -> u32 {
        if meant == Some(now) {
            return mode;
        }
        mode & !0o070 | mode & (mode & 0o007) << 3
    }
}

#[cfg(windows)]
mod imp {
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::Storage::FileSystem::{
        FileBasicInfo, FileDispositionInfo, FileDispositionInfoEx, FileRenameInfo,
        FileRenameInfoEx, SetFileInformationByHandle, DELETE, FILE_ATTRIBUTE_ARCHIVE,
        FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
        FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM,
        FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE,
        FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_INFO_BY_HANDLE_CLASS,
        FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, SECURITY_IDENTIFICATION, WRITE_DAC,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    use super::{hash_of, part_name, Done};
    use crate::checkpoint::store::{Guard, LinkKind};
    use crate::checkpoint::FailedReason;
    use crate::checkpoint::{access, beneath, private};

    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;

    impl From<io::Error> for FailedReason {
        fn from(error: io::Error) -> Self {
            match error.raw_os_error() {
                // Access denied, write protected, privilege not held.
                Some(ERROR_ACCESS_DENIED | 19 | 1314) => Self::Denied,
                // Sharing violation, lock violation, mapped by a program.
                Some(ERROR_SHARING_VIOLATION | 33 | 1224) => Self::InUse,
                Some(145) => Self::NotEmpty,
                // Not found (file, path), exists (file, any), not a directory.
                Some(2 | 3 | 80 | 183 | 267) => Self::Changed,
                _ => Self::Io,
            }
        }
    }

    /// A held directory can still be turned into a junction while it is empty,
    /// and not while there is something in it. So a file is kept open in it for
    /// as long as it is held, and asked where it really is before anything
    /// else is done: paths through the directory are then safe to use.
    pub(super) struct Held {
        // In this order: the file goes before the directory is let go.
        _sentinel: File,
        _dir: File,
        path: PathBuf,
        part: PathBuf,
    }

    impl Held {
        pub(super) fn new(
            _root: &Path,
            directory: &Path,
            mark: &str,
        ) -> Result<Self, FailedReason> {
            // Not shared for deletion: neither it nor what it is in can be
            // renamed from here on.
            let dir = open(
                directory,
                FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
            )?;
            if !dir.metadata()?.is_dir() {
                return Err(FailedReason::Changed);
            }
            let location = directory.join(format!(".shell-tunnel-restore-{mark}.hold"));
            let sentinel = OpenOptions::new()
                .write(true)
                .create_new(true)
                .access_mode(GENERIC_WRITE | DELETE)
                .share_mode(0)
                .custom_flags(FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&location)?;
            if beneath::final_path(&sentinel)? != location {
                return Err(FailedReason::Changed);
            }
            Ok(Self {
                _sentinel: sentinel,
                _dir: dir,
                path: directory.to_path_buf(),
                part: directory.join(part_name(mark)),
            })
        }

        pub(super) fn put_file(
            &self,
            name: &str,
            replacing: Option<&str>,
            guard: &Guard,
            fill: &mut dyn FnMut(&mut File) -> Done,
        ) -> Done {
            let mut part = OpenOptions::new()
                .write(true)
                .access_mode(GENERIC_WRITE | DELETE | READ_CONTROL | WRITE_DAC)
                .create_new(true)
                .share_mode(0)
                .open(&self.part)?;
            let result = self.fill_and_place(&mut part, name, replacing, guard, fill);
            if result.is_err() {
                let _ = dispose(&part);
            }
            result
        }

        fn fill_and_place(
            &self,
            part: &mut File,
            name: &str,
            replacing: Option<&str>,
            guard: &Guard,
            fill: &mut dyn FnMut(&mut File) -> Done,
        ) -> Done {
            // Before there is anything in it to read.
            if let Some(access) = &guard.access {
                access::give(part, access)?;
            }
            fill(part)?;
            let location = self.path.join(name);
            let Some(hash) = replacing else {
                return Ok(patiently(|| take_place(part, &location, false))?);
            };
            // Held without sharing it for writing until the step is done, so
            // what was read is what is replaced.
            let mut there =
                open_content(&location, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE)?;
            if hash_of(&mut there)? != hash {
                return Err(FailedReason::Changed);
            }
            if guard.access.is_none() {
                access::give(part, &access::of(&there)?)?;
            }
            look_like(part, &there.metadata()?)?;
            Ok(patiently(|| take_place(part, &location, true))?)
        }

        pub(super) fn make_dir(&self, name: &str, guard: &Guard) -> Done {
            fs::create_dir(self.path.join(name))?;
            // Someone else's by now is not the one just made.
            self.close_dir(name, guard, private::is_trusted)
        }

        pub(super) fn make_link(&self, name: &str, target: &str, kind: LinkKind) -> Done {
            use std::os::windows::fs::{symlink_dir, symlink_file};
            let location = self.path.join(name);
            match kind {
                LinkKind::Symlink => symlink_file(target, &location)?,
                LinkKind::DirectorySymlink => symlink_dir(target, &location)?,
                LinkKind::Junction => make_junction(&location, target)?,
            }
            Ok(())
        }

        pub(super) fn remove_file(&self, name: &str, hash: &str) -> Done {
            // Nobody else may write to it or remove it while this is open.
            let mut file = open_content(
                &self.path.join(name),
                GENERIC_READ | DELETE,
                FILE_SHARE_READ,
            )?;
            if hash_of(&mut file)? != hash {
                return Err(FailedReason::Changed);
            }
            Ok(dispose(&file)?)
        }

        pub(super) fn remove_link(&self, name: &str, target: &str) -> Done {
            let location = self.path.join(name);
            let link = open(&location, DELETE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ)?;
            let same = link.metadata()?.file_type().is_symlink()
                && fs::read_link(&location)?.to_str() == Some(target);
            if !same {
                return Err(FailedReason::Changed);
            }
            Ok(dispose(&link)?)
        }

        pub(super) fn remove_dir(&self, name: &str) -> Done {
            let directory = open(
                &self.path.join(name),
                DELETE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            )?;
            // A link that took its place is not it.
            if !directory.metadata()?.is_dir() {
                return Err(FailedReason::Changed);
            }
            Ok(dispose(&directory)?)
        }

        pub(super) fn take_back_dir(&self, name: &str, guard: &Guard) -> Done {
            self.close_dir(name, guard, |owner| may_own(guard, owner))
        }

        fn close_dir(&self, name: &str, guard: &Guard, whose: impl Fn(&str) -> bool) -> Done {
            match guard.access.as_deref() {
                None => Ok(()),
                Some(access::INHERITED) => self.give_dir(name, access::INHERITED, whose),
                Some(_) => self.give_dir(name, &private::only_ours()?, whose),
            }
        }

        /// Only if it belongs to one of those `whose` accepts: anyone else could
        /// take back what is set here.
        fn give_dir(&self, name: &str, access: &str, whose: impl Fn(&str) -> bool) -> Done {
            let wanted = FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC;
            let directory = open(
                &self.path.join(name),
                wanted,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
            )?;
            let meta = directory.metadata()?;
            if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(FailedReason::Changed);
            }
            if !whose(&private::owner_of(&directory)?) {
                return Err(FailedReason::Changed);
            }
            Ok(access::give(&directory, access)?)
        }

        pub(super) fn set_dir_guard(&self, name: &str, guard: &Guard) -> Done {
            match &guard.access {
                Some(access) => self.give_dir(name, access, |owner| may_own(guard, owner)),
                None => Ok(()),
            }
        }

        pub(super) fn discard(&self, name: &str) -> Done {
            let left = open(&self.path.join(name), DELETE, FILE_SHARE_READ)?;
            Ok(dispose(&left)?)
        }
    }

    /// Whether `owner` is whom the directory belonged to when it was saved, or
    /// one who could have been let in anyway.
    fn may_own(guard: &Guard, owner: &str) -> bool {
        let same = |saved: &str| saved == owner;
        guard.owner_sid.as_deref().map_or(true, same) || private::is_trusted(owner)
    }

    /// Open what is at `location` itself, link or not.
    fn open(location: &Path, access: u32, share: u32) -> io::Result<File> {
        OpenOptions::new()
            .access_mode(access)
            .share_mode(share)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(location)
    }

    /// Open a file so that its content can be read.
    fn open_content(location: &Path, access: u32, share: u32) -> Result<File, FailedReason> {
        let file = open(location, access, share)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(FailedReason::Changed);
        }
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
            return Ok(file);
        }
        // Not a link but held by a filter: its content comes from opening it
        // the ordinary way.
        drop(file);
        let file = OpenOptions::new()
            .access_mode(access)
            .share_mode(share)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(location)?;
        if beneath::final_path(&file)? != location {
            return Err(FailedReason::Changed);
        }
        Ok(file)
    }

    /// Another program that opens every new file, to scan or index it, holds it
    /// for a moment.
    fn patiently(mut step: impl FnMut() -> io::Result<()>) -> io::Result<()> {
        for _ in 0..10 {
            match step() {
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
                    ) => {}
                other => return other,
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        step()
    }

    fn checked(answer: i32) -> io::Result<()> {
        if answer == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Give `part` the attributes of what it takes the place of, and the time
    /// that was made.
    fn look_like(part: &File, there: &fs::Metadata) -> io::Result<()> {
        let carried = FILE_ATTRIBUTE_READONLY
            | FILE_ATTRIBUTE_HIDDEN
            | FILE_ATTRIBUTE_SYSTEM
            | FILE_ATTRIBUTE_ARCHIVE
            | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
        let attributes = match there.file_attributes() & carried {
            // Zero would mean to leave them as they are.
            0 => FILE_ATTRIBUTE_NORMAL,
            some => some,
        };
        let info = FILE_BASIC_INFO {
            CreationTime: there.creation_time() as i64,
            FileAttributes: attributes,
            ..FILE_BASIC_INFO::default()
        };
        // SAFETY: the handle is open, and the buffer is the structure the
        // class stands for.
        checked(unsafe {
            SetFileInformationByHandle(
                part.as_raw_handle(),
                FileBasicInfo,
                std::ptr::addr_of!(info).cast(),
                std::mem::size_of_val(&info) as u32,
            )
        })
    }

    /// Rename what `part` holds to `to`: in one step in place of the file that
    /// is there, or only if nothing is. A link there is replaced itself.
    pub(super) fn take_place(part: &File, to: &Path, replace: bool) -> io::Result<()> {
        match rename(part, FileRenameInfoEx, to, replace) {
            // A filesystem, or a Windows, that does not know this way.
            Err(e) if matches!(e.raw_os_error(), Some(1 | 50 | 87)) => {
                if replace && fs::symlink_metadata(to)?.permissions().readonly() {
                    set_readonly(to, false)?;
                }
                rename(part, FileRenameInfo, to, replace)
            }
            other => other,
        }
    }

    fn rename(
        part: &File,
        class: FILE_INFO_BY_HANDLE_CLASS,
        to: &Path,
        replace: bool,
    ) -> io::Result<()> {
        const REPLACE_IF_EXISTS: u32 = 0x1;
        const POSIX_SEMANTICS: u32 = 0x2;
        const IGNORE_READONLY_ATTRIBUTE: u32 = 0x40;
        let name: Vec<u16> = to.as_os_str().encode_wide().collect();
        let bytes = name.len() * 2;
        let at = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
        // As large as the structure with the name in it and a NUL after it.
        let size = (at + bytes + 2).max(std::mem::size_of::<FILE_RENAME_INFO>());
        let mut buffer = vec![0_u64; size.div_ceil(8)];
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // SAFETY: the buffer is zeroed, aligned for the structure and long
        // enough for it and the name; the handle is open.
        checked(unsafe {
            if class == FileRenameInfoEx {
                let replacing = REPLACE_IF_EXISTS | IGNORE_READONLY_ATTRIBUTE;
                (*info).Anonymous.Flags = POSIX_SEMANTICS | if replace { replacing } else { 0 };
            } else {
                (*info).Anonymous.ReplaceIfExists = replace;
            }
            (*info).FileNameLength = bytes as u32;
            let start = info.cast::<u8>().add(at).cast::<u16>();
            std::ptr::copy_nonoverlapping(name.as_ptr(), start, name.len());
            SetFileInformationByHandle(part.as_raw_handle(), class, info.cast(), size as u32)
        })
    }

    pub(super) fn set_readonly(location: &Path, readonly: bool) -> io::Result<()> {
        let mut permissions = fs::symlink_metadata(location)?.permissions();
        permissions.set_readonly(readonly);
        fs::set_permissions(location, permissions)
    }

    /// Remove what `file` holds, whatever its path leads to by now.
    fn dispose(file: &File) -> io::Result<()> {
        let at_once = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_FLAG_DELETE
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        };
        // SAFETY: the handle is open, and the buffer is the structure the
        // class stands for.
        let removed = checked(unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfoEx,
                std::ptr::addr_of!(at_once).cast(),
                std::mem::size_of_val(&at_once) as u32,
            )
        });
        match removed {
            // A filesystem, or a Windows, that does not know this way.
            Err(e) if matches!(e.raw_os_error(), Some(1 | 50 | 87)) => {}
            other => return other,
        }
        if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_READONLY != 0 {
            return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED));
        }
        let on_close = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: as above.
        checked(unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                std::ptr::addr_of!(on_close).cast(),
                std::mem::size_of_val(&on_close) as u32,
            )
        })
    }

    /// Make a junction, which needs no privilege — and so can be made where a
    /// symbolic link could not.
    fn make_junction(location: &Path, target: &str) -> io::Result<()> {
        const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
        const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

        // What reading one back gives is the target without the prefix the
        // system keeps it with.
        let bare = target.strip_prefix(r"\\?\").unwrap_or(target);
        let real: Vec<u16> = format!(r"\??\{bare}").encode_utf16().collect();
        let shown: Vec<u16> = bare.encode_utf16().collect();
        let bytes = |text: &[u16]| text.len() * 2;
        let body = 8 + bytes(&real) + 2 + bytes(&shown) + 2;
        let too_long = |_| io::Error::from(io::ErrorKind::InvalidInput);
        let header = [
            0,
            u16::try_from(bytes(&real)).map_err(too_long)?,
            u16::try_from(bytes(&real) + 2).map_err(too_long)?,
            u16::try_from(bytes(&shown)).map_err(too_long)?,
        ];
        let mut buffer = IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes().to_vec();
        buffer.extend(u16::try_from(body).map_err(too_long)?.to_le_bytes());
        buffer.extend([0, 0]);
        let words = header.iter().chain(&real).chain(&[0]).chain(&shown);
        buffer.extend(words.chain(&[0]).flat_map(|word| word.to_le_bytes()));

        fs::create_dir(location)?;
        let made = open(location, GENERIC_WRITE, 0).and_then(|directory| {
            let mut returned = 0;
            // SAFETY: the handle is open, the input is as long as said, and
            // there is no output.
            checked(unsafe {
                DeviceIoControl(
                    directory.as_raw_handle(),
                    FSCTL_SET_REPARSE_POINT,
                    buffer.as_ptr().cast(),
                    buffer.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            })
        });
        if made.is_err() {
            let _ = fs::remove_dir(location);
        }
        made
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use std::fs::File;
    use std::io;
    use std::path::Path;

    use super::Done;
    use crate::checkpoint::store::{Guard, LinkKind};
    use crate::checkpoint::FailedReason;

    impl From<io::Error> for FailedReason {
        fn from(_error: io::Error) -> Self {
            Self::Io
        }
    }

    /// There is no way here to hold a directory in place, so nothing is
    /// changed.
    pub(super) enum Held {}

    impl Held {
        pub(super) fn new(_: &Path, _: &Path, _: &str) -> Result<Self, FailedReason> {
            Err(FailedReason::Io)
        }
        pub(super) fn put_file(
            &self,
            _: &str,
            _: Option<&str>,
            _: &Guard,
            _: &mut dyn FnMut(&mut File) -> Done,
        ) -> Done {
            match *self {}
        }
        pub(super) fn make_dir(&self, _: &str, _: &Guard) -> Done {
            match *self {}
        }
        pub(super) fn make_link(&self, _: &str, _: &str, _: LinkKind) -> Done {
            match *self {}
        }
        pub(super) fn remove_file(&self, _: &str, _: &str) -> Done {
            match *self {}
        }
        pub(super) fn remove_link(&self, _: &str, _: &str) -> Done {
            match *self {}
        }
        pub(super) fn remove_dir(&self, _: &str) -> Done {
            match *self {}
        }
        pub(super) fn take_back_dir(&self, _: &str, _: &Guard) -> Done {
            match *self {}
        }
        pub(super) fn set_dir_guard(&self, _: &str, _: &Guard) -> Done {
            match *self {}
        }
        pub(super) fn discard(&self, _: &str) -> Done {
            match *self {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    const MARK: &str = "cp-test";

    struct Folder {
        dir: tempfile::TempDir,
    }

    impl Folder {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            fs::create_dir_all(dir.path().join("root/sub")).expect("mkdir");
            fs::create_dir(dir.path().join("outside")).expect("mkdir");
            Self { dir }
        }

        fn root(&self) -> PathBuf {
            let root = self.dir.path().join("root");
            root.canonicalize().expect("canonicalize")
        }

        fn outside(&self) -> PathBuf {
            self.dir.path().join("outside")
        }

        fn hold(&self) -> Parent {
            Parent::hold(&self.root(), "sub", MARK).expect("hold")
        }

        fn names(&self, of: &Path) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(of)
                .expect("read_dir")
                .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }
    }

    fn hash(content: &[u8]) -> String {
        let mut hasher = Hasher::new();
        hasher.update(content);
        hasher.finish()
    }

    fn put(parent: &Parent, name: &str, replacing: Option<&[u8]>, content: &[u8]) -> Done {
        let replacing = replacing.map(hash);
        let guard = Guard {
            mode: Some(0o640),
            ..Guard::default()
        };
        parent.put_file(name, replacing.as_deref(), &guard, &mut |file| {
            Ok(file.write_all(content)?)
        })
    }

    #[test]
    fn a_file_is_made_replaced_and_removed_and_nothing_else_is_left() {
        let fx = Folder::new();
        let sub = fx.root().join("sub");
        let parent = fx.hold();
        put(&parent, "f", None, b"one").expect("make");
        put(&parent, "f", Some(b"one"), b"two").expect("replace");
        assert_eq!(fs::read(sub.join("f")).expect("read"), b"two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(sub.join("f")).expect("meta").permissions();
            assert_eq!(mode.mode() & 0o777, 0o600, "whose it was is not known");
        }
        drop(parent);
        assert_eq!(fx.names(&sub), ["f"]);
        fx.hold().remove_file("f", &hash(b"two")).expect("remove");
        assert!(fx.names(&sub).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_group_it_was_not_shared_with_gets_no_more_than_everyone_does() {
        use imp::mode_under;
        assert_eq!(mode_under(0o640, Some(5), 5), 0o640);
        assert_eq!(mode_under(0o640, Some(5), 6), 0o600);
        assert_eq!(mode_under(0o640, None, 6), 0o600);
        assert_eq!(mode_under(0o775, Some(5), 6), 0o755);
        assert_eq!(mode_under(0o604, Some(5), 6), 0o604, "kept from the group");
    }

    /// There is a copy only of the content that was saved.
    #[test]
    fn content_nobody_saved_is_neither_replaced_nor_removed() {
        let fx = Folder::new();
        let file = fx.root().join("sub/f");
        fs::write(&file, b"written since").expect("write");
        let parent = fx.hold();
        assert_eq!(
            put(&parent, "f", Some(b"saved"), b"x"),
            Err(FailedReason::Changed)
        );
        assert_eq!(put(&parent, "f", None, b"x"), Err(FailedReason::Changed));
        assert_eq!(
            parent.remove_file("f", &hash(b"saved")),
            Err(FailedReason::Changed)
        );
        assert_eq!(
            parent.make_dir("f", &Guard::default()),
            Err(FailedReason::Changed)
        );
        drop(parent);
        assert_eq!(fs::read(&file).expect("read"), b"written since");
        assert_eq!(fx.names(&fx.root().join("sub")), ["f"]);
    }

    /// The name is looked at just before it is replaced. A link put there in
    /// between is not followed, neither by the replacing nor by what makes a
    /// read-only file replaceable.
    #[cfg(windows)]
    #[test]
    fn a_link_put_in_place_of_a_checked_file_is_not_followed() {
        let fx = Folder::new();
        let sub = fx.root().join("sub");
        let victim = fx.outside().join("victim");
        fs::write(&victim, b"not ours").expect("write");
        fs::write(sub.join("part"), b"restored").expect("write");
        std::os::windows::fs::symlink_file(&victim, sub.join("f")).expect("symlink");

        imp::set_readonly(&sub.join("f"), true).expect("the link itself");
        assert!(!fs::metadata(&victim)
            .expect("meta")
            .permissions()
            .readonly());
        imp::set_readonly(&sub.join("f"), false).expect("the link itself");
        let part = {
            use std::os::windows::fs::OpenOptionsExt;
            let rights = windows_sys::Win32::Storage::FileSystem::DELETE;
            let mut options = fs::OpenOptions::new();
            options.access_mode(rights).open(sub.join("part"))
        };
        let part = part.expect("open");
        assert!(imp::take_place(&part, &sub.join("f"), false).is_err());
        imp::take_place(&part, &sub.join("f"), true).expect("the link itself");
        drop(part);

        assert_eq!(fs::read(sub.join("f")).expect("read"), b"restored");
        assert!(!fs::symlink_metadata(sub.join("f"))
            .expect("meta")
            .is_symlink());
        assert_eq!(fs::read(&victim).expect("read"), b"not ours");
        assert_eq!(fx.names(&fx.outside()), ["victim"]);
    }

    #[test]
    fn a_file_that_could_not_be_written_whole_leaves_what_was_there() {
        let fx = Folder::new();
        let file = fx.root().join("sub/f");
        fs::write(&file, b"old").expect("write");
        let parent = fx.hold();
        let result = parent.put_file("f", Some(&hash(b"old")), &Guard::default(), &mut |part| {
            part.write_all(b"half")?;
            Err(FailedReason::Damaged)
        });
        drop(parent);
        assert_eq!(result, Err(FailedReason::Damaged));
        assert_eq!(fs::read(&file).expect("read"), b"old");
        assert_eq!(fx.names(&fx.root().join("sub")), ["f"]);
    }

    #[test]
    fn a_directory_goes_only_when_it_is_empty() {
        let fx = Folder::new();
        let parent = fx.hold();
        parent.make_dir("d", &Guard::default()).expect("make");
        let inside = fx.root().join("sub/d/new");
        fs::write(&inside, b"x").expect("write");
        assert_eq!(parent.remove_dir("d"), Err(FailedReason::NotEmpty));
        fs::remove_file(&inside).expect("remove");
        parent.remove_dir("d").expect("remove");
        drop(parent);
        assert!(fx.names(&fx.root().join("sub")).is_empty());
    }

    fn link_dir(target: &Path, at: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, at).expect("symlink");
        #[cfg(windows)]
        {
            let at = at.canonicalize().unwrap_or_else(|_| at.to_path_buf());
            let parent = Parent::hold(at.parent().expect("parent"), "", "cp-link").expect("hold");
            let name = at.file_name().and_then(|n| n.to_str()).expect("name");
            parent
                .make_link(name, target.to_str().expect("utf-8"), LinkKind::Junction)
                .expect("junction");
        }
    }

    #[test]
    fn a_directory_that_is_a_link_is_not_gone_through() {
        let fx = Folder::new();
        fs::remove_dir(fx.root().join("sub")).expect("rmdir");
        link_dir(&fx.outside(), &fx.root().join("sub"));
        let refused = Parent::hold(&fx.root(), "sub", MARK).err();
        assert_eq!(refused, Some(FailedReason::Changed));
        assert!(fx.names(&fx.outside()).is_empty());
    }

    /// The moment that matters: the directory was held, and nothing has been
    /// written yet.
    #[test]
    fn a_held_directory_swapped_for_a_link_does_not_send_writes_outside() {
        let fx = Folder::new();
        fs::write(fx.outside().join("f"), b"old").expect("write");
        let sub = fx.root().join("sub");
        let parent = fx.hold();

        let moved = fs::rename(&sub, fx.root().join("aside"));
        #[cfg(unix)]
        {
            moved.expect("nothing stops it here");
            link_dir(&fx.outside(), &sub);
        }
        #[cfg(windows)]
        {
            moved.expect_err("held in place");
            assert!(turn_into_junction(&sub, &fx.outside()).is_err());
        }

        put(&parent, "new", None, b"x").expect("put");
        parent.make_dir("d", &Guard::default()).expect("mkdir");
        assert_eq!(
            parent.remove_file("f", &hash(b"old")),
            Err(FailedReason::Changed)
        );
        drop(parent);
        assert_eq!(fx.names(&fx.outside()), ["f"]);
    }

    /// Set an existing directory to lead somewhere else, as a program other
    /// than this one would.
    #[cfg(windows)]
    fn turn_into_junction(at: &Path, target: &Path) -> std::io::Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        let text: Vec<u16> = format!(r"\??\{}", target.display())
            .encode_utf16()
            .collect();
        let length = (text.len() * 2) as u16;
        let mut buffer = 0xA000_0003_u32.to_le_bytes().to_vec();
        for word in [length + 12, 0, 0, length, length + 2, 0] {
            buffer.extend(word.to_le_bytes());
        }
        for word in text.iter().chain(&[0, 0]) {
            buffer.extend(word.to_le_bytes());
        }
        let directory = fs::OpenOptions::new()
            .access_mode(0x100)
            .custom_flags(0x0220_0000)
            .open(at)?;
        let mut returned = 0;
        // SAFETY: the handle is open and the input is as long as said.
        let done = unsafe {
            windows_sys::Win32::System::IO::DeviceIoControl(
                directory.as_raw_handle(),
                0x0009_00A4,
                buffer.as_ptr().cast(),
                buffer.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if done == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Without it the test above would pass whatever the sentinel did.
    #[cfg(windows)]
    #[test]
    fn an_empty_directory_nobody_holds_can_be_turned_into_a_junction() {
        let fx = Folder::new();
        let sub = fx.root().join("sub");
        turn_into_junction(&sub, &fx.outside()).expect("turn");
        fs::write(sub.join("through"), b"x").expect("write");
        assert_eq!(fx.names(&fx.outside()), ["through"]);
    }

    #[test]
    fn a_link_is_made_and_removed_by_its_target() {
        let fx = Folder::new();
        let outside = fx.outside();
        let target = outside.to_str().expect("utf-8");
        let at = fx.root().join("sub/l");
        let parent = fx.hold();
        parent
            .make_link("l", target, LinkKind::Junction)
            .expect("make");
        let read = fs::read_link(&at).expect("read_link");
        assert_eq!(read.to_str(), Some(target));
        fs::write(outside.join("f"), b"x").expect("write");
        assert_eq!(fs::read(at.join("f")).expect("through it"), b"x");
        assert_eq!(
            parent.remove_link("l", "elsewhere"),
            Err(FailedReason::Changed)
        );
        assert_eq!(parent.remove_dir("l"), Err(not_a_directory()));
        parent.remove_link("l", target).expect("remove");
        drop(parent);
        assert!(fs::symlink_metadata(&at).is_err());
        assert_eq!(fx.names(&outside), ["f"]);
    }

    fn not_a_directory() -> FailedReason {
        FailedReason::Changed
    }

    #[cfg(windows)]
    #[test]
    fn a_read_only_file_is_replaced_and_stays_read_only_and_can_be_removed() {
        let fx = Folder::new();
        let file = fx.root().join("sub/f");
        fs::write(&file, b"old").expect("write");
        let mut permissions = fs::metadata(&file).expect("meta").permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&file, permissions).expect("set");
        let parent = fx.hold();
        put(&parent, "f", Some(b"old"), b"new").expect("replace");
        assert_eq!(fs::read(&file).expect("read"), b"new");
        assert!(fs::metadata(&file).expect("meta").permissions().readonly());
        parent.remove_file("f", &hash(b"new")).expect("remove");
        assert!(!file.exists());
    }

    #[cfg(windows)]
    #[test]
    fn a_file_another_program_is_writing_is_left_alone() {
        let fx = Folder::new();
        let file = fx.root().join("sub/f");
        fs::write(&file, b"old").expect("write");
        let writer = fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .expect("open");
        let parent = fx.hold();
        assert_eq!(
            put(&parent, "f", Some(b"old"), b"new"),
            Err(FailedReason::InUse)
        );
        assert_eq!(
            parent.remove_file("f", &hash(b"old")),
            Err(FailedReason::InUse)
        );
        drop(writer);
        assert_eq!(fs::read(&file).expect("read"), b"old");
    }
}
