//! A directory that is this server's own.
//!
//! The store holds copies of the folder's files, and opening it removes files
//! from it. So it has to be a real directory — a link would send both somewhere
//! else — owned by this account or by the system, and closed to everyone else.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::Path;

use super::store::Guard;

/// Whether `path`, if there is anything there, is a directory of this server's
/// own. Asked before it is used or its permissions are changed.
pub(super) fn is_ours_if_present(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.is_dir() && imp::owned_by_this_account(path)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

/// Create a directory, or take an existing one, so that only this account may
/// enter it.
pub(super) fn create_dir(path: &Path) -> io::Result<()> {
    imp::create_dir(path)
}

/// Replace whatever access `dir` inherited, before anything is put inside it;
/// what is made inside takes this on.
pub(super) fn restrict(dir: &Path) -> io::Result<()> {
    imp::restrict(dir)
}

/// The access that lets only this account, the system and the administrators
/// in, in the notation `access` uses.
#[cfg(windows)]
pub(super) fn only_ours() -> io::Result<String> {
    imp::only_ours()
}

/// Whom `file` belongs to, as a security identifier. It has to be open for
/// `READ_CONTROL`.
#[cfg(windows)]
pub(super) fn owner_of(file: &fs::File) -> io::Result<String> {
    imp::owner_of(file)
}

/// Whether whoever this security identifier stands for is this account, or may
/// do anything anyway.
#[cfg(windows)]
pub(super) fn is_trusted(owner: &str) -> bool {
    imp::is_trusted(owner)
}

/// The same, of whom something with this guard belongs to.
pub(super) fn belongs_to_us(guard: &Guard) -> bool {
    imp::belongs_to_us(guard)
}

/// How a file in the store is opened.
pub(super) fn file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

#[cfg(unix)]
mod imp {
    use std::fs;
    use std::io;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::path::Path;

    pub(super) fn owned_by_this_account(path: &Path) -> io::Result<bool> {
        let owner = fs::symlink_metadata(path)?.uid();
        // SAFETY: takes nothing and cannot fail.
        Ok(owner == unsafe { libc::geteuid() })
    }

    pub(super) fn belongs_to_us(guard: &super::Guard) -> bool {
        // SAFETY: takes nothing and cannot fail.
        let this = unsafe { libc::geteuid() };
        guard
            .owner
            .is_some_and(|(user, _)| user == 0 || user == this)
    }

    pub(super) fn create_dir(path: &Path) -> io::Result<()> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
    }

    /// The mode `create_dir` set says it already.
    pub(super) fn restrict(_dir: &Path) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::OsStr;
    use std::fs;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, SetFileSecurityW, TokenUser, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// The system and the administrators, who can take anything anyway.
    const SYSTEM: &str = "S-1-5-18";
    const ADMINISTRATORS: &str = "S-1-5-32-544";

    pub(super) fn owned_by_this_account(path: &Path) -> io::Result<bool> {
        let itself = fs::OpenOptions::new()
            .access_mode(READ_CONTROL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        let owner = owner_of(&itself)?;
        Ok(owner == SYSTEM || owner == ADMINISTRATORS || owner == this_account()?)
    }

    pub(super) fn is_trusted(owner: &str) -> bool {
        let this = || this_account().is_ok_and(|this| owner == this);
        owner == SYSTEM || owner == ADMINISTRATORS || this()
    }

    pub(super) fn belongs_to_us(guard: &super::Guard) -> bool {
        guard.owner_sid.as_deref().is_some_and(is_trusted)
    }

    pub(super) fn owner_of(file: &fs::File) -> io::Result<String> {
        let mut owner: PSID = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: the handle is open; `owner` points into `descriptor`, which
        // is read before it is freed, once.
        unsafe {
            let status = GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            );
            if status != ERROR_SUCCESS {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            let text = if owner.is_null() {
                Err(io::Error::other("it belongs to nobody"))
            } else {
                sid_text(owner)
            };
            LocalFree(descriptor);
            text
        }
    }

    pub(super) fn create_dir(path: &Path) -> io::Result<()> {
        fs::create_dir_all(path)
    }

    pub(super) fn only_ours() -> io::Result<String> {
        // Protected (`P`): nothing is inherited. Full access, inherited by
        // files and directories.
        let account = this_account()?;
        Ok(format!(
            "D:P(A;OICI;FA;;;{account})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        ))
    }

    pub(super) fn restrict(dir: &Path) -> io::Result<()> {
        let access = wide(OsStr::new(&only_ours()?));
        let path = wide(dir.as_os_str());
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: both strings are NUL-terminated and outlive the calls; the
        // descriptor is allocated by the first and freed exactly once.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                access.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let set = SetFileSecurityW(
                path.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor,
            );
            let result = if set == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            };
            LocalFree(descriptor);
            result
        }
    }

    /// The security identifier this process runs as.
    fn this_account() -> io::Result<String> {
        let mut token: HANDLE = null_mut();
        // SAFETY: the token handle is closed once; the buffer is as long as
        // the first call asked for, aligned for `TOKEN_USER`, and outlives the
        // identifier read from it.
        unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut length = 0_u32;
            GetTokenInformation(token, TokenUser, null::<u8>() as *mut _, 0, &mut length);
            let mut buffer = vec![0_u64; (length as usize).div_ceil(8)];
            let read = GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                length,
                &mut length,
            );
            let result = if read == 0 {
                Err(io::Error::last_os_error())
            } else {
                sid_text((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid)
            };
            CloseHandle(token);
            result
        }
    }

    /// # Safety
    /// `sid` must point at a valid security identifier.
    unsafe fn sid_text(sid: PSID) -> io::Result<String> {
        let mut text: *mut u16 = null_mut();
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut length = 0;
        while *text.add(length) != 0 {
            length += 1;
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(result)
    }

    fn wide(text: &OsStr) -> Vec<u16> {
        text.encode_wide().chain([0]).collect()
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use std::io;
    use std::path::Path;

    pub(super) fn owned_by_this_account(_path: &Path) -> io::Result<bool> {
        Ok(true)
    }

    pub(super) fn belongs_to_us(_guard: &super::Guard) -> bool {
        true
    }

    pub(super) fn create_dir(path: &Path) -> io::Result<()> {
        std::fs::create_dir_all(path)
    }

    pub(super) fn restrict(_dir: &Path) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_made_here_is_ours_and_a_missing_one_may_be_made() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(is_ours_if_present(dir.path()).expect("own"));
        assert!(is_ours_if_present(&dir.path().join("missing")).expect("missing"));
        fs::write(dir.path().join("file"), b"").expect("write");
        assert!(!is_ours_if_present(&dir.path().join("file")).expect("file"));
    }

    /// The superuser's directory, to anyone else.
    #[cfg(unix)]
    #[test]
    fn a_directory_of_another_account_is_not_ours() {
        // SAFETY: takes nothing and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        assert!(!is_ours_if_present(Path::new("/")).expect("the superuser's"));
    }

    /// Windows keeps its own folder for an account of its own.
    #[cfg(windows)]
    #[test]
    fn a_directory_of_another_account_is_not_ours() {
        let system = std::env::var_os("SystemRoot").expect("SystemRoot");
        assert!(!is_ours_if_present(Path::new(&system)).expect("TrustedInstaller's"));
    }
}
