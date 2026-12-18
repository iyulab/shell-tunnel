//! Who may do what with a file or directory on Windows.
//!
//! Only what was said of the file itself is recorded, in the notation Windows
//! has for it (SDDL). What it takes from the directory it is in is left out and
//! taken from there again: a permission given to the whole folder since is then
//! no difference.

use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    DeleteAce, GetAce, GetSecurityDescriptorControl, GetSecurityDescriptorDacl, ACE_HEADER, ACL,
    DACL_SECURITY_INFORMATION, INHERITED_ACE, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED, UNPROTECTED_DACL_SECURITY_INFORMATION,
};

/// Nothing but what the directory gives.
pub(super) const INHERITED: &str = "D:";

/// No list at all, which lets everyone do everything.
const UNLISTED: &str = "D:NO_ACCESS_CONTROL";

/// A security descriptor the system allocated.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the call that gave it, and freed only here.
        unsafe { LocalFree(self.0) };
    }
}

fn checked(answer: i32) -> io::Result<()> {
    if answer == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// What is said of `file` itself. It has to be open for `READ_CONTROL`.
pub(super) fn of(file: &File) -> io::Result<String> {
    let mut list: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the handle is open; `list` points into `descriptor`.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut list,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let descriptor = Descriptor(descriptor);
    if list.is_null() {
        return Ok(UNLISTED.to_string());
    }
    let mut control = 0_u16;
    let mut revision = 0_u32;
    let mut text: *mut u16 = null_mut();
    let mut length = 0_u32;
    // SAFETY: the list lies in the descriptor, which this function owns and may
    // change; an entry is looked at only while it is in the list. The text is
    // read as far as it is said to go, and freed once.
    let listed = unsafe {
        checked(GetSecurityDescriptorControl(
            descriptor.0,
            &mut control,
            &mut revision,
        ))?;
        for at in (0..u32::from((*list).AceCount)).rev() {
            let mut entry = null_mut();
            checked(GetAce(list, at, &mut entry))?;
            let flags = (*entry.cast::<ACE_HEADER>()).AceFlags;
            if u32::from(flags) & INHERITED_ACE != 0 {
                checked(DeleteAce(list, at))?;
            }
        }
        checked(ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            &mut length,
        ))?;
        let listed = String::from_utf16_lossy(std::slice::from_raw_parts(text, length as usize));
        LocalFree(text.cast());
        listed
    };
    // Between `D:` and the entries are flags. Only whether the directory is
    // kept out says something; the others are how the list came to be.
    let entries = listed.find('(').map_or("", |at| &listed[at..]);
    let protected = if control & SE_DACL_PROTECTED != 0 {
        "P"
    } else {
        ""
    };
    Ok(format!("D:{protected}{}", entries.trim_end_matches('\0')))
}

/// The same, or `None` where the filesystem keeps no such thing. That it keeps
/// one and would not say is an error: it must not pass for nothing.
pub(super) fn if_kept(file: &File) -> io::Result<Option<String>> {
    match of(file) {
        // Not a function it has, not supported.
        Err(e) if matches!(e.raw_os_error(), Some(1 | 50)) => Ok(None),
        said => said.map(Some),
    }
}

/// Make `access` what is said of `file` itself. It has to be open for
/// `READ_CONTROL` and `WRITE_DAC`.
pub(super) fn give(file: &File, access: &str) -> io::Result<()> {
    // Where a filesystem keeps no such thing there is nothing to change, and
    // trying would fail.
    if of(file)? == access {
        return Ok(());
    }
    let text: Vec<u16> = std::ffi::OsStr::new(access)
        .encode_wide()
        .chain([0])
        .collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the text is NUL-terminated and outlives the call.
    checked(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    })?;
    let descriptor = Descriptor(descriptor);
    let mut list: *mut ACL = null_mut();
    let (mut present, mut defaulted) = (0, 0);
    let inherits = if access.starts_with("D:P") {
        PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    };
    // SAFETY: the list lies in the descriptor, which outlives both calls, and
    // the handle is open.
    let status = unsafe {
        checked(GetSecurityDescriptorDacl(
            descriptor.0,
            &mut present,
            &mut list,
            &mut defaulted,
        ))?;
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | inherits,
            null_mut(),
            null_mut(),
            list,
            null_mut(),
        )
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

#[cfg(test)]
mod tests {
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;

    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, READ_CONTROL, WRITE_DAC,
    };

    use super::*;

    fn open(path: &Path) -> File {
        std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .expect("open")
    }

    #[test]
    fn what_was_given_reads_back_and_what_is_inherited_is_left_out() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("f");
        std::fs::write(&path, b"x").expect("write");
        let file = open(&path);
        assert_eq!(of(&file).expect("read"), INHERITED);
        for access in [
            "D:P(A;;FA;;;SY)(A;;FR;;;BA)",
            "D:(D;;FW;;;BG)(A;;FR;;;BU)",
            INHERITED,
            "D:P",
            INHERITED,
        ] {
            give(&file, access).expect("give");
            assert_eq!(of(&file).expect("read"), access);
        }
        std::fs::read(&path).expect("the directory lets this account in again");
    }
}
