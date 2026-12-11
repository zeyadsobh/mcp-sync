//! Owner-only file permissions on Windows.
//!
//! The DACL is built from an SDDL string instead of hand-assembled ACEs:
//!
//! ```text
//! D:P(A;;FA;;;<current user SID>)(A;;FA;;;SY)(A;;FA;;;BA)
//! ```
//!
//! `P` makes it protected (no inherited ACEs) and each `A;;FA` grants full file
//! access to the current user, `SYSTEM` and `Administrators`.

use crate::error::{Result, SyncError};
use std::ffi::c_void;
use std::path::Path;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, CreateWellKnownSid,
    DACL_SECURITY_INFORMATION, GetAclInformation, GetLengthSid, GetSecurityDescriptorControl,
    GetTokenInformation, INHERITED_ACE, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER, TokenUser, WELL_KNOWN_SID_TYPE,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// The owner-only security descriptor for the current user.
fn owner_only_descriptor() -> Result<SecurityDescriptor> {
    let user = current_user_sid()?;
    let sddl = format!(
        "D:P(A;;FA;;;{})(A;;FA;;;SY)(A;;FA;;;BA)",
        user.to_string_sid()?
    );
    SecurityDescriptor::from_sddl(&sddl)
}

/// Create a new file (failing if it exists) that has the owner-only DACL from the
/// start, so no other user can open it in between, and return it open for writing.
pub fn create_new_owner_only(path: &Path) -> Result<std::fs::File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };

    let sd = owner_only_descriptor()?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };
    let wide = super::to_wide_null(path.as_os_str());
    // SAFETY: `wide` is NUL-terminated and `sa` (with the descriptor it points into,
    // owned by `sd`) outlives the call. The share mode matches `std::fs::OpenOptions`.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(SyncError::io_path(path, std::io::Error::last_os_error()));
    }
    // SAFETY: `handle` is a valid file handle we just opened and nothing else owns.
    Ok(unsafe { std::fs::File::from_raw_handle(handle) })
}

/// Create a single-instance, inbound named pipe that only the current user, SYSTEM and
/// Administrators can connect to, and that rejects remote clients. Used for the
/// watcher's stop request on Windows.
pub(super) fn create_owner_only_pipe(name: &str) -> Result<super::OwnedHandle> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_INBOUND,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    let sd = owner_only_descriptor()?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };
    let wide = super::to_wide_null(std::ffi::OsStr::new(name));
    // SAFETY: `wide` is NUL-terminated and `sa` (with the descriptor it points into,
    // owned by `sd`) outlives the call.
    let handle = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            0,
            0,
            0,
            &sa,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(SyncError::Daemon(format!(
            "failed to create the stop pipe {name}: {}",
            std::io::Error::last_os_error()
        )));
    }
    super::OwnedHandle::new(handle)
        .ok_or_else(|| SyncError::Daemon(format!("failed to create the stop pipe {name}")))
}

/// What [`verify_owner_only_dacl`] found on a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaclAudit {
    pub protected: bool,
    pub ace_count: u32,
    pub has_user: bool,
    pub has_system: bool,
    pub has_admins: bool,
    pub has_inherited: bool,
    pub has_unexpected_ace: bool,
}

impl DaclAudit {
    /// Protected, exactly three full-access allow ACEs for user/SYSTEM/Administrators,
    /// and nothing else.
    pub fn is_strictly_owner_only(&self) -> bool {
        self.protected
            && self.ace_count == 3
            && self.has_user
            && self.has_system
            && self.has_admins
            && !self.has_inherited
            && !self.has_unexpected_ace
    }
}

/// Read `path`'s DACL and report how it compares to the owner-only DACL.
pub fn verify_owner_only_dacl(path: &Path) -> Result<DaclAudit> {
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

    let user = current_user_sid()?;
    let system = WellKnownSid::new(WinLocalSystemSid)?;
    let admins = WellKnownSid::new(WinBuiltinAdministratorsSid)?;

    let wide = super::to_wide_null(path.as_os_str());
    let mut dacl: *mut ACL = null_mut();
    let mut raw_sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `wide` is NUL-terminated; out pointers are valid. On success `raw_sd` is
    // a LocalAlloc buffer that `sd` frees, and `dacl` points into it.
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut raw_sd,
        )
    };
    win32_status("GetNamedSecurityInfoW", status)?;
    let sd = SecurityDescriptor(LocalBox(raw_sd));

    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: `sd` is a valid security descriptor; out pointers are valid.
    win32_bool("GetSecurityDescriptorControl", unsafe {
        GetSecurityDescriptorControl(sd.as_ptr(), &mut control, &mut revision)
    })?;

    if dacl.is_null() {
        // A NULL DACL grants everyone full access.
        return Ok(DaclAudit {
            protected: control & SE_DACL_PROTECTED != 0,
            ace_count: 0,
            has_user: false,
            has_system: false,
            has_admins: false,
            has_inherited: false,
            has_unexpected_ace: true,
        });
    }

    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `dacl` is a valid ACL inside `sd`; `info` is the right size for the class.
    win32_bool("GetAclInformation", unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    })?;

    let mut audit = DaclAudit {
        protected: control & SE_DACL_PROTECTED != 0,
        ace_count: info.AceCount,
        has_user: false,
        has_system: false,
        has_admins: false,
        has_inherited: false,
        has_unexpected_ace: false,
    };

    // Copy the ACL's used bytes out once and parse them as a byte slice. Every read
    // below is then bounds-checked by Rust instead of trusting pointers into the ACL.
    let used = info.AclBytesInUse as usize;
    // SAFETY: `dacl` points to a valid ACL whose first `AclBytesInUse` bytes are in use,
    // as reported by GetAclInformation just above; `sd` keeps it alive.
    let acl = unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), used) }.to_vec();
    let user_sid = user.bytes();
    let system_sid = system.bytes();
    let admins_sid = admins.bytes();

    // An ACL is an 8-byte header followed by AceCount ACEs, each starting with an
    // ACE_HEADER {type: u8, flags: u8, size: u16}.
    let mut offset = size_of::<ACL>();
    for _ in 0..info.AceCount {
        let Some(ace) = ace_at(&acl, offset) else {
            audit.has_unexpected_ace = true;
            break;
        };
        offset += ace.len();
        let (ace_type, ace_flags) = (ace[0], ace[1]);
        if ace_flags & INHERITED_ACE as u8 != 0 {
            audit.has_inherited = true;
        }
        // An access-allowed ACE is the header, a 4-byte mask and a SID.
        if ace_type != ACCESS_ALLOWED_ACE_TYPE {
            audit.has_unexpected_ace = true;
            continue;
        }
        let header_len = size_of::<ACE_HEADER>();
        let Some(mask) = ace
            .get(header_len..header_len + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        else {
            audit.has_unexpected_ace = true;
            continue;
        };
        if mask != FILE_ALL_ACCESS {
            audit.has_unexpected_ace = true;
            continue;
        }
        let sid = sid_at(ace, header_len + 4);
        if sid.is_some_and(|s| s == user_sid) {
            audit.has_user = true;
        } else if sid.is_some_and(|s| s == system_sid) {
            audit.has_system = true;
        } else if sid.is_some_and(|s| s == admins_sid) {
            audit.has_admins = true;
        } else {
            audit.has_unexpected_ace = true;
        }
    }
    Ok(audit)
}

/// The ACE starting at `offset` in `acl`, using its own size field, or `None` if the
/// header or the claimed size don't fit.
fn ace_at(acl: &[u8], offset: usize) -> Option<&[u8]> {
    let header = acl.get(offset..offset + size_of::<ACE_HEADER>())?;
    let size = u16::from_le_bytes([header[2], header[3]]) as usize;
    if size < size_of::<ACE_HEADER>() {
        return None;
    }
    acl.get(offset..offset + size)
}

/// The SID starting at `offset` in `bytes`: revision, sub-authority count, a 6-byte
/// authority and 4 bytes per sub-authority. `None` if it doesn't fit.
fn sid_at(bytes: &[u8], offset: usize) -> Option<&[u8]> {
    let count = *bytes.get(offset + 1)? as usize;
    bytes.get(offset..offset + 8 + 4 * count)
}

// ---- RAII wrappers -------------------------------------------------------------

/// A buffer allocated by Windows with `LocalAlloc`, freed with `LocalFree`.
struct LocalBox(*mut c_void);

impl Drop for LocalBox {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a Windows API documented to LocalAlloc it.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

struct SecurityDescriptor(LocalBox);

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self> {
        let wide = super::to_wide_null(std::ffi::OsStr::new(sddl));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `wide` is NUL-terminated; on success `sd` is LocalAlloc'd.
        win32_bool(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut(),
                )
            },
        )?;
        Ok(Self(LocalBox(sd)))
    }

    fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0.0
    }
}

/// The current user's SID, copied out of the process token.
struct UserSid {
    /// TOKEN_USER buffer, 8-byte aligned. The SID lives inside it.
    buf: Vec<u64>,
}

fn current_user_sid() -> Result<UserSid> {
    let mut token: HANDLE = null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle; `token` is a valid out pointer.
    win32_bool("OpenProcessToken", unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
    })?;
    let token = super::OwnedHandle::new(token).ok_or(SyncError::WindowsSecurity {
        operation: "OpenProcessToken",
        code: 0,
    })?;

    let mut needed = 0u32;
    // SAFETY: a size query with a null buffer; it fails with ERROR_INSUFFICIENT_BUFFER
    // and sets `needed`.
    unsafe {
        GetTokenInformation(token.raw(), TokenUser, null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(last_error("GetTokenInformation(size)"));
    }
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: `buf` is 8-byte aligned and at least `needed` bytes.
    win32_bool("GetTokenInformation", unsafe {
        GetTokenInformation(
            token.raw(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    })?;
    Ok(UserSid { buf })
}

impl UserSid {
    fn sid(&self) -> PSID {
        // SAFETY: `buf` holds a TOKEN_USER written by GetTokenInformation.
        unsafe { (*(self.buf.as_ptr() as *const TOKEN_USER)).User.Sid }
    }

    fn bytes(&self) -> &[u8] {
        let sid = self.sid();
        // SAFETY: `sid` points into `buf`, a TOKEN_USER written by GetTokenInformation,
        // and is a valid SID, so GetLengthSid returns its exact length within `buf`.
        unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize) }
    }

    fn to_string_sid(&self) -> Result<String> {
        let mut out: *mut u16 = null_mut();
        // SAFETY: `self.sid()` is valid; on success `out` is a LocalAlloc'd string.
        win32_bool("ConvertSidToStringSidW", unsafe {
            ConvertSidToStringSidW(self.sid(), &mut out)
        })?;
        let owned = LocalBox(out.cast());
        // SAFETY: `out` is a NUL-terminated UTF-16 string owned by `owned`.
        let len = (0..).take_while(|&i| unsafe { *out.add(i) } != 0).count();
        // SAFETY: `len` units were just read above.
        let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(out, len) });
        drop(owned);
        Ok(s)
    }
}

/// A well-known SID such as SYSTEM, in a fixed, aligned buffer.
struct WellKnownSid {
    buf: [u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)],
}

impl WellKnownSid {
    fn new(kind: WELL_KNOWN_SID_TYPE) -> Result<Self> {
        let mut sid = Self {
            buf: [0; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)],
        };
        let mut len = (sid.buf.len() * 8) as u32;
        // SAFETY: the buffer is aligned and SECURITY_MAX_SID_SIZE bytes long.
        let ok =
            unsafe { CreateWellKnownSid(kind, null_mut(), sid.buf.as_mut_ptr().cast(), &mut len) };
        if ok == 0 {
            return Err(last_error("CreateWellKnownSid"));
        }
        Ok(sid)
    }

    fn bytes(&self) -> &[u8] {
        let sid: PSID = self.buf.as_ptr().cast_mut().cast();
        // SAFETY: `buf` holds a valid SID written by CreateWellKnownSid, and its length
        // is at most SECURITY_MAX_SID_SIZE, the size of `buf`.
        unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize) }
    }
}

// ---- error helpers -------------------------------------------------------------

fn last_error(operation: &'static str) -> SyncError {
    SyncError::WindowsSecurity {
        operation,
        code: std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or_default() as u32,
    }
}

/// Map a Win32 `BOOL` result.
fn win32_bool(operation: &'static str, ok: windows_sys::core::BOOL) -> Result<()> {
    if ok == 0 {
        Err(last_error(operation))
    } else {
        Ok(())
    }
}

/// Map a Win32 status code (`ERROR_SUCCESS` on success).
fn win32_status(operation: &'static str, status: u32) -> Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(SyncError::WindowsSecurity {
            operation,
            code: status,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
    use windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION;

    #[test]
    fn audit_rejects_an_inherited_dacl() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("f.txt");
        std::fs::write(&path, b"x").unwrap();

        // A fresh file in a temp dir inherits its parent's ACEs.
        let audit = verify_owner_only_dacl(&path).unwrap();
        assert!(!audit.is_strictly_owner_only(), "{audit:?}");
    }

    #[test]
    fn create_new_owner_only_is_restricted_from_the_start() {
        use std::io::Write;
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("fresh.tmp");
        let mut f = create_new_owner_only(&path).unwrap();
        // Checked before anything is written or any DACL is set afterwards.
        assert!(
            verify_owner_only_dacl(&path)
                .unwrap()
                .is_strictly_owner_only()
        );
        f.write_all(b"fake-secret").unwrap();
        drop(f);
        assert_eq!(std::fs::read(&path).unwrap(), b"fake-secret");
        assert!(
            create_new_owner_only(&path).is_err(),
            "must not open an existing file"
        );
    }

    #[test]
    fn ace_and_sid_parsers_reject_truncated_input() {
        // ACE header claiming 20 bytes, then mask, then a SID with one sub-authority.
        let mut ace = vec![0u8, 0, 20, 0, 0xff, 0x01, 0x1f, 0x00];
        ace.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        assert_eq!(ace_at(&ace, 0).map(<[u8]>::len), Some(20));
        assert_eq!(sid_at(&ace, 8).map(<[u8]>::len), Some(12));

        assert!(ace_at(&ace[..19], 0).is_none(), "size past the end");
        assert!(ace_at(&[0, 0, 2, 0], 0).is_none(), "size below the header");
        assert!(ace_at(&ace, 18).is_none(), "header past the end");
        let mut short = ace.clone();
        short[9] = 5; // claims 5 sub-authorities in a 12-byte SID
        assert!(sid_at(&short, 8).is_none());
        assert!(sid_at(&ace, 19).is_none());
    }

    /// A NULL DACL grants everyone full access. The audit must flag it, not dereference
    /// it or call it owner-only.
    #[test]
    fn audit_flags_a_null_dacl() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("f.txt");
        std::fs::write(&path, b"x").unwrap();

        let wide = super::super::to_wide_null(path.as_os_str());
        // SAFETY: `wide` is NUL-terminated; a null DACL with PROTECTED is a valid request.
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr().cast_mut(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        assert_eq!(status, ERROR_SUCCESS);

        let audit = verify_owner_only_dacl(&path).unwrap();
        assert!(audit.has_unexpected_ace, "{audit:?}");
        assert!(!audit.is_strictly_owner_only(), "{audit:?}");
    }

    #[test]
    fn user_sid_string_looks_like_a_sid() {
        let sid = current_user_sid().unwrap().to_string_sid().unwrap();
        assert!(sid.starts_with("S-1-"), "{sid}");
    }
}
