// Config file ACL hardening (Windows).
//
// Split from config.rs: broad-group write ACE detection and removal
// live here. The config-save path is best-effort and fail-open; the
// `has_untrusted_modify_ace` variant is fail-closed because it gates
// registration of a SYSTEM scheduled task.

/// Write-like rights: writing/appending data, taking ownership, or changing
/// the DACL all let Everyone rewrite or re-permission the file.
const WORLD_WRITE_MASK: u32 = {
    use windows_sys::Win32::Foundation::GENERIC_WRITE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_APPEND_DATA, FILE_WRITE_DATA, WRITE_DAC, WRITE_OWNER,
    };
    FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER
};

/// Rights that let a non-trusted principal replace or re-permission an object.
///
/// `DELETE` and `FILE_DELETE_CHILD` matter here: replacing a directory (or an
/// exe inside it) is enough to hijack a SYSTEM task even when no data-write
/// ACE is present.
const PRIVILEGED_MODIFY_MASK: u32 = {
    use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_WRITE};
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
        FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
    };
    FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | DELETE
        | FILE_DELETE_CHILD
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_WRITE
        | GENERIC_ALL
};

/// Builds the byte images of the given well-known SIDs. SIDs that cannot be
/// created are skipped; callers that need fail-closed behavior check for an
/// empty result.
fn well_known_sids(
    types: &[windows_sys::Win32::Security::WELL_KNOWN_SID_TYPE],
) -> Vec<(Vec<u8>, usize)> {
    use windows_sys::Win32::Security::{CreateWellKnownSid, PSID, SECURITY_MAX_SID_SIZE};
    let mut out = Vec::with_capacity(types.len());
    for &well_known in types {
        let mut buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut len = buf.len() as u32;
        // SAFETY: buffer is SECURITY_MAX_SID_SIZE bytes, the documented maximum.
        let ok = unsafe {
            CreateWellKnownSid(
                well_known,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as PSID,
                &mut len,
            )
        };
        if ok != 0 {
            out.push((buf.to_vec(), len as usize));
        }
    }
    out
}

/// Scans a DACL for an allow-ACE granting any bit in `mask` to `watched`.
///
/// `Ok(false)` means no matching ACE, `Ok(true)` means one was found. `Err`
/// means the DACL could not be read or is malformed; callers that guard
/// privileged execution must treat that as unsafe. A NULL DACL grants full
/// access to everyone and is reported as `true` when
/// `null_dacl_is_dangerous`.
fn acl_grants(
    path: &std::path::Path,
    mask: u32,
    watched: &[(Vec<u8>, usize)],
    null_dacl_is_dangerous: bool,
) -> Result<bool, String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
    };
    use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
    use windows_sys::core::PCWSTR;

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: null-terminated path; DACL and SD outputs are freed below.
    let err = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr() as PCWSTR,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if err != 0 || sd.is_null() {
        if !sd.is_null() {
            // SAFETY: SD was allocated by the call above.
            unsafe { LocalFree(sd) };
        }
        return Err(format!(
            "cannot read DACL for {}: {}",
            path.display(),
            std::io::Error::from_raw_os_error(err as i32)
        ));
    }
    if dacl.is_null() {
        // SAFETY: SD was allocated by GetNamedSecurityInfoW above.
        unsafe { LocalFree(sd) };
        return Ok(null_dacl_is_dangerous);
    }
    // Walk ACEs manually: the first ACE follows the 8-byte ACL header and each
    // ACE carries its own size. Bounds-checked against AclSize throughout.
    // SAFETY: dacl points to a valid ACL; sd is freed at the end.
    let result = unsafe {
        let acl_size = (*dacl).AclSize as usize;
        let ace_count = (*dacl).AceCount as usize;
        let mut offset = std::mem::size_of::<ACL>();
        let mut malformed = false;
        let mut hit = false;
        for _ in 0..ace_count {
            if offset + std::mem::size_of::<ACE_HEADER>() > acl_size {
                malformed = true;
                break;
            }
            let header = &*((dacl as *const u8).add(offset) as *const ACE_HEADER);
            let size = header.AceSize as usize;
            // Header + mask + a minimal SID: anything smaller cannot be a
            // valid allow/deny ACE and is treated as a malformed DACL.
            if size < 16 || offset + size > acl_size {
                malformed = true;
                break;
            }
            if header.AceType as u32 == ACCESS_ALLOWED_ACE_TYPE
                && (header.AceFlags as u32) & INHERIT_ONLY_ACE == 0
            {
                let ace = &*((dacl as *const u8).add(offset) as *const ACCESS_ALLOWED_ACE);
                let sid = &ace.SidStart as *const u32 as *const u8;
                // SID length is 8 header bytes plus 4 per sub-authority.
                let sid_len = 8 + 4 * (*sid.add(1) as usize);
                if sid_len > size - 8 {
                    malformed = true;
                    break;
                }
                let watched_hit = watched.iter().any(|(buf, len)| {
                    sid_len == *len && core::slice::from_raw_parts(sid, sid_len) == &buf[..*len]
                });
                if watched_hit && ace.Mask & mask != 0 {
                    hit = true;
                    break;
                }
            }
            offset += size;
        }
        if malformed {
            Err(format!("malformed DACL for {}", path.display()))
        } else {
            Ok(hit)
        }
    };
    // SAFETY: SD was allocated by GetNamedSecurityInfoW above.
    unsafe { LocalFree(sd) };
    result
}

/// Checks the file DACL for an allow-ACE granting write-like rights to a
/// broad SID (Everyone, Users, Authenticated Users). Returns false on any
/// query failure (fail-open: inspection errors must not block saves).
fn file_has_world_write_ace(path: &std::path::Path) -> bool {
    use windows_sys::Win32::Security::{WinAuthenticatedUserSid, WinBuiltinUsersSid, WinWorldSid};
    let watched = well_known_sids(&[WinWorldSid, WinBuiltinUsersSid, WinAuthenticatedUserSid]);
    if watched.is_empty() {
        return false;
    }
    acl_grants(path, WORLD_WRITE_MASK, &watched, false).unwrap_or(false)
}

/// Fixed SID of `NT SERVICE\TrustedInstaller`. Program Files and many system
/// binaries are owned by this service, but Windows SDK does not expose it as a
/// well-known SID constant.
const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

fn sid_len(sid: *const u8) -> usize {
    // SAFETY: callers only pass pointers to a SID with at least 8 bytes.
    unsafe { 8 + 4 * (*sid.add(1) as usize) }
}

/// Builds the only SIDs allowed to hold modify rights on a privileged path.
fn trusted_sids() -> Result<Vec<(Vec<u8>, usize)>, String> {
    use windows_sys::Win32::Security::{WinBuiltinAdministratorsSid, WinLocalSystemSid};

    let mut sids = well_known_sids(&[WinBuiltinAdministratorsSid, WinLocalSystemSid]);
    if sids.len() != 2 {
        return Err("cannot build Administrators/SYSTEM SIDs for ACL check".to_string());
    }
    sids.push(sid_from_string(TRUSTED_INSTALLER_SID)?);
    Ok(sids)
}

fn sid_from_string(value: &str) -> Result<(Vec<u8>, usize), String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::core::PCWSTR;

    let wide: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sid: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: null-terminated string; sid is freed below.
    let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr() as PCWSTR, &mut sid) };
    if ok == 0 || sid.is_null() {
        if !sid.is_null() {
            // SAFETY: sid was allocated by ConvertStringSidToSidW even though
            // the call reported failure.
            unsafe { LocalFree(sid) };
        }
        return Err(format!(
            "cannot create TrustedInstaller SID: {}",
            std::io::Error::last_os_error()
        ));
    }
    let len = sid_len(sid as *const u8);
    // SAFETY: ConvertStringSidToSidW returned a valid SID of len bytes.
    let bytes = unsafe { core::slice::from_raw_parts(sid as *const u8, len).to_vec() };
    // SAFETY: SID was allocated by ConvertStringSidToSidW above.
    unsafe { LocalFree(sid) };
    Ok((bytes, len))
}

struct SecurityInfo {
    owner: *mut core::ffi::c_void,
    dacl: *mut windows_sys::Win32::Security::ACL,
    sd: *mut core::ffi::c_void,
}

impl SecurityInfo {
    fn open(path: &std::path::Path, info: u32) -> Result<Self, String> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
        use windows_sys::Win32::Security::{ACL, PSECURITY_DESCRIPTOR};
        use windows_sys::core::PCWSTR;

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut owner: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: null-terminated path; owner/DACL point into sd, freed on Drop.
        let err = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr() as PCWSTR,
                SE_FILE_OBJECT,
                info,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if err != 0 || sd.is_null() {
            if !sd.is_null() {
                // SAFETY: sd was allocated by the call above.
                unsafe { LocalFree(sd) };
            }
            return Err(format!(
                "cannot read security descriptor for {}: {}",
                path.display(),
                std::io::Error::from_raw_os_error(err as i32)
            ));
        }
        Ok(Self { owner, dacl, sd })
    }
}

impl Drop for SecurityInfo {
    fn drop(&mut self) {
        // SAFETY: sd was allocated by GetNamedSecurityInfoW.
        unsafe { windows_sys::Win32::Foundation::LocalFree(self.sd) };
    }
}

#[cfg(test)]
fn acl_has_untrusted_ace(
    path: &std::path::Path,
    mask: u32,
    trusted: &[(Vec<u8>, usize)],
) -> Result<bool, String> {
    let info = SecurityInfo::open(
        path,
        windows_sys::Win32::Security::DACL_SECURITY_INFORMATION,
    )?;
    if info.dacl.is_null() {
        return Ok(true);
    }
    dacl_has_untrusted_ace(info.dacl, mask, trusted)
}

fn dacl_has_untrusted_ace(
    dacl: *const windows_sys::Win32::Security::ACL,
    mask: u32,
    trusted: &[(Vec<u8>, usize)],
) -> Result<bool, String> {
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, INHERIT_ONLY_ACE, SECURITY_MAX_SID_SIZE,
    };
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
        ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE, ACCESS_ALLOWED_COMPOUND_ACE_TYPE,
        ACCESS_ALLOWED_OBJECT_ACE_TYPE,
    };

    if dacl.is_null() {
        // A NULL DACL grants full access to everyone; both callers already
        // treat it as dangerous, so keep the raw helper equally fail-closed.
        return Ok(true);
    }
    // SAFETY: dacl points to a valid ACL owned by SecurityInfo; all offsets are
    // bounds-checked against AclSize before being read.
    unsafe {
        let acl_size = (*dacl).AclSize as usize;
        let ace_count = (*dacl).AceCount as usize;
        let mut offset = std::mem::size_of::<windows_sys::Win32::Security::ACL>();
        for _ in 0..ace_count {
            if offset + std::mem::size_of::<ACE_HEADER>() > acl_size {
                return Err("malformed DACL: ACE header exceeds ACL".to_string());
            }
            let header = &*((dacl as *const u8).add(offset) as *const ACE_HEADER);
            let size = header.AceSize as usize;
            if size < 16 || offset + size > acl_size {
                return Err("malformed DACL: invalid ACE size".to_string());
            }
            let ace_type = header.AceType as u32;
            let inherit_only = (header.AceFlags as u32) & INHERIT_ONLY_ACE != 0;
            let allowed_type = matches!(
                ace_type,
                ACCESS_ALLOWED_ACE_TYPE
                    | ACCESS_ALLOWED_OBJECT_ACE_TYPE
                    | ACCESS_ALLOWED_CALLBACK_ACE_TYPE
                    | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE
                    | ACCESS_ALLOWED_COMPOUND_ACE_TYPE
            );
            if allowed_type && !inherit_only {
                if ace_type == ACCESS_ALLOWED_ACE_TYPE {
                    let ace = &*((dacl as *const u8).add(offset) as *const ACCESS_ALLOWED_ACE);
                    let sid = &ace.SidStart as *const u32 as *const u8;
                    let sid_len = sid_len(sid);
                    if sid_len < 8 || sid_len > size - 8 || sid_len > SECURITY_MAX_SID_SIZE as usize
                    {
                        return Err("malformed DACL: invalid ACE SID".to_string());
                    }
                    let sure = trusted.iter().any(|(buf, len)| {
                        sid_len == *len && core::slice::from_raw_parts(sid, sid_len) == &buf[..*len]
                    });
                    if ace.Mask & mask != 0 && !sure {
                        return Ok(true);
                    }
                } else {
                    // Object/callback ACEs are unusual on Program Files; we
                    // do not parse their optional GUIDs. Treat any modify right
                    // as untrusted rather than silently skipping it.
                    let ace_mask = *((dacl as *const u8).add(offset + 4) as *const u32);
                    if ace_mask & mask != 0 {
                        return Ok(true);
                    }
                }
            }
            offset += size;
        }
    }
    Ok(false)
}

/// Fail-closed check for paths that a SYSTEM task will execute.
///
/// The owner and every allow-ACE granting modify rights must be one of
/// Administrators, SYSTEM, or TrustedInstaller. A query failure, malformed
/// DACL, unresolved SID, or NULL DACL is an error/unsafe. This is stricter than
/// the broad-group check used for config files: a DACL weakened for one
/// standard user must not be accepted.
pub(crate) fn has_untrusted_modify_ace(path: &std::path::Path) -> Result<bool, String> {
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, SECURITY_MAX_SID_SIZE,
    };

    let trusted = trusted_sids()?;
    let info = SecurityInfo::open(path, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)?;
    if info.owner.is_null() {
        return Err(format!(
            "security descriptor has no owner: {}",
            path.display()
        ));
    }
    let owner_len = sid_len(info.owner as *const u8);
    if !(8..=SECURITY_MAX_SID_SIZE as usize).contains(&owner_len) {
        return Err(format!("malformed owner SID for {}", path.display()));
    }
    // SAFETY: owner points into SecurityInfo's valid security descriptor and
    // owner_len was bounded above.
    let owner_bytes = unsafe { core::slice::from_raw_parts(info.owner as *const u8, owner_len) };
    let owner_trusted = trusted
        .iter()
        .any(|(buf, len)| owner_len == *len && owner_bytes == &buf[..*len]);
    if !owner_trusted {
        return Ok(true);
    }
    if info.dacl.is_null() {
        return Ok(true);
    }
    dacl_has_untrusted_ace(info.dacl, PRIVILEGED_MODIFY_MASK, &trusted)
}

/// Warns if the config file at `path` may be world-writable.
/// On Windows, %APPDATA% is per-user (user+SYSTEM+Admins only) so inherited ACL
/// is already restrictive; we warn if the DACL holds an explicit allow-ACE
/// granting write-like rights to Everyone. Fail-open: inspection errors are
/// silently ignored and never block a save.
pub(crate) fn warn_if_world_writable(path: &std::path::Path) {
    {
        if !path.exists() {
            return;
        }
        if file_has_world_write_ace(path) {
            tracing::warn!(
                "Config file {} grants write access to a broad group — consider removing the permissive ACE",
                path.display()
            );
        } else {
            tracing::debug!("Config file {} has no world-writable ACE", path.display());
        }
    }
}

/// Best-effort hardening: removes explicit Everyone write ACEs from the
/// config file, leaving inherited ACLs (e.g. from %APPDATA%) untouched.
/// Failures are warn-only and do not abort the save.
pub(crate) fn harden_file_acl(path: &std::path::Path) {
    if !file_has_world_write_ace(path) {
        tracing::debug!(
            "Config file {} saved with inherited ACL from %APPDATA% (per-user)",
            path.display()
        );
        return;
    }
    match revoke_everyone_write(path) {
        Ok(true) => tracing::warn!(
            "Removed permissive broad-group write ACEs from {}",
            path.display()
        ),
        Ok(false) => tracing::warn!(
            "Config file {} has an inherited broad-group write ACE, leaving it (parent dir out of scope)",
            path.display()
        ),
        Err(e) => tracing::warn!(
            "Failed to remove permissive ACE from {}: {}",
            path.display(),
            e
        ),
    }
}

/// Revokes broad-group write-like rights on `path` via explicit REVOKE
/// entries, then re-verifies. Only explicit ACEs are touched: inherited ones
/// belong to the parent directory and are reported, not modified.
/// Returns Ok(true) when the file verifies clean afterwards.
fn revoke_everyone_write(path: &std::path::Path) -> Result<bool, &'static str> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS,
        SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
        TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
        INHERITED_ACE, NO_INHERITANCE, PSID, SECURITY_MAX_SID_SIZE, WinAuthenticatedUserSid,
        WinBuiltinUsersSid, WinWorldSid,
    };
    use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
    use windows_sys::core::{PCWSTR, PWSTR};

    // Scrub the same broad SIDs the detector watches. Skipping e.g. Users
    // here would leave the file writable while detection keeps firing.
    let mut sid_bufs: Vec<Vec<u8>> = Vec::new();
    let mut sid_lens: Vec<usize> = Vec::new();
    for well_known in [WinWorldSid, WinBuiltinUsersSid, WinAuthenticatedUserSid] {
        let mut buf = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut len = buf.len() as u32;
        // SAFETY: buffer is SECURITY_MAX_SID_SIZE bytes, the documented maximum.
        let ok = unsafe {
            CreateWellKnownSid(
                well_known,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as PSID,
                &mut len,
            )
        };
        if ok != 0 {
            sid_lens.push(len as usize);
            sid_bufs.push(buf.to_vec());
        }
    }
    if sid_bufs.is_empty() {
        return Err("could not build well-known SIDs");
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: null-terminated path; DACL and SD outputs freed below.
    let err = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr() as PCWSTR,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if err != 0 || dacl.is_null() {
        if !sd.is_null() {
            // SAFETY: SD was allocated by the call above.
            unsafe { LocalFree(sd) };
        }
        return Err("could not read DACL");
    }
    // Refuse when any offending ACE is inherited: those belong to the parent
    // directory and must not be rewritten here.
    // SAFETY: dacl points to a valid ACL; bounds-checked against AclSize.
    let explicit_only = unsafe {
        let acl_size = (*dacl).AclSize as usize;
        let mut offset = std::mem::size_of::<ACL>();
        let mut all_explicit = true;
        while offset + std::mem::size_of::<ACE_HEADER>() <= acl_size {
            let header = &*((dacl as *const u8).add(offset) as *const ACE_HEADER);
            let size = header.AceSize as usize;
            if size < std::mem::size_of::<ACE_HEADER>() || offset + size > acl_size {
                break;
            }
            if header.AceType as u32 == ACCESS_ALLOWED_ACE_TYPE {
                let ace = &*((dacl as *const u8).add(offset) as *const ACCESS_ALLOWED_ACE);
                let sid = &ace.SidStart as *const u32 as *const u8;
                let sid_len = 8 + 4 * (*sid.add(1) as usize);
                let watched = sid_bufs.iter().zip(sid_lens.iter()).any(|(buf, len)| {
                    sid_len == *len && core::slice::from_raw_parts(sid, sid_len) == &buf[..*len]
                });
                if watched
                    && ace.Mask & WORLD_WRITE_MASK != 0
                    && (header.AceFlags as u32) & INHERITED_ACE != 0
                {
                    all_explicit = false;
                    break;
                }
            }
            offset += size;
        }
        all_explicit
    };
    if !explicit_only {
        // SAFETY: SD was allocated above.
        unsafe { LocalFree(sd) };
        return Ok(false);
    }
    let mut trustees: Vec<TRUSTEE_W> = Vec::with_capacity(sid_bufs.len());
    for buf in sid_bufs.iter_mut() {
        trustees.push(TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: buf.as_mut_ptr() as PWSTR,
        });
    }
    let entries: Vec<EXPLICIT_ACCESS_W> = trustees
        .iter()
        .map(|trustee| EXPLICIT_ACCESS_W {
            grfAccessPermissions: WORLD_WRITE_MASK,
            grfAccessMode: REVOKE_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: *trustee,
        })
        .collect();
    let mut new_dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: explicit entries and old DACL are valid; new DACL freed below.
    // sid_bufs outlives the call, so trustee pointers stay valid.
    let err =
        unsafe { SetEntriesInAclW(entries.len() as u32, entries.as_ptr(), dacl, &mut new_dacl) };
    // SAFETY: SD was allocated above.
    unsafe { LocalFree(sd) };
    if err != 0 || new_dacl.is_null() {
        return Err("could not rebuild DACL");
    }
    // SAFETY: null-terminated path; new DACL built above, freed below.
    let err = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr() as PCWSTR,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new_dacl,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: allocated by SetEntriesInAclW above.
    unsafe { LocalFree(new_dacl as *mut core::ffi::c_void) };
    if err != 0 {
        return Err("could not write DACL");
    }
    // Verify the removal actually landed.
    if file_has_world_write_ace(path) {
        return Err("permissive ACE still present after revoke");
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harden_removes_explicit_everyone_write_ace() {
        // End-to-end through the real DACL: plant an Everyone write ACE the
        // way a misconfigured tool would, then verify detection sees it and
        // hardening removes it. Skips quietly when icacls is unavailable.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("acl-test.toml");
        std::fs::write(&path, "x = 1").unwrap();
        let grant = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/grant", "Everyone:W"])
            .output();
        let Ok(out) = grant else { return };
        if !out.status.success() {
            return;
        }
        assert!(
            file_has_world_write_ace(&path),
            "planted ACE must be detected"
        );
        harden_file_acl(&path);
        assert!(
            !file_has_world_write_ace(&path),
            "permissive ACE must be revoked"
        );
    }

    #[test]
    fn harden_removes_explicit_users_write_ace() {
        // Same end-to-end as above but with the Users group: detection
        // already watched it, and revoke must now clear it too.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("acl-users.toml");
        std::fs::write(&path, "x = 1").unwrap();
        let grant = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/grant", "Users:W"])
            .output();
        let Ok(out) = grant else { return };
        if !out.status.success() {
            return;
        }
        assert!(
            file_has_world_write_ace(&path),
            "planted Users ACE must be detected"
        );
        harden_file_acl(&path);
        assert!(
            !file_has_world_write_ace(&path),
            "Users write ACE must be revoked"
        );
    }

    #[test]
    fn world_write_detects_builtin_users_ace() {
        // Same end-to-end as above but with the Users group ACE.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("acl-users.toml");
        std::fs::write(&path, "x = 1").unwrap();
        let grant = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/grant", "Users:W"])
            .output();
        let Ok(out) = grant else { return };
        if !out.status.success() {
            return;
        }
        assert!(
            file_has_world_write_ace(&path),
            "Users write ACE must be detected"
        );
    }

    #[test]
    fn trusted_modify_sids_all_resolve() {
        let sids = trusted_sids().expect("trusted SIDs");
        assert_eq!(sids.len(), 3);
        assert!(
            sids.iter()
                .all(|(bytes, len)| bytes.len() >= *len && *len >= 8)
        );
    }

    #[test]
    fn untrusted_modify_check_fails_closed_for_missing_path() {
        // A path the caller cannot inspect must never be reported as safe:
        // this check guards SYSTEM task registration.
        let dir = tempfile::tempdir().unwrap();
        assert!(has_untrusted_modify_ace(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn untrusted_modify_rejects_everyone_full_control() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("untrusted.toml");
        std::fs::write(&path, "x = 1").unwrap();
        let grant = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/grant", "Everyone:F"])
            .output();
        let Ok(out) = grant else { return };
        if !out.status.success() {
            return;
        }
        assert!(
            has_untrusted_modify_ace(&path).expect("ACL query"),
            "Everyone:F must be rejected before a SYSTEM task uses the path"
        );
    }

    fn run_icacls(path: &std::path::Path, args: &[&str]) -> bool {
        std::process::Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .is_ok_and(|out| out.status.success())
    }

    fn current_user_sid() -> Option<String> {
        let out = std::process::Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .find(|part| part.starts_with("S-1-5-"))
            .map(ToOwned::to_owned)
    }

    #[test]
    fn untrusted_modify_rejects_specific_user_and_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("specific-user.toml");
        std::fs::write(&path, "x = 1").unwrap();

        // Remove inherited user ACEs, then grant only the trusted principals.
        // The file is still owned by the test user, which must be rejected even
        // when the DACL itself is clean.
        if !run_icacls(&path, &["/inheritance:r"])
            || !run_icacls(&path, &["/grant", "*S-1-5-18:F"])
            || !run_icacls(&path, &["/grant", "*S-1-5-32-544:F"])
        {
            return;
        }
        let trusted = trusted_sids().expect("trusted SIDs");
        assert!(
            !acl_has_untrusted_ace(&path, PRIVILEGED_MODIFY_MASK, &trusted).expect("ACL query"),
            "trusted-only DACL must not be flagged"
        );
        assert!(
            has_untrusted_modify_ace(&path).expect("ACL query"),
            "a standard user owner must be rejected"
        );

        let Some(sid) = current_user_sid() else {
            return;
        };
        let grant = format!("*{sid}:W");
        if !run_icacls(&path, &["/grant", grant.as_str()]) {
            return;
        }
        assert!(
            acl_has_untrusted_ace(&path, PRIVILEGED_MODIFY_MASK, &trusted).expect("ACL query"),
            "a modify ACE for a specific user must be rejected"
        );
    }

    #[test]
    fn trusted_program_files_directory_is_accepted() {
        // Exercises the directory path with CREATOR OWNER's inherit-only ACE,
        // which must not be mistaken for a modify right on the directory.
        let Some(root) = std::env::var_os("ProgramFiles") else {
            return;
        };
        let path = std::path::PathBuf::from(root);
        if !path.exists() {
            return;
        }
        assert!(
            !has_untrusted_modify_ace(&path).expect("ACL query"),
            "Program Files directory must be accepted"
        );
    }

    #[test]
    fn trusted_installed_app_acl_is_accepted_when_present() {
        let Some(root) = std::env::var_os("ProgramFiles") else {
            return;
        };
        let app_dir = std::path::PathBuf::from(root).join("Framework Crate");
        let exe = app_dir.join("framework-crate.exe");
        if !exe.exists() {
            return;
        }
        for path in [&app_dir, &exe] {
            assert!(
                !has_untrusted_modify_ace(path).expect("ACL query"),
                "installed app ACL must be accepted: {}",
                path.display()
            );
        }
    }

    #[test]
    fn trusted_system_binary_is_accepted() {
        // Positive end-to-end check for the owner + DACL allowlist. Skip on
        // non-standard layouts where the file is absent.
        let path = std::path::Path::new(r"C:\Windows\System32\kernel32.dll");
        if !path.exists() {
            return;
        }
        assert!(
            !has_untrusted_modify_ace(path).expect("ACL query"),
            "TrustedInstaller-owned system binary must be accepted"
        );
    }

    use windows_sys::Win32::Security::{ACL, INHERIT_ONLY_ACE};
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_READ_DATA, FILE_WRITE_DATA};
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
        ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE, ACCESS_ALLOWED_COMPOUND_ACE_TYPE,
        ACCESS_ALLOWED_OBJECT_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, SYSTEM_AUDIT_ACE_TYPE,
    };

    /// 8-byte aligned storage so raw ACL/ACE reads in the test are aligned.
    struct RawAcl {
        words: Vec<u64>,
    }

    impl RawAcl {
        fn new(bytes: &[u8]) -> Self {
            let words = bytes
                .chunks(8)
                .map(|chunk| {
                    let mut word = [0u8; 8];
                    word[..chunk.len()].copy_from_slice(chunk);
                    u64::from_le_bytes(word)
                })
                .collect();
            Self { words }
        }

        fn as_ptr(&self) -> *const ACL {
            self.words.as_ptr().cast::<ACL>()
        }
    }

    fn raw_acl(aces: &[u8], ace_count: u16, acl_size: u16) -> RawAcl {
        const ACL_HEADER_SIZE: usize = std::mem::size_of::<ACL>();
        let mut bytes = Vec::with_capacity(ACL_HEADER_SIZE + aces.len());
        bytes.push(2); // ACL_REVISION
        bytes.push(0); // Sbz1
        bytes.extend_from_slice(&acl_size.to_le_bytes());
        bytes.extend_from_slice(&ace_count.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes()); // Sbz2
        bytes.extend_from_slice(aces);
        RawAcl::new(&bytes)
    }

    fn build_acl(aces: &[Vec<u8>]) -> RawAcl {
        let acl_size = std::mem::size_of::<ACL>() + aces.iter().map(Vec::len).sum::<usize>();
        let mut body = Vec::new();
        for ace in aces {
            body.extend_from_slice(ace);
        }
        raw_acl(&body, aces.len() as u16, acl_size as u16)
    }

    fn simple_ace(ace_type: u32, ace_flags: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
        let size = 8 + sid.len();
        let mut ace = Vec::with_capacity(size);
        ace.push(ace_type as u8);
        ace.push(ace_flags);
        ace.extend_from_slice(&(size as u16).to_le_bytes());
        ace.extend_from_slice(&mask.to_le_bytes());
        ace.extend_from_slice(sid);
        ace
    }

    fn object_ace(ace_type: u32, ace_flags: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
        // Header + Mask + Flags + ObjectType GUID + InheritedObjectType GUID + SID.
        let size = 8 + 4 + 16 + 16 + sid.len();
        let mut ace = Vec::with_capacity(size);
        ace.push(ace_type as u8);
        ace.push(ace_flags);
        ace.extend_from_slice(&(size as u16).to_le_bytes());
        ace.extend_from_slice(&mask.to_le_bytes());
        ace.extend_from_slice(&3u32.to_le_bytes()); // both optional GUIDs present
        ace.extend_from_slice(&[0u8; 16]);
        ace.extend_from_slice(&[0u8; 16]);
        ace.extend_from_slice(sid);
        ace
    }

    fn test_trusted_and_untrusted_sids() -> (Vec<(Vec<u8>, usize)>, Vec<u8>) {
        let trusted = trusted_sids().expect("trusted SIDs");
        let (everyone, _) = sid_from_string("S-1-1-0").expect("Everyone SID");
        (trusted, everyone)
    }

    #[test]
    fn raw_dacl_flags_untrusted_allow_aces_with_modify_mask() {
        let (trusted, everyone) = test_trusted_and_untrusted_sids();
        let trusted_first = simple_ace(
            ACCESS_ALLOWED_ACE_TYPE,
            0,
            PRIVILEGED_MODIFY_MASK,
            &trusted[0].0,
        );
        let untrusted_second = simple_ace(
            ACCESS_ALLOWED_ACE_TYPE,
            0,
            PRIVILEGED_MODIFY_MASK,
            &everyone,
        );
        let acl = build_acl(&[trusted_first, untrusted_second]);
        assert!(
            dacl_has_untrusted_ace(acl.as_ptr(), PRIVILEGED_MODIFY_MASK, &trusted)
                .expect("valid DACL"),
            "walk must reach an untrusted allow ACE after a trusted one"
        );

        let single_right = build_acl(&[simple_ace(ACCESS_ALLOWED_ACE_TYPE, 0, DELETE, &everyone)]);
        assert!(
            dacl_has_untrusted_ace(single_right.as_ptr(), PRIVILEGED_MODIFY_MASK, &trusted)
                .expect("valid DACL"),
            "any modify bit (DELETE) must trip the mask"
        );

        let read_only = build_acl(&[simple_ace(
            ACCESS_ALLOWED_ACE_TYPE,
            0,
            FILE_READ_DATA,
            &everyone,
        )]);
        assert!(
            !dacl_has_untrusted_ace(read_only.as_ptr(), PRIVILEGED_MODIFY_MASK, &trusted)
                .expect("valid DACL"),
            "non-modify rights must not be flagged"
        );

        let inherit_only = build_acl(&[simple_ace(
            ACCESS_ALLOWED_ACE_TYPE,
            INHERIT_ONLY_ACE as u8,
            PRIVILEGED_MODIFY_MASK,
            &everyone,
        )]);
        assert!(
            !dacl_has_untrusted_ace(inherit_only.as_ptr(), PRIVILEGED_MODIFY_MASK, &trusted)
                .expect("valid DACL"),
            "inherit-only ACEs do not grant access on the object itself"
        );
    }

    #[test]
    fn raw_dacl_flags_object_callback_and_compound_modify_aces() {
        let (trusted, everyone) = test_trusted_and_untrusted_sids();
        let cases = [
            (ACCESS_ALLOWED_OBJECT_ACE_TYPE, true),
            (ACCESS_ALLOWED_CALLBACK_ACE_TYPE, false),
            (ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE, true),
            (ACCESS_ALLOWED_COMPOUND_ACE_TYPE, false),
        ];
        for (ace_type, has_object_guids) in cases {
            let build = |flags: u8, mask: u32| {
                if has_object_guids {
                    object_ace(ace_type, flags, mask, &everyone)
                } else {
                    simple_ace(ace_type, flags, mask, &everyone)
                }
            };
            let modify = build_acl(&[build(0, FILE_WRITE_DATA)]);
            assert!(
                dacl_has_untrusted_ace(modify.as_ptr(), PRIVILEGED_MODIFY_MASK, &trusted)
                    .expect("valid DACL"),
                "ACE type {} with modify rights must be untrusted",
                ace_type
            );
            let benign = build_acl(&[build(0, FILE_READ_DATA)]);
            assert!(
                !dacl_has_untrusted_ace(benign.as_ptr(), PRIVILEGED_MODIFY_MASK, &trusted)
                    .expect("valid DACL"),
                "ACE type {} without modify rights must not be flagged",
                ace_type
            );
            let inherit_only = build_acl(&[build(INHERIT_ONLY_ACE as u8, FILE_WRITE_DATA)]);
            assert!(
                !dacl_has_untrusted_ace(inherit_only.as_ptr(), PRIVILEGED_MODIFY_MASK, &trusted)
                    .expect("valid DACL"),
                "inherit-only ACE type {} must be ignored",
                ace_type
            );
        }
    }

    #[test]
    fn raw_dacl_accepts_trusted_allow_aces_and_ignores_benign_entries() {
        let (trusted, everyone) = test_trusted_and_untrusted_sids();
        let mut aces: Vec<Vec<u8>> = trusted
            .iter()
            .map(|(sid, _)| simple_ace(ACCESS_ALLOWED_ACE_TYPE, 0, PRIVILEGED_MODIFY_MASK, sid))
            .collect();
        aces.push(simple_ace(
            ACCESS_ALLOWED_ACE_TYPE,
            INHERIT_ONLY_ACE as u8,
            PRIVILEGED_MODIFY_MASK,
            &everyone,
        ));
        aces.push(object_ace(
            ACCESS_ALLOWED_OBJECT_ACE_TYPE,
            INHERIT_ONLY_ACE as u8,
            PRIVILEGED_MODIFY_MASK,
            &everyone,
        ));
        aces.push(simple_ace(
            ACCESS_DENIED_ACE_TYPE,
            0,
            PRIVILEGED_MODIFY_MASK,
            &everyone,
        ));
        aces.push(simple_ace(
            SYSTEM_AUDIT_ACE_TYPE,
            0,
            PRIVILEGED_MODIFY_MASK,
            &everyone,
        ));
        let acl = build_acl(&aces);
        assert!(
            !dacl_has_untrusted_ace(acl.as_ptr(), PRIVILEGED_MODIFY_MASK, &trusted)
                .expect("valid DACL"),
            "trusted allow ACEs with benign inherit-only/deny/audit entries must pass"
        );

        let empty = build_acl(&[]);
        assert!(
            !dacl_has_untrusted_ace(empty.as_ptr(), PRIVILEGED_MODIFY_MASK, &trusted)
                .expect("valid DACL"),
            "an empty (non-NULL) DACL grants no rights"
        );
    }

    #[test]
    fn raw_dacl_null_dacl_is_untrusted() {
        let (trusted, _) = test_trusted_and_untrusted_sids();
        assert!(
            dacl_has_untrusted_ace(std::ptr::null(), PRIVILEGED_MODIFY_MASK, &trusted)
                .expect("NULL DACL is dangerous, not malformed"),
            "NULL DACL grants full access to everyone"
        );
    }

    #[test]
    fn raw_dacl_rejects_malformed_headers_sizes_and_sids() {
        let (trusted, _) = test_trusted_and_untrusted_sids();
        // ACE header extends past AclSize (only the ACL header is present).
        let truncated = raw_acl(&[], 1, 8);
        assert!(
            dacl_has_untrusted_ace(truncated.as_ptr(), PRIVILEGED_MODIFY_MASK, &trusted).is_err()
        );

        // ACE size below the minimum header + mask + minimal SID (16 bytes).
        let mut too_small = vec![ACCESS_ALLOWED_ACE_TYPE as u8, 0];
        too_small.extend_from_slice(&8u16.to_le_bytes());
        too_small.extend_from_slice(&[0u8; 4]);
        let too_small_acl = raw_acl(&too_small, 1, (8 + too_small.len()) as u16);
        assert!(
            dacl_has_untrusted_ace(too_small_acl.as_ptr(), PRIVILEGED_MODIFY_MASK, &trusted)
                .is_err()
        );

        // ACE claims 24 bytes but AclSize leaves only 8 bytes after the ACL header.
        let mut oversized = vec![ACCESS_ALLOWED_ACE_TYPE as u8, 0];
        oversized.extend_from_slice(&24u16.to_le_bytes());
        oversized.extend_from_slice(&PRIVILEGED_MODIFY_MASK.to_le_bytes());
        let oversized_acl = raw_acl(&oversized, 1, (8 + oversized.len()) as u16);
        assert!(
            dacl_has_untrusted_ace(oversized_acl.as_ptr(), PRIVILEGED_MODIFY_MASK, &trusted)
                .is_err()
        );

        // SID claims 4 sub-authorities inside an ACE too small to hold them.
        let bad_sid = [1u8, 4, 0, 0, 0, 0, 0, 1];
        let bad_sid_acl = build_acl(&[simple_ace(
            ACCESS_ALLOWED_ACE_TYPE,
            0,
            PRIVILEGED_MODIFY_MASK,
            &bad_sid,
        )]);
        assert!(
            dacl_has_untrusted_ace(bad_sid_acl.as_ptr(), PRIVILEGED_MODIFY_MASK, &trusted).is_err()
        );
    }

    #[test]
    fn installer_acl_guard_fails_closed_on_null_or_empty_dacl() {
        // Static regression lock for the Inno Setup ACL check compiled by CI
        // from the tracked framework-crate.iss. The elevated uninstaller trusts
        // the app directory only when the script exits 0, so a null, absent
        // or empty DACL must fail closed with exit 7 before any owner or ACE
        // inspection: an empty DACL iterates zero ACEs and would otherwise
        // fall through to exit 0 (trusted). See backlog #2 (HIGH-01).
        let installer_source =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("framework-crate.iss");
        let iss = std::fs::read_to_string(&installer_source)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", installer_source.display()));

        // Any query or translate failure aborts with a non-zero exit code.
        assert!(iss.contains(r"$ErrorActionPreference=''Stop'';"));
        // Null/absent/empty DACLs are rejected before the owner and ACE checks.
        let guard = iss
            .find(r"if($acl.Sddl -notmatch ''D:[A-Z]*\(''){exit 7};")
            .expect("installer SDDL DACL presence guard (exit 7) is missing");
        let owner_check = iss
            .find("Security.Principal.NTAccount($acl.Owner)")
            .expect("installer owner check is missing");
        let ace_loop = iss
            .find("foreach($ace in $acl.Access)")
            .expect("installer ACE iteration is missing");
        assert!(guard < owner_check && guard < ace_loop);
        // The script's allowlist must stay identical to this module's:
        // Builtin Administrators, SYSTEM and the TrustedInstaller SID above.
        let allowlist =
            format!("$allowed=@(''S-1-5-32-544'',''S-1-5-18'',''{TRUSTED_INSTALLER_SID}'');");
        assert!(
            iss.contains(&allowlist),
            "installer allowlist drifted from the Rust ACL allowlist"
        );
        // Fail-closed wiring: a non-zero exit or a failed launch is untrusted.
        assert!(iss.contains("Result := (ResultCode = 0);"));
    }

    fn read_repo_file(relative: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
    }

    #[test]
    fn installer_source_version_and_output_track_cargo_manifest() {
        let iss = read_repo_file("framework-crate.iss");
        let fallback = format!("#define MyAppVersion \"{}\"", env!("CARGO_PKG_VERSION"));
        assert!(
            iss.contains(&fallback),
            "framework-crate.iss fallback version drifted from Cargo.toml ({fallback})"
        );
        assert!(
            iss.lines().any(|line| line.trim() == "OutputDir=dist"),
            "framework-crate.iss must emit installers into dist/"
        );
        assert!(
            iss.lines().any(
                |line| line.trim() == "OutputBaseFilename=FrameworkCrate-Setup-{#MyAppVersion}"
            ),
            "installer output name drifted from the name CI expects"
        );
    }

    #[test]
    fn ci_compiles_the_tracked_root_installer_source() {
        let ci = read_repo_file(".github/workflows/ci.yml");
        assert!(
            ci.contains("& $iscc \"/DMyAppVersion=$version\" framework-crate.iss"),
            "CI must compile the tracked root framework-crate.iss with the Cargo version"
        );
        assert!(
            !ci.contains("installer\\framework-crate.iss"),
            "CI must not reference the removed installer/ copy"
        );
        assert!(
            !ci.contains("Set-Content -Path framework-crate.iss"),
            "CI must compile the tracked framework-crate.iss instead of generating it inline"
        );
    }

    #[test]
    fn installer_acl_mask_matches_privileged_modify_mask() {
        let iss = read_repo_file("framework-crate.iss");
        let expected = format!("$mask=0x{:X};", PRIVILEGED_MODIFY_MASK);
        assert!(
            iss.contains(&expected),
            "installer ACL mask drifted from PRIVILEGED_MODIFY_MASK ({expected})"
        );
    }

    #[test]
    fn installer_app_id_matches_winget_product_code() {
        let iss = read_repo_file("framework-crate.iss");
        assert!(
            iss.contains("AppId={{C7165D6D-ADB1-4252-8A0C-67732FBAB266}"),
            "installer AppId drifted from the winget ProductCode"
        );
        assert!(
            iss.contains("PrivilegesRequired=admin"),
            "installer must stay admin-elevated for Program Files and SYSTEM tasks"
        );
        let winget = read_repo_file(".github/winget/installer.yaml");
        assert!(
            winget.contains("ProductCode: \"{C7165D6D-ADB1-4252-8A0C-67732FBAB266}_is1\""),
            "winget ProductCode drifted from the installer AppId"
        );
        assert!(
            winget.contains("ElevationRequirement: elevationRequired"),
            "winget elevation requirement must match the admin installer"
        );
    }

    #[test]
    fn release_and_winget_jobs_render_one_manifest_source() {
        let ci = read_repo_file(".github/workflows/ci.yml");
        assert!(
            !ci.contains("winget-manifest.singleton"),
            "release job must not embed a separate singleton winget manifest"
        );
        for template in [
            ".github\\winget\\version.yaml",
            ".github\\winget\\locale.en-US.yaml",
            ".github\\winget\\installer.yaml",
        ] {
            assert!(
                ci.contains(template),
                "CI must render {template} instead of an inline manifest"
            );
        }
    }
}
