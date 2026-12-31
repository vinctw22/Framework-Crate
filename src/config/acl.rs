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

    /// Reads the SID strings of every ACCESS_ALLOWED ACE in the file's DACL,
    /// mirroring the production read path (GetNamedSecurityInfoW plus a
    /// bounds-checked ACE walk) but assembled entirely test-side. Canonical
    /// SID strings from ConvertSidToStringSidW avoid the localized friendly
    /// names `icacls` prints, so the precondition check cannot be skewed by
    /// the machine's display language.
    ///
    /// Allow-type ACEs the production walk treats as untrusted without
    /// parsing a SID (object/callback/compound) are recorded as
    /// `UNTRUSTED_ACE_TYPE_0x..` sentinels, so the presence of such an ACE
    /// can never read as a pristine SID set here.
    fn read_allow_ace_sids(path: &std::path::Path) -> Result<Vec<String>, String> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::{
            ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION,
            GetAclInformation,
        };
        use windows_sys::Win32::System::SystemServices::{
            ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
            ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE, ACCESS_ALLOWED_COMPOUND_ACE_TYPE,
            ACCESS_ALLOWED_OBJECT_ACE_TYPE,
        };
        use windows_sys::core::PCWSTR;

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: null-terminated path; dacl points into sd and sd is freed
        // on every path below.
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
                // SAFETY: sd was allocated by the call above.
                unsafe { LocalFree(sd) };
            }
            return Err(format!(
                "cannot read DACL for {}: {}",
                path.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("<temp file>"),
                std::io::Error::from_raw_os_error(err as i32)
            ));
        }
        if dacl.is_null() {
            // A NULL DACL grants full access to everyone: an environment in
            // that state cannot host the pristine-DACL precondition, so the
            // caller skips just like it does for query errors.
            // SAFETY: sd was allocated by GetNamedSecurityInfoW above.
            unsafe { LocalFree(sd) };
            return Err(format!(
                "null DACL for {}",
                path.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("<temp file>")
            ));
        }
        // SAFETY: dacl points to an ACL owned by sd and was gated non-null
        // above. The FFI pointer is never walked: it is only handed to
        // GetAclInformation (the OS validates and reads it internally) and
        // used once for a bounded copy of the OS-reported AclBytesInUse
        // bytes into an owned Vec, capped to a size no real file DACL
        // approaches. Every byte access afterwards is bounds-checked slice
        // arithmetic on that copy, which becomes the only live ACL data.
        let (ace_count, acl_bytes) = unsafe {
            let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
            if GetAclInformation(
                dacl,
                &mut info as *mut ACL_SIZE_INFORMATION as *mut core::ffi::c_void,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            ) == 0
            {
                let err = std::io::Error::last_os_error();
                // SAFETY: sd was allocated by GetNamedSecurityInfoW above.
                LocalFree(sd);
                return Err(format!("cannot query DACL size: {err}"));
            }
            // Sanity cap only: a stored file DACL is far below this; the
            // bound keeps the copy size conservative even if the API ever
            // reported nonsense.
            let in_use = info.AclBytesInUse as usize;
            if in_use > 4 * 1024 * 1024 {
                LocalFree(sd);
                return Err("malformed DACL: reported ACL size is implausible".to_string());
            }
            let bytes = std::slice::from_raw_parts(dacl as *const u8, in_use).to_vec();
            (info.AceCount as usize, bytes)
        };
        // SAFETY: sd was allocated by GetNamedSecurityInfoW above; the byte
        // copy owns everything the walk below still needs.
        unsafe { LocalFree(sd) };

        let mut sids = Vec::new();
        let mut offset = std::mem::size_of::<ACL>();
        for _ in 0..ace_count {
            if offset + std::mem::size_of::<ACE_HEADER>() > acl_bytes.len() {
                return Err("malformed DACL: ACE header exceeds ACL".to_string());
            }
            // ACE_HEADER sits at the ACE start: AceType at +0, AceSize
            // (little-endian u16) at +2, both inside the region whose
            // bounds were just checked.
            let ace_type = acl_bytes[offset] as u32;
            let size = u16::from_le_bytes([acl_bytes[offset + 2], acl_bytes[offset + 3]]) as usize;
            if size < 16 || offset + size > acl_bytes.len() {
                return Err("malformed DACL: invalid ACE size".to_string());
            }
            if ace_type == ACCESS_ALLOWED_ACE_TYPE {
                // ACCESS_ALLOWED_ACE carries its SID at offset 8 and the
                // SID's SubAuthorityCount at offset 9, both inside the
                // size >= 16 ACE checked above. sid_len then re-checks the
                // full SID against the ACE bounds before any use.
                let sid_start = offset + 8;
                let sid_len = 8 + 4 * acl_bytes[sid_start + 1] as usize;
                if sid_len > size - 8 {
                    return Err("malformed DACL: invalid ACE SID".to_string());
                }
                let sid = acl_bytes[sid_start..sid_start + sid_len].as_ptr();
                let mut string_sid: windows_sys::core::PWSTR = std::ptr::null_mut();
                // SAFETY: sid points into the owned byte copy at an
                // in-bounds SID whose declared length was just checked
                // against the ACE bounds; the copy is not touched across
                // the call; the callee-allocated string is freed on every
                // path below.
                if unsafe { ConvertSidToStringSidW(sid as *mut core::ffi::c_void, &mut string_sid) }
                    == 0
                {
                    if !string_sid.is_null() {
                        // SAFETY: allocated by ConvertSidToStringSidW
                        // even though the call reported failure.
                        unsafe { LocalFree(string_sid as *mut core::ffi::c_void) };
                    }
                    return Err(format!(
                        "cannot translate ACE SID: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                // SID strings are short; the cap only guards against a
                // runaway scan of a non-terminated buffer.
                let mut len = 0usize;
                while len < 512 {
                    // SAFETY: on success ConvertSidToStringSidW wrote a
                    // null-terminated string here, so the unit at len is
                    // readable for every len up to and including the
                    // terminator that ends this scan.
                    if unsafe { *string_sid.add(len) } == 0 {
                        break;
                    }
                    len += 1;
                }
                if len == 512 {
                    // SAFETY: allocated by ConvertSidToStringSidW above.
                    unsafe { LocalFree(string_sid as *mut core::ffi::c_void) };
                    return Err("malformed DACL: unterminated SID string".to_string());
                }
                // SAFETY: the scan above established exactly len readable
                // u16 units followed by a terminator at string_sid.
                sids.push(String::from_utf16_lossy(unsafe {
                    core::slice::from_raw_parts(string_sid, len)
                }));
                // SAFETY: allocated by ConvertSidToStringSidW above.
                unsafe { LocalFree(string_sid as *mut core::ffi::c_void) };
            } else if matches!(
                ace_type,
                ACCESS_ALLOWED_OBJECT_ACE_TYPE
                    | ACCESS_ALLOWED_CALLBACK_ACE_TYPE
                    | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE
                    | ACCESS_ALLOWED_COMPOUND_ACE_TYPE
            ) {
                // Mirror of the production walk, which treats these
                // allow-type ACEs as untrusted without parsing a SID.
                // Record a sentinel so such an ACE can never read as a
                // pristine SID set: `classify_ace_sids` can only see it
                // as Extra, so the live test skips instead of asserting
                // against an environment this helper cannot enumerate.
                // Deliberately mask- and inheritance-agnostic, matching
                // the SID branch above: for a precondition check,
                // over-skipping is the safe direction.
                sids.push(format!("UNTRUSTED_ACE_TYPE_{ace_type:#04X}"));
            }
            offset += size;
        }
        Ok(sids)
    }

    /// Outcome of comparing the DACL's actual allow-ACE SID set against the
    /// set the live test grants.
    #[derive(Debug, PartialEq, Eq)]
    enum SidSetCheck {
        /// Every allow-ACE SID is one the test put there (or a subset of
        /// the expected principals; an empty set holds nothing untrusted).
        Pristine,
        /// The environment injected explicit ACEs the test cannot remove:
        /// `icacls /inheritance:r` only clears *inherited* ACEs, while
        /// server images keep explicit extras (e.g. a CREATOR SID ACE,
        /// S-1-3-0/S-1-3-1).
        Extra(Vec<String>),
    }

    /// Pure precondition check: any actual SID outside `expected` means the
    /// live DACL scenario is unconstructible on this machine, so the live
    /// test must skip instead of failing on environment state. The check
    /// never reports Extra for a set that this test could itself have
    /// produced: its grants plant exactly the two expected principals and
    /// nothing else, so any other SID present is environmental by
    /// construction. At the margin an over-skip is possible — an injected
    /// read-only ACE or a trusted SID outside `expected` also classifies as
    /// Extra — but that direction is safe: it forfeits this test's run on
    /// that image and never turns a real failure into a pass.
    fn classify_ace_sids(actual: &[String], expected: &[&str]) -> SidSetCheck {
        let extra: Vec<String> = actual
            .iter()
            .filter(|sid| !expected.contains(&sid.as_str()))
            .cloned()
            .collect();
        if extra.is_empty() {
            SidSetCheck::Pristine
        } else {
            SidSetCheck::Extra(extra)
        }
    }

    #[test]
    fn ace_sid_set_check_separates_pristine_from_injected() {
        let expected = ["S-1-5-18", "S-1-5-32-544"];
        // Pristine: exactly what the live test grants, in either order.
        let pristine = vec!["S-1-5-32-544".to_string(), "S-1-5-18".to_string()];
        assert_eq!(
            classify_ace_sids(&pristine, &expected),
            SidSetCheck::Pristine
        );
        // Extra: the runner scenario, an explicit CREATOR SID ACE.
        let injected = vec![
            "S-1-5-18".to_string(),
            "S-1-3-1".to_string(),
            "S-1-5-32-544".to_string(),
        ];
        assert_eq!(
            classify_ace_sids(&injected, &expected),
            SidSetCheck::Extra(vec!["S-1-3-1".to_string()])
        );
        // Empty set: nothing to flag, mirroring the production semantics of
        // an empty (non-NULL) DACL.
        assert_eq!(classify_ace_sids(&[], &expected), SidSetCheck::Pristine);
    }

    #[test]
    fn untrusted_modify_rejects_specific_user_and_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("specific-user.toml");
        std::fs::write(&path, "x = 1").unwrap();

        // Remove inherited user ACEs, then grant only the trusted principals.
        // The file is still owned by the test user, which must be rejected even
        // when the DACL itself is clean.
        if !run_icacls(&path, &["/inheritance:r"]) {
            eprintln!(
                "cannot construct live DACL scenario; skipping live DACL test: icacls /inheritance:r failed"
            );
            return;
        }
        if !run_icacls(&path, &["/grant", "*S-1-5-18:F"]) {
            eprintln!(
                "cannot construct live DACL scenario; skipping live DACL test: icacls grant SYSTEM failed"
            );
            return;
        }
        if !run_icacls(&path, &["/grant", "*S-1-5-32-544:F"]) {
            eprintln!(
                "cannot construct live DACL scenario; skipping live DACL test: icacls grant Administrators failed"
            );
            return;
        }
        // Precondition: the DACL must hold only the two trusted principals.
        // Images that keep an *explicit* extra ACE (see SidSetCheck::Extra)
        // cannot host this scenario, so skip like the icacls failures above
        // instead of failing the evaluation. With Pristine confirmed, the
        // assertion below is a real bug detector, never environment noise.
        let actual_sids = match read_allow_ace_sids(&path) {
            Ok(sids) => sids,
            Err(e) => {
                eprintln!("cannot read DACL precondition; skipping live DACL test: {e}");
                return;
            }
        };
        if let SidSetCheck::Extra(extra) =
            classify_ace_sids(&actual_sids, &["S-1-5-18", "S-1-5-32-544"])
        {
            eprintln!("environment injects extra ACE; skipping live DACL test: {extra:?}");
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
            eprintln!(
                "cannot construct live DACL scenario; skipping live DACL test: cannot resolve current user SID"
            );
            return;
        };
        let grant = format!("*{sid}:W");
        if !run_icacls(&path, &["/grant", grant.as_str()]) {
            eprintln!(
                "cannot construct live DACL scenario; skipping live DACL test: icacls grant for the current user failed"
            );
            return;
        }
        assert!(
            acl_has_untrusted_ace(&path, PRIVILEGED_MODIFY_MASK, &trusted).expect("ACL query"),
            "a modify ACE for a specific user must be rejected"
        );
    }

    /// Outcome-level pin for [`has_untrusted_modify_ace`]: a file this test just
    /// created must be rejected on every image, with no icacls dependency and no
    /// precondition gate. The ownership premise is exact — the file is owned by
    /// the suite's executor, never a trusted principal. On a normal client image,
    /// though, that same fresh file's *inherited* full-control ACE for the
    /// executor is itself untrusted (`icacls` shows `(I)(F)` for SYSTEM,
    /// Administrators and the executor: inherited but effective, not
    /// inherit-only), so the DACL alone already flags it. This assertion
    /// therefore pins the rejection *outcome*; owner check and DACL check are not
    /// individually distinguishable here, and removing the owner branch of
    /// `has_untrusted_modify_ace` leaves this test green on such an image. The
    /// live test above is the only owner-branch discriminator, precisely because
    /// it asserts after its precondition has established a trusted-only DACL —
    /// which is also why it cannot run on images that inject explicit ACEs, and
    /// why a pure owner-side weakening has no CI coverage. Treat a red run here
    /// as a question about which account ran the suite: a trusted executor
    /// invalidates the ownership premise, and the run may then be red or quietly
    /// rescued by the DACL.
    #[test]
    fn executor_owned_new_file_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plain-new.toml");
        std::fs::write(&path, "x = 1").unwrap();
        assert!(
            has_untrusted_modify_ace(&path).expect("ACL query"),
            "a file owned by the test executor must be rejected"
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
    fn creator_owner_modify_ace_is_untrusted() {
        // Hermetic compensation for the live DACL test skipping on images
        // that inject an explicit CREATOR SID ACE: a synthetic DACL of the
        // two trusted principals plus a CREATOR modify ACE must still be
        // flagged. SID display names differ per tool: Windows resolves
        // S-1-3-0 to CREATOR OWNER and S-1-3-1 to CREATOR GROUP, so cover
        // both strings. Neither is in trusted_sids(), so the flag decision
        // is the same either way.
        //
        // Hand-computed S-1-3-1 bytes cross-checked against the OS below:
        // revision 1, one sub-authority, identifier authority 3 (CREATOR
        // SID, big-endian in header bytes 2..8), RID 1.
        let trusted = trusted_sids().expect("trusted SIDs");
        let creator_group = [1u8, 1, 0, 0, 0, 0, 0, 3, 1, 0, 0, 0];
        let (os_bytes, os_len) = sid_from_string("S-1-3-1").expect("S-1-3-1 SID");
        assert_eq!(
            creator_group.as_slice(),
            &os_bytes[..os_len],
            "hand-computed S-1-3-1 SID bytes drifted from the OS conversion"
        );
        for sid_text in ["S-1-3-0", "S-1-3-1"] {
            let (creator, _) = sid_from_string(sid_text)
                .unwrap_or_else(|e| panic!("cannot build {sid_text} SID: {e}"));
            let aces = vec![
                simple_ace(
                    ACCESS_ALLOWED_ACE_TYPE,
                    0,
                    PRIVILEGED_MODIFY_MASK,
                    &trusted[0].0,
                ),
                simple_ace(
                    ACCESS_ALLOWED_ACE_TYPE,
                    0,
                    PRIVILEGED_MODIFY_MASK,
                    &trusted[1].0,
                ),
                simple_ace(ACCESS_ALLOWED_ACE_TYPE, 0, PRIVILEGED_MODIFY_MASK, &creator),
            ];
            let acl = build_acl(&aces);
            assert!(
                dacl_has_untrusted_ace(acl.as_ptr(), PRIVILEGED_MODIFY_MASK, &trusted)
                    .expect("valid DACL"),
                "an explicit {sid_text} modify ACE must be flagged as untrusted"
            );
        }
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
        // fall through to exit 0 (trusted).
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
    fn installer_app_mutex_matches_single_instance_constant() {
        // Static regression lock: Setup's `AppMutex` must name the very
        // mutex object the app creates, or Setup's "close the app first"
        // prompt silently stops detecting a running instance (fan state
        // matters, Setup must not force-terminate the app). The name is
        // duplicated out of necessity — Inno Setup cannot read Rust
        // constants — so it is locked here against the single source of
        // truth, `system_info::SINGLE_INSTANCE_MUTEX`.
        let iss = read_repo_file("framework-crate.iss");
        let iss_mutex = iss
            .lines()
            .find_map(|line| line.trim().strip_prefix("AppMutex="))
            .expect("framework-crate.iss must set an AppMutex value");
        let app_mutex = crate::system_info::SINGLE_INSTANCE_MUTEX;

        // The `Local\` (per-session) prefix is part of the contract, not
        // incidental: the elevated uninstaller step and the GUI meet inside
        // the user's interactive logon session, where a `Local\` object is
        // visible to both. A `Global\` object would cross sessions and, per
        // the SINGLE_INSTANCE_MUTEX docs, fail closed without
        // SeCreateGlobalPrivilege — a different guard with different
        // failure modes.
        const LOCAL: &str = "Local\\";
        assert!(
            iss_mutex.starts_with(LOCAL),
            "framework-crate.iss AppMutex must keep the Local\\ per-session prefix \
             (installer value: {iss_mutex}, app value: {app_mutex})"
        );
        assert!(
            app_mutex.starts_with(LOCAL),
            "SINGLE_INSTANCE_MUTEX must keep the Local\\ per-session prefix \
             (installer value: {iss_mutex}, app value: {app_mutex})"
        );

        // Same mutex object once the session prefix is taken off both sides.
        let iss_name = iss_mutex.strip_prefix(LOCAL).unwrap_or(iss_mutex);
        let app_name = app_mutex.strip_prefix(LOCAL).unwrap_or(app_mutex);
        assert_eq!(
            iss_name, app_name,
            "framework-crate.iss AppMutex drifted from SINGLE_INSTANCE_MUTEX \
             (installer value: {iss_mutex}, app value: {app_mutex})"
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
