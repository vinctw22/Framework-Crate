//! Private staging for PawnIO Modules archives.
//!
//! The modules directory lives under the user's profile and is writable by
//! that user. Extraction must not run with elevated `tar.exe` in a directory
//! the user can replace with a junction. This module creates a unique
//! admin/SYSTEM-only directory under `%ProgramData%\FrameworkCrate`, holds a
//! no-delete handle for its lifetime, and verifies that the handle really is a
//! plain directory.

use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    GetFileInformationByHandle, OPEN_EXISTING, SYNCHRONIZE,
};

/// A private work directory plus the no-delete handle that protects it.
pub(super) struct StagingDir {
    path: PathBuf,
    handle: Option<File>,
    volume_serial: u32,
    file_index: u64,
}

impl StagingDir {
    /// Creates a unique admin-only directory under ProgramData.
    pub(super) fn create() -> Result<Self, String> {
        let common = crate::system_info::known_common_app_data()
            .ok_or_else(|| "cannot resolve ProgramData".to_string())?;
        let app_dir = common.join("FrameworkCrate");
        crate::system_info::create_protected_directory(&app_dir, true)
            .map_err(|e| format!("cannot secure {}: {e}", app_dir.display()))?;
        let base = app_dir.join("staging");
        crate::system_info::create_protected_directory(&base, false)
            .map_err(|e| format!("cannot secure {}: {e}", base.display()))?;

        for _ in 0..16 {
            let path = base.join(format!(
                "pawnio-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            if path.exists() {
                continue;
            }
            crate::system_info::create_protected_directory(&path, false)
                .map_err(|e| format!("cannot create private staging {}: {e}", path.display()))?;

            // The parent is admin-only, so a user cannot create entries here.
            // A second check catches a pre-created path before it is used.
            let mut entries = std::fs::read_dir(&path)
                .map_err(|e| format!("cannot inspect staging {}: {e}", path.display()))?;
            if entries.next().is_some() {
                let _ = std::fs::remove_dir_all(&path);
                continue;
            }

            match open_plain_dir(&path) {
                Ok((handle, volume_serial, file_index)) => {
                    return Ok(Self {
                        path,
                        handle: Some(handle),
                        volume_serial,
                        file_index,
                    });
                }
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&path);
                    return Err(e);
                }
            }
        }
        Err("cannot allocate a unique private staging directory".to_string())
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn zip_path(&self) -> PathBuf {
        self.path.join("archive.zip")
    }

    pub(super) fn extract_path(&self) -> PathBuf {
        self.path.join("extracted")
    }

    /// Re-checks the directory identity immediately before extraction.
    pub(super) fn verify_same(&self) -> Result<(), String> {
        let handle = self
            .handle
            .as_ref()
            .ok_or_else(|| "staging handle already closed".to_string())?;
        let (volume, index) = file_identity(handle)?;
        if volume != self.volume_serial || index != self.file_index {
            return Err("staging directory identity changed".to_string());
        }
        Ok(())
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        // Close the no-delete handle before removing the directory.
        drop(self.handle.take());
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Opens a directory without following a junction/symlink, verifies that the
/// opened object really is a plain directory, and pins it with DELETE access so
/// another process cannot rename or replace it while the handle is alive.
pub(super) fn open_plain_dir(path: &Path) -> Result<(File, u32, u64), String> {
    open_plain_dir_with_access(
        path,
        FILE_READ_ATTRIBUTES | DELETE | FILE_LIST_DIRECTORY | FILE_TRAVERSE | SYNCHRONIZE,
    )
}

/// Read-only companion used to re-check that a path still resolves to the
/// pinned directory. It must not request DELETE: the pin handle deliberately
/// withholds FILE_SHARE_DELETE.
pub(super) fn open_plain_dir_read(path: &Path) -> Result<(File, u32, u64), String> {
    open_plain_dir_with_access(path, FILE_READ_ATTRIBUTES)
}

fn open_plain_dir_with_access(path: &Path, access: u32) -> Result<(File, u32, u64), String> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is a NUL-terminated UTF-16 path outliving the call;
    // null security attributes and template handle are permitted here; the
    // INVALID_HANDLE_VALUE failure is handled immediately below.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "cannot open directory {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: the handle was validated against INVALID_HANDLE_VALUE just
    // above; File takes unique ownership of it and closes it once on drop.
    let file = unsafe { File::from_raw_handle(handle) };
    let (volume, index) = file_identity(&file)?;
    // SAFETY: BY_HANDLE_FILE_INFORMATION is plain data, so the all-zero
    // value is a valid instance until the query below fills it in.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: file.as_raw_handle() is the live handle owned above and
    // &mut info is a local struct outliving the call; ok is checked next.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return Err(format!(
            "cannot inspect directory {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return Err(format!("path is not a plain directory: {}", path.display()));
    }
    Ok((file, volume, index))
}

pub(super) fn file_identity(file: &File) -> Result<(u32, u64), String> {
    // SAFETY: BY_HANDLE_FILE_INFORMATION is plain data, so the all-zero
    // value is a valid instance until the query below fills it in.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: file.as_raw_handle() is the live handle owned above and
    // &mut info is a local struct outliving the call; ok is checked next.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return Err(format!(
            "cannot inspect directory handle: {}",
            std::io::Error::last_os_error()
        ));
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((info.dwVolumeSerialNumber, index))
}

/// Opens a ZIP for reading while preventing replacement or deletion by a
/// same-user process. The handle must live through pre-list and extraction.
pub(super) fn lock_zip(path: &Path) -> Result<File, String> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is a NUL-terminated UTF-16 path outliving the call;
    // null security attributes and template handle are permitted here; the
    // INVALID_HANDLE_VALUE failure is handled immediately below.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "cannot lock downloaded archive {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: the handle was validated against INVALID_HANDLE_VALUE just
    // above; File takes unique ownership of it and closes it once on drop.
    Ok(unsafe { File::from_raw_handle(handle) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "creates an admin-only ProgramData staging dir; run elevated on a disposable machine"]
    fn creates_and_removes_private_staging() {
        let staging = StagingDir::create().unwrap();
        let path = staging.path().to_path_buf();
        assert!(!crate::config::dir_has_reparse_point(&path));
        staging.verify_same().unwrap();
        drop(staging);
        assert!(!path.exists(), "staging guard must remove its directory");
    }

    #[test]
    fn locked_zip_blocks_delete_and_allows_read() {
        use std::io::Read;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("archive.zip");
        std::fs::write(&path, b"zip-bytes").unwrap();
        let mut file = lock_zip(&path).unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"zip-bytes");
        assert!(
            std::fs::remove_file(&path).is_err(),
            "no-delete share must block replacement"
        );
    }

    #[test]
    fn open_plain_dir_blocks_rename_until_handle_is_dropped() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("modules");
        std::fs::create_dir(&dir).unwrap();
        let (handle, _, _) = open_plain_dir(&dir).unwrap();
        let renamed = root.path().join("renamed");
        assert!(
            std::fs::rename(&dir, &renamed).is_err(),
            "directory handle must block replacement"
        );
        drop(handle);
        std::fs::rename(&dir, &renamed).expect("rename after handle drop");
    }

    #[test]
    fn open_plain_dir_allows_child_operations() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("modules");
        std::fs::create_dir(&dir).unwrap();
        let (handle, _, _) = open_plain_dir(&dir).unwrap();
        let child = dir.join("module.bin");
        std::fs::write(&child, b"data").unwrap();
        let renamed = dir.join("module.bin.new");
        std::fs::rename(&child, &renamed).unwrap();
        std::fs::remove_file(&renamed).unwrap();
        drop(handle);
    }
}
