//! PawnIO Modules acquisition: signed-release download, safe ZIP extraction,
//! the local version marker, and the blob caches used by the limit paths.
//! PawnIO verifies every module signature before loading it.

use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tracing::{debug, warn};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DISPOSITION_INFORMATION, FILE_ID_BOTH_DIR_INFORMATION,
    FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION,
    FILE_SYNCHRONOUS_IO_NONALERT, FileDispositionInformation, FileIdBothDirectoryInformation,
    FileRenameInformation, NtCreateFile, NtQueryDirectoryFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, STATUS_NO_MORE_FILES,
    UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA, GetDiskFreeSpaceExW,
    GetFileInformationByHandle, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::staging::{StagingDir, file_identity, lock_zip, open_plain_dir, open_plain_dir_read};

const MODULES_DIR_NAME: &str = "modules";
/// Marker file recording which upstream tag the local bins came from.
const MODULES_VERSION_FILE: &str = ".version";
/// Fallback PawnIO.Modules release used only when the GitHub API is
/// unreachable. The primary path downloads the latest official signed
/// release; PawnIO verifies module signatures before loading them, so this
/// app does not pin per-file hashes.
const LAST_KNOWN_MODULES_VERSION: &str = "0.2.12";

/// Module blob file names.
const INTEL_MSR_FILE: &str = "IntelMSR.bin";
const INTEL_MCHBAR_FILE: &str = "IntelMCHBAR.bin";
const RYZEN_SMU_FILE: &str = "RyzenSMU.bin";

/// Files extracted from the upstream ZIP and required before promotion.
const REQUIRED_MODULES: [&str; 3] = [INTEL_MSR_FILE, INTEL_MCHBAR_FILE, RYZEN_SMU_FILE];

/// Upper bound for the downloaded Modules ZIP. Releases are a few hundred KB;
/// anything larger is either the wrong file or a decompression-bomb attempt.
const MAX_MODULES_ZIP_BYTES: u64 = 32 * 1024 * 1024;
/// Upper bound for total extracted staging bytes and member count.
const MAX_STAGING_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ARCHIVE_MEMBERS: usize = 1024;
/// Keep room for logs and normal writes after staging is filled to the cap.
const STAGING_FREE_SPACE_MARGIN: u64 = 16 * 1024 * 1024;

fn has_staging_space(free: Option<u64>) -> bool {
    free.is_none_or(|bytes| bytes >= MAX_STAGING_BYTES.saturating_add(STAGING_FREE_SPACE_MARGIN))
}

fn free_space_bytes(dir: &std::path::Path) -> Option<u64> {
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut free = 0u64;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free)
}

/// Reads the locally installed modules tag recorded at download time.
/// Length-capped like the update-check tag gate.
pub(super) fn local_modules_version() -> Option<String> {
    let dir = modules_dir();
    let raw = std::fs::read_to_string(dir.join(MODULES_VERSION_FILE)).ok()?;
    let ver = raw.trim().trim_start_matches('v').to_string();
    if ver.is_empty()
        || ver.len() > 32
        || !ver.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
    {
        return None;
    }
    Some(ver)
}

/// Extracts the release tag from a `.../download/{tag}/...` asset URL.
pub(super) fn tag_from_modules_url(url: &str) -> Option<String> {
    if url.len() > 512 {
        return None;
    }
    let marker = "/download/";
    let start = url.find(marker)? + marker.len();
    let rest = &url[start..];
    let end = rest.find('/')?;
    let tag = rest[..end].trim().trim_start_matches('v').to_string();
    if tag.is_empty()
        || tag.len() > 32
        || !tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
    {
        return None;
    }
    Some(tag)
}

/// Whether a Modules update download is needed: only when the recorded
/// local tag differs from the upstream latest. Unknown on either side means
/// download, so a missing marker or an unreachable API never blocks an update.
pub(super) fn modules_update_needed(local: Option<&str>, latest_tag: Option<&str>) -> bool {
    match (local, latest_tag) {
        (Some(l), Some(t)) => l != t,
        _ => true,
    }
}

/// Creates a file exclusively: fails if it exists, never follows a planted
/// symlink at the temp path.
fn create_new_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
}

/// Escapes a string for embedding in a PowerShell single-quoted string.
fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

/// Manual fallback instructions appended to download/extraction failures.
fn manual_download_hint() -> &'static str {
    "check internet or download latest release_*.zip manually from https://github.com/namazso/PawnIO.Modules/releases/latest and place IntelMSR.bin / IntelMCHBAR.bin / RyzenSMU.bin into the modules folder (use Open Modules Folder)"
}

/// One-line failure detail from child output: stderr, else stdout, else exit
/// code. Shared so every subprocess failure reads the same way.
pub(super) fn proc_failure_detail(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !stderr.trim().is_empty() {
        stderr.trim().to_string()
    } else if !stdout.trim().is_empty() {
        stdout.trim().to_string()
    } else {
        format!("exit code {}", output.status.code().unwrap_or(-1))
    }
}

/// Records which upstream tag the local bins came from.
///
/// Only the cached version display string is dropped. The blobs themselves
/// are untouched, because this is also called from the self-heal path inside
/// `pawnio_modules_version`, and forcing a re-read plus SHA-256 re-verification
/// of both files from a getter would be a needless cost.
fn persist_local_modules_version(dir: &ModulesDir, tag: &str) {
    let _ = remove_relative_entry(dir.handle(), MODULES_VERSION_FILE);
    if let Ok(mut f) = relative_open(
        dir.handle(),
        MODULES_VERSION_FILE,
        FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_READ,
        FILE_CREATE,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        FILE_ATTRIBUTE_NORMAL,
    ) {
        use std::io::Write;
        let _ = writeln!(f, "{}", tag);
    }
    invalidate_modules_version();
}

/// Drops the cached Modules version display string.
fn invalidate_modules_version() {
    *MODULES_VERSION.write() = None;
}

/// Tries to fetch latest release asset download URL directly via GitHub API.
/// Returns Some(url) if API succeeds, else None to use version-constructed URL.
pub(super) fn latest_modules_download_url() -> Option<String> {
    let out = std::process::Command::new(crate::util::system32_exe("curl.exe"))
        .args([
            "-s",
            "-L",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--fail",
            "--max-time",
            "15",
            "--max-filesize",
            "1048576",
            "--retry",
            "1",
            "--retry-delay",
            "2",
            "https://api.github.com/repos/namazso/PawnIO.Modules/releases/latest",
        ])
        .creation_flags(0x08000000)
        .output();
    if let Ok(o) = out {
        if !o.status.success() {
            return None;
        }
        // Cap API body to avoid unbounded buffering on MITM/hijack.
        if o.stdout.len() > 1024 * 1024 {
            return None;
        }
        let body = String::from_utf8_lossy(&o.stdout);
        // Find browser_download_url for release_*.zip
        for line in body.split(',') {
            let line = line.trim();
            if line.contains("browser_download_url")
                && line.contains("release_")
                && line.contains(".zip")
                && let Some(start) = line.find("\"https://")
                && let Some(end) = line[start..].find('"').map(|i| start + i)
            {
                let url = line[start..end].to_string();
                // Strict host whitelist: only GitHub release hosts, not
                // any URL that merely contains the substring.
                let ok_host = url.starts_with("https://github.com/namazso/PawnIO.Modules/")
                    || url.starts_with("https://api.github.com/repos/namazso/PawnIO.Modules/")
                    || url.starts_with("https://objects.githubusercontent.com/");
                if ok_host && url.contains("PawnIO.Modules") && url.len() <= 512 {
                    tracing::info!("PawnIO Modules latest asset URL: {}", url);
                    return Some(url);
                } else {
                    tracing::warn!("Rejected non-whitelisted modules URL");
                    return None;
                }
            }
        }
    }
    None
}

static PS_SCRIPT_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Local modules directory (%APPDATA%/framework-crate/modules/).
/// Per-user on purpose: downloads and reads stay in the user profile and
/// never touch machine-wide locations.
fn modules_dir() -> std::path::PathBuf {
    let base = dirs::config_dir()
        .or_else(dirs::data_local_dir)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    base.join("framework-crate").join(MODULES_DIR_NAME)
}

/// Holds the user-writable modules directory open for the whole download and
/// promotion window. The no-delete share mode stops a same-user process from
/// renaming it and substituting a junction. The parent is pinned too, because
/// replacing `framework-crate` would otherwise move the final path as well.
pub(super) struct ModulesDir {
    path: PathBuf,
    parent: PathBuf,
    root: Option<PathBuf>,
    outer: Option<PathBuf>,
    handle: std::fs::File,
    volume_serial: u32,
    file_index: u64,
    parent_handle: std::fs::File,
    parent_volume_serial: u32,
    parent_file_index: u64,
    root_handle: Option<std::fs::File>,
    root_volume_serial: u32,
    root_file_index: u64,
    outer_handle: Option<std::fs::File>,
    outer_volume_serial: u32,
    outer_file_index: u64,
}

impl ModulesDir {
    fn open() -> Result<Self, String> {
        Self::open_at(modules_dir())
    }

    fn open_at(path: PathBuf) -> Result<Self, String> {
        std::fs::create_dir_all(&path)
            .map_err(|e| format!("failed to create modules directory: {e}"))?;
        let parent = path
            .parent()
            .ok_or_else(|| "modules directory has no parent".to_string())?
            .to_path_buf();
        let root = parent.parent().map(Path::to_path_buf);
        let outer = root
            .as_ref()
            .and_then(|root| root.parent())
            .map(Path::to_path_buf);
        let (parent_handle, parent_volume_serial, parent_file_index) = open_plain_dir(&parent)?;
        let (handle, volume_serial, file_index) = open_plain_dir(&path)?;
        // Pin one more level (`%APPDATA%`) when it is a normal directory;
        // redirected roaming profiles may be reparse points, so skipping this
        // optional pin keeps module downloads working there.
        let (root_handle, root_volume_serial, root_file_index) = match root.as_deref() {
            Some(root) => match open_plain_dir(root) {
                Ok((handle, volume_serial, file_index)) => {
                    (Some(handle), volume_serial, file_index)
                }
                Err(e) => {
                    tracing::debug!("cannot pin modules root {}: {e}", root.display());
                    (None, 0, 0)
                }
            },
            None => (None, 0, 0),
        };
        // And one level above that (`%LOCALAPPDATA%`'s parent, normally
        // `AppData`) to block a higher ancestor rename on standard profiles.
        let (outer_handle, outer_volume_serial, outer_file_index) = match outer.as_deref() {
            Some(outer) => match open_plain_dir(outer) {
                Ok((handle, volume_serial, file_index)) => {
                    (Some(handle), volume_serial, file_index)
                }
                Err(e) => {
                    tracing::debug!("cannot pin modules outer dir {}: {e}", outer.display());
                    (None, 0, 0)
                }
            },
            None => (None, 0, 0),
        };
        Ok(Self {
            path,
            parent,
            root,
            outer,
            handle,
            volume_serial,
            file_index,
            parent_handle,
            parent_volume_serial,
            parent_file_index,
            root_handle,
            root_volume_serial,
            root_file_index,
            outer_handle,
            outer_volume_serial,
            outer_file_index,
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Directory handle pinned for the whole module transaction. Child
    /// verification, promotion, rollback and recovery are all relative to
    /// this handle, never re-resolved from `path`.
    fn handle(&self) -> &std::fs::File {
        &self.handle
    }

    /// Re-checks the pinned directory handles and that each path still
    /// resolves to the same object. The DELETE access held by
    /// `open_plain_dir` plus the no-delete share mode blocks replacement of
    /// the pinned directories; the read-only re-open catches a higher
    /// ancestor rename that is outside those pins.
    fn verify_same(&self) -> Result<(), String> {
        Self::verify_pinned(
            &self.path,
            &self.handle,
            self.volume_serial,
            self.file_index,
        )?;
        Self::verify_pinned(
            &self.parent,
            &self.parent_handle,
            self.parent_volume_serial,
            self.parent_file_index,
        )?;
        if let (Some(root), Some(handle)) = (&self.root, &self.root_handle) {
            Self::verify_pinned(root, handle, self.root_volume_serial, self.root_file_index)?;
        }
        if let (Some(outer), Some(handle)) = (&self.outer, &self.outer_handle) {
            Self::verify_pinned(
                outer,
                handle,
                self.outer_volume_serial,
                self.outer_file_index,
            )?;
        }
        Ok(())
    }

    fn verify_pinned(
        path: &Path,
        handle: &std::fs::File,
        volume_serial: u32,
        file_index: u64,
    ) -> Result<(), String> {
        let (current_volume, current_index) = file_identity(handle)?;
        if current_volume != volume_serial || current_index != file_index {
            return Err(format!("directory identity changed: {}", path.display()));
        }
        let (path_handle, current_volume, current_index) = open_plain_dir_read(path)?;
        drop(path_handle);
        if current_volume != volume_serial || current_index != file_index {
            return Err(format!("directory was replaced: {}", path.display()));
        }
        Ok(())
    }
}

fn nt_error(status: NTSTATUS) -> std::io::Error {
    // SAFETY: RtlNtStatusToDosError is a pure FFI mapping with no pointers.
    let code = unsafe { RtlNtStatusToDosError(status) };
    std::io::Error::from_raw_os_error(code as i32)
}

fn relative_name_bytes(name: &str) -> std::io::Result<Vec<u16>> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', ':'])
        || name.chars().any(|c| c == '\0')
        || name.encode_utf16().count() > 255
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid relative file name: {name:?}"),
        ));
    }
    Ok(name.encode_utf16().collect())
}

/// Opens a single child entry relative to a pinned directory handle.
/// `FILE_OPEN_REPARSE_POINT` keeps a planted symlink from being followed;
/// callers inspect the resulting handle before using it.
fn relative_open(
    dir: &std::fs::File,
    name: &str,
    access: u32,
    share: u32,
    disposition: u32,
    options: u32,
    file_attributes: u32,
) -> std::io::Result<std::fs::File> {
    let mut wide = relative_name_bytes(name)?;
    let byte_len = (wide.len() * 2) as u16;
    let us = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len,
        Buffer: wide.as_mut_ptr(),
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: dir.as_raw_handle() as HANDLE,
        ObjectName: &us,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    // SAFETY: IO_STATUS_BLOCK is a plain C struct for which all-zero is valid.
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut handle: HANDLE = std::ptr::null_mut();
    // SAFETY: `wide`, `us`, `oa` and `iosb` are live for the duration of the
    // call; `RootDirectory` is the borrowed live directory handle and the
    // relative name is validated above. The optional pointers are null.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access,
            &oa,
            &mut iosb,
            std::ptr::null(),
            file_attributes,
            share,
            disposition,
            options,
            std::ptr::null(),
            0,
        )
    };
    if status < 0 {
        return Err(nt_error(status));
    }
    // SAFETY: NtCreateFile succeeded and returned a unique owned handle.
    Ok(unsafe { std::fs::File::from_raw_handle(handle) })
}

fn handle_info(file: &std::fs::File) -> std::io::Result<BY_HANDLE_FILE_INFORMATION> {
    // SAFETY: BY_HANDLE_FILE_INFORMATION is a plain C output struct for which
    // all-zero is a valid initial value.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file` owns a live handle and `info` is a valid writable struct.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(info)
}

fn info_is_regular_file(info: &BY_HANDLE_FILE_INFORMATION) -> bool {
    info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
}

fn info_len(info: &BY_HANDLE_FILE_INFORMATION) -> u64 {
    (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow)
}

fn open_regular_relative(
    dir: &std::fs::File,
    name: &str,
    access: u32,
    share: u32,
) -> std::io::Result<std::fs::File> {
    let file = relative_open(
        dir,
        name,
        access,
        share,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        0,
    )?;
    let info = handle_info(&file)?;
    if !info_is_regular_file(&info) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{name} is not a regular file"),
        ));
    }
    Ok(file)
}

fn open_relative_for_rename(dir: &std::fs::File, name: &str) -> std::io::Result<std::fs::File> {
    relative_open(
        dir,
        name,
        DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        0,
    )
}

fn mark_delete(file: &std::fs::File) -> std::io::Result<()> {
    let disposition = FILE_DISPOSITION_INFORMATION { DeleteFile: true };
    // SAFETY: IO_STATUS_BLOCK is a plain C struct for which all-zero is valid.
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: `file` owns a live handle; `disposition` and `iosb` are live
    // writable output for the exact information class and size passed.
    let status = unsafe {
        NtSetInformationFile(
            file.as_raw_handle() as HANDLE,
            &mut iosb,
            &disposition as *const FILE_DISPOSITION_INFORMATION as *const std::ffi::c_void,
            std::mem::size_of::<FILE_DISPOSITION_INFORMATION>() as u32,
            FileDispositionInformation,
        )
    };
    if status < 0 {
        return Err(nt_error(status));
    }
    Ok(())
}

/// Removes a child entry through the pinned directory handle. A planted
/// symlink is removed itself, never followed; directories are rejected.
fn remove_relative_entry(dir: &std::fs::File, name: &str) -> std::io::Result<()> {
    let file = relative_open(
        dir,
        name,
        DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        0,
    )?;
    let info = handle_info(&file)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{name} is a directory"),
        ));
    }
    mark_delete(&file)?;
    drop(file);
    Ok(())
}

/// Renames an already-open file to a child name under `dest_dir`, replacing
/// any existing directory entry at the destination without following it.
fn rename_relative_handle(
    file: &std::fs::File,
    dest_dir: &std::fs::File,
    dest_name: &str,
) -> std::io::Result<()> {
    let wide = relative_name_bytes(dest_name)?;
    let header = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let name_bytes = wide.len() * 2;
    let total = header + name_bytes;
    // FILE_RENAME_INFORMATION is pointer-aligned (RootDirectory follows the
    // boolean/union), so back the variable-length record with u64 storage.
    let mut buf = vec![0u64; total.div_ceil(8)];
    let base = buf.as_mut_ptr() as *mut u8;
    // SAFETY: the u64-backed buffer is 8-byte aligned and zero-initialized
    // with length >= `total`; each store targets a distinct field within the
    // allocated range using unaligned writes matching `FILE_RENAME_INFORMATION`.
    unsafe {
        base.cast::<bool>().write_unaligned(true);
        base.add(std::mem::offset_of!(FILE_RENAME_INFORMATION, RootDirectory))
            .cast::<HANDLE>()
            .write_unaligned(dest_dir.as_raw_handle() as HANDLE);
        base.add(std::mem::offset_of!(
            FILE_RENAME_INFORMATION,
            FileNameLength
        ))
        .cast::<u32>()
        .write_unaligned(name_bytes as u32);
        std::ptr::copy_nonoverlapping(wide.as_ptr() as *const u8, base.add(header), name_bytes);
    }
    // SAFETY: IO_STATUS_BLOCK is a plain C struct for which all-zero is valid.
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: `file` owns a live handle, `dest_dir` backs the copied root
    // handle, and `buf` holds a complete `FILE_RENAME_INFORMATION` record of
    // `total` initialized bytes for the call.
    let status = unsafe {
        NtSetInformationFile(
            file.as_raw_handle() as HANDLE,
            &mut iosb,
            base as *const std::ffi::c_void,
            total as u32,
            FileRenameInformation,
        )
    };
    if status < 0 {
        return Err(nt_error(status));
    }
    Ok(())
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IdBothDirEntryHeader {
    next_entry_offset: u32,
    file_index: u32,
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    end_of_file: i64,
    allocation_size: i64,
    file_attributes: u32,
    file_name_length: u32,
    ea_size: u32,
    short_name_length: i8,
    short_name: [u16; 12],
    file_id: i64,
}

const _: () = {
    const HEADER_BYTES: usize = std::mem::size_of::<IdBothDirEntryHeader>();
    assert!(HEADER_BYTES == std::mem::offset_of!(FILE_ID_BOTH_DIR_INFORMATION, FileName));
    assert!(
        std::mem::offset_of!(IdBothDirEntryHeader, last_write_time)
            == std::mem::offset_of!(FILE_ID_BOTH_DIR_INFORMATION, LastWriteTime)
    );
    assert!(
        std::mem::offset_of!(IdBothDirEntryHeader, file_attributes)
            == std::mem::offset_of!(FILE_ID_BOTH_DIR_INFORMATION, FileAttributes)
    );
    assert!(
        std::mem::offset_of!(IdBothDirEntryHeader, file_name_length)
            == std::mem::offset_of!(FILE_ID_BOTH_DIR_INFORMATION, FileNameLength)
    );
};

struct RelativeDirEntry {
    name: String,
    attributes: u32,
    last_write_time: i64,
}

/// Lists entries relative to a pinned directory handle without re-resolving
/// a path. Only names/attributes/timestamps are needed by recovery.
fn list_relative_entries(dir: &std::fs::File) -> std::io::Result<Vec<RelativeDirEntry>> {
    const HEADER_BYTES: usize = std::mem::size_of::<IdBothDirEntryHeader>();
    let mut entries = Vec::new();
    let mut buf = vec![0u64; 8192];
    let capacity = buf.len() * std::mem::size_of::<u64>();
    let mut restart = true;
    loop {
        // SAFETY: IO_STATUS_BLOCK is a plain C struct of integers/pointers for
        // which all-zero is a valid initial value.
        let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        // SAFETY: `dir` is a live directory handle; the mutable output buffer
        // and `iosb` outlive the call, and the length matches `buf`.
        let status = unsafe {
            NtQueryDirectoryFile(
                dir.as_raw_handle() as HANDLE,
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                &mut iosb,
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                capacity as u32,
                FileIdBothDirectoryInformation,
                false,
                std::ptr::null(),
                restart,
            )
        };
        restart = false;
        if status < 0 {
            if status == STATUS_NO_MORE_FILES {
                break;
            }
            return Err(nt_error(status));
        }
        let info_bytes = iosb.Information;
        if info_bytes == 0 || info_bytes > capacity {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid directory query size",
            ));
        }
        let bytes = buf.as_ptr() as *const u8;
        let mut offset = 0usize;
        while offset < info_bytes {
            if offset
                .checked_add(HEADER_BYTES)
                .is_none_or(|end| end > info_bytes)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "truncated directory entry header",
                ));
            }
            // SAFETY: the bounds check above proves the whole header lies
            // inside the kernel-initialized output buffer; unaligned read is
            // required because entry offsets are only 8-byte aligned.
            let header =
                unsafe { (bytes.add(offset) as *const IdBothDirEntryHeader).read_unaligned() };
            let next = header.next_entry_offset as usize;
            let name_bytes = header.file_name_length as usize;
            let name_offset = offset + HEADER_BYTES;
            if !name_bytes.is_multiple_of(2)
                || name_offset
                    .checked_add(name_bytes)
                    .is_none_or(|end| end > info_bytes)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "malformed directory entry",
                ));
            }
            // SAFETY: the bounds check above proves the UTF-16 name bytes lie
            // inside the kernel-initialized output buffer.
            let name_wide = unsafe {
                std::slice::from_raw_parts(bytes.add(name_offset) as *const u16, name_bytes / 2)
            };
            entries.push(RelativeDirEntry {
                name: String::from_utf16_lossy(name_wide),
                attributes: header.file_attributes,
                last_write_time: header.last_write_time,
            });
            if next == 0 {
                break;
            }
            if next < HEADER_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "malformed directory entry offset",
                ));
            }
            let next_offset = offset.checked_add(next).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "directory offset overflow")
            })?;
            if next_offset
                .checked_add(HEADER_BYTES)
                .is_none_or(|end| end > info_bytes)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "directory entry offset past buffer",
                ));
            }
            offset = next_offset;
        }
    }
    Ok(entries)
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    // sha2 0.11 returns a hybrid-array without LowerHex; encode manually so
    // the format does not depend on the digest crate's output type.
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

static MODULES_CACHE: parking_lot::RwLock<Option<bool>> = parking_lot::RwLock::new(None);
static AMD_MODULES_CACHE: parking_lot::RwLock<Option<bool>> = parking_lot::RwLock::new(None);
static MODULE_RECOVERY_ONCE: std::sync::Once = std::sync::Once::new();

/// Repairs a promotion interrupted by process termination before the UI reads
/// module availability. The pinned `ModulesDir` keeps the recovery writes on
/// the validated tree; a failure is non-fatal because a fresh download can
/// still replace the set.
fn recover_module_backups_once() {
    MODULE_RECOVERY_ONCE.call_once(|| {
        match ModulesDir::open() {
            Ok(dir) => {
                if let Err(e) = recover_module_backups(dir.handle()) {
                    warn!("module crash recovery failed: {e}");
                }
            }
            Err(e) => warn!("module crash recovery skipped: {e}"),
        }
        invalidate_blob_cache();
    });
}

fn modules_ready(cache: &parking_lot::RwLock<Option<bool>>, required: &[&str]) -> bool {
    recover_module_backups_once();
    {
        let guard = cache.read();
        if let Some(cached) = *guard {
            return cached;
        }
    }
    let dir = modules_dir();
    let ready = required.iter().all(|name| {
        dir.join(name)
            .metadata()
            .is_ok_and(|meta| meta.is_file() && meta.len() > 0)
    });
    *cache.write() = Some(ready);
    ready
}

/// Intel modules (MSR + MCHBAR). PawnIO verifies their signatures when they
/// are loaded; this only checks that the blobs are present.
pub fn modules_downloaded() -> bool {
    modules_ready(&MODULES_CACHE, &REQUIRED_MODULES[..2])
}

/// AMD module (RyzenSMU). Kept separate so an Intel install that predates
/// RyzenSMU support does not suddenly report its modules as missing.
pub fn modules_downloaded_amd() -> bool {
    modules_ready(&AMD_MODULES_CACHE, &REQUIRED_MODULES[2..])
}

fn invalidate_modules_cache() {
    *MODULES_CACHE.write() = None;
    *AMD_MODULES_CACHE.write() = None;
}

fn component_is_reserved(comp: &str) -> bool {
    let base = comp.split('.').next().unwrap_or(comp).to_ascii_uppercase();
    matches!(
        base.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "CONIN$"
            | "CONOUT$"
    )
}

/// Rejects ZIP-slip members: parent refs, absolute paths, drive letters,
/// alternate data streams, Windows-reserved names, and components that
/// Win32 would trim or reinterpret.
fn member_path_safe(name: &str) -> bool {
    let n = name.replace('\\', "/");
    if n.is_empty() || n.len() > 4096 || n.starts_with('/') {
        return false;
    }
    if n.len() >= 2 && n.as_bytes()[1] == b':' {
        return false;
    }
    for comp in n.split('/') {
        if comp.is_empty()
            || comp == "."
            || comp == ".."
            || comp.ends_with('.')
            || comp.ends_with(' ')
            || comp.chars().count() > 255
        {
            return false;
        }
        if comp
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        {
            return false;
        }
        if component_is_reserved(comp) {
            return false;
        }
    }
    true
}

/// Rejects symlinks/junctions inside staging (no symlink following) and caps
/// total extracted bytes, so a hostile archive cannot fill the disk.
fn validate_staging(staging: &std::path::Path) -> Result<(), String> {
    let mut stack = vec![staging.to_path_buf()];
    let mut total: u64 = 0;
    while let Some(p) = stack.pop() {
        let entries = std::fs::read_dir(&p).map_err(|e| format!("read staging failed: {}", e))?;
        for e in entries {
            let e = e.map_err(|e| format!("read staging entry failed: {}", e))?;
            let ft = e
                .file_type()
                .map_err(|e| format!("staging file_type failed: {}", e))?;
            if ft.is_symlink() {
                return Err(format!("staging contains symlink: {}", e.path().display()));
            }
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                total = total.saturating_add(
                    e.metadata()
                        .map(|m| m.len())
                        .map_err(|e| format!("staging metadata failed: {}", e))?,
                );
                if total > MAX_STAGING_BYTES {
                    return Err(format!(
                        "staging exceeds {} bytes, refusing to promote",
                        MAX_STAGING_BYTES
                    ));
                }
            }
        }
    }
    Ok(())
}

fn parse_tar_declared_bytes(out: &[u8]) -> Option<u64> {
    let text = String::from_utf8_lossy(out);
    let mut total: u64 = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            return None;
        }
        // bsdtar verbose: mode, nlink, uid, gid, size, date, name.
        let size = fields[4].parse::<u64>().ok()?;
        total = total.checked_add(size)?;
    }
    Some(total)
}

/// Rejects link and special-file members before extraction. Only regular
/// files and directories are allowed; tar may otherwise create a symlink
/// and write a later member through it before the post-extraction scan runs.
fn tar_listing_has_unsafe_member(out: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(out);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mode = line.split_whitespace().next().unwrap_or("");
        let Some(kind) = mode.chars().next() else {
            return Some(line.to_string());
        };
        if !matches!(kind, '-' | 'd') || line.contains(" link to ") {
            return Some(line.to_string());
        }
    }
    None
}

enum ExtractionFailure {
    Failed,
    Rejected(String),
}

fn staging_size_within(staging: &std::path::Path, cap: u64) -> Result<bool, String> {
    let mut stack = vec![staging.to_path_buf()];
    let mut total: u64 = 0;
    while let Some(p) = stack.pop() {
        let entries = std::fs::read_dir(&p)
            .map_err(|e| format!("read staging during extraction failed: {}", e))?;
        for entry in entries {
            let entry =
                entry.map_err(|e| format!("read staging entry during extraction failed: {}", e))?;
            let ft = entry
                .file_type()
                .map_err(|e| format!("staging file_type during extraction failed: {}", e))?;
            if ft.is_symlink() {
                return Err(format!(
                    "staging contains symlink: {}",
                    entry.path().display()
                ));
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                total = total.saturating_add(
                    entry
                        .metadata()
                        .map_err(|e| format!("staging metadata during extraction failed: {}", e))?
                        .len(),
                );
                if total > cap {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

fn kill_and_reap(child: &mut std::process::Child) {
    let _ = child.kill();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    while child.try_wait().ok().flatten().is_none() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn run_extraction_with_cap(
    command: &mut std::process::Command,
    staging: &std::path::Path,
) -> Result<(), ExtractionFailure> {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    command.stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| ExtractionFailure::Failed)?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                return match staging_size_within(staging, MAX_STAGING_BYTES) {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(ExtractionFailure::Rejected(format!(
                        "staging exceeds {} bytes after extraction, refusing to continue",
                        MAX_STAGING_BYTES
                    ))),
                    Err(e) => Err(ExtractionFailure::Rejected(e)),
                };
            }
            Ok(Some(_)) => return Err(ExtractionFailure::Failed),
            Ok(None) => {}
            Err(_) => return Err(ExtractionFailure::Failed),
        }
        match staging_size_within(staging, MAX_STAGING_BYTES) {
            Ok(true) => {}
            Ok(false) => {
                kill_and_reap(&mut child);
                return Err(ExtractionFailure::Rejected(format!(
                    "staging exceeds {} bytes during extraction, refusing to continue",
                    MAX_STAGING_BYTES
                )));
            }
            Err(e) => {
                kill_and_reap(&mut child);
                return Err(ExtractionFailure::Rejected(e));
            }
        }
        if start.elapsed() >= Duration::from_secs(30) {
            kill_and_reap(&mut child);
            return Err(ExtractionFailure::Rejected(
                "archive extraction timed out".to_string(),
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Validates archive members, extracts into a private staging dir, then
/// promotes only the expected bins into `dir`.
fn extract_staged_zip(
    zip_tmp: &std::path::Path,
    dir: &ModulesDir,
    work: &StagingDir,
) -> Result<(), String> {
    let result = extract_staged_zip_inner(zip_tmp, dir, work);
    if result.is_err() {
        // The private work guard removes the archive and extraction tree on
        // drop; removing them here keeps the PowerShell fallback clean too.
        let _ = std::fs::remove_file(zip_tmp);
        let _ = std::fs::remove_dir_all(work.extract_path());
    }
    result
}

fn extract_staged_zip_inner(
    zip_tmp: &std::path::Path,
    dir: &ModulesDir,
    work: &StagingDir,
) -> Result<(), String> {
    // Hold a read-only handle for the whole pre-list + extraction window; a
    // same-user process cannot swap the archive while tar is reading it.
    let _zip_lock = lock_zip(zip_tmp)?;

    // 1. Pre-list members and reject traversal before extracting anything.
    let list_out = std::process::Command::new(crate::util::system32_exe("tar.exe"))
        .args(["-tf", &zip_tmp.display().to_string()])
        .creation_flags(0x08000000)
        .output()
        .map_err(|e| format!("failed to list archive (tar.exe missing?): {}", e))?;
    if !list_out.status.success() {
        return Err("failed to list archive contents".to_string());
    }
    let mut member_count = 0usize;
    for member in String::from_utf8_lossy(&list_out.stdout).lines() {
        let m = member.trim().trim_end_matches('/');
        if m.is_empty() {
            continue;
        }
        member_count += 1;
        if member_count > MAX_ARCHIVE_MEMBERS {
            return Err(format!(
                "archive has more than {} members, refusing to extract",
                MAX_ARCHIVE_MEMBERS
            ));
        }
        if !member_path_safe(m) {
            return Err(format!("archive contains unsafe path: {}", m));
        }
    }
    let meta_out = std::process::Command::new(crate::util::system32_exe("tar.exe"))
        .args(["-tvf", &zip_tmp.display().to_string()])
        .creation_flags(0x08000000)
        .output()
        .map_err(|e| format!("failed to inspect archive (tar.exe missing?): {}", e))?;
    if !meta_out.status.success() {
        return Err("failed to inspect archive contents".to_string());
    }
    if let Some(line) = tar_listing_has_unsafe_member(&meta_out.stdout) {
        return Err(format!("archive contains link or special member: {}", line));
    }
    let Some(total) = parse_tar_declared_bytes(&meta_out.stdout) else {
        return Err("failed to determine archive size from tar listing".to_string());
    };
    if total > MAX_STAGING_BYTES {
        return Err(format!(
            "archive declares {} bytes, exceeding the {} byte limit",
            total, MAX_STAGING_BYTES
        ));
    }
    if !has_staging_space(free_space_bytes(work.path())) {
        return Err(format!(
            "not enough free disk space for up to {} bytes of staging",
            MAX_STAGING_BYTES
        ));
    }

    // 2. Extract into a protected child of the private work directory.
    work.verify_same()?;
    let extract = work.extract_path();
    crate::system_info::create_protected_directory(&extract, false)
        .map_err(|e| format!("failed to create extraction directory: {e}"))?;

    let mut tar_command = std::process::Command::new(crate::util::system32_exe("tar.exe"));
    tar_command
        .args([
            "-xf",
            &zip_tmp.display().to_string(),
            "-C",
            &extract.display().to_string(),
        ])
        .creation_flags(0x08000000);
    match run_extraction_with_cap(&mut tar_command, &extract) {
        Ok(()) => {}
        Err(ExtractionFailure::Rejected(e)) => return Err(e),
        Err(ExtractionFailure::Failed) => {
            let ps = format!(
                "Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
                ps_escape(&zip_tmp.display().to_string()),
                ps_escape(&extract.display().to_string())
            );
            let mut ps_command = std::process::Command::new(crate::util::powershell_exe());
            ps_command
                .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps])
                .creation_flags(0x08000000);
            match run_extraction_with_cap(&mut ps_command, &extract) {
                Ok(()) => {}
                Err(ExtractionFailure::Rejected(e)) => return Err(e),
                Err(ExtractionFailure::Failed) => {
                    return Err("extraction failed".to_string());
                }
            }
        }
    }

    // 3. The private handle blocks replacement, but re-check the root anyway:
    // a junction here would make every later path check meaningless.
    if std::fs::symlink_metadata(&extract)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
        || crate::config::dir_has_reparse_point(&extract)
    {
        return Err("extraction directory is a reparse point".to_string());
    }
    let (extract_handle, extract_volume, extract_index) =
        open_plain_dir(&extract).map_err(|e| format!("cannot pin extraction directory: {e}"))?;
    ModulesDir::verify_pinned(&extract, &extract_handle, extract_volume, extract_index)?;
    validate_staging(&extract)?;

    // 4a. PawnIO verifies each module signature when loaded. Do that before
    // replacing the old set, so a bad/unsigned upstream release cannot brick
    // an otherwise working installation.
    verify_staged_modules(&extract_handle)?;

    // 4. Require the expected bins as regular files. PawnIO verifies each
    // module signature when the blob is loaded.
    for name in REQUIRED_MODULES {
        open_regular_relative(
            &extract_handle,
            name,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )
        .map_err(|_| format!("archive missing {}", name))?;
    }

    // 5. Promote with backups so a failed replace never destroys the old set.
    // Re-check the destination after the (possibly long) download; the
    // no-delete handles held by `dir` keep the path pinned, and every child
    // operation below is relative to the pinned handles, never re-resolved
    // from a pathname.
    dir.verify_same()?;
    promote_modules(&extract_handle, dir.handle())?;
    invalidate_blob_cache();
    Ok(())
}

/// Loads each staged module through PawnIO before promotion. PawnIO performs
/// the signature check; an error leaves the existing modules untouched.
fn verify_staged_modules(dir: &std::fs::File) -> Result<(), String> {
    use std::io::Read;

    if !super::ffi::is_pawnio_installed() {
        tracing::warn!(
            "PawnIO is not installed; skipping module signature precheck before promotion"
        );
        return Ok(());
    }
    // PawnIO loads a module for the current platform. Loading an Intel module
    // on AMD (or RyzenSMU on Intel) can fail with `pawnio_load failed` even
    // though the file is correctly signed, so verify only the vendor's set.
    let names: &[&str] = if crate::system_info::is_amd_cpu() {
        &REQUIRED_MODULES[2..]
    } else {
        &REQUIRED_MODULES[..2]
    };
    for name in names {
        let mut file = open_regular_relative(
            dir,
            name,
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ,
        )
        .map_err(|e| format!("cannot read staged {name}: {e}"))?;
        let mut blob = Vec::new();
        file.read_to_end(&mut blob)
            .map_err(|e| format!("cannot read staged {name}: {e}"))?;
        super::ffi::open_handle(&blob)
            .map_err(|e| format!("{name} failed signature verification: {e}"))?;
    }
    Ok(())
}

/// Replaces the three module files as one recoverable batch.
///
/// Old files are renamed to `.bak-<nonce>` before any new file is installed.
/// If any copy or rename fails, installed files are removed and the backups
/// are restored. All child I/O is relative to the pinned source/destination
/// directory handles, so a pathname swap after verification cannot redirect
/// the promotion. This avoids the previous partial-promote state where a
/// failure on the second/third file left a mixed module set.
fn promote_modules(src: &std::fs::File, dst: &std::fs::File) -> Result<(), String> {
    let nonce = format!(
        "{}-{}",
        std::process::id(),
        PS_SCRIPT_COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    );
    let mut backups: Vec<(String, String)> = Vec::new();
    for name in REQUIRED_MODULES {
        let backup = format!("{name}.bak-{nonce}");
        match open_relative_for_rename(dst, name) {
            Ok(target) => {
                if let Err(e) = rename_relative_handle(&target, dst, &backup) {
                    drop(target);
                    restore_backups(dst, &backups);
                    return Err(format!("failed to back up {name}: {e}"));
                }
                drop(target);
                backups.push((name.to_string(), backup));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                restore_backups(dst, &backups);
                return Err(format!("failed to back up {name}: {e}"));
            }
        }
    }

    let mut installed: Vec<String> = Vec::new();
    for name in REQUIRED_MODULES {
        if let Err(e) = promote_one(src, name, dst, &nonce) {
            rollback_promote(dst, &installed, &backups);
            return Err(format!("failed to promote {name}: {e}"));
        }
        installed.push(name.to_string());
    }

    for (_, backup) in &backups {
        if let Err(e) = remove_relative_entry(dst, backup) {
            // The new set is already installed; a leftover backup is cleaned
            // up by recover_module_backups(), which keeps a complete set.
            warn!("failed to remove module backup {backup}: {e}");
        }
    }
    Ok(())
}

fn promote_one(
    src: &std::fs::File,
    name: &str,
    dst: &std::fs::File,
    nonce: &str,
) -> std::io::Result<()> {
    let mut source = open_regular_relative(
        src,
        name,
        DELETE | FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )?;
    let info = handle_info(&source)?;
    if info_len(&info) == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "staged module is empty",
        ));
    }
    // Prefer a rename from the private staging tree: it replaces the
    // destination directory entry without following a pre-created
    // hardlink/symlink. Different-volume AppData needs a copy fallback.
    match rename_relative_handle(&source, dst, name) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(17) => copy_new_module(&mut source, dst, name, nonce),
        Err(e) => Err(e),
    }
}

/// Cross-volume fallback. The temporary file is created relative to the
/// pinned destination handle with `FILE_CREATE`, so a predictable `.new-*`
/// hardlink planted in the user-writable modules folder cannot redirect the
/// elevated write. The temp handle is renamed to the target while still open
/// (no delete/write sharing), so the name cannot be swapped between close and
/// rename.
fn copy_new_module(
    source: &mut std::fs::File,
    dest_dir: &std::fs::File,
    target_name: &str,
    nonce: &str,
) -> std::io::Result<()> {
    for attempt in 0..8 {
        let temporary = format!("{target_name}.new-{nonce}-{attempt}");
        let mut output = match relative_open(
            dest_dir,
            &temporary,
            DELETE | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            FILE_ATTRIBUTE_NORMAL,
        ) {
            Ok(file) => file,
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    || matches!(e.raw_os_error(), Some(80 | 183)) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        let written = std::io::copy(source, &mut output).and_then(|_| output.sync_all());
        if let Err(e) = written {
            let _ = mark_delete(&output);
            drop(output);
            return Err(e);
        }
        if let Err(e) = rename_relative_handle(&output, dest_dir, target_name) {
            let _ = mark_delete(&output);
            drop(output);
            return Err(e);
        }
        drop(output);
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "cannot allocate a temporary module file",
    ))
}

fn rollback_promote(dir: &std::fs::File, installed: &[String], backups: &[(String, String)]) {
    for name in installed.iter().rev() {
        let _ = remove_relative_entry(dir, name);
    }
    restore_backups(dir, backups);
}

fn restore_backups(dir: &std::fs::File, backups: &[(String, String)]) {
    for (target, backup) in backups.iter().rev() {
        if let Ok(file) = open_relative_for_rename(dir, backup) {
            let _ = rename_relative_handle(&file, dir, target);
        }
    }
}

/// Repairs a promotion interrupted by process termination.
///
/// When all required modules are already present as non-empty regular files,
/// the promotion finished: stale `.bak-*` files are discarded and the new set
/// is kept. Otherwise the old set is restored from the newest backup for each
/// module and abandoned `.new-*` files are dropped. Enumeration, metadata
/// checks, renames and cleanup all stay relative to the pinned directory
/// handle.
///
/// `promote_modules` normally rolls back on handled errors. This covers the
/// harder case where the process dies after the old files were renamed but
/// before the new set was installed, and the cleanup case where backups
/// survived a completed promotion.
fn recover_module_backups(dir: &std::fs::File) -> Result<(), String> {
    let entries = match list_relative_entries(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read modules directory failed: {e}")),
    };
    let mut backups: Vec<(String, String, i64)> = Vec::new();
    let mut temporaries: Vec<String> = Vec::new();
    for entry in entries {
        for module in REQUIRED_MODULES {
            if entry.name.starts_with(&format!("{module}.bak-")) {
                if entry.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
                {
                    backups.push((
                        module.to_string(),
                        entry.name.clone(),
                        entry.last_write_time,
                    ));
                } else {
                    warn!("ignoring non-file module backup {}", entry.name);
                }
                break;
            }
            if entry.name.starts_with(&format!("{module}.new-")) {
                temporaries.push(entry.name.clone());
                break;
            }
        }
    }
    if backups.is_empty() && temporaries.is_empty() {
        return Ok(());
    }

    // A complete target set means the promotion finished; a crash during
    // backup cleanup must not roll the upgraded set back or leave only some
    // modules old (a mixed set).
    let complete = REQUIRED_MODULES.iter().all(|module| {
        open_regular_relative(
            dir,
            module,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )
        .ok()
        .and_then(|file| handle_info(&file).ok())
        .is_some_and(|info| info_len(&info) > 0)
    });
    if complete {
        let mut first_error = None;
        for (_, backup, _) in &backups {
            if let Err(e) = remove_relative_entry(dir, backup) {
                warn!("cannot remove stale module backup {backup}: {e}");
                first_error.get_or_insert_with(|| {
                    format!("cannot remove stale module backup {backup}: {e}")
                });
            }
        }
        for temporary in &temporaries {
            let _ = remove_relative_entry(dir, temporary);
        }
        if let Some(e) = first_error {
            return Err(e);
        }
        tracing::warn!(
            "discarded stale module backups in modules directory; kept the complete module set"
        );
        return Ok(());
    }

    for module in REQUIRED_MODULES {
        let mut candidates: Vec<&(String, String, i64)> = backups
            .iter()
            .filter(|(name, _, _)| name == module)
            .collect();
        if candidates.is_empty() {
            continue;
        }
        candidates.sort_by_key(|(_, _, modified)| *modified);
        let (_, backup, _) = candidates.pop().expect("non-empty candidates");
        match remove_relative_entry(dir, module) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot replace partial {module}: {e}")),
        }
        let backup_file = open_relative_for_rename(dir, backup)
            .map_err(|e| format!("cannot restore {module} backup: {e}"))?;
        rename_relative_handle(&backup_file, dir, module)
            .map_err(|e| format!("cannot restore {module} backup: {e}"))?;
        drop(backup_file);
        for (_, stale, _) in candidates {
            let _ = remove_relative_entry(dir, stale);
        }
    }
    for temporary in &temporaries {
        let _ = remove_relative_entry(dir, temporary);
    }
    tracing::warn!("recovered an interrupted module promotion in modules directory");
    Ok(())
}

/// Size sanity check before extraction: rejects truncated downloads below and
/// wrong-file/decompression-bomb candidates above.
fn check_zip_size(zip_tmp: &std::path::Path) -> Result<(), String> {
    let meta = std::fs::metadata(zip_tmp).map_err(|e| format!("stat zip failed: {}", e))?;
    if meta.len() < 1000 {
        let _ = std::fs::remove_file(zip_tmp);
        return Err("downloaded zip too small".to_string());
    }
    if meta.len() > MAX_MODULES_ZIP_BYTES {
        let _ = std::fs::remove_file(zip_tmp);
        return Err(format!(
            "downloaded zip exceeds {} bytes",
            MAX_MODULES_ZIP_BYTES
        ));
    }
    Ok(())
}

fn pinned_modules_url() -> String {
    format!(
        "https://github.com/namazso/PawnIO.Modules/releases/download/{0}/release_{1}.zip",
        LAST_KNOWN_MODULES_VERSION,
        LAST_KNOWN_MODULES_VERSION.replace('.', "_")
    )
}

/// Downloads the latest official signed PawnIO Modules release and extracts
/// the blobs. PawnIO verifies the module signatures when they are loaded.
pub fn download_and_extract_modules() -> Result<(), String> {
    let dir = ModulesDir::open()?;
    if let Err(e) = recover_module_backups(dir.handle()) {
        warn!("module crash recovery failed: {e}");
    }

    // Primary: latest signed release. Fallback: last-known release when the
    // GitHub API is unreachable; keep existing complete modules instead of
    // overwriting them with an older fallback.
    let latest_url = latest_modules_download_url();
    let using_fallback = latest_url.is_none();
    let url = latest_url.unwrap_or_else(|| {
        warn!("GitHub API unreachable, falling back to last-known release");
        pinned_modules_url()
    });
    if using_fallback
        && REQUIRED_MODULES.iter().all(|name| {
            dir.path()
                .join(name)
                .metadata()
                .is_ok_and(|meta| meta.is_file() && meta.len() > 0)
        })
    {
        warn!("GitHub API unreachable; keeping existing modules");
        return Ok(());
    }
    // Primary path uses curl so `--max-filesize` rejects an oversized response
    // before it is written. PowerShell remains the fallback for environments
    // where curl cannot reach the host (e.g. proxy configuration).
    let work = StagingDir::create()?;
    match try_curl_download(&url, &dir, &work) {
        Ok(()) => {
            debug!(
                "PawnIO modules extracted via curl to {}",
                dir.path().display()
            );
            return Ok(());
        }
        Err(e) => {
            warn!("curl download failed ({}), trying PowerShell fallback", e);
            // The fallback re-creates archive.zip with create_new.
            let _ = std::fs::remove_file(work.zip_path());
        }
    }

    let zip_tmp = work.zip_path();
    // Ensure tmp is fresh; the private work directory is empty.
    {
        let _guard =
            create_new_file(&zip_tmp).map_err(|e| format!("failed to create temp zip: {}", e))?;
    }
    debug!("Downloading modules from: {}", url);

    // Fallback download via inline -Command (no script file, no script-path
    // race). Invoke-WebRequest has no max-size option, so the 32M cap is
    // enforced by check_zip_size after the transfer; the curl primary path
    // above normally rejects oversized responses before writing.
    let ps_command = format!(
        "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
         Invoke-WebRequest -Uri '{url}' -OutFile '{zip}' -UseBasicParsing -ErrorAction Stop -TimeoutSec 30",
        url = ps_escape(&url),
        zip = ps_escape(&zip_tmp.display().to_string()),
    );

    let output = match std::process::Command::new(crate::util::powershell_exe())
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &ps_command,
        ])
        .creation_flags(0x08000000) // CREATE_NO_WINDOW
        .output()
    {
        Ok(output) => output,
        Err(e) => {
            let _ = std::fs::remove_file(&zip_tmp);
            return Err(format!("failed to run powershell: {}", e));
        }
    };

    // PowerShell only downloads; extraction always goes through staged validation.
    if !output.status.success() {
        // The temp zip was created before the download; remove the empty or
        // partial file so it cannot accumulate.
        let _ = std::fs::remove_file(&zip_tmp);
        let detail = proc_failure_detail(&output);
        warn!("PowerShell fallback download failed: {}", detail);
        return Err(format!(
            "download/extraction failed: {} — {}",
            detail,
            manual_download_hint()
        ));
    }

    // Size sanity check before extraction (too small or too large).
    check_zip_size(&zip_tmp)?;
    if let Err(e) = extract_staged_zip(&zip_tmp, &dir, &work) {
        warn!("Staged extraction failed: {}", e);
        return Err(format!("{} — {}", e, manual_download_hint()));
    }
    if let Some(tag) = tag_from_modules_url(&url) {
        persist_local_modules_version(&dir, &tag);
    }

    debug!(
        "PawnIO modules extracted successfully to {}",
        dir.path().display()
    );
    Ok(())
}

fn try_curl_download(url: &str, dir: &ModulesDir, work: &StagingDir) -> Result<(), String> {
    // Download into the private work directory; the handle held by
    // extract_staged_zip blocks replacement during pre-list/extract.
    let zip_tmp = work.zip_path();
    {
        let _guard = create_new_file(&zip_tmp)
            .map_err(|e| format!("failed to create temp zip (possible race): {}", e))?;
    }
    // Refuse oversized responses up front via Content-Length.
    let max_size = MAX_MODULES_ZIP_BYTES.to_string();
    let curl_output = std::process::Command::new(crate::util::system32_exe("curl.exe"))
        .args([
            "-L",
            "--fail",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "30",
            "--max-filesize",
            &max_size,
            "--retry",
            "1",
            "--retry-delay",
            "2",
            "-o",
            &zip_tmp.display().to_string(),
            url,
        ])
        .creation_flags(0x08000000)
        .output()
        .map_err(|e| format!("curl not available: {}", e))?;
    if !curl_output.status.success() {
        let _ = std::fs::remove_file(&zip_tmp);
        return Err("curl download failed".to_string());
    }
    // Size sanity check before extraction (too small or too large).
    check_zip_size(&zip_tmp)?;
    let res = extract_staged_zip(&zip_tmp, dir, work);
    if res.is_ok()
        && let Some(tag) = tag_from_modules_url(url)
    {
        persist_local_modules_version(dir, &tag);
    }
    res
}

static MSR_BLOB_CACHE: parking_lot::Mutex<Option<Arc<Vec<u8>>>> = parking_lot::Mutex::new(None);
static MCHBAR_BLOB_CACHE: parking_lot::Mutex<Option<Arc<Vec<u8>>>> = parking_lot::Mutex::new(None);
static RYZEN_SMU_BLOB_CACHE: parking_lot::Mutex<Option<Arc<Vec<u8>>>> =
    parking_lot::Mutex::new(None);

/// Cached Modules version display string. Lives next to the blob caches so
/// that invalidating one invalidates all of them.
static MODULES_VERSION: parking_lot::RwLock<Option<String>> = parking_lot::RwLock::new(None);

/// Drops every cache derived from the modules directory.
///
/// The version string is derived from the same files as the blobs, so it is
/// cleared here too. Callers used to have to remember a second call, and a
/// fourth one would have silently missed it.
fn invalidate_blob_cache() {
    *MSR_BLOB_CACHE.lock() = None;
    *MCHBAR_BLOB_CACHE.lock() = None;
    *RYZEN_SMU_BLOB_CACHE.lock() = None;
    invalidate_modules_version();
    invalidate_modules_cache();
}

/// Returns the locally installed PawnIO Modules version for display:
/// recorded tag, `unknown` for unmarked manual installs, `not installed`
/// when absent.
pub fn pawnio_modules_version() -> String {
    if let Some(v) = MODULES_VERSION.read().clone() {
        return v;
    }
    let dir = modules_dir();
    let v = if let Some(local) = local_modules_version() {
        local
    } else if REQUIRED_MODULES.iter().any(|name| dir.join(name).is_file()) {
        "unknown (manual install?)".to_string()
    } else {
        "not installed".to_string()
    };
    *MODULES_VERSION.write() = Some(v.clone());
    v
}

/// Opens modules directory in Explorer (the dir actually in use, else target).
pub fn open_modules_dir() -> Result<(), String> {
    let dir = ModulesDir::open()?;
    std::process::Command::new(crate::util::system32_exe("explorer.exe"))
        .arg(dir.path())
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Re-validates modules after manual placement; clears caches. `amd`
/// selects which vendor's blobs gate the result.
pub fn redetect_modules(amd: bool) -> bool {
    invalidate_blob_cache();
    if amd {
        modules_downloaded_amd()
    } else {
        modules_downloaded()
    }
}

/// Loads a module blob through the cache. PawnIO verifies the signature when
/// the blob is loaded.
fn load_blob(
    cache: &parking_lot::Mutex<Option<Arc<Vec<u8>>>>,
    name: &str,
) -> Result<Vec<u8>, &'static str> {
    {
        let guard = cache.lock();
        if let Some(cached) = guard.as_ref() {
            return Ok((**cached).clone());
        }
    }
    let blob = std::fs::read(modules_dir().join(name)).map_err(|_| "module blob missing")?;
    let arc = Arc::new(blob.clone());
    *cache.lock() = Some(arc);
    Ok(blob)
}

/// Loads IntelMSR blob (cached after first load).
pub(super) fn load_intel_msr_blob() -> Result<Vec<u8>, &'static str> {
    load_blob(&MSR_BLOB_CACHE, INTEL_MSR_FILE)
}

/// Loads IntelMCHBAR blob (cached after first load).
pub(super) fn load_intel_mchbar_blob() -> Result<Vec<u8>, &'static str> {
    load_blob(&MCHBAR_BLOB_CACHE, INTEL_MCHBAR_FILE)
}

/// Loads RyzenSMU blob (cached after first load).
pub(super) fn load_ryzen_smu_blob() -> Result<Vec<u8>, &'static str> {
    load_blob(&RYZEN_SMU_BLOB_CACHE, RYZEN_SMU_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_dir_handle(path: &Path) -> std::fs::File {
        open_plain_dir(path).expect("open pinned test directory").0
    }

    /// Like `open_dir_handle`, but permits the directory itself to be renamed
    /// so tests can prove child operations stay anchored to the handle.
    fn open_movable_dir_handle(path: &Path) -> std::fs::File {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_LIST_DIRECTORY, FILE_SHARE_DELETE, FILE_TRAVERSE, OPEN_EXISTING,
        };

        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: `wide` is NUL-terminated and live for the call; optional
        // pointers are null and the returned handle is checked below.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                DELETE | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY | FILE_TRAVERSE | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE, "open movable test directory");
        // SAFETY: `raw` is a valid handle returned by CreateFileW and is owned
        // exclusively by the returned File.
        unsafe { std::fs::File::from_raw_handle(raw) }
    }

    #[test]
    fn promotion_anchors_to_pinned_handles_after_path_swap() {
        let base = tempfile::tempdir().unwrap();
        let src_path = base.path().join("src");
        let dst_path = base.path().join("dst");
        let moved_src = base.path().join("src-pinned");
        let moved_dst = base.path().join("dst-pinned");
        std::fs::create_dir(&src_path).unwrap();
        std::fs::create_dir(&dst_path).unwrap();
        for name in REQUIRED_MODULES {
            std::fs::write(src_path.join(name), format!("new-{name}")).unwrap();
            std::fs::write(dst_path.join(name), format!("old-{name}")).unwrap();
        }
        let src_handle = open_movable_dir_handle(&src_path);
        let dst_handle = open_movable_dir_handle(&dst_path);

        // Move the pinned directories away and put replacement directories
        // at the original paths. Promotion must still read/write the pinned
        // objects, never the replacement paths.
        std::fs::rename(&src_path, &moved_src).unwrap();
        std::fs::rename(&dst_path, &moved_dst).unwrap();
        std::fs::create_dir(&src_path).unwrap();
        std::fs::create_dir(&dst_path).unwrap();
        for name in REQUIRED_MODULES {
            std::fs::write(src_path.join(name), format!("decoy-src-{name}")).unwrap();
            std::fs::write(dst_path.join(name), format!("decoy-dst-{name}")).unwrap();
        }

        promote_modules(&src_handle, &dst_handle).unwrap();

        for name in REQUIRED_MODULES {
            assert_eq!(
                std::fs::read_to_string(moved_dst.join(name)).unwrap(),
                format!("new-{name}")
            );
            assert_eq!(
                std::fs::read_to_string(dst_path.join(name)).unwrap(),
                format!("decoy-dst-{name}")
            );
            assert_eq!(
                std::fs::read_to_string(src_path.join(name)).unwrap(),
                format!("decoy-src-{name}")
            );
        }
    }

    #[test]
    fn recovery_anchors_to_pinned_handle_after_path_swap() {
        let base = tempfile::tempdir().unwrap();
        let dir_path = base.path().join("modules");
        let moved = base.path().join("modules-pinned");
        std::fs::create_dir(&dir_path).unwrap();
        std::fs::write(dir_path.join(INTEL_MSR_FILE), "partial-new").unwrap();
        std::fs::write(
            dir_path.join(format!("{INTEL_MSR_FILE}.bak-test")),
            "old-msr",
        )
        .unwrap();
        let handle = open_movable_dir_handle(&dir_path);

        std::fs::rename(&dir_path, &moved).unwrap();
        std::fs::create_dir(&dir_path).unwrap();
        std::fs::write(dir_path.join(INTEL_MSR_FILE), "decoy-msr").unwrap();

        recover_module_backups(&handle).unwrap();

        assert_eq!(
            std::fs::read_to_string(moved.join(INTEL_MSR_FILE)).unwrap(),
            "old-msr"
        );
        assert!(!moved.join(format!("{INTEL_MSR_FILE}.bak-test")).exists());
        assert_eq!(
            std::fs::read_to_string(dir_path.join(INTEL_MSR_FILE)).unwrap(),
            "decoy-msr"
        );
    }

    #[test]
    fn relative_names_reject_traversal_and_invalid_components() {
        let too_long = "x".repeat(256);
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "a:b",
            "a\0b",
            too_long.as_str(),
        ] {
            assert!(
                relative_name_bytes(bad).is_err(),
                "accepted invalid relative name {bad:?}"
            );
        }
        for good in [INTEL_MSR_FILE, MODULES_VERSION_FILE, "module.bak-1"] {
            assert!(
                relative_name_bytes(good).is_ok(),
                "rejected valid relative name {good:?}"
            );
        }
    }

    #[test]
    fn not_same_device_maps_to_copy_fallback_code() {
        let err = nt_error(windows_sys::Win32::Foundation::STATUS_NOT_SAME_DEVICE);
        assert_eq!(err.raw_os_error(), Some(17));
    }

    #[test]
    fn persist_local_modules_version_replaces_marker_through_directory_handle() {
        let base = tempfile::tempdir().unwrap();
        let appdata = base.path().join("appdata");
        let modules = appdata.join("framework-crate").join("modules");
        std::fs::create_dir_all(&modules).unwrap();
        let dir = ModulesDir::open_at(modules.clone()).unwrap();
        let marker = modules.join(MODULES_VERSION_FILE);
        std::fs::write(&marker, "old\n").unwrap();

        persist_local_modules_version(&dir, "v0.2.12");

        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "v0.2.12\n");

        // A directory planted at the marker name must not be removed or
        // replaced; persistence fails closed while the directory stays intact.
        std::fs::remove_file(&marker).unwrap();
        std::fs::create_dir(&marker).unwrap();
        persist_local_modules_version(&dir, "v9.9");
        assert!(marker.is_dir());
    }

    #[test]
    fn promote_replaces_all_modules_without_leftovers() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        for name in REQUIRED_MODULES {
            std::fs::write(src.path().join(name), format!("new-{name}")).unwrap();
            std::fs::write(dst.path().join(name), format!("old-{name}")).unwrap();
        }
        let src_handle = open_plain_dir(src.path()).unwrap().0;
        let dst_handle = open_plain_dir(dst.path()).unwrap().0;
        promote_modules(&src_handle, &dst_handle).unwrap();
        for name in REQUIRED_MODULES {
            assert_eq!(
                std::fs::read_to_string(dst.path().join(name)).unwrap(),
                format!("new-{name}")
            );
        }
        for entry in std::fs::read_dir(dst.path()).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains(".bak-") && !name.contains(".new-"),
                "leftover promote file: {name}"
            );
        }
    }

    #[test]
    fn promote_restores_old_modules_on_failure() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        for name in REQUIRED_MODULES {
            std::fs::write(dst.path().join(name), format!("old-{name}")).unwrap();
        }
        // First module copies; the second is missing and forces rollback.
        std::fs::write(
            src.path().join(INTEL_MSR_FILE),
            format!("new-{INTEL_MSR_FILE}"),
        )
        .unwrap();
        let src_handle = open_plain_dir(src.path()).unwrap().0;
        let dst_handle = open_plain_dir(dst.path()).unwrap().0;
        assert!(promote_modules(&src_handle, &dst_handle).is_err());
        for name in REQUIRED_MODULES {
            assert_eq!(
                std::fs::read_to_string(dst.path().join(name)).unwrap(),
                format!("old-{name}")
            );
        }
    }

    #[test]
    fn rename_replaces_hardlinked_target_without_following_it() {
        // The same-volume promote path relies on rename replacing the
        // destination entry, not writing through a pre-created hardlink.
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        let protected = tempfile::tempdir().unwrap();
        let protected_file = protected.path().join("protected.txt");
        std::fs::write(&protected_file, "keep").unwrap();
        let source = src.path().join(INTEL_MSR_FILE);
        let target = dst.path().join(INTEL_MSR_FILE);
        std::fs::write(&source, "new-module").unwrap();
        std::fs::hard_link(&protected_file, &target).unwrap();

        std::fs::rename(&source, &target).unwrap();

        assert_eq!(std::fs::read_to_string(&protected_file).unwrap(), "keep");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new-module");
    }

    #[test]
    fn cross_volume_copy_does_not_follow_preexisting_new_hardlink() {
        // A predictable .new-* path in the user-writable modules folder must
        // not be followed by the elevated writer. create_new() rejects the
        // planted hardlink and the next attempt uses a fresh name.
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        let protected = tempfile::tempdir().unwrap();
        let protected_file = protected.path().join("protected.txt");
        std::fs::write(&protected_file, "keep").unwrap();

        let source = src.path().join(INTEL_MSR_FILE);
        std::fs::write(&source, "new-module").unwrap();
        let target = dst.path().join(INTEL_MSR_FILE);
        std::fs::hard_link(
            &protected_file,
            dst.path().join(format!("{INTEL_MSR_FILE}.new-test-0")),
        )
        .unwrap();

        let mut source = std::fs::File::open(&source).unwrap();
        let dst_handle = open_plain_dir(dst.path()).unwrap().0;
        copy_new_module(&mut source, &dst_handle, INTEL_MSR_FILE, "test").unwrap();

        assert_eq!(std::fs::read_to_string(&protected_file).unwrap(), "keep");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new-module");
        assert!(
            !dst.path()
                .join(format!("{INTEL_MSR_FILE}.new-test-1"))
                .exists()
        );
    }

    #[test]
    fn recover_restores_interrupted_promotion() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(INTEL_MSR_FILE), "partial-new").unwrap();
        std::fs::write(dir.path().join(format!("{INTEL_MSR_FILE}.bak-test")), "old").unwrap();
        std::fs::write(
            dir.path().join(format!("{INTEL_MCHBAR_FILE}.new-test")),
            "temporary",
        )
        .unwrap();

        let dir_handle = open_dir_handle(dir.path());
        recover_module_backups(&dir_handle).unwrap();

        assert_eq!(
            std::fs::read_to_string(dir.path().join(INTEL_MSR_FILE)).unwrap(),
            "old"
        );
        assert!(
            !dir.path()
                .join(format!("{INTEL_MSR_FILE}.bak-test"))
                .exists()
        );
        assert!(
            !dir.path()
                .join(format!("{INTEL_MCHBAR_FILE}.new-test"))
                .exists()
        );
    }

    #[test]
    fn recover_restores_whole_old_set_when_promotion_is_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        // All three old files were backed up; only the first new file landed.
        std::fs::write(dir.path().join(INTEL_MSR_FILE), "new-msr").unwrap();
        for name in REQUIRED_MODULES {
            std::fs::write(
                dir.path().join(format!("{name}.bak-test")),
                format!("old-{name}"),
            )
            .unwrap();
        }

        let dir_handle = open_dir_handle(dir.path());
        recover_module_backups(&dir_handle).unwrap();

        for name in REQUIRED_MODULES {
            assert_eq!(
                std::fs::read_to_string(dir.path().join(name)).unwrap(),
                format!("old-{name}")
            );
            assert!(!dir.path().join(format!("{name}.bak-test")).exists());
        }
    }

    #[test]
    fn recover_keeps_complete_new_set_and_drops_stale_backups() {
        let dir = tempfile::tempdir().unwrap();
        // Promotion finished but process died while removing backups, or a
        // removal failed. Recovery must keep the new set, never mix old files
        // back in or roll the update back.
        for name in REQUIRED_MODULES {
            std::fs::write(dir.path().join(name), format!("new-{name}")).unwrap();
            if name != RYZEN_SMU_FILE {
                std::fs::write(
                    dir.path().join(format!("{name}.bak-test")),
                    format!("old-{name}"),
                )
                .unwrap();
            }
        }
        std::fs::write(
            dir.path().join(format!("{INTEL_MSR_FILE}.new-test")),
            "temporary",
        )
        .unwrap();

        let dir_handle = open_dir_handle(dir.path());
        recover_module_backups(&dir_handle).unwrap();

        for name in REQUIRED_MODULES {
            assert_eq!(
                std::fs::read_to_string(dir.path().join(name)).unwrap(),
                format!("new-{name}")
            );
        }
        for entry in std::fs::read_dir(dir.path()).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains(".bak-") && !name.contains(".new-"),
                "stale file left after recovery: {name}"
            );
        }
    }

    #[test]
    fn recover_keeps_untouched_old_modules_while_restoring_backup() {
        let dir = tempfile::tempdir().unwrap();
        // Crash during the backup loop: only the first module was backed up.
        // The other two old modules were never moved and must stay as-is.
        std::fs::write(
            dir.path().join(format!("{INTEL_MSR_FILE}.bak-test")),
            "old-msr",
        )
        .unwrap();
        for name in [INTEL_MCHBAR_FILE, RYZEN_SMU_FILE] {
            std::fs::write(dir.path().join(name), format!("old-{name}")).unwrap();
        }

        let dir_handle = open_dir_handle(dir.path());
        recover_module_backups(&dir_handle).unwrap();

        assert_eq!(
            std::fs::read_to_string(dir.path().join(INTEL_MSR_FILE)).unwrap(),
            "old-msr"
        );
        for name in [INTEL_MCHBAR_FILE, RYZEN_SMU_FILE] {
            assert_eq!(
                std::fs::read_to_string(dir.path().join(name)).unwrap(),
                format!("old-{name}")
            );
        }
    }

    #[test]
    fn modules_dir_pins_root_and_parent() {
        let base = tempfile::tempdir().unwrap();
        let appdata = base.path().join("appdata");
        let app = appdata.join("framework-crate");
        let modules = app.join("modules");
        std::fs::create_dir_all(&modules).unwrap();

        let dir = ModulesDir::open_at(modules).unwrap();
        dir.verify_same().unwrap();
        assert!(
            std::fs::rename(&app, base.path().join("renamed-app")).is_err(),
            "parent pin must block rename"
        );
        assert!(
            std::fs::rename(&appdata, base.path().join("renamed-appdata")).is_err(),
            "root pin must block rename"
        );
        assert!(
            std::fs::rename(base.path(), base.path().with_file_name("renamed-base")).is_err(),
            "outer pin must block rename"
        );
        drop(dir);
    }

    #[test]
    fn modules_dir_skips_reparse_root() {
        // A redirected %APPDATA% is commonly a junction. The optional root
        // pin must skip it instead of blocking module downloads.
        let base = tempfile::tempdir().unwrap();
        let target = base.path().join("target");
        let link = base.path().join("redirected-appdata");
        std::fs::create_dir_all(target.join("framework-crate").join("modules")).unwrap();
        let link_text = link.to_string_lossy().into_owned();
        let target_text = target.to_string_lossy().into_owned();
        let status = std::process::Command::new("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                link_text.as_str(),
                target_text.as_str(),
            ])
            .status()
            .expect("run mklink");
        assert!(status.success(), "mklink /J failed");

        let modules = link.join("framework-crate").join("modules");
        let dir = ModulesDir::open_at(modules).unwrap();
        dir.verify_same().unwrap();
        drop(dir);
        std::fs::remove_dir(&link).unwrap();
    }

    #[test]
    fn verify_pinned_detects_replaced_path() {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };

        let base = tempfile::tempdir().unwrap();
        let target = base.path().join("target");
        let moved = base.path().join("target-old");
        std::fs::create_dir(&target).unwrap();

        // A production pin withholds FILE_SHARE_DELETE, which also blocks
        // renames of any ancestor. This test allows the rename so the
        // read-only path check in `verify_pinned` can be exercised.
        let wide: Vec<u16> = target
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS
                    | windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(
            handle,
            windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE,
            "open test directory"
        );
        let file = unsafe { std::fs::File::from_raw_handle(handle) };
        let (volume, index) = file_identity(&file).unwrap();

        std::fs::rename(&target, &moved).unwrap();
        std::fs::create_dir(&target).unwrap();

        let err = ModulesDir::verify_pinned(&target, &file, volume, index).unwrap_err();
        assert!(
            err.contains("directory was replaced"),
            "read-only path check must detect a replaced directory: {err}"
        );
    }

    #[test]
    #[ignore = "downloads PawnIO Modules from GitHub; run elevated with network"]
    fn downloads_and_promotes_modules_end_to_end() {
        download_and_extract_modules().expect("download modules");
        assert!(
            modules_downloaded(),
            "modules should be present after download"
        );
    }

    #[test]
    fn staging_space_requires_cap_plus_margin() {
        assert!(has_staging_space(None));
        assert!(has_staging_space(Some(
            MAX_STAGING_BYTES + STAGING_FREE_SPACE_MARGIN
        )));
        assert!(!has_staging_space(Some(
            MAX_STAGING_BYTES + STAGING_FREE_SPACE_MARGIN - 1
        )));
        assert!(!has_staging_space(Some(0)));
    }

    #[test]
    fn staging_size_cap_detects_oversized_extraction() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("blob.bin"), [0u8; 10]).unwrap();
        assert!(staging_size_within(dir.path(), 100).unwrap());
        assert!(!staging_size_within(dir.path(), 5).unwrap());
    }

    #[test]
    fn tar_declared_bytes_sums_the_size_column() {
        let listing = b"-rw-rw-r--  0 0      0        1236 Jan 25 21:40 a.txt\n-rw-rw-r--  0 0      0        5680 Jan 25 21:40 b c.txt\n";
        assert_eq!(parse_tar_declared_bytes(listing), Some(6916));
        assert_eq!(parse_tar_declared_bytes(b""), Some(0));
        assert_eq!(parse_tar_declared_bytes(b"not a tar listing"), None);
    }

    #[test]
    fn member_path_safe_rejects_windows_aliases() {
        for bad in [
            "/abs",
            "C:/x",
            "C:x",
            "../x",
            "a/../b",
            "a:b",
            "a/b:c",
            "dir./file",
            "dir /file",
            "CON",
            "con.txt",
            "NUL",
            "COM1",
            "LPT9.log",
            "a//b",
            "a/./b",
            "a<b",
            "a?.txt",
            "a\\..\\b",
        ] {
            assert!(!member_path_safe(bad), "accepted unsafe member {bad:?}");
        }
        for good in [
            "IntelMSR.bin",
            "sub/dir/IntelMCHBAR.bin",
            "file.with.dots",
            "_ok",
            "COM10",
        ] {
            assert!(member_path_safe(good), "rejected safe member {good:?}");
        }
    }

    #[test]
    fn member_path_safe_survives_random_ascii() {
        let alphabet = b"abcXYZ012/\\:. -_<>|?*\0";
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        for _ in 0..1000 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let len = (seed as usize) % 40;
            let s: String = (0..len)
                .map(|_| alphabet[(seed.rotate_left(7) as usize + len) % alphabet.len()] as char)
                .collect();
            if member_path_safe(&s) {
                assert!(
                    !s.replace('\\', "/")
                        .split('/')
                        .any(|component| component == ".."),
                    "accepted a parent traversal: {s:?}"
                );
            }
        }
    }

    #[test]
    fn tar_listing_rejects_links_and_special_files() {
        let regular = b"-rw-r--r--  0 0 0 12 Jan 25 21:40 file.bin\n\
drwxr-xr-x  0 0 0  0 Jan 25 21:40 dir/\n";
        assert!(tar_listing_has_unsafe_member(regular).is_none());
        assert!(
            tar_listing_has_unsafe_member(
                b"lrwxrwxrwx  0 0 0 0 Jan 25 21:40 link -> /etc/passwd\n"
            )
            .is_some()
        );
        assert!(
            tar_listing_has_unsafe_member(
                b"hrw-r--r--  0 0 0 12 Jan 25 21:40 hard link to file.bin\n"
            )
            .is_some()
        );
        assert!(
            tar_listing_has_unsafe_member(b"prw-r--r--  0 0 0 0 Jan 25 21:40 pipe\n").is_some()
        );
    }

    #[test]
    fn sha256_hex_empty() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn modules_update_needed_only_on_tag_mismatch() {
        assert!(!modules_update_needed(Some("0.2.11"), Some("0.2.11")));
        assert!(modules_update_needed(Some("0.2.10"), Some("0.2.11")));
        // Unknown on either side must not block an update.
        assert!(modules_update_needed(None, Some("0.2.11")));
        assert!(modules_update_needed(Some("0.2.11"), None));
        assert!(modules_update_needed(None, None));
    }
}
