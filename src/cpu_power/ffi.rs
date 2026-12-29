//! PawnIOLib.dll binding: path resolution and verification, function pointers,
//! driver install/update, and the handle and ioctl wrappers.

use std::ffi::CString;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;

use tracing::warn;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};

use super::modules::{
    download_and_extract_modules, latest_modules_download_url, local_modules_version,
    modules_update_needed, redetect_modules, sha256_hex, tag_from_modules_url,
};

// PawnIOLib.dll function signatures (STDMETHODCALLTYPE / WINAPI - same on x64).
type PawnioOpen = unsafe extern "system" fn(*mut HANDLE) -> i32; // HRESULT
type PawnioLoad = unsafe extern "system" fn(HANDLE, *const u8, usize) -> i32; // HRESULT
type PawnioExecute = unsafe extern "system" fn(
    HANDLE,
    *const u8,
    *const u64,
    usize,
    *mut u64,
    usize,
    *mut usize,
) -> i32; // HRESULT
type PawnioClose = unsafe extern "system" fn(HANDLE) -> i32; // HRESULT

/// PawnIO handle with DLL functions.
pub(super) struct PawnioHandle {
    pub(super) handle: HANDLE,
    pub(super) exec_fn: PawnioExecute,
    close_fn: PawnioClose,
}

impl Drop for PawnioHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: open_handle only stores a handle after pawnio_open
            // returned it non-null, and pairs it with the close_fn from the
            // same DLL; drop runs once per handle value, so pawnio_close is
            // invoked exactly once on a live handle.
            unsafe { (self.close_fn)(self.handle) };
        }
    }
}

/// Global DLL pointers (reinitializable after PawnIO upgrade).
static DLL_OPEN: parking_lot::Mutex<Option<PawnioOpen>> = parking_lot::Mutex::new(None);
static DLL_LOAD: parking_lot::Mutex<Option<PawnioLoad>> = parking_lot::Mutex::new(None);
static DLL_EXEC: parking_lot::Mutex<Option<PawnioExecute>> = parking_lot::Mutex::new(None);
static DLL_CLOSE: parking_lot::Mutex<Option<PawnioClose>> = parking_lot::Mutex::new(None);
/// Loaded module handle for FreeLibrary on reset; single init lock closes check-then-load race.
static DLL_MODULE: parking_lot::Mutex<Option<isize>> = parking_lot::Mutex::new(None);
static DLL_INIT_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

const DLL_PATH: &str = r"C:\Program Files\PawnIO\PawnIOLib.dll";

fn known_program_files() -> Option<std::path::PathBuf> {
    // Query the OS instead of trusting %ProgramFiles% env (a malicious
    // launcher can override env vars for the child process).
    use windows_sys::Win32::UI::Shell::SHGetFolderPathW;
    const CSIDL_PROGRAM_FILES: i32 = 0x0026;
    const MAX_PATH: usize = 260;
    let mut buf = [0u16; MAX_PATH];
    // SAFETY: buf is the caller-owned MAX_PATH-worth buffer the API is
    // documented to write into; null owner/token fields are permitted; ok
    // is checked below before buf is read as a string.
    let ok = unsafe {
        SHGetFolderPathW(
            std::ptr::null_mut(),
            CSIDL_PROGRAM_FILES,
            std::ptr::null_mut(),
            0,
            buf.as_mut_ptr(),
        )
    };
    if ok != 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(MAX_PATH);
    String::from_utf16(&buf[..len])
        .ok()
        .map(std::path::PathBuf::from)
}

/// Resolves the PawnIO DLL location. Only the OS-known Program Files is
/// consulted; there is deliberately no environment-variable fallback. A
/// `%ProgramW6432%` (or `HKCU\Environment`) override is reachable by any
/// same-user process and would redirect this lookup to an attacker-writable
/// directory, so when the shell folder cannot be resolved the fixed default
/// path is returned instead and every consumer fails closed on it
/// (`verify_dll_path` canonicalizes and anchors, `is_pawnio_installed`
/// reports "not installed").
fn resolved_dll_path() -> std::path::PathBuf {
    if let Some(pf) = known_program_files() {
        let cand = pf.join("PawnIO").join("PawnIOLib.dll");
        if cand.exists() {
            return cand;
        }
    }
    std::path::PathBuf::from(DLL_PATH)
}

/// Outcome of a winget invocation, classified from process output.
///
/// Exit status decides first: winget's human-readable text is localized, so
/// text matching is only a fallback for the known non-zero up-to-date
/// reports. Unknown output is a failure with the raw detail preserved, never
/// silently treated as success.
#[derive(Debug, PartialEq)]
enum WingetOutcome {
    Success,
    UpToDate,
    NotInstalled,
    Failed(String),
}

fn classify_winget_output(output: &std::process::Output) -> WingetOutcome {
    if output.status.success() {
        return WingetOutcome::Success;
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let combined = format!("{stderr} {stdout}");
    // Best-effort English signals; other locales fall through to Failed with
    // the raw detail preserved for the error message.
    if combined.contains("already installed")
        || combined.contains("No available upgrade")
        || combined.contains("No newer package")
    {
        return WingetOutcome::UpToDate;
    }
    if combined.contains("not recognized")
        || combined.contains("not found")
        || combined.contains("No installed package found")
        || combined.contains("No package found")
    {
        return WingetOutcome::NotInstalled;
    }
    WingetOutcome::Failed(super::modules::proc_failure_detail(output))
}

fn winget_package_version(dir_name: &str) -> Option<Vec<u64>> {
    let version = dir_name
        .strip_prefix("Microsoft.DesktopAppInstaller_")?
        .split('_')
        .next()?;
    let parts: Vec<u64> = version
        .split('.')
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    (!parts.is_empty()).then_some(parts)
}

fn trusted_winget_path(path: &std::path::Path) -> bool {
    let Ok(canon) = std::fs::canonicalize(path) else {
        return false;
    };
    let Some(pf) = known_program_files() else {
        return false;
    };
    let windows_apps = pf.join("WindowsApps");
    let prefix = std::fs::canonicalize(&windows_apps).unwrap_or(windows_apps);
    let canon_str = canon.to_string_lossy().replace('/', "\\").to_lowercase();
    let prefix_str = prefix.to_string_lossy().replace('/', "\\").to_lowercase();
    canon_str.starts_with(&prefix_str)
        && canon_str
            .rsplit('\\')
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case("winget.exe"))
}

fn winget_package_from_appx() -> Option<std::path::PathBuf> {
    let Some(powershell) = crate::util::powershell_exe() else {
        tracing::warn!("System32 unresolved; cannot run the winget package lookup");
        return None;
    };
    let mut command = std::process::Command::new(powershell);
    command.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "(Get-AppxPackage -Name Microsoft.DesktopAppInstaller -ErrorAction SilentlyContinue | Select-Object -First 1).InstallLocation",
    ]);
    let out = run_command_with_timeout(command, std::time::Duration::from_secs(10)).ok()?;
    if !out.status.success() {
        return None;
    }
    let location = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if location.is_empty() {
        return None;
    }
    let candidate = std::path::Path::new(&location).join("winget.exe");
    candidate.is_file().then_some(candidate)
}

/// Resolves winget to a trusted absolute path. PATH lookup in an elevated
/// process can pick a user-writable shim, so only Program Files\WindowsApps
/// packages are accepted; the per-user alias directory is user-writable.
fn resolve_winget() -> Result<std::path::PathBuf, String> {
    let mut candidates: Vec<(Vec<u64>, std::path::PathBuf)> = Vec::new();
    if let Some(pf) = known_program_files()
        && let Ok(entries) = std::fs::read_dir(pf.join("WindowsApps"))
    {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(version) = winget_package_version(&name.to_string_lossy()) else {
                continue;
            };
            let candidate = entry.path().join("winget.exe");
            if candidate.is_file() {
                candidates.push((version, candidate));
            }
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, candidate) in candidates {
        if trusted_winget_path(&candidate) {
            return Ok(candidate);
        }
    }
    if let Some(candidate) = winget_package_from_appx()
        && trusted_winget_path(&candidate)
    {
        return Ok(candidate);
    }
    Err(
        "winget not found in a trusted location; install App Installer from the Microsoft Store, or download PawnIO manually from https://github.com/namazso/PawnIO/releases"
            .to_string(),
    )
}

/// Owns a Job Object configured to kill its whole process tree on close.
/// Closing the last handle (including on timeout) reaps installers that a
/// direct `Child::kill()` would leave running.
struct JobGuard(HANDLE);

impl Drop for JobGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle was created by CreateJobObjectW and is owned here.
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn assign_kill_on_close_job(child: &std::process::Child) -> Option<JobGuard> {
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };

    // SAFETY: null attributes/name request an unnamed job with default security.
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        tracing::debug!(
            "CreateJobObjectW failed: {}",
            std::io::Error::last_os_error()
        );
        return None;
    }
    // SAFETY: zeroed POD struct, filled below; the length matches the type.
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: job is live; info points to a struct of the declared size.
    let configured = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if configured == 0 {
        tracing::debug!(
            "SetInformationJobObject failed: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: job is owned and was not handed to a JobGuard.
        unsafe { CloseHandle(job) };
        return None;
    }
    // SAFETY: both handles are live; assigning a child to a job is allowed
    // unless the child already belongs to a non-nestable job, in which case
    // we fall back to the direct kill below.
    let assigned = unsafe { AssignProcessToJobObject(job, child.as_raw_handle() as HANDLE) };
    if assigned == 0 {
        tracing::debug!(
            "AssignProcessToJobObject failed: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: job is owned and was not handed to a JobGuard.
        unsafe { CloseHandle(job) };
        return None;
    }
    Some(JobGuard(job))
}

fn run_command_with_timeout(
    mut command: std::process::Command,
    timeout: std::time::Duration,
) -> Result<std::process::Output, String> {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    command
        .creation_flags(0x08000000)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| format!("failed to run command: {e}"))?;
    let job = assign_kill_on_close_job(&child);
    let mut stdout = child.stdout.take();
    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut out) = stdout {
            let _ = out.read_to_end(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    let mut stderr = child.stderr.take();
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut err) = stderr {
            let _ = err.read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });

    let start = Instant::now();
    loop {
        let status = match child.try_wait() {
            Ok(Some(status)) => status,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    // Close the job first so the whole installer tree is
                    // reaped before the pipe drains wait for EOF.
                    drop(job);
                    stop_and_drain(&mut child, &out_rx, &err_rx, out_thread, err_thread);
                    return Err(format!("command timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) => {
                drop(job);
                stop_and_drain(&mut child, &out_rx, &err_rx, out_thread, err_thread);
                return Err(format!("failed to wait for command: {e}"));
            }
        };
        let stdout = match out_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(buf) => {
                let _ = out_thread.join();
                buf
            }
            Err(_) => Vec::new(),
        };
        let stderr = match err_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(buf) => {
                let _ = err_thread.join();
                buf
            }
            Err(_) => Vec::new(),
        };
        return Ok(std::process::Output {
            status,
            stdout,
            stderr,
        });
    }
}

/// Kill and reap a child, then drain readers that finished. A grandchild can
/// keep a pipe open past the kill, so joining is conditional on receiving data.
fn stop_and_drain(
    child: &mut std::process::Child,
    out_rx: &std::sync::mpsc::Receiver<Vec<u8>>,
    err_rx: &std::sync::mpsc::Receiver<Vec<u8>>,
    out_thread: std::thread::JoinHandle<()>,
    err_thread: std::thread::JoinHandle<()>,
) {
    let _ = child.kill();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    while child.try_wait().ok().flatten().is_none() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    if out_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .is_ok()
    {
        let _ = out_thread.join();
    }
    if err_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .is_ok()
    {
        let _ = err_thread.join();
    }
}

/// Installs PawnIO via winget.
pub fn install_pawnio() -> Result<(), String> {
    use std::process::Command;
    tracing::info!("Installing PawnIO via winget...");
    let winget = resolve_winget()?;
    let mut command = Command::new(winget);
    command.args([
        "install",
        "-e",
        "--id",
        "namazso.PawnIO",
        "--accept-package-agreements",
        "--accept-source-agreements",
    ]);
    let output = run_command_with_timeout(command, std::time::Duration::from_secs(55))?;
    match classify_winget_output(&output) {
        WingetOutcome::Success => {
            tracing::info!("PawnIO installed successfully");
            Ok(())
        }
        WingetOutcome::UpToDate => {
            tracing::info!("PawnIO already installed and up to date");
            Ok(())
        }
        WingetOutcome::NotInstalled => Err(
            "winget install failed: package or source not found — install App Installer from Microsoft Store or download PawnIO from https://github.com/namazso/PawnIO/releases"
                .to_string(),
        ),
        WingetOutcome::Failed(detail) => {
            // Common causes: winget not installed, not in PATH, or not elevated
            let hint = if detail.contains("not recognized") || detail.contains("not found") {
                " (winget not found — install App Installer from Microsoft Store or download PawnIO from https://github.com/namazso/PawnIO/releases)"
            } else if detail.to_lowercase().contains("elevation") || detail.contains("0x800704C7") {
                " (requires elevation — run as administrator)"
            } else {
                " — you can also download PawnIO manually from https://github.com/namazso/PawnIO/releases"
            };
            Err(format!("winget install failed: {}{}", detail, hint))
        }
    }
}

/// Checks if PawnIO DLL is installed.
pub fn is_pawnio_installed() -> bool {
    resolved_dll_path().exists()
}

/// Cached PawnIO version, read from the DLL's version resource.
static PAWNIO_VERSION: parking_lot::RwLock<Option<Option<String>>> = parking_lot::RwLock::new(None);

/// Reads the PawnIO version from the DLL's VS_FIXEDFILEINFO resource.
fn fetch_pawnio_version_from_dll() -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };

    let path: Vec<u16> = resolved_dll_path()
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: every pointer below derives from buffers owned by this scope
    // (`path`/`root` NUL-terminated, `buf` sized from the size query), and
    // each call's return code gates the next use of its outputs.
    unsafe {
        let mut dummy: u32 = 0;
        let size = GetFileVersionInfoSizeW(path.as_ptr(), &mut dummy);
        if size == 0 {
            return None;
        }

        let mut buf: Vec<u8> = vec![0; size as usize];
        if GetFileVersionInfoW(path.as_ptr(), 0, size, buf.as_mut_ptr() as *mut _) == 0 {
            return None;
        }

        // Query root block for fixed file info.
        let mut ffi_ptr: *mut std::ffi::c_void = ptr::null_mut();
        let mut ffi_len: u32 = 0;
        let root: Vec<u16> = std::ffi::OsStr::new("\\")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        if VerQueryValueW(
            buf.as_ptr() as *const _,
            root.as_ptr(),
            &mut ffi_ptr,
            &mut ffi_len,
        ) == 0
            || ffi_ptr.is_null()
        {
            return None;
        }

        // VS_FIXEDFILEINFO: need 24 bytes for product version at offsets 16/20.
        if ffi_len < 24 {
            return None;
        }

        // VS_FIXEDFILEINFO: product version at offsets 16 and 20.
        let ffi = ffi_ptr as *const u8;
        let ms = ptr::read_unaligned(ffi.add(16) as *const u32);
        let ls = ptr::read_unaligned(ffi.add(20) as *const u32);

        let major = (ms >> 16) & 0xFFFF;
        let minor = ms & 0xFFFF;
        let build = (ls >> 16) & 0xFFFF;
        let patch = ls & 0xFFFF;
        Some(format!("{}.{}.{}.{}", major, minor, build, patch))
    }
}

/// Returns the installed PawnIO version, cached for the process lifetime.
///
/// `None` when PawnIO is not installed. A negative result is cached too, so
/// that a machine without PawnIO does not re-resolve the DLL path on every
/// view rebuild.
pub fn pawnio_version() -> Option<String> {
    if let Some(cached) = PAWNIO_VERSION.read().clone() {
        return cached;
    }
    let ver = if is_pawnio_installed() {
        Some(fetch_pawnio_version_from_dll().unwrap_or_else(|| "installed".to_string()))
    } else {
        None
    };
    *PAWNIO_VERSION.write() = Some(ver.clone());
    ver
}

/// Clears the cached PawnIO version so the next call re-reads DLL metadata.
pub fn invalidate_pawnio_version() {
    *PAWNIO_VERSION.write() = None;
}

/// Updates PawnIO via winget upgrade, fallback to install.
pub fn update_pawnio() -> Result<(), String> {
    use std::process::Command;
    tracing::info!("Updating PawnIO via winget...");
    let winget = resolve_winget()?;
    let mut command = Command::new(winget);
    command.args([
        "upgrade",
        "-e",
        "--id",
        "namazso.PawnIO",
        "--accept-package-agreements",
        "--accept-source-agreements",
    ]);
    let output = run_command_with_timeout(command, std::time::Duration::from_secs(55))?;
    match classify_winget_output(&output) {
        WingetOutcome::Success => {
            tracing::info!("PawnIO upgraded successfully");
            invalidate_pawnio_version();
            Ok(())
        }
        WingetOutcome::UpToDate => {
            tracing::info!("PawnIO already up to date");
            invalidate_pawnio_version();
            Ok(())
        }
        // Upgrade of a package winget does not know is just an install.
        WingetOutcome::NotInstalled => {
            tracing::info!("winget upgrade found no installed package, falling back to install");
            install_pawnio()
        }
        // Transient failures (network, UAC, source errors) must not trigger
        // a full reinstall with its own UAC prompt and download.
        WingetOutcome::Failed(detail) => {
            tracing::warn!("winget upgrade output: {}", detail);
            Err(format!("winget upgrade failed: {}", detail))
        }
    }
}

/// Updates PawnIO Modules to the latest signed release. Skips the download
/// when the recorded local tag already matches upstream latest; an
/// unreachable API or missing marker falls through to downloading.
pub fn update_pawnio_modules(amd: bool) -> Result<(), String> {
    let latest_tag = latest_modules_download_url()
        .as_deref()
        .and_then(tag_from_modules_url);
    let local = local_modules_version();
    // A matching version marker is not enough: the bins can be missing while
    // the marker survives. Only skip the download when the expected files are
    // present; PawnIO verifies their signatures when they are loaded.
    if !modules_update_needed(local.as_deref(), latest_tag.as_deref()) && redetect_modules(amd) {
        tracing::info!(
            "PawnIO Modules already at latest ({})",
            latest_tag.as_deref().unwrap_or_default()
        );
        return Ok(());
    }
    download_and_extract_modules()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthenticodeOutcome {
    Valid,
    /// The file is not correctly signed, or not signed by the expected
    /// vendor: both refuse the DLL.
    Invalid,
    /// No verdict could be reached (verification tooling unavailable); also
    /// refuses the DLL, but is retried after the cache entry ages out.
    Unavailable,
}

/// Vendor identity the loader binds to, as leaf-certificate subject
/// attributes: the common name and organization of the code-signing
/// certificate the vendor publishes its PawnIO releases with.
///
/// A valid chain alone is not enough — any legitimately signed binary
/// (including a Microsoft-signed one) chains to a trusted root, so the
/// identity half is what turns "some trusted publisher" into "the PawnIO
/// publisher".
///
/// Maintenance point: when the vendor rotates its code-signing certificate
/// these constants must be updated in lockstep with the new release. Until
/// that update ships, the failure mode is deliberately conservative: the DLL
/// is reported as not valid and the UI shows the signature error state; no
/// unverified DLL is ever loaded.
const PINNED_SIGNER_COMMON_NAME: &str = "namazso.eu";
const PINNED_SIGNER_ORGANIZATION: &str = "namazso";

/// Compares extracted subject attributes against the pinned vendor identity.
///
/// Whole-attribute equality only, so no suffix or substring can impersonate
/// the vendor (`namazso.eu.evil`, `namazso.eu `, or
/// `evil namazso.eu` all fail). ASCII case is ignored because X.500
/// directory strings carry no case guarantee; no other normalization is
/// applied, so an unexpected spelling fails closed.
fn signer_identity_matches(common_name: &str, organization: &str) -> bool {
    common_name.eq_ignore_ascii_case(PINNED_SIGNER_COMMON_NAME)
        && organization.eq_ignore_ascii_case(PINNED_SIGNER_ORGANIZATION)
}

/// Subject attribute OIDs for the leaf certificate lookup below.
const OID_RDN_COMMON_NAME: &std::ffi::CStr = c"2.5.4.3";
const OID_RDN_ORGANIZATION: &std::ffi::CStr = c"2.5.4.10";

/// The leading pair of the PKCS#7 signer-info: issuer and serial number of
/// the certificate that produced the signature. Both signer-info revisions
/// start with Version, Issuer, SerialNumber, so reading only these two
/// blobs keeps the layout correct regardless of the revision that signed the
/// file, and `CryptMsgGetParam` guarantees the referenced bytes are copied
/// into the caller's buffer.
#[repr(C)]
struct SignerIssuerAndSerial {
    issuer: windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
    serial: windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
}

/// Cached Authenticode verdict for the loaded DLL. Clearable on purpose:
/// `reset_dll_fns` drops it so an upgraded DLL is re-verified instead of
/// inheriting the previous file's result. Unavailable verdicts are cached for
/// a short TTL so a failing PowerShell cannot be respawned on every CPU poll.
/// Only the combined verdict is ever stored: `Valid` in this cache always
/// means chain *and* vendor identity passed, so no entry can hold a
/// chain-only verdict.
static AUTHENTICODE: parking_lot::Mutex<
    Option<(std::path::PathBuf, AuthenticodeOutcome, std::time::Instant)>,
> = parking_lot::Mutex::new(None);

const AUTH_UNAVAILABLE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

fn unavailable_cache_fresh(checked_at: std::time::Instant) -> bool {
    checked_at.elapsed() < AUTH_UNAVAILABLE_TTL
}

/// Drops the cached Authenticode verdict. Called with the DLL pointers so an
/// upgraded DLL is re-verified on next load.
pub fn invalidate_authenticode() {
    *AUTHENTICODE.lock() = None;
}

fn cached_authenticode_status(p: &std::path::Path) -> Result<(), &'static str> {
    if let Some((cached_path, cached, checked_at)) = AUTHENTICODE.lock().as_ref()
        && cached_path == p
    {
        match cached {
            AuthenticodeOutcome::Valid => return Ok(()),
            AuthenticodeOutcome::Invalid => return Err("DLL authenticode not valid"),
            AuthenticodeOutcome::Unavailable => {
                if unavailable_cache_fresh(*checked_at) {
                    return Err("authenticode check failed");
                }
                // Expired: fall through and re-check instead of pinning a
                // transient failure until restart.
            }
        }
    }
    let checked_at = std::time::Instant::now();
    match check_authenticode(p) {
        AuthenticodeOutcome::Valid => {
            *AUTHENTICODE.lock() = Some((p.to_path_buf(), AuthenticodeOutcome::Valid, checked_at));
            Ok(())
        }
        AuthenticodeOutcome::Invalid => {
            *AUTHENTICODE.lock() =
                Some((p.to_path_buf(), AuthenticodeOutcome::Invalid, checked_at));
            Err("DLL authenticode not valid")
        }
        AuthenticodeOutcome::Unavailable => {
            *AUTHENTICODE.lock() = Some((
                p.to_path_buf(),
                AuthenticodeOutcome::Unavailable,
                checked_at,
            ));
            Err("authenticode check failed")
        }
    }
}

fn classify_authenticode_output(success: bool, stdout: &[u8]) -> AuthenticodeOutcome {
    if !success {
        return AuthenticodeOutcome::Unavailable;
    }
    let txt = String::from_utf8_lossy(stdout);
    let txt = txt.trim();
    if txt.eq_ignore_ascii_case("true") {
        AuthenticodeOutcome::Valid
    } else if txt.eq_ignore_ascii_case("false") {
        AuthenticodeOutcome::Invalid
    } else {
        AuthenticodeOutcome::Unavailable
    }
}

/// Full Authenticode gate for the DLL: the signature must chain to a trusted
/// root *and* come from the pinned vendor. `Valid` is only ever returned when
/// both halves passed, so a chain-only verdict cannot be cached or acted on.
fn check_authenticode(p: &std::path::Path) -> AuthenticodeOutcome {
    match check_signature_chain(p) {
        AuthenticodeOutcome::Valid => check_signer_identity(p),
        other => other,
    }
}

/// Chain half of the gate: asks the OS whether the file's signature is valid
/// against the system trust store. Says nothing about who signed, which is
/// why the vendor half exists.
fn check_signature_chain(p: &std::path::Path) -> AuthenticodeOutcome {
    let Some(powershell) = crate::util::powershell_exe() else {
        // No verdict can be reached without the tool: fail closed.
        warn!("System32 unresolved; the authenticode check cannot run");
        return AuthenticodeOutcome::Unavailable;
    };
    let mut command = std::process::Command::new(powershell);
    command.args([
        "-NoProfile",
        "-Command",
        &format!(
            "(Get-AuthenticodeSignature '{}').Status -eq 'Valid'",
            p.display().to_string().replace('\'', "''")
        ),
    ]);
    // Bound PowerShell: a hung AV/security hook must not occupy a blocking
    // thread indefinitely (EC dispatch shares the same blocking pool).
    match run_command_with_timeout(command, std::time::Duration::from_secs(10)) {
        Ok(out) => classify_authenticode_output(out.status.success(), &out.stdout),
        Err(_) => AuthenticodeOutcome::Unavailable,
    }
}

/// Vendor half of the gate: compares the leaf subject of the certificate that
/// actually produced the signature against the pinned vendor identity.
/// Attributes that cannot be read at all are `Unavailable` (a signature the
/// OS cannot describe is never a pass); attributes that read but do not match
/// are `Invalid`.
fn check_signer_identity(p: &std::path::Path) -> AuthenticodeOutcome {
    let (common_name, organization) = match file_signer_identity(p) {
        Ok(identity) => identity,
        Err(detail) => {
            warn!("PawnIO DLL signer identity unreadable: {detail}");
            return AuthenticodeOutcome::Unavailable;
        }
    };
    let matched = match (common_name.as_deref(), organization.as_deref()) {
        (Some(cn), Some(org)) => signer_identity_matches(cn, org),
        _ => false,
    };
    if matched {
        return AuthenticodeOutcome::Valid;
    }
    // The log keeps the file's own subject for forensics; the pinned identity
    // stays in the source constant and never reaches UI-facing text.
    warn!(
        "PawnIO DLL signer identity mismatch (leaf subject CN={common_name:?}, O={organization:?})"
    );
    AuthenticodeOutcome::Invalid
}

/// Subject common name and organization of the leaf certificate that signed
/// `p`, read from the file's own embedded PKCS#7 signature.
///
/// The signer certificate is resolved through the signature's issuer plus
/// serial number, never by scanning the embedded certificates for a familiar
/// name: a hostile file can embed the real vendor certificate as an extra
/// certificate inside its own signature, and only the signer-info binding
/// proves which certificate actually produced it.
///
/// A missing attribute stays `None` rather than defaulting to anything: the
/// caller then cannot confirm the vendor and refuses the DLL.
fn file_signer_identity(p: &std::path::Path) -> Result<(Option<String>, Option<String>), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_CONTENT_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CertCloseStore, CryptMemFree,
        CryptMsgClose, CryptQueryObject,
    };

    let wide: Vec<u16> = p
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut content_type = 0;
    let mut store = std::ptr::null_mut();
    let mut msg = std::ptr::null_mut();
    let mut context = std::ptr::null_mut();

    // SAFETY: `wide` is a NUL-terminated path that outlives the call; every
    // out pointer is a valid local the API writes into; the returned store,
    // message and context are released below on every path; no handle is
    // dereferenced here, only handed to further certificate APIs.
    unsafe {
        let queried = CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide.as_ptr() as *const core::ffi::c_void,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            std::ptr::null_mut(),
            &mut content_type,
            std::ptr::null_mut(),
            &mut store,
            &mut msg,
            &mut context,
        );
        let outcome = if queried == 0 {
            Err("file carries no embedded signature".to_string())
        } else if content_type != CERT_QUERY_CONTENT_PKCS7_SIGNED_EMBED
            || msg.is_null()
            || store.is_null()
        {
            Err("unexpected embedded signature layout".to_string())
        } else {
            signer_identity_from_message(store, msg)
        };
        if !context.is_null() {
            CryptMemFree(context);
        }
        if !msg.is_null() {
            CryptMsgClose(msg);
        }
        if !store.is_null() {
            CertCloseStore(store, 0);
        }
        outcome
    }
}

/// Signing certificate's subject attributes, read from an open PKCS#7 message
/// and the certificate store that was extracted with it.
///
/// SAFETY: `store` and `msg` must be the live handles of a successful
/// `CryptQueryObject` on an embedded signed message and must stay open for
/// the whole call: the message owns the memory the returned structure
/// pointers refer to.
unsafe fn signer_identity_from_message(
    store: *mut core::ffi::c_void,
    msg: *mut core::ffi::c_void,
) -> Result<(Option<String>, Option<String>), String> {
    use std::ptr;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CONTEXT, CERT_FIND_SUBJECT_CERT, CERT_INFO, CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM,
        CertFindCertificateInStore, CertFreeCertificateContext, CryptMsgGetParam,
        PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    let mut size: u32 = 0;
    // SAFETY: `msg` is a live message handle (caller contract) and a null
    // data pointer with a live size out-parameter is the documented
    // size-query form of this call.
    let sized =
        unsafe { CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, ptr::null_mut(), &mut size) };
    if sized == 0 || size == 0 {
        return Err("signer info not readable".to_string());
    }
    // Second call copies the structure plus everything it points to, so the
    // buffer below owns all bytes the returned pointers address.
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is `size` bytes and the API copies the structure and its
    // referenced data into that buffer.
    let copied = unsafe {
        CryptMsgGetParam(
            msg,
            CMSG_SIGNER_INFO_PARAM,
            0,
            buf.as_mut_ptr() as *mut _,
            &mut size,
        )
    };
    if copied == 0 {
        return Err("signer info not readable".to_string());
    }
    let head_at = std::mem::offset_of!(CMSG_SIGNER_INFO, Issuer);
    let head_len = std::mem::size_of::<SignerIssuerAndSerial>();
    if (size as usize) < head_at + head_len {
        return Err("signer info truncated".to_string());
    }
    // SAFETY: `buf` holds `size` bytes and the read is bounded by the check
    // above; the copied blob pointers address bytes inside `buf`, which
    // outlives the certificate lookup below.
    let head =
        unsafe { ptr::read_unaligned(buf.as_ptr().add(head_at) as *const SignerIssuerAndSerial) };
    let mut lookup: CERT_INFO = unsafe { std::mem::zeroed() };
    lookup.Issuer = head.issuer;
    lookup.SerialNumber = head.serial;

    // SAFETY: `store` is live per the caller contract, `lookup` only borrows
    // `buf`, and the returned certificate context is freed before returning.
    let cert = unsafe {
        CertFindCertificateInStore(
            store,
            PKCS_7_ASN_ENCODING | X509_ASN_ENCODING,
            0,
            CERT_FIND_SUBJECT_CERT,
            &lookup as *const CERT_INFO as *const core::ffi::c_void,
            ptr::null(),
        )
    };
    if cert.is_null() {
        return Err("signing certificate not present in the signature".to_string());
    }
    let identity = unsafe { cert_subject_attributes(cert) };
    // SAFETY: `cert` came from CertFindCertificateInStore and is not used
    // after this call.
    unsafe { CertFreeCertificateContext(cert as *const CERT_CONTEXT) };
    identity
}

/// Common name and organization of a certificate context's subject.
///
/// SAFETY: `cert` must be a live certificate context that is not freed until
/// this call returns.
unsafe fn cert_subject_attributes(
    cert: *const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT,
) -> Result<(Option<String>, Option<String>), String> {
    // SAFETY: both calls inherit the caller contract that `cert` stays live
    // until this function returns.
    let common_name = unsafe { cert_subject_attribute(cert, OID_RDN_COMMON_NAME) };
    let organization = unsafe { cert_subject_attribute(cert, OID_RDN_ORGANIZATION) };
    if common_name.is_none() && organization.is_none() {
        return Err("subject attributes not readable".to_string());
    }
    Ok((common_name, organization))
}

/// One subject attribute of a certificate, named by its OID.
///
/// SAFETY: `cert` must be a live certificate context; `oid` must be a
/// NUL-terminated ASCII OID string as the API requires.
unsafe fn cert_subject_attribute(
    cert: *const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT,
    oid: &std::ffi::CStr,
) -> Option<String> {
    use windows_sys::Win32::Security::Cryptography::{CERT_NAME_ATTR_TYPE, CertGetNameStringW};

    // Two-phase call: a null buffer asks for the required length, including
    // the terminating NUL. Zero means the attribute is not present.
    let need = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_ATTR_TYPE,
            0,
            oid.as_ptr() as *const core::ffi::c_void,
            std::ptr::null_mut(),
            0,
        )
    };
    if need <= 1 || need > 4096 {
        return None;
    }
    let mut buf = vec![0u16; need as usize];
    let written = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_ATTR_TYPE,
            0,
            oid.as_ptr() as *const core::ffi::c_void,
            buf.as_mut_ptr(),
            need,
        )
    };
    if written == 0 || written > need {
        return None;
    }
    // `written` includes the terminating NUL; an inner NUL truncates the
    // value, which then cannot match the pinned identity.
    let keep = (written - 1) as usize;
    let end = buf[..keep].iter().position(|c| *c == 0).unwrap_or(keep);
    Some(String::from_utf16_lossy(&buf[..end]))
}

/// Canonicalize returns verbatim `\\?\` paths; strip the prefix first or the
/// prefix comparison in `dll_path_policy` always fails.
fn strip_verbatim(s: &str) -> String {
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        return rest.to_string();
    }
    s.to_string()
}

/// Path-anchoring policy for the canonicalized DLL path: the file must be
/// exactly `<ProgramFiles>\PawnIO\PawnIOLib.dll`. `canon == None` means the
/// OS could not resolve a final path and is refused; `known_pf == None`
/// only skips the prefix half (the suffix is still required). Kept separate
/// from `verify_dll_path` so the policy is unit-testable with synthetic
/// paths, and so the Authenticode-only debug bypass can never relax it.
fn dll_path_policy(
    canon: Option<&std::path::Path>,
    known_pf: Option<&std::path::Path>,
) -> Result<(), &'static str> {
    let canon = canon.ok_or("cannot canonicalize DLL path")?;
    let canon_str = strip_verbatim(&canon.to_string_lossy().to_lowercase()).replace('/', "\\");
    let suffix = "\\pawnio\\pawniolib.dll";
    // Reconstruct expected prefix from the OS-known Program Files when available.
    let prefix_ok = known_pf.map(|pf| {
        let mut pre = pf.to_string_lossy().to_lowercase().replace('/', "\\");
        if !pre.ends_with('\\') {
            pre.push('\\');
        }
        canon_str.starts_with(&pre)
    });
    if !canon_str.ends_with(suffix) || prefix_ok == Some(false) {
        return Err("DLL path mismatch");
    }
    Ok(())
}

/// Verifies DLL is at expected location and not a symlink/reparse point before loading.
fn verify_dll_path() -> Result<(), &'static str> {
    let p = resolved_dll_path();
    // Must exist and not be a symlink
    let meta = std::fs::symlink_metadata(&p).map_err(|_| "PawnIO not installed")?;
    if meta.file_type().is_symlink() {
        warn!("PawnIO DLL is a symlink, refusing to load: {}", p.display());
        return Err("DLL is symlink");
    }
    // Canonicalize and require the exact <ProgramFiles>\PawnIO\PawnIOLib.dll
    // suffix instead of a loose substring match. Failing to canonicalize is
    // itself a refusal: without the OS-resolved final path the anchor below
    // cannot be checked, and a symbolic link or mount point could send the
    // load anywhere while every check silently passes.
    match std::fs::canonicalize(&p) {
        Ok(canon) => {
            if let Err(e) = dll_path_policy(Some(&canon), known_program_files().as_deref()) {
                warn!("PawnIO DLL canonical path unexpected: {}", canon.display());
                return Err(e);
            }
        }
        Err(e) => {
            warn!(
                "cannot canonicalize PawnIO DLL path ({}): {}",
                e,
                p.display()
            );
            return Err("cannot canonicalize DLL path");
        }
    }
    // Authenticode check: chain validity via PowerShell
    // Get-AuthenticodeSignature, then the vendor identity of the actual
    // signer (cached until the next DLL reset).
    // Fail-closed: PowerShell missing, command failure, or unexpected output
    // all refuse the DLL. Developers with a self-signed test DLL must set
    // FRAMEWORK_ALLOW_UNSIGNED_PAWNIO=1 explicitly.
    let authenticode = cached_authenticode_status(&p);
    match authenticode {
        Ok(()) => {}
        Err(e) => {
            // Unsigned bypass is debug-only: a release binary must never
            // let an env var disable signature enforcement, otherwise any
            // same-user attacker can set it and load an unsigned DLL.
            #[cfg(debug_assertions)]
            let bypass_allowed = std::env::var_os("FRAMEWORK_ALLOW_UNSIGNED_PAWNIO").is_some();
            #[cfg(not(debug_assertions))]
            let bypass_allowed = false;
            if !bypass_allowed {
                warn!(
                    "PawnIO DLL authenticode check failed ({}): {}",
                    e,
                    p.display()
                );
                return Err(e);
            }
            warn!(
                "FRAMEWORK_ALLOW_UNSIGNED_PAWNIO set (debug only); loading DLL despite authenticode failure ({}): {}",
                e,
                p.display()
            );
        }
    }
    // Hash pin: ensure DLL is not zero/truncated and log hash for audit
    if let Ok(bytes) = std::fs::read(&p) {
        if bytes.len() < 10_000 {
            warn!("PawnIO DLL unusually small: {} bytes", bytes.len());
            return Err("DLL too small");
        }
        // log hash for manual pinning; no hard pin yet to allow PawnIO updates
        tracing::debug!("PawnIO DLL sha256: {}", sha256_hex(&bytes));
    }
    Ok(())
}

/// Initializes DLL function pointers (reinitializable).
fn init_dll_fns() -> Result<(), &'static str> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW};

    // Single lock closes the check-then-load race between concurrent first calls.
    let _init = DLL_INIT_LOCK.lock();
    if DLL_OPEN.lock().is_some() {
        return Ok(()); // already initialized
    }

    verify_dll_path()?;

    let resolved = resolved_dll_path();
    let wide: Vec<u16> = resolved
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // Restrict DLL search to the DLL's own directory + System32 to prevent side-loading.
    const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x00000100;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x00000800;
    // SAFETY: `wide` is the NUL-terminated path that verify_dll_path just
    // accepted; a null file handle is required for this flag set, and the
    // search flags bound the load; null (failure) is handled below.
    let dll = unsafe {
        LoadLibraryExW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if dll.is_null() {
        return Err("PawnIO not installed");
    }

    // SAFETY: `dll` is non-null (checked above), so GetProcAddress either
    // yields an address in this module or None (each miss frees the module
    // and returns early); the transmutes are sound because the const
    // assertions below pin FARPROC's size to each Pawnio* fn-pointer type,
    // whose signatures mirror the PawnIOLib C ABI (see the type aliases).
    unsafe {
        // Transmute FARPROC safely with size assertions for each target type.
        const _: () = assert!(
            std::mem::size_of::<PawnioOpen>()
                == std::mem::size_of::<windows_sys::Win32::Foundation::FARPROC>()
        );
        const _: () = assert!(
            std::mem::size_of::<PawnioLoad>()
                == std::mem::size_of::<windows_sys::Win32::Foundation::FARPROC>()
        );
        const _: () = assert!(
            std::mem::size_of::<PawnioExecute>()
                == std::mem::size_of::<windows_sys::Win32::Foundation::FARPROC>()
        );
        const _: () = assert!(
            std::mem::size_of::<PawnioClose>()
                == std::mem::size_of::<windows_sys::Win32::Foundation::FARPROC>()
        );
        let addr = GetProcAddress(dll, c"pawnio_open".as_ptr() as *const u8).ok_or_else(|| {
            FreeLibrary(dll);
            "pawnio_open not found"
        })?;
        let open: PawnioOpen = std::mem::transmute(addr);
        let addr = GetProcAddress(dll, c"pawnio_load".as_ptr() as *const u8).ok_or_else(|| {
            FreeLibrary(dll);
            "pawnio_load not found"
        })?;
        let load: PawnioLoad = std::mem::transmute(addr);
        let addr =
            GetProcAddress(dll, c"pawnio_execute".as_ptr() as *const u8).ok_or_else(|| {
                FreeLibrary(dll);
                "pawnio_execute not found"
            })?;
        let exec: PawnioExecute = std::mem::transmute(addr);
        let addr = GetProcAddress(dll, c"pawnio_close".as_ptr() as *const u8).ok_or_else(|| {
            FreeLibrary(dll);
            "pawnio_close not found"
        })?;
        let close: PawnioClose = std::mem::transmute(addr);
        *DLL_MODULE.lock() = Some(dll as isize);
        *DLL_OPEN.lock() = Some(open);
        *DLL_LOAD.lock() = Some(load);
        *DLL_EXEC.lock() = Some(exec);
        *DLL_CLOSE.lock() = Some(close);
    }
    Ok(())
}

/// Resets DLL function pointers so next call to init_dll_fns re-loads from disk.
/// Called after PawnIO upgrade to pick up the new DLL.
///
/// Deliberately does NOT FreeLibrary the old image: outstanding
/// PawnioHandles hold copied function pointers that may still be in use on
/// another thread, and unloading under them is use-after-free. The stale
/// mapping leaks until process exit; upgrades are rare user-initiated
/// events, so one mapping per upgrade is negligible and always safe.
pub fn reset_dll_fns() {
    let _init = DLL_INIT_LOCK.lock();
    // Drop the module record without unloading: the image stays mapped for
    // any in-flight users. Re-init below overwrites it with the new image.
    *DLL_MODULE.lock() = None;
    *DLL_OPEN.lock() = None;
    *DLL_LOAD.lock() = None;
    *DLL_EXEC.lock() = None;
    *DLL_CLOSE.lock() = None;
    invalidate_pawnio_version();
    invalidate_authenticode();
}

/// Opens PawnIO handle and loads module blob.
pub(super) fn open_handle(blob: &[u8]) -> Result<PawnioHandle, &'static str> {
    init_dll_fns()?;

    let mut handle: HANDLE = std::ptr::null_mut();
    let open = DLL_OPEN.lock().ok_or("PawnIO DLL not initialized")?;
    // SAFETY: `open` is the pawnio_open entry of the verified loaded DLL and
    // &mut handle is a local out pointer that outlives the call; both the
    // HRESULT and the written handle are checked immediately below.
    let hr = unsafe { open(&mut handle) };
    if hr < 0 || handle.is_null() {
        warn!("pawnio_open returned hr=0x{:X} handle={:?}", hr, handle);
        return Err("pawnio_open failed");
    }

    let load = DLL_LOAD.lock().ok_or("PawnIO DLL not initialized")?;
    // SAFETY: `handle` is the non-null handle from pawnio_open above (the
    // failure path returned), and `blob.as_ptr()`/`blob.len()` describe the
    // same live slice; the HRESULT is checked right below, and the failure
    // branch closes the handle so it is never leaked or double-closed.
    let hr = unsafe { load(handle, blob.as_ptr(), blob.len()) };
    if hr < 0 {
        warn!("pawnio_load returned hr=0x{:X}", hr);
        let close = DLL_CLOSE.lock().ok_or("PawnIO DLL not initialized")?;
        // SAFETY: `handle` was opened above and never wrapped in a
        // PawnioHandle on this failure path, so this is the single close of
        // a handle still uniquely owned here.
        unsafe { close(handle) };
        if hr as u32 == 0xC000_0428 {
            return Err("PawnIO rejected the module signature");
        }
        return Err("pawnio_load failed");
    }

    let exec_fn = DLL_EXEC.lock().ok_or("PawnIO DLL not initialized")?;
    let close_fn = DLL_CLOSE.lock().ok_or("PawnIO DLL not initialized")?;
    Ok(PawnioHandle {
        handle,
        exec_fn,
        close_fn,
    })
}

/// Executes named IOCTL in loaded module.
/// Why a PawnIO module call did not produce a value.
///
/// Kept as a type rather than a message string because the two cases call for
/// different advice: a rejected call usually means the module or driver is not
/// what the caller expected, while a short read means the module answered with
/// a different buffer size than requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoctlFailure {
    /// The module returned a non-zero HRESULT.
    Failed,
    /// The module succeeded but wrote fewer bytes than requested, so the output
    /// buffer is stale and must not be used.
    ShortRead,
}

/// Executes a PawnIO module function through the open handle.
pub(super) fn exec_ioctl(
    handle: &PawnioHandle,
    name: &str,
    inputs: &[u64],
    outputs: &mut [u64],
) -> Result<usize, IoctlFailure> {
    let name_c = CString::new(name).map_err(|_| IoctlFailure::Failed)?;
    let mut return_size: usize = 0;

    // SAFETY: exec_fn came from the same DLL that minted handle.handle, and
    // name_c is a NUL-terminated CString; input/output pointers stay valid
    // for the call and their lengths are the slices' own; the HRESULT and
    // the written byte count are gated below so a short write is never
    // treated as valid output.
    let hr = unsafe {
        (handle.exec_fn)(
            handle.handle,
            name_c.as_ptr() as *const u8,
            inputs.as_ptr(),
            inputs.len(),
            outputs.as_mut_ptr(),
            outputs.len(),
            &mut return_size,
        )
    };

    if hr != 0 {
        return Err(IoctlFailure::Failed);
    }
    // Short write leaves buffer stale; must not be treated as valid.
    if return_size != outputs.len() {
        return Err(IoctlFailure::ShortRead);
    }
    Ok(return_size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::process::ExitStatusExt;

    #[test]
    fn run_command_with_timeout_captures_output() {
        let mut command = std::process::Command::new(
            crate::util::system32_exe("cmd.exe").expect("System32 must resolve on Windows"),
        );
        command.args(["/c", "echo hello"]);
        let output =
            run_command_with_timeout(command, std::time::Duration::from_secs(5)).expect("run");
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("hello"));
    }

    #[test]
    fn winget_package_version_parses_numeric_components() {
        assert_eq!(
            winget_package_version("Microsoft.DesktopAppInstaller_1.27.430.0_x64__8wekyb3d8bbwe"),
            Some(vec![1, 27, 430, 0])
        );
        assert_eq!(
            winget_package_version("Microsoft.DesktopAppInstaller"),
            None
        );
        assert_eq!(
            winget_package_version("Microsoft.DesktopAppInstaller_x.y_z"),
            None
        );
    }

    #[test]
    fn invalidate_authenticode_clears_the_cache() {
        // White-box: the whole point of Mutex<Option<…>> over OnceLock is
        // clearability, so pin that property directly. No PowerShell runs.
        *AUTHENTICODE.lock() = Some((
            std::path::PathBuf::from("test.dll"),
            AuthenticodeOutcome::Valid,
            std::time::Instant::now(),
        ));
        invalidate_authenticode();
        assert!(AUTHENTICODE.lock().is_none());
    }

    #[test]
    fn unavailable_authenticode_cache_expires() {
        assert!(super::unavailable_cache_fresh(std::time::Instant::now()));
        assert!(!super::unavailable_cache_fresh(
            std::time::Instant::now()
                - super::AUTH_UNAVAILABLE_TTL
                - std::time::Duration::from_secs(1)
        ));
    }

    #[test]
    fn authenticode_output_classification_only_caches_definitive_results() {
        assert_eq!(
            classify_authenticode_output(true, b"True\r\n"),
            AuthenticodeOutcome::Valid
        );
        assert_eq!(
            classify_authenticode_output(true, b"False"),
            AuthenticodeOutcome::Invalid
        );
        assert_eq!(
            classify_authenticode_output(false, b"True"),
            AuthenticodeOutcome::Unavailable
        );
        assert_eq!(
            classify_authenticode_output(true, b""),
            AuthenticodeOutcome::Unavailable
        );
    }

    fn test_output(code: u32, stdout: &str, stderr: &str) -> std::process::Output {
        std::process::Output {
            status: std::process::ExitStatus::from_raw(code),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[test]
    fn winget_success_wins_over_text() {
        // Exit status decides first: even confusing text cannot flip success.
        assert_eq!(
            classify_winget_output(&test_output(0, "No package found", "")),
            WingetOutcome::Success
        );
    }

    #[test]
    fn winget_up_to_date_signals() {
        assert_eq!(
            classify_winget_output(&test_output(1, "No available upgrade found", "")),
            WingetOutcome::UpToDate
        );
        assert_eq!(
            classify_winget_output(&test_output(1, "", "already installed")),
            WingetOutcome::UpToDate
        );
    }

    #[test]
    fn winget_missing_package_signals() {
        assert_eq!(
            classify_winget_output(&test_output(1, "No installed package found", "")),
            WingetOutcome::NotInstalled
        );
        assert_eq!(
            classify_winget_output(&test_output(1, "", "not recognized as an internal command")),
            WingetOutcome::NotInstalled
        );
    }

    #[test]
    fn winget_unknown_output_is_failure_with_detail() {
        // Localized or unexpected text must not be mistaken for success; the
        // raw detail is preserved for the error message.
        match classify_winget_output(&test_output(1, "既に最新です", "")) {
            WingetOutcome::Failed(detail) => assert!(detail.contains("既に最新です")),
            other => panic!("expected Failed, got {other:?}"),
        }
        match classify_winget_output(&test_output(1, "", "")) {
            WingetOutcome::Failed(detail) => assert!(detail.contains("exit code")),
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn dll_path_policy_refuses_missing_canonical_path() {
        let pf = std::path::Path::new(r"C:\Program Files");
        assert_eq!(
            dll_path_policy(None, Some(pf)),
            Err("cannot canonicalize DLL path")
        );
    }

    #[test]
    fn dll_path_policy_refuses_wrong_suffix() {
        let pf = std::path::Path::new(r"C:\Program Files");
        let canon = std::path::Path::new(r"C:\Program Files\PawnIO\evil.dll");
        assert_eq!(
            dll_path_policy(Some(canon), Some(pf)),
            Err("DLL path mismatch")
        );
    }

    #[test]
    fn dll_path_policy_refuses_wrong_prefix() {
        let pf = std::path::Path::new(r"C:\Program Files");
        // Exact suffix, wrong parent: a copy planted elsewhere on disk.
        let canon = std::path::Path::new(r"D:\Games\PawnIO\PawnIOLib.dll");
        assert_eq!(
            dll_path_policy(Some(canon), Some(pf)),
            Err("DLL path mismatch")
        );
    }

    #[test]
    fn dll_path_policy_accepts_expected_location() {
        let pf = std::path::Path::new(r"C:\Program Files");
        let canon = std::path::Path::new(r"C:\Program Files\PawnIO\PawnIOLib.dll");
        assert_eq!(dll_path_policy(Some(canon), Some(pf)), Ok(()));
        // Canonicalize hands back verbatim \\?\ paths and mixed case.
        let verbatim = std::path::Path::new(r"\\?\C:\PROGRAM FILES\PawnIO\pawniolib.dll");
        assert_eq!(dll_path_policy(Some(verbatim), Some(pf)), Ok(()));
        // Unknown Program Files (query failed) still requires the suffix.
        let elsewhere = std::path::Path::new(r"\\?\D:\Other\PawnIO\PawnIOLib.dll");
        assert_eq!(dll_path_policy(Some(elsewhere), None), Ok(()));
        let wrong = std::path::Path::new(r"\\?\D:\Other\PawnIO\evil.dll");
        assert_eq!(dll_path_policy(Some(wrong), None), Err("DLL path mismatch"));
    }

    #[test]
    fn resolved_dll_path_ignores_the_program_files_environment_variable() {
        // Direct evidence that the environment fallback is gone: a planted
        // `<ProgramW6432>\PawnIO\PawnIOLib.dll` exists on disk (the old
        // fallback would have returned it), and resolution must still ignore it.
        let dir = tempfile::tempdir().expect("temp dir");
        let planted = dir.path().join("PawnIO");
        std::fs::create_dir_all(&planted).expect("create planted dir");
        std::fs::write(planted.join("PawnIOLib.dll"), b"not the real dll").expect("plant file");

        let key = "ProgramW6432";
        let guard = crate::util::env_lock();
        let previous = std::env::var_os(key);
        unsafe { std::env::set_var(key, dir.path()) };
        let resolved = resolved_dll_path();
        match previous {
            Some(value) => unsafe { std::env::set_var(key, value) },
            None => unsafe { std::env::remove_var(key) },
        }
        drop(guard);

        assert!(
            !resolved.starts_with(dir.path()),
            "environment-redirected Program Files was honoured: {resolved:?}"
        );
        assert_eq!(
            resolved
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.to_ascii_lowercase()),
            Some("pawniolib.dll".to_string())
        );
    }

    #[test]
    fn signer_identity_matching_is_whole_attribute_only() {
        // Exact pinned identity passes.
        assert!(signer_identity_matches("namazso.eu", "namazso"));
        // ASCII case is not something X.500 names can be relied on for.
        assert!(signer_identity_matches("NAMAZSO.EU", "Namazso"));
        // Suffix, prefix, embedded and padded spoofs must fail: only a whole
        // attribute match counts.
        assert!(!signer_identity_matches("namazso.eu.evil", "namazso"));
        assert!(!signer_identity_matches("evil.namazso.eu", "namazso"));
        assert!(!signer_identity_matches("namazso.eu.org", "namazso"));
        assert!(!signer_identity_matches(" namazso.eu", "namazso"));
        assert!(!signer_identity_matches("namazso.eu ", "namazso"));
        assert!(!signer_identity_matches("namazso.e", "namazso"));
        // Either attribute alone is not enough.
        assert!(!signer_identity_matches(
            "namazso.eu",
            "Other Publisher GmbH"
        ));
        assert!(!signer_identity_matches("Some Other Name", "namazso"));
        // An absent or empty subject is never a match.
        assert!(!signer_identity_matches("", ""));
    }

    /// A Microsoft-signed system binary: valid chain, wrong publisher.
    fn foreign_signed_system_file() -> Option<std::path::PathBuf> {
        crate::util::system32_exe("kernel32.dll").filter(|p| p.is_file())
    }

    #[test]
    fn valid_chain_from_a_foreign_publisher_is_refused() {
        // "Chains to a trusted root" must not be enough: this file is signed
        // by Microsoft, whose chain validates on every Windows install.
        let Some(path) = foreign_signed_system_file() else {
            eprintln!("skipping: no Microsoft-signed system binary found to test against");
            return;
        };
        let (common_name, organization) = file_signer_identity(&path)
            .unwrap_or_else(|e| panic!("{} should expose its signer: {e}", path.display()));
        assert!(
            !signer_identity_matches(
                common_name.as_deref().unwrap_or_default(),
                organization.as_deref().unwrap_or_default()
            ),
            "system file signer unexpectedly matches the pinned vendor: {common_name:?} / {organization:?}"
        );
        assert_eq!(check_signer_identity(&path), AuthenticodeOutcome::Invalid);
        assert_ne!(
            check_authenticode(&path),
            AuthenticodeOutcome::Valid,
            "a foreign-publisher file must never reach the accepted state"
        );
    }

    #[test]
    fn installed_pawnio_dll_passes_the_full_gate() {
        // File-level signature verification of the installed release; no
        // hardware is touched. A missing file is a reported skip, never a
        // silent pass.
        let path = resolved_dll_path();
        if !path.is_file() {
            eprintln!(
                "skipping: PawnIO DLL not installed at {} - vendor identity path untested",
                path.display()
            );
            return;
        }
        assert_eq!(
            check_signer_identity(&path),
            AuthenticodeOutcome::Valid,
            "{} failed the vendor identity check",
            path.display()
        );
        assert_eq!(
            check_authenticode(&path),
            AuthenticodeOutcome::Valid,
            "{} failed the combined gate",
            path.display()
        );
    }
}
