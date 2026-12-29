use parking_lot::RwLock;
use std::sync::Arc;

/// Clones inner Arc under read lock.
///
/// Guard discipline (repo-wide rule for every parking_lot lock): a lock
/// guard must not leave the thread that created it and must never be held
/// across an `.await`. Nothing in the type system stops either one, so
/// correctness here is discipline, not compiler-enforced: both helpers
/// below acquire, use, and drop the guard within one synchronous call,
/// and callers must keep that contract so no hardware writer or UI
/// thread waits on a lock parked inside a suspended future.
pub fn read_lock<T>(lock: &Arc<RwLock<Arc<T>>>) -> Arc<T> {
    Arc::clone(&lock.read())
}

/// Executes closure under write lock on Arc<RwLock<Arc<T>>>.
///
/// Same guard discipline as [`read_lock`]: the guard stays on this thread
/// and dies before this call returns.
pub fn with_write_lock<T, R>(lock: &Arc<RwLock<Arc<T>>>, f: impl FnOnce(&mut Arc<T>) -> R) -> R {
    f(&mut lock.write())
}

/// Current wall-clock time in ms since UNIX epoch.
pub fn current_time_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Monotonic ms since process start; immune to wall-clock adjustments.
pub fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let start = *START.get_or_init(std::time::Instant::now);
    start.elapsed().as_millis() as u64
}

/// Absolute path to an exe under `%SystemRoot%\System32`, or `None` when the
/// OS cannot name the System32 directory.
///
/// An elevated process must never resolve system tools from PATH or from
/// attacker-controlled env: any user-writable directory earlier in PATH
/// would win the lookup, and a spoofed SystemRoot would redirect every
/// tool. The OS-known System32 directory is therefore the only source and
/// the result is validated to be that directory. There is no environment
/// fallback and no hard-coded drive: a caller that gets `None` must fail its
/// own operation, not guess a path.
/// (winget is intentionally excluded: it is a store-managed execution
/// alias with a versioned path, not a System32 binary.)
pub fn system32_exe(name: &str) -> Option<std::path::PathBuf> {
    // The only accepted source: GetSystemDirectoryW, which cannot be
    // spoofed through the environment the way getenv would allow.
    system32_exe_in(windows_system32_dir().as_deref(), name)
}

/// Pure half of [`system32_exe`]: takes the already-resolved System32
/// directory (or `None` when the OS query failed) and joins the tool name.
/// Split out so the failure half is unit-testable without touching any
/// global state, and so no path through it can read an environment variable.
fn system32_exe_in(dir: Option<&std::path::Path>, name: &str) -> Option<std::path::PathBuf> {
    let dir = dir?;
    // Sanity: must be a System32 directory or refuse.
    if !dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("System32"))
    {
        return None;
    }
    Some(dir.join(name))
}

fn windows_system32_dir() -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    // MAX_PATH-sized buffer is enough for the system directory.
    let mut buf = vec![0u16; 260];
    // SAFETY: GetSystemDirectoryW writes up to the buffer length and
    // returns the length excluding nul; no other global state is touched.
    let len = unsafe {
        windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(
            buf.as_mut_ptr(),
            buf.len() as u32,
        )
    };
    if len == 0 || (len as usize) >= buf.len() {
        tracing::warn!("GetSystemDirectoryW failed; system tool callers must fail closed");
        return None;
    }
    let os = std::ffi::OsString::from_wide(&buf[..len as usize]);
    Some(std::path::PathBuf::from(os))
}

/// Absolute path to Windows PowerShell 5.1, or `None` when the System32
/// directory cannot be resolved and PowerShell-dependent work must fail
/// closed. Note it does NOT live in the System32 root but in
/// WindowsPowerShell\v1.0: pinning a bare "powershell.exe" under System32
/// breaks the call, and fail-closed checks (e.g. Authenticode) then refuse
/// to run at all.
pub fn powershell_exe() -> Option<std::path::PathBuf> {
    system32_exe(r"WindowsPowerShell\v1.0\powershell.exe")
}

/// [`system32_exe`] with the `String` error flavor the command-running paths
/// use, so an unresolved System32 becomes an explicit operation failure rather
/// than a silently wrong or guessed path.
pub fn system32_tool(name: &str) -> Result<std::path::PathBuf, String> {
    system32_exe(name).ok_or_else(|| {
        format!("cannot resolve {name}: the system directory could not be determined")
    })
}

/// [`powershell_exe`] with the `String` error flavor.
pub fn powershell_tool() -> Result<std::path::PathBuf, String> {
    powershell_exe().ok_or_else(|| {
        "cannot resolve Windows PowerShell: the system directory could not be determined"
            .to_string()
    })
}

/// Hard cap for config/BIOS snapshots; both are small TOML documents. The
/// elevated app must not be made to allocate an arbitrary user-sized file.
const MAX_VALIDATED_FILE_BYTES: u64 = 1024 * 1024;

/// Reads a regular file through one validated handle. Rejects reparse points,
/// directories and files with multiple hard links before reading any data.
pub(crate) fn read_validated_file_bytes(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        OPEN_EXISTING,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is null-terminated and lives until the handle is no
    // longer needed; the result is checked against INVALID_HANDLE_VALUE.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: handle is the fresh, otherwise-unowned CreateFileW handle
    // checked above; File takes sole ownership of it from here on.
    let file = unsafe { std::fs::File::from_raw_handle(handle) };
    // SAFETY: BY_HANDLE_FILE_INFORMATION is plain integer data, so zeroed
    // bytes are a valid value; the call below fills it before use.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the raw handle is owned by `file` and `info` is writable;
    // the call only writes `info`, and only on success.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to read a reparse point",
        ));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to read a directory",
        ));
    }
    if info.nNumberOfLinks > 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to read a file with multiple hard links",
        ));
    }
    let size = ((info.nFileSizeHigh as u64) << 32) | info.nFileSizeLow as u64;
    if size > MAX_VALIDATED_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "refusing to read an oversized file",
        ));
    }
    let mut content = Vec::with_capacity(size.min(64 * 1024) as usize);
    file.take(MAX_VALIDATED_FILE_BYTES + 1)
        .read_to_end(&mut content)?;
    if content.len() as u64 > MAX_VALIDATED_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file grew beyond the size limit while reading",
        ));
    }
    Ok(content)
}

pub(crate) fn read_validated_file(path: &std::path::Path) -> std::io::Result<String> {
    let bytes = read_validated_file_bytes(path)?;
    String::from_utf8(bytes).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Serialized CPU power operation mutex to prevent concurrent Apply/Reset/Sync races.
pub fn cpu_power_mutex() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub const EC_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(1500);
pub const PAWNIO_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(2000);
/// Sync-changing operations do stop-sync + write/refresh + start-sync, so
/// they get more headroom than a single PawnIO read.
pub const PAWNIO_SYNC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// PawnIO install/upgrade and Modules download may take 30s+ (winget + UAC + network)
pub const PAWNIO_INSTALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Runs blocking task with timeout; maps JoinError and timeout to String.
/// Note: on timeout the blocking thread continues until completion (tokio pool reuses threads,
/// bounded by max_blocking_threads=8). Caller should treat timeout as failure and reset EC if repeated.
pub async fn spawn_blocking_with_timeout<F, T>(
    timeout: std::time::Duration,
    task: F,
) -> Result<T, String>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    match tokio::time::timeout(timeout, tokio::task::spawn_blocking(task)).await {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(join_err)) => Err(format!("Task panicked: {}", join_err)),
        Err(_) => Err(format!("Hardware I/O timed out after {:?}", timeout)),
    }
}

/// Serializes tests that mutate the process environment.
///
/// `std::env::set_var` is `unsafe` because another thread reading the
/// environment at the same time is a data race; the tests below that need a
/// spoofed value hold this lock for the whole set/call/restore window and
/// never spawn work that reads env while holding it.
#[cfg(test)]
pub(crate) fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    static ENV: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ENV.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn current_time_ms_returns_positive_value() {
        let ts = current_time_ms();
        assert!(ts > 0);
    }

    #[test]
    fn pinned_system_tools_exist() {
        // Guards the System32 pinning: a wrong subpath fails at runtime
        // (powershell.exe is NOT in the System32 root, which once broke
        // the Authenticode check and fail-closed refused the PawnIO DLL).
        for name in ["schtasks.exe", "curl.exe", "tar.exe"] {
            assert!(
                system32_exe(name).is_some_and(|p| p.exists()),
                "{name} missing"
            );
        }
        assert!(
            powershell_exe().is_some_and(|p| p.exists()),
            "powershell missing"
        );
    }

    #[test]
    fn system32_exe_in_refuses_when_the_os_query_failed() {
        // The failure half of the OS query: no path may be invented, so the
        // caller is handed None and must fail its own operation.
        assert_eq!(system32_exe_in(None, "schtasks.exe"), None);
    }

    #[test]
    fn system32_exe_in_refuses_non_system32_directories() {
        let ok = std::path::Path::new(r"C:\Windows\System32");
        assert_eq!(
            system32_exe_in(Some(ok), "curl.exe"),
            Some(std::path::PathBuf::from(r"C:\Windows\System32\curl.exe"))
        );
        // Case-insensitive directory name is still System32.
        let upper = std::path::Path::new(r"C:\WINDOWS\SYSTEM32");
        assert!(system32_exe_in(Some(upper), "curl.exe").is_some());
        // Anything else (spoofed/redirected OS answer) is refused.
        assert_eq!(
            system32_exe_in(Some(std::path::Path::new(r"C:\Temp")), "curl.exe"),
            None
        );
        assert_eq!(
            system32_exe_in(
                Some(std::path::Path::new(r"C:\Windows\SysWOW64")),
                "curl.exe"
            ),
            None
        );
    }

    #[test]
    fn system32_exe_ignores_a_spoofed_system_root() {
        // With SystemRoot pointing somewhere else, a working OS query still
        // wins and a failed one still yields None: the env value is never
        // read, so it cannot redirect system tool resolution.
        let key = "SystemRoot";
        let guard = env_lock();
        let previous = std::env::var_os(key);
        unsafe { std::env::set_var(key, r"C:\NotWindows") };
        let resolved = system32_exe("where.exe");
        match previous {
            Some(v) => unsafe { std::env::set_var(key, v) },
            None => unsafe { std::env::remove_var(key) },
        }
        drop(guard);
        let path = resolved.expect("OS-known System32 must resolve on Windows");
        assert!(
            !path.starts_with(r"C:\NotWindows"),
            "SystemRoot env leaked into resolution: {path:?}"
        );
        assert!(path.exists(), "resolved tool missing: {path:?}");
    }

    #[test]
    fn monotonic_ms_is_monotonic() {
        let a = monotonic_ms();
        let b = monotonic_ms();
        assert!(b >= a);
    }

    #[tokio::test]
    async fn spawn_blocking_with_timeout_success() {
        let res =
            spawn_blocking_with_timeout(std::time::Duration::from_millis(100), || 42u32).await;
        assert_eq!(res.unwrap(), 42);
    }

    #[tokio::test]
    async fn spawn_blocking_with_timeout_times_out() {
        let res = spawn_blocking_with_timeout(std::time::Duration::from_millis(10), || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            1u32
        })
        .await;
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("timed out"));
    }

    #[tokio::test]
    async fn spawn_blocking_with_timeout_panic() {
        let res = spawn_blocking_with_timeout(std::time::Duration::from_millis(100), || {
            panic!("test panic");
        })
        .await;
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("panicked"));
    }

    #[test]
    fn read_validated_file_reads_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "value = 1").unwrap();
        assert_eq!(read_validated_file(&path).unwrap(), "value = 1");
    }

    #[test]
    fn read_validated_file_rejects_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("huge.toml");
        std::fs::write(&path, vec![b'x'; MAX_VALIDATED_FILE_BYTES as usize + 1]).unwrap();
        assert_eq!(
            read_validated_file(&path).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn read_validated_file_rejects_hardlinks_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original.toml");
        std::fs::write(&original, "value = 1").unwrap();
        let link = dir.path().join("link.toml");
        std::fs::hard_link(&original, &link).unwrap();
        assert_eq!(
            read_validated_file(&link).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            read_validated_file(dir.path()).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn read_validated_file_rejects_symlinks_when_supported() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original.toml");
        std::fs::write(&original, "value = 1").unwrap();
        let link = dir.path().join("link.toml");
        if std::os::windows::fs::symlink_file(&original, &link).is_err() {
            return;
        }
        assert_eq!(
            read_validated_file(&link).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }
}
