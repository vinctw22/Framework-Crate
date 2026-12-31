//! Logon startup task registration via schtasks XML.
//!
//! Split from `system_info.rs` (P3); the parent re-exports this module so
//! `crate::system_info::*` paths keep working.

use super::location::{ExeLocation, validate_program_files_exe};
use super::to_wide;
use std::os::windows::process::CommandExt;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TokenElevation};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetCurrentProcess, GetCurrentProcessId, OpenProcessToken,
};

pub(super) const STARTUP_TASK_NAME: &str = "FrameworkCrate";
const CREATE_NO_WINDOW: u32 = 0x08000000;

/// Single source of truth for the single-instance mutex name.
///
/// The GUI's [`SingleInstanceGuard`] and the `--uninstall-cleanup`
/// running-GUI gate (via [`gui_instance_running`] and
/// [`acquire_cleanup_guard`]) must agree on this exact string.
/// `framework-crate.iss` repeats it as the `AppMutex`
/// literal (out of scope for this change); if this value ever changes, the
/// `.iss` must be changed in the same release or Setup's close-the-app
/// prompt silently stops working.
///
/// `Local\` scopes the object to the caller's logon session: unprefixed
/// names are per-session anyway, and `Global\` would fail closed without
/// SeCreateGlobalPrivilege (see `acquire_single_instance` in `main.rs`).
pub const SINGLE_INSTANCE_MUTEX: &str = "Local\\FrameworkCrateSingleInstance";

/// Whether the named mutex object exists in the caller's session, probed
/// with `OpenMutexW` and a zero access mask: the call requests no rights,
/// so — unlike `CreateMutexW` — it never creates the object (a probe that
/// briefly brought the name to life would make a GUI starting inside that
/// window exit as "already running"), never takes ownership, and never
/// waits. Only `ERROR_FILE_NOT_FOUND` means "definitely absent"; every
/// other failure (access denied, handle exhaustion, type mismatch) reports
/// the object as present so callers fail closed.
fn mutex_probe(name: &str) -> bool {
    use windows_sys::Win32::System::Threading::OpenMutexW;
    const ERROR_FILE_NOT_FOUND: u32 = 2;

    let wide = to_wide(name);
    // SAFETY: `wide` is a NUL-terminated UTF-16 buffer that outlives the
    // call; the returned handle (if any) is closed immediately below and
    // is never dereferenced.
    let handle = unsafe { OpenMutexW(0, 0, wide.as_ptr()) };
    if handle.is_null() {
        // SAFETY: GetLastError read immediately after the failing OpenMutexW.
        let err = unsafe { GetLastError() };
        return err != ERROR_FILE_NOT_FOUND;
    }
    // SAFETY: handle came from the successful OpenMutexW above and is not
    // used afterwards.
    unsafe { CloseHandle(handle) };
    true
}

/// Session id of the calling process, or `None` when the OS refused to
/// report it.
fn current_session_id() -> Option<u32> {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    let mut session_id: u32 = 0;
    // SAFETY: GetCurrentProcessId returns the id of this very process, so
    // ProcessIdToSessionId is called about the caller itself; the out
    // pointer is a local u32 that outlives the call.
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) };
    (ok != 0).then_some(session_id)
}

/// Whether this process cannot confirm the GUI's instance state through a
/// same-session probe, failing closed.
///
/// `Local\` named objects live in the caller's session namespace, so a
/// process running in session 0 (a SYSTEM service, a remote-management
/// context) cannot see an interactive session's single-instance mutex:
/// "mutex absent" there would be a false negative that opens the EC write
/// path next to a running GUI. Session 0 therefore always answers "cannot
/// confirm". Failing to read our own session id is treated the same way —
/// an unconfirmable state must never be mistaken for "no GUI".
fn cannot_confirm_local_session() -> bool {
    current_session_id().is_none_or(|id| id == 0)
}

/// [`gui_instance_running`] with the session detection and mutex name
/// injected, so tests can cover the session-0 rule and arbitrary names
/// without moving the process between sessions or faking global state.
fn gui_instance_running_in_session(is_session_zero: bool, name: &str) -> bool {
    // Short-circuit: in an unconfirmable session the probe result means
    // nothing, so it must not even run.
    is_session_zero || mutex_probe(name)
}

/// Whether a running GUI instance currently holds [`SINGLE_INSTANCE_MUTEX`]
/// — or cannot be ruled out, failing closed.
///
/// Probes with [`mutex_probe`]; a successful open means the object exists,
/// i.e. a GUI holds it, and only `ERROR_FILE_NOT_FOUND` means "definitely
/// not running". Every failure to confirm reports the GUI as running so
/// callers refuse the EC write.
///
/// Session rule: callers that share the GUI's session (the interactive
/// uninstaller's cleanup, a manual same-session run) get the probe answer;
/// a session 0 process — which cannot see the user session's `Local\`
/// object — is refused outright (see [`cannot_confirm_local_session`]).
/// Do not call this from the sign-out handover without a
/// cross-session-capable variant (frozen note in `handover.rs`).
pub fn gui_instance_running() -> bool {
    gui_instance_running_in_session(cannot_confirm_local_session(), SINGLE_INSTANCE_MUTEX)
}

/// Serialises the tests that create, hold, or probe
/// [`SINGLE_INSTANCE_MUTEX`] (this module plus the cleanup-gate tests).
///
/// The test harness runs tests concurrently in one process. `acquire` keeps
/// a live handle only in the `Ok(Some)` case — a second acquire while the
/// mutex exists closes its handle and returns `Ok(None)` — so a test that
/// asserted "mutex held" without this lock could race the first holder
/// dropping its guard and turn the probe false. Holding a process-wide
/// lock across those tests makes the held-state assertions deterministic.
/// Tests that inject the session flag or operate on unique test-only mutex
/// names never touch the shared object and skip this lock.
#[cfg(test)]
pub(crate) static SINGLE_INSTANCE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Process-wide single-instance guard backed by Windows named mutex.
pub struct SingleInstanceGuard {
    _handle: *mut core::ffi::c_void,
}

// Handle is owned, not dereferenced; Move-only across threads.
unsafe impl Send for SingleInstanceGuard {}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if self._handle.is_null() {
            return;
        }
        // SAFETY: _handle is only stored after the successful, non-null
        // CreateMutexW in acquire(); drop runs once per guard, so the owned
        // mutex handle is closed exactly once.
        unsafe {
            CloseHandle(self._handle);
        }
    }
}

impl SingleInstanceGuard {
    /// Tries to acquire the named mutex.
    ///
    /// `Ok(Some(_))` acquired it, `Ok(None)` another instance already holds it.
    /// `Err` means the mutex could not be created at all (e.g. handle
    /// exhaustion), which is deliberately distinct from "already running": the
    /// caller must not exit silently in that case, or a scheduled logon launch
    /// looks like it did nothing.
    pub fn acquire(name: &str) -> Result<Option<Self>, std::io::Error> {
        const ERROR_ALREADY_EXISTS: u32 = 183;
        let wide = to_wide(name);
        // SAFETY: Null-terminated UTF-16 name; non-null handle with ERROR_ALREADY_EXISTS means owned.
        let handle = unsafe { CreateMutexW(std::ptr::null(), 1, wide.as_ptr()) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: GetLastError immediately after CreateMutexW.
        let exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        if exists {
            // Close handle to existing mutex; owning instance keeps it alive.
            // SAFETY: handle is the live mutex handle from CreateMutexW
            // above and this path never stores it, so this single close is
            // all that ever happens to it.
            unsafe {
                CloseHandle(handle);
            }
            return Ok(None);
        }
        Ok(Some(Self { _handle: handle }))
    }
}

/// Why [`acquire_cleanup_guard`] refused to hand out the cleanup guard.
#[derive(Debug)]
pub enum CleanupGuardDenied {
    /// This process runs in session 0, or its own session id could not be
    /// read, so the GUI's per-session mutex cannot be confirmed either way.
    SessionZero,
    /// Another holder — normally the GUI, possibly another cleanup run —
    /// already owns the mutex.
    AlreadyHeld,
    /// The OS refused the acquire outright (e.g. `ERROR_ACCESS_DENIED`
    /// against a mutex an elevated GUI owns, or handle exhaustion).
    /// Fail-closed: treated exactly like a refusal, never like "free".
    AcquireFailed(std::io::Error),
}

/// [`acquire_cleanup_guard`] with the session detection and mutex name
/// injected, so tests can cover every branch deterministically without
/// touching the shared GUI mutex or faking a session.
fn acquire_guard_in_session(
    is_session_zero: bool,
    name: &str,
) -> Result<SingleInstanceGuard, CleanupGuardDenied> {
    if is_session_zero {
        return Err(CleanupGuardDenied::SessionZero);
    }
    match SingleInstanceGuard::acquire(name) {
        // Only *creating* the mutex (no ERROR_ALREADY_EXISTS) counts as
        // owning the guard; see SingleInstanceGuard::acquire.
        Ok(Some(guard)) => Ok(guard),
        // The object existed before this call — someone else holds it.
        Ok(None) => Err(CleanupGuardDenied::AlreadyHeld),
        Err(e) => Err(CleanupGuardDenied::AcquireFailed(e)),
    }
}

/// Acquire [`SINGLE_INSTANCE_MUTEX`] as a held guard for `--uninstall-cleanup`.
///
/// This replaces the earlier probe-only gate, which closed its probe handle
/// before touching the EC: a GUI starting in the window between probe and
/// write created a second EC writer — exactly the scenario the gate exists
/// to prevent. Acquisition has no window: `CreateMutexW` decides atomically
/// and only the creating handle wins. While the guard lives, a starting GUI
/// observes `ERROR_ALREADY_EXISTS` in its own single-instance acquire and
/// exits (see `acquire_single_instance` in `main.rs`: `Ok(None)` logs,
/// optionally signals the running instance, and exits 0), so the EC never
/// gains a second writer mid-cleanup.
///
/// Fail-closed rules:
/// - `AlreadyHeld` -> refuse; the GUI (or another holder) is running.
/// - Any OS error -> `AcquireFailed` -> refuse. This deliberately covers
///   `ERROR_ACCESS_DENIED`: cross-integrity visibility of a mutex created
///   by an elevated (High IL) GUI was verified empirically with the old
///   zero-mask probe, but `CreateMutexW` needs more rights than the probe
///   and can be denied against that object. Denial still proves the name is
///   not free, so it must deny the guard the same way. No access rights
///   beyond what `SingleInstanceGuard::acquire` already requests are
///   assumed.
/// - Session 0 (or unreadable session id) -> refuse, because session 0
///   cannot see the user's `Local\` namespace, so nothing observed there
///   confirms the GUI is absent (see [`cannot_confirm_local_session`]).
///
/// The returned guard releases the mutex when dropped. Callers must keep it
/// alive until every EC write has finished (RAII; no timed early release).
/// `--force` bypasses this function entirely at the call site — the approved
/// escape hatch stays the caller's decision, so nothing here acts on it.
pub fn acquire_cleanup_guard() -> Result<SingleInstanceGuard, CleanupGuardDenied> {
    acquire_guard_in_session(cannot_confirm_local_session(), SINGLE_INSTANCE_MUTEX)
}

/// Whether app is registered to launch at startup via scheduled task.
pub fn startup_launch_enabled() -> bool {
    schtasks_output(&["/Query", "/TN", STARTUP_TASK_NAME])
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Whether this copy may register a logon task at all.
///
/// Portable copies outside Program Files are deliberately excluded: the task
/// runs with `HighestAvailable`, and a standard user who can replace the exe
/// must not be able to turn that into an elevated logon launch.
pub fn startup_launch_supported() -> bool {
    std::env::current_exe()
        .ok()
        .is_some_and(|exe| startup_location_supported_for(&exe))
}

fn startup_location_supported_for(exe: &std::path::Path) -> bool {
    matches!(validate_program_files_exe(exe), Ok(ExeLocation::Allowed(_)))
}

/// Resolves the executable that the task will run, rejecting portable copies.
fn require_startup_location_for(exe: &std::path::Path) -> Result<std::path::PathBuf, String> {
    match validate_program_files_exe(exe)? {
        ExeLocation::Allowed(path) => Ok(path),
        ExeLocation::Portable => Err(
            "Launch at startup is only available for the installed copy under Program Files. \
             Move Framework Crate there or use the installer; portable copies cannot register a logon task."
                .to_string(),
        ),
    }
}

/// Runs schtasks with a 5s timeout so a hung Task Scheduler service cannot
/// freeze the UI thread (toggle handler) or delay startup.
/// Decodes console child-process output. schtasks errors on zh-TW systems
/// are in the OEM codepage (cp950), not UTF-8 — from_utf8_lossy would
/// render them as mojibake and hide the real cause.
pub(crate) fn decode_console_bytes(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    use windows_sys::Win32::Globalization::{GetOEMCP, MultiByteToWideChar};
    // SAFETY: GetOEMCP takes no args; MultiByteToWideChar with valid buffers.
    unsafe {
        let cp = GetOEMCP();
        let len = MultiByteToWideChar(
            cp,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            std::ptr::null_mut(),
            0,
        );
        if len <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; len as usize];
        let written = MultiByteToWideChar(
            cp,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            wide.as_mut_ptr(),
            len,
        );
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        String::from_utf16_lossy(&wide[..written as usize])
    }
}

/// Runs schtasks with a 5s timeout so a hung Task Scheduler service cannot
/// freeze the UI thread (toggle handler) or delay startup.
/// The task action is registered through `/XML`, so no argument value has to
/// survive schtasks' own command-line re-parsing.
pub(super) fn schtasks_output(args: &[&str]) -> Result<std::process::Output, String> {
    use std::process::Stdio;
    // Own the arguments so nothing borrows the caller across the wait below.
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    // Task Scheduler registration/query must fail loudly rather than run a
    // tool resolved from PATH or env: an unresolved System32 aborts here.
    let mut cmd = std::process::Command::new(crate::util::system32_tool("schtasks.exe")?);
    cmd.args(&args);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to run schtasks: {e}"))?;
    // Drain pipes on threads so a chatty child can never block on a full pipe
    // while the main thread polls for exit.
    let mut stdout = child.stdout.take();
    let out_thread = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(ref mut o) = stdout {
            let _ = o.read_to_end(&mut buf);
        }
        buf
    });
    let mut stderr = child.stderr.take();
    let err_thread = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(ref mut e) = stderr {
            let _ = e.read_to_end(&mut buf);
        }
        buf
    });
    let start = std::time::Instant::now();
    loop {
        let status = match child.try_wait() {
            Ok(Some(status)) => status,
            Ok(None) => {
                if start.elapsed() >= std::time::Duration::from_secs(5) {
                    // Kill on timeout: a /Create that lands after we already
                    // reported failure would enable startup the UI claims is
                    // off (or vice versa).
                    let _ = child.kill();
                    let reap_deadline =
                        std::time::Instant::now() + std::time::Duration::from_secs(1);
                    while child.try_wait().ok().flatten().is_none()
                        && std::time::Instant::now() < reap_deadline
                    {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    // Closing the killed child's pipes lets the drain threads
                    // finish; join so a timeout does not leak them.
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err("schtasks timed out after 5s".to_string());
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
            Err(e) => {
                let _ = child.kill();
                let reap_deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
                while child.try_wait().ok().flatten().is_none()
                    && std::time::Instant::now() < reap_deadline
                {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                let _ = out_thread.join();
                let _ = err_thread.join();
                return Err(format!("failed to run schtasks: {e}"));
            }
        };
        let stdout = out_thread.join().unwrap_or_default();
        let stderr = err_thread.join().unwrap_or_default();
        return Ok(std::process::Output {
            status,
            stdout,
            stderr,
        });
    }
}

/// Escapes text for inclusion in task XML.
pub(super) fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// Task Scheduler's `/XML` importer only accepts UTF-16. A UTF-8 file is
/// rejected with a parse error that points at the XML declaration, so the
/// document is encoded to UTF-16LE with a BOM here.
fn utf16le_with_bom(s: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(s.len() * 2 + 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in s.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Builds the logon startup task XML. `schtasks.exe` cannot express power or
/// retry policy, so the task is registered from XML to apply them in one
/// atomic operation, instead of a follow-up PowerShell call that can fail
/// silently and leave the task refusing to start on battery.
/// Settings that matter for a long-lived tray app:
/// - battery conditions cleared: schtasks defaults them to true, which makes a
///   laptop on battery silently skip the task.
/// - `ExecutionTimeLimit` `PT0S`: schtasks defaults to `PT72H`, which stops the
///   tray app three days after logon and never restarts it.
/// - `RestartOnFailure`: retry a transient startup failure instead of giving up.
///
/// Child element order follows the schema; Task Scheduler rejects a document
/// whose `Settings` children are out of order.
fn build_task_xml(command: &str, args: &str, user_id: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Framework Crate</Author>
    <Description>Launch Framework Crate minimized to the notification area at logon.</Description>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
  </Settings>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>
      <Arguments>{args}</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        user = xml_escape(user_id),
        command = xml_escape(command),
        args = xml_escape(args),
    )
}

/// Whether the process runs with an elevated (administrator) token.
///
/// The startup task is registered with `RunLevel=HighestAvailable`, so
/// registering it requires elevation. Reported to the user as a readable
/// message instead of the localized schtasks "access denied" text.
pub fn is_elevated() -> bool {
    const TOKEN_QUERY: u32 = 0x0008;
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess yields the always-valid process
    // pseudo-handle, and the token OpenProcessToken writes here is closed
    // before this function returns.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned: u32 = 0;
    // SAFETY: token is a live handle and the buffer matches TOKEN_ELEVATION.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            std::ptr::from_mut(&mut elevation).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    } != 0;
    // SAFETY: token was opened above and is not used afterwards.
    unsafe { CloseHandle(token) };
    ok && elevation.TokenIsElevated != 0
}

/// Account for the task principal. Task Scheduler resolves `DOMAIN\user` to a
/// SID while registering, so a later account rename does not break the task.
///
/// Resolved from the process token, never from `USERNAME`/`USERDOMAIN`:
/// environment variables are caller-controlled and must not name the account
/// an elevated task runs as.
fn current_user_id() -> Result<String, String> {
    use windows_sys::Win32::Security::{LookupAccountSidW, SID_NAME_USE, TOKEN_USER, TokenUser};
    use windows_sys::core::{PCWSTR, PWSTR};

    const TOKEN_QUERY: u32 = 0x0008;
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess yields the always-valid process
    // pseudo-handle, and the token OpenProcessToken writes here is closed
    // on every return path below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err("cannot open process token for startup task".to_string());
    }
    // Size query first: expected to fail with ERROR_INSUFFICIENT_BUFFER.
    let mut len: u32 = 0;
    // SAFETY: token is live (opened above); a null buffer with size 0 is
    // the documented query form and only &mut len is written here.
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len) };
    if len == 0 {
        // SAFETY: token was opened above and is not used afterwards.
        unsafe { CloseHandle(token) };
        return Err("cannot size token user for startup task".to_string());
    }
    // u64 backing keeps the TOKEN_USER struct aligned.
    let mut buf = vec![0u64; len as usize / 8 + 1];
    // SAFETY: buffer sized by the query above; token is live.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            (buf.len() * 8) as u32,
            &mut len,
        )
    };
    if ok == 0 {
        // SAFETY: token was opened above and is not used afterwards.
        unsafe { CloseHandle(token) };
        return Err("cannot read token user for startup task".to_string());
    }
    // SAFETY: buffer holds a valid TOKEN_USER per the successful call above.
    let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    // SAFETY: token was opened above and is not used afterwards.
    unsafe { CloseHandle(token) };

    let mut name_len: u32 = 0;
    let mut domain_len: u32 = 0;
    let mut sid_use: SID_NAME_USE = 0;
    // SAFETY: null buffers query the required lengths; may fail, ignored.
    unsafe {
        LookupAccountSidW(
            std::ptr::null() as PCWSTR,
            sid,
            std::ptr::null_mut(),
            &mut name_len,
            std::ptr::null_mut(),
            &mut domain_len,
            &mut sid_use,
        )
    };
    if name_len == 0 {
        return Err("cannot resolve account name for startup task".to_string());
    }
    let mut name = vec![0u16; name_len as usize];
    let mut domain = vec![0u16; domain_len as usize];
    // SAFETY: buffers sized by the query above; sid came from our own token.
    let ok = unsafe {
        LookupAccountSidW(
            std::ptr::null() as PCWSTR,
            sid,
            name.as_mut_ptr() as PWSTR,
            &mut name_len,
            domain.as_mut_ptr() as PWSTR,
            &mut domain_len,
            &mut sid_use,
        )
    };
    if ok == 0 {
        return Err("cannot resolve account name for startup task".to_string());
    }
    let trim_nul = |v: &[u16]| {
        let n = v.iter().position(|&c| c == 0).unwrap_or(v.len());
        String::from_utf16_lossy(&v[..n])
    };
    let user = trim_nul(&name);
    if user.is_empty() {
        return Err("cannot determine current user for startup task".to_string());
    }
    let domain = trim_nul(&domain);
    if domain.is_empty() {
        Ok(user)
    } else {
        Ok(format!("{domain}\\{user}"))
    }
}

/// Resolves a CSIDL folder through the OS rather than an environment variable,
/// so a user-level override cannot redirect a security check.
pub(super) fn known_folder(csidl: i32) -> Option<std::path::PathBuf> {
    use windows_sys::Win32::UI::Shell::SHGetFolderPathW;
    const MAX_PATH: usize = 260;
    let mut buf = [0u16; MAX_PATH];
    // SAFETY: the buffer is MAX_PATH UTF-16 units and the CSIDL is a constant.
    let ok = unsafe {
        SHGetFolderPathW(
            std::ptr::null_mut(),
            csidl,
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

pub(crate) fn known_common_app_data() -> Option<std::path::PathBuf> {
    const CSIDL_COMMON_APPDATA: i32 = 0x0023;
    known_folder(CSIDL_COMMON_APPDATA)
}

fn task_dir() -> std::io::Result<std::path::PathBuf> {
    #[cfg(any(debug_assertions, test))]
    if !is_elevated() {
        return Ok(std::env::temp_dir());
    }
    let base = known_common_app_data()
        .ok_or_else(|| std::io::Error::other("cannot resolve ProgramData"))?
        .join("FrameworkCrate");
    create_admin_directory(&base)?;
    let dir = base.join("tasks");
    create_admin_directory(&dir)?;
    Ok(dir)
}

/// Creates an Administrators-owned directory with an admin/SYSTEM-only DACL.
fn create_admin_directory(path: &std::path::Path) -> std::io::Result<()> {
    create_protected_directory(path, false)
}

/// Secures `%ProgramData%\framework-crate` before the SYSTEM handover writes
/// its trace there.
///
/// A standard user can create folders directly under `%ProgramData%` and can
/// create directory junctions without elevation, so an existing leaf that is a
/// reparse point is refused and a plain pre-created directory is re-owned and
/// re-ACLed. Users get read/traverse (inherited by the log file); only
/// Administrators and SYSTEM can create or replace entries.
pub(crate) fn ensure_handover_log_dir(path: &std::path::Path) -> Result<(), String> {
    create_protected_directory(path, true).map_err(|e| {
        format!(
            "cannot secure handover log directory {}: {e}",
            path.display()
        )
    })
}

pub(crate) fn create_protected_directory(
    path: &std::path::Path,
    users_read: bool,
) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::GENERIC_ALL;
    use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
    use windows_sys::Win32::Security::{
        ACL, ACL_REVISION, AddAccessAllowedAceEx, CONTAINER_INHERIT_ACE, CreateWellKnownSid,
        DACL_SECURITY_INFORMATION, InitializeAcl, InitializeSecurityDescriptor, NO_INHERITANCE,
        OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        SECURITY_MAX_SID_SIZE, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
        SetSecurityDescriptorOwner, WinBuiltinAdministratorsSid, WinBuiltinUsersSid,
        WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    };

    enable_restore_privilege()?;
    let mut admin_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut admin_len = admin_sid.len() as u32;
    // SAFETY: `admin_sid` is SECURITY_MAX_SID_SIZE bytes and admin_len is
    // passed as that size's in/out parameter; failures return right below.
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            admin_sid.as_mut_ptr() as PSID,
            &mut admin_len,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let mut system_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut system_len = system_sid.len() as u32;
    // SAFETY: `system_sid` is SECURITY_MAX_SID_SIZE bytes and system_len
    // is its in/out size parameter; failures return right below.
    if unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            std::ptr::null_mut(),
            system_sid.as_mut_ptr() as PSID,
            &mut system_len,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let mut users_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    if users_read {
        let mut users_len = users_sid.len() as u32;
        // SAFETY: `users_sid` is SECURITY_MAX_SID_SIZE bytes and users_len
        // is its in/out size parameter; failures return right below.
        if unsafe {
            CreateWellKnownSid(
                WinBuiltinUsersSid,
                std::ptr::null_mut(),
                users_sid.as_mut_ptr() as PSID,
                &mut users_len,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }

    let mut acl_buf = [0u32; 64];
    let acl = acl_buf.as_mut_ptr() as *mut ACL;
    // SAFETY: `acl` points into acl_buf and the size passed is that very
    // buffer's byte size; InitializeAcl only writes the ACL header there.
    if unsafe { InitializeAcl(acl, std::mem::size_of_val(&acl_buf) as u32, ACL_REVISION) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // The task-XML directory keeps explicit-only ACEs (the XML files get their
    // own DACL). The log directory lets Administrators/SYSTEM and Users
    // inherit, so the log stays writable by SYSTEM and readable by users.
    let inheritance = if users_read {
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    } else {
        NO_INHERITANCE
    };
    for sid in [admin_sid.as_ptr() as PSID, system_sid.as_ptr() as PSID] {
        // SAFETY: acl is the freshly initialized ACL and each sid comes
        // from a successful CreateWellKnownSid earlier in this function.
        if unsafe { AddAccessAllowedAceEx(acl, ACL_REVISION, inheritance, GENERIC_ALL, sid) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if users_read
        // SAFETY: same initialized acl; users_sid was filled by the
        // successful CreateWellKnownSid guarded by this `users_read` test.
        && unsafe {
            AddAccessAllowedAceEx(
                acl,
                ACL_REVISION,
                inheritance,
                FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
                users_sid.as_ptr() as PSID,
            )
        } == 0
    {
        return Err(std::io::Error::last_os_error());
    }

    // SAFETY: SECURITY_DESCRIPTOR is plain data, so the zeroed value is a
    // valid placeholder until InitializeSecurityDescriptor fills it in.
    let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let sd_ptr = &mut sd as *mut SECURITY_DESCRIPTOR as PSECURITY_DESCRIPTOR;
    // SAFETY: sd_ptr addresses the local descriptor and 1 is the only
    // supported revision number.
    if unsafe { InitializeSecurityDescriptor(sd_ptr, 1) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: sd_ptr is the initialized descriptor and the owner sid came
    // from the successful CreateWellKnownSid above.
    if unsafe { SetSecurityDescriptorOwner(sd_ptr, admin_sid.as_ptr() as PSID, 0) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: sd_ptr is initialized and acl holds the ACEs added above;
    // acl_buf lives until the end of this function, past every use.
    if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl, 0) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: sd_ptr is the local initialized descriptor; the arguments
    // only OR SE_DACL_PROTECTED into the control flags.
    if unsafe { SetSecurityDescriptorControl(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_ptr,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = super::to_wide_path(path);
    // SAFETY: `wide` is a NUL-terminated path and `sa` borrows the local
    // descriptor, both alive across the call; the return code is branched
    // on immediately below.
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
    if created != 0 {
        let file = open_protected_dir_handle(path)?;
        if !task_file_owner_is_administrators_handle(&file)? {
            drop(file);
            let _ = std::fs::remove_dir(path);
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "protected directory owner is not Administrators",
            ));
        }
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(183) {
        // Open once and apply owner/DACL through that handle. Checking the
        // path and then calling SetNamedSecurityInfoW by path left a window
        // where a user-owned directory could be swapped for a junction.
        let file = open_protected_dir_handle(path)?;
        // SAFETY: the handle is the live open_protected_dir_handle result;
        // acl and admin_sid are the same objects built above and outlive
        // the call; null audit/SACL arguments fit this security mask.
        let rc = unsafe {
            SetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                admin_sid.as_ptr() as PSID,
                std::ptr::null_mut(),
                acl,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc as i32));
        }
        if !task_file_owner_is_administrators_handle(&file)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "protected directory owner is not Administrators",
            ));
        }
        return Ok(());
    }
    Err(err)
}

/// Opens a directory without following a junction/symlink and verifies that
/// the opened object really is a plain directory.
fn open_protected_dir_handle(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL,
        WRITE_DAC, WRITE_OWNER,
    };

    let wide: Vec<u16> = super::to_wide_path(path);
    // SAFETY: `wide` is a NUL-terminated UTF-16 path kept alive across
    // the call; null security/template arguments are permitted here and
    // INVALID_HANDLE_VALUE is handled immediately below.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | WRITE_DAC | WRITE_OWNER,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: handle was just validated against INVALID_HANDLE_VALUE;
    // File takes unique ownership of it and closes it once on drop.
    let file = unsafe { std::fs::File::from_raw_handle(handle) };
    // SAFETY: BY_HANDLE_FILE_INFORMATION is plain data, so the all-zero
    // value is valid until the query below fills it in.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the raw handle is owned by `file` and `info` is a local
    // struct outliving the call; failure returns immediately.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "protected directory is a reparse point or not a directory: {}",
                path.display()
            ),
        ));
    }
    Ok(file)
}

fn task_file_owner_is_administrators_handle(file: &std::fs::File) -> std::io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, OWNER_SECURITY_INFORMATION, PSID, SECURITY_MAX_SID_SIZE,
        WinBuiltinAdministratorsSid,
    };

    let mut expected = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut expected_len = expected.len() as u32;
    // SAFETY: `expected` is SECURITY_MAX_SID_SIZE bytes and expected_len
    // is its in/out size parameter; failures return right below.
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            expected.as_mut_ptr() as PSID,
            &mut expected_len,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSID = std::ptr::null_mut();
    // SAFETY: the handle is borrowed from `file` and the null out
    // arguments only decline the DACL/SACL; rc and the written owner are
    // checked below before either is used.
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 || owner.is_null() {
        if !sd.is_null() {
            // SAFETY: sd is non-null only when the security-info call just
            // above allocated it; LocalFree is its documented release.
            unsafe { LocalFree(sd) };
        }
        return Err(if rc != 0 {
            std::io::Error::from_raw_os_error(rc as i32)
        } else {
            std::io::Error::other("protected directory owner SID missing")
        });
    }
    // SAFETY: owner passed the null check above and both SIDs stay live:
    // owner points into the descriptor that is freed only on the next line.
    let matches = unsafe { EqualSid(owner, expected.as_ptr() as PSID) } != 0;
    // SAFETY: single release of the descriptor the security-info call
    // allocated; owner pointed into it and is never read after this line.
    unsafe { LocalFree(sd) };
    Ok(matches)
}

/// Prefix of the temporary task document written for `schtasks /Create /XML`.
const TASK_XML_PREFIX: &str = "framework-crate-task-";

/// Per-process counter so concurrent toggles and PID reuse never map two
/// task documents onto one path.
static TASK_XML_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(any(debug_assertions, test))]
fn create_plain_task_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.len() != bytes.len() as u64 {
        return Err(std::io::Error::other(
            "startup task xml failed post-write verification",
        ));
    }
    Ok(())
}

fn enable_restore_privilege() -> std::io::Result<()> {
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        SE_RESTORE_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess yields the always-valid process
    // pseudo-handle; the token written here is closed before returning.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let result = (|| {
        let mut luid = windows_sys::Win32::Foundation::LUID {
            LowPart: 0,
            HighPart: 0,
        };
        // SAFETY: a null system name selects the local system and `luid`
        // is a local out-struct outliving the call; failure returns below.
        if unsafe { LookupPrivilegeValueW(std::ptr::null(), SE_RESTORE_NAME, &mut luid) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let state = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: token is live inside this closure and `state` is a fully
        // built TOKEN_PRIVILEGES value; the null previous-state arguments
        // are permitted because no previous state is requested.
        if unsafe {
            AdjustTokenPrivileges(
                token,
                0,
                &state,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: read directly after AdjustTokenPrivileges succeeded, so
        // this is that call's error slot (ERROR_NOT_ALL_ASSIGNED if any).
        let err = unsafe { GetLastError() };
        if err != 0 {
            return Err(std::io::Error::from_raw_os_error(err as i32));
        }
        Ok(())
    })();
    // SAFETY: token was opened at the top of this function and the closure
    // above never closes or moves it, so this is the token's only close.
    unsafe { CloseHandle(token) };
    result
}

fn task_file_owner_is_administrators(path: &std::path::Path) -> std::io::Result<bool> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, PSID, SECURITY_MAX_SID_SIZE, WinBuiltinAdministratorsSid,
    };
    let mut expected = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut expected_len = expected.len() as u32;
    // SAFETY: `expected` is SECURITY_MAX_SID_SIZE bytes and expected_len
    // is its in/out size parameter; failures return right below.
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            expected.as_mut_ptr() as PSID,
            &mut expected_len,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let wide: Vec<u16> = super::to_wide_path(path);
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSID = std::ptr::null_mut();
    // SAFETY: `wide` is a NUL-terminated path outliving the call and the
    // null out arguments only decline the DACL/SACL; rc and owner are
    // checked below before either is used.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 || owner.is_null() {
        if !sd.is_null() {
            // SAFETY: sd is non-null only when the security-info call just
            // above allocated it; LocalFree is its documented release.
            unsafe { LocalFree(sd) };
        }
        return Err(if rc != 0 {
            std::io::Error::from_raw_os_error(rc as i32)
        } else {
            std::io::Error::other("startup task xml owner SID missing")
        });
    }
    // SAFETY: owner passed the null check above and both SIDs stay live:
    // owner points into the descriptor that is freed only on the next line.
    let matches = unsafe { EqualSid(owner, expected.as_ptr() as PSID) } != 0;
    // SAFETY: single release of the descriptor the security-info call
    // allocated; owner pointed into it and is never read after this line.
    unsafe { LocalFree(sd) };
    Ok(matches)
}

fn create_admin_only_task_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
    use windows_sys::Win32::Security::{
        ACL, ACL_REVISION, AddAccessAllowedAceEx, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
        InitializeAcl, NO_INHERITANCE, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSID, SECURITY_MAX_SID_SIZE,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_READ_ATTRIBUTES, WRITE_DAC,
        WRITE_OWNER,
    };

    enable_restore_privilege()?;
    let mut admin_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut admin_len = admin_sid.len() as u32;
    // SAFETY: `admin_sid` is SECURITY_MAX_SID_SIZE bytes and admin_len is
    // passed as that size's in/out parameter; failures return right below.
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            admin_sid.as_mut_ptr() as PSID,
            &mut admin_len,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let mut system_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut system_len = system_sid.len() as u32;
    // SAFETY: `system_sid` is SECURITY_MAX_SID_SIZE bytes and system_len
    // is its in/out size parameter; failures return right below.
    if unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            std::ptr::null_mut(),
            system_sid.as_mut_ptr() as PSID,
            &mut system_len,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }

    let mut acl_buf = [0u32; 64];
    let acl = acl_buf.as_mut_ptr() as *mut ACL;
    // SAFETY: `acl` points into acl_buf and the size passed is that very
    // buffer's byte size; InitializeAcl only writes the ACL header there.
    if unsafe { InitializeAcl(acl, std::mem::size_of_val(&acl_buf) as u32, ACL_REVISION) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    for sid in [admin_sid.as_ptr() as PSID, system_sid.as_ptr() as PSID] {
        // SAFETY: acl is the freshly initialized ACL and each sid comes
        // from a successful CreateWellKnownSid earlier in this function.
        if unsafe { AddAccessAllowedAceEx(acl, ACL_REVISION, NO_INHERITANCE, GENERIC_ALL, sid) }
            == 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }

    let wide: Vec<u16> = super::to_wide_path(path);
    // SAFETY: `wide` is a NUL-terminated UTF-16 path kept alive across
    // the call; null security/template arguments are permitted here and
    // INVALID_HANDLE_VALUE is handled immediately below.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE | FILE_READ_ATTRIBUTES | WRITE_DAC | WRITE_OWNER,
            0,
            std::ptr::null(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: handle was just validated against INVALID_HANDLE_VALUE;
    // File takes unique ownership of it and closes it once on drop.
    let mut file = unsafe { std::fs::File::from_raw_handle(handle) };
    // SAFETY: the handle is the live File created just above, and acl and
    // admin_sid outlive the call; null audit/SACL arguments fit this mask.
    let rc = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            admin_sid.as_ptr() as PSID,
            std::ptr::null_mut(),
            acl,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(std::io::Error::from_raw_os_error(rc as i32));
    }
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() != bytes.len() as u64 {
            return Err(std::io::Error::other(
                "startup task xml failed post-write verification",
            ));
        }
        Ok(())
    })();
    drop(file);
    let result = result.and_then(|()| {
        if task_file_owner_is_administrators(path)? {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "startup task xml owner is not Administrators",
            ))
        }
    });
    if result.is_err() {
        let _ = std::fs::remove_file(path);
    }
    result
}

fn create_task_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(any(debug_assertions, test))]
    if !is_elevated() {
        return create_plain_task_file(path, bytes);
    }
    create_admin_only_task_file(path, bytes)
}

/// Writes the task document to a uniquely-named temp file.
pub(super) fn write_task_xml(xml: &str) -> Result<String, String> {
    let dir = task_dir().map_err(|e| format!("cannot resolve startup task directory: {e}"))?;
    for _ in 0..5 {
        // Unpredictable suffix: timestamp-nanos + pid + counter hashed, so a
        // same-user attacker can't pre-plant the path.
        let nonce = {
            use std::collections::hash_map::DefaultHasher;
            use std::hash::{Hash, Hasher};
            let mut h = DefaultHasher::new();
            crate::util::monotonic_ms().hash(&mut h);
            crate::util::current_time_ms().hash(&mut h);
            std::process::id().hash(&mut h);
            TASK_XML_COUNTER
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .hash(&mut h);
            (&TASK_XML_COUNTER as *const _ as usize).hash(&mut h);
            format!("{:016x}{:016x}", h.finish(), crate::util::monotonic_ms())
        };
        let xml_path = dir.join(format!("{TASK_XML_PREFIX}{nonce}.xml"));
        let bytes = utf16le_with_bom(xml);
        match create_task_file(&xml_path, &bytes) {
            Ok(()) => return Ok(xml_path.to_string_lossy().into_owned()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                let _ = std::fs::remove_file(&xml_path);
                return Err(format!("cannot write startup task xml: {e}"));
            }
        }
    }
    Err("cannot allocate a unique startup task xml path".to_string())
}

/// Removes task documents left behind by a previous run.
///
/// A process killed mid-write (or by Task Scheduler) never reaches the
/// removal, so the file would otherwise accumulate in the temp directory
/// forever.
fn task_xml_is_stale(now: std::time::SystemTime, modified: std::time::SystemTime) -> bool {
    now.duration_since(modified)
        .map(|age| age > std::time::Duration::from_secs(3600))
        .unwrap_or(false)
}

fn cleanup_task_xml_in(dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(TASK_XML_PREFIX) || !name.ends_with(".xml") {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .map(|modified| task_xml_is_stale(now, modified))
            .unwrap_or(false);
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

pub(super) fn cleanup_stale_task_xml() {
    let temp = std::env::temp_dir();
    cleanup_task_xml_in(&temp);
    if let Ok(dir) = task_dir()
        && dir != temp
    {
        cleanup_task_xml_in(&dir);
    }
}

/// Validates an executable path destined for the task action.
///
/// Rejects characters that would break the task XML or allow injection. The
/// path is embedded as XML text and wrapped in quotes for the action Command,
/// so quotes, cmd metacharacters and control characters are all refused here.
///
/// This is the syntax gate only. The hard location gate is
/// [`validate_program_files_exe`] (`system_info/location.rs`): the canonical
/// Program-Files path with a verified ACL chain, enforced by
/// `require_startup_location_for` before the real task document is built.
pub(super) fn validate_task_command_path(exe: &str) -> Result<(), String> {
    validate_path_basics(exe, "exe path")?;
    // Warn-level by design. In the real release registration flows a
    // user-writable exe still cannot reach the task XML even though this
    // only warns: the hard location gate runs first —
    // `require_startup_location_for` in `set_startup_launch`,
    // `validate_system_exe_location` in `create_handover_task` — and
    // nothing registers from outside Program Files. The debug-only
    // `FRAMEWORK_CONTROL_ALLOW_UNPROTECTED_HANDOVER` hatch
    // (`handover_task.rs`) is the single exception: it registers outside
    // Program Files on purpose and logs its own warning.
    // Residual premise for staying warn-only: this task's principal
    // is the same user who registered it (`InteractiveToken` with that
    // user's `<UserId>` in `build_task_xml`), so an exe in a user-writable
    // dir crosses no privilege boundary — whoever can write there already
    // acts as that user. Any future change to a higher-privilege principal
    // (SYSTEM or another user) MUST upgrade this check from `warn!` into a
    // hard rejection; the SYSTEM handover task is exactly the case where a
    // replaceable exe becomes privilege escalation. The warn logs the full
    // install path on purpose: the message must name the copy to move,
    // and an install path is non-secret, user-local log content.
    if path_is_in_user_writable_dir(exe) {
        tracing::warn!(
            "startup exe is in a user-writable dir ({}); move to Program Files for HighestAvailable safety",
            exe
        );
    }
    Ok(())
}

/// Pure predicate: whether `exe` sits in a directory the interactive user can
/// typically write to (Downloads, Desktop, temp dirs). Drives the warning in
/// [`validate_task_command_path`]; kept side-effect free so the warn decision
/// is unit-testable without a tracing subscriber.
fn path_is_in_user_writable_dir(exe: &str) -> bool {
    let lower = exe.to_lowercase();
    [
        "downloads",
        "desktop",
        "\\temp\\",
        "\\tmp\\",
        "appdata\\local\\temp",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn validate_path_basics(s: &str, label: &str) -> Result<(), String> {
    const FORBIDDEN: &[char] = &[
        '"', '\'', '&', '|', ';', '%', '^', '`', '$', '(', ')', '<', '>', '*', '?', '{', '}', '!',
        '\n', '\r',
    ];
    if s.contains(FORBIDDEN) {
        return Err(format!("{label} contains invalid characters"));
    }
    // Block non-ASCII control/bidi override that could hide injection.
    if s.chars()
        .any(|c| c.is_control() || c == '\u{202E}' || c == '\u{202D}')
    {
        return Err(format!("{label} contains invalid unicode"));
    }
    // A trailing backslash would escape the closing quote of the action
    // Command (e.g. "C:\path\" → the \" becomes an escaped quote).
    if s.ends_with('\\') {
        return Err(format!("{label} must not end with backslash"));
    }
    Ok(())
}

/// Builds the startup task document for `exe`.
///
/// Pure: no I/O and no environment lookups, so the startup settings are
/// verifiable by `cargo test` without administrator rights. The caller is
/// responsible for writing the UTF-16 encoded document and invoking schtasks.
pub(crate) fn build_startup_task(exe: &str, user_id: &str) -> Result<String, String> {
    validate_task_command_path(exe)?;
    // Command and Arguments are separate XML elements, so the exe path is never
    // re-parsed as a command line and cannot split into extra arguments the way
    // a schtasks /TR value did.
    Ok(build_task_xml(
        &format!("\"{exe}\""),
        "--minimized",
        user_id,
    ))
}

/// Registers or removes Windows startup scheduled task (requires elevation for HIGHEST).
///
/// Only installed copies under Program Files may enable it. The task command
/// is the canonical path returned by the shared location gate, never the
/// alias/junction path used to launch the process.
pub fn set_startup_launch(enabled: bool) -> Result<(), String> {
    let output = if enabled {
        cleanup_stale_task_xml();
        let current =
            std::env::current_exe().map_err(|e| format!("cannot resolve exe path: {e}"))?;
        let exe = require_startup_location_for(&current)?;
        let exe_str = exe.to_str().ok_or("exe path is not valid UTF-8")?;
        let exe_str = super::handover_task::plain_path_for_task(exe_str);
        // Bounded by schtasks_output timeout so a hung Task Scheduler cannot freeze the UI.
        let xml = build_startup_task(&exe_str, &current_user_id()?)?;
        let xml_path = write_task_xml(&xml)?;
        let created =
            schtasks_output(&["/Create", "/TN", STARTUP_TASK_NAME, "/XML", &xml_path, "/F"]);
        // Remove the temp document whether or not registration succeeded.
        let _ = std::fs::remove_file(&xml_path);
        let out = created.map_err(|e| format!("failed to run schtasks: {e}"))?;
        if out.status.success() && !startup_launch_enabled() {
            // Registration reported success but the task is not queryable, so
            // startup would silently not happen. Surface it instead of
            // returning a green toggle.
            return Err("task was created but cannot be queried; startup may not work".to_string());
        }
        out
    } else {
        schtasks_output(&["/Delete", "/TN", STARTUP_TASK_NAME, "/F"])
            .map_err(|e| format!("failed to run schtasks: {e}"))?
    };
    if output.status.success() {
        return Ok(());
    }
    // The task is registered with RunLevel=HighestAvailable, so a non-elevated
    // process is the common cause. Report that directly instead of surfacing
    // the localized schtasks text, which does not say what to do about it.
    if enabled && !is_elevated() {
        return Err(
            "launch at startup needs administrator privileges; restart Framework Crate as administrator and try again"
                .to_string(),
        );
    }
    // schtasks errors follow the OEM codepage (cp950 on zh-TW); decode
    // accordingly so the message is readable instead of mojibake.
    let stderr = decode_console_bytes(&output.stderr);
    let stdout = decode_console_bytes(&output.stdout);
    let detail = if !stderr.trim().is_empty() {
        stderr.trim().to_string()
    } else if !stdout.trim().is_empty() {
        stdout.trim().to_string()
    } else {
        // schtasks reported nothing at all, so name the command and the code
        // rather than surfacing a bare "exit code 1" with no context.
        format!(
            "schtasks failed with no output (exit code {})",
            output.status.code().unwrap_or(-1)
        )
    };
    Err(detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gui_instance_running_true_while_mutex_held() {
        let _serial = SINGLE_INSTANCE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Whether this test acquires the mutex (Ok(Some)) or a real GUI
        // already holds it (Ok(None)), the probe must report "running" —
        // the whole safety property the cleanup gate relies on. The probe
        // can only be asserted in the held state: a false assertion would
        // race the developer's own GUI or sibling tests, so it is omitted.
        let _hold = SingleInstanceGuard::acquire(SINGLE_INSTANCE_MUTEX);
        assert!(gui_instance_running());
    }

    /// A mutex name unique to this test process and call. Tests that use it
    /// exercise the real acquire/probe semantics without racing the real
    /// GUI, sibling tests, or needing the serialisation lock.
    fn unique_test_mutex(tag: &str) -> String {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        format!(
            "Local\\FrameworkCrateTestMutex.{}.{}.{}",
            std::process::id(),
            tag,
            COUNTER.fetch_add(1, Ordering::Relaxed)
        )
    }

    #[test]
    fn session_zero_refuses_without_probing_or_creating() {
        // Injected session flag only: no global state is faked, and the
        // unique name must not be created by either refusal path.
        let name = unique_test_mutex("session-zero");
        assert!(gui_instance_running_in_session(true, &name));
        assert!(matches!(
            acquire_guard_in_session(true, &name),
            Err(CleanupGuardDenied::SessionZero)
        ));
        assert!(!mutex_probe(&name), "refusals must not create the mutex");
    }

    #[test]
    fn cleanup_guard_blocks_probes_until_dropped() {
        // Lifecycle on a private mutex name: deterministic, and models
        // exactly what the GUI sees while cleanup holds the real name —
        // its probe and its own CreateMutexW race both lose.
        let name = unique_test_mutex("lifecycle");
        let guard = acquire_guard_in_session(false, &name).expect("unique name must be free");
        assert!(mutex_probe(&name), "the guard must keep the mutex alive");
        assert!(
            gui_instance_running_in_session(false, &name),
            "a GUI probe must see the guard as a running instance"
        );
        assert!(
            matches!(
                acquire_guard_in_session(false, &name),
                Err(CleanupGuardDenied::AlreadyHeld)
            ),
            "a second acquire must be refused while the guard lives"
        );
        // The session rule takes precedence even while held: fail closed
        // before doing any work.
        assert!(matches!(
            acquire_guard_in_session(true, &name),
            Err(CleanupGuardDenied::SessionZero)
        ));
        drop(guard);
        let again = acquire_guard_in_session(false, &name)
            .expect("dropping the guard must release the mutex");
        drop(again);
    }

    /// Serialises every read and mutation of `FRAMEWORK_S0_RESULT_FILE`,
    /// the sentinel path consumed by [`record_session_zero_verdict`].
    ///
    /// Lock order: this lock is taken alone (the sentinel test) or while
    /// `SINGLE_INSTANCE_TEST_LOCK` is already held (the two wires inside
    /// `acquire_cleanup_guard_real_mutex_lifecycle`), never the reverse,
    /// so the two locks cannot form a cycle.
    static S0_SENTINEL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Writes a one-shot verdict string for a service-style test runner.
    ///
    /// A service host gives the harness no stdout and the SCM reports a
    /// start timeout instead of an exit code, so a CI executor that hosts
    /// `acquire_cleanup_guard_real_mutex_lifecycle` in a real session 0
    /// cannot read libtest's result directly: when FRAMEWORK_S0_RESULT_FILE
    /// names a non-empty path, the status string lands there verbatim and
    /// the executor polls that file. Callers hold `S0_SENTINEL_TEST_LOCK`.
    /// An unset or empty path, and any write failure, stay silent on
    /// purpose: the missing sentinel is itself the failure signal the
    /// executor waits on. This is harness plumbing for that executor, not
    /// a production surface.
    fn record_session_zero_verdict(status: &str) {
        let Some(path) =
            std::env::var_os("FRAMEWORK_S0_RESULT_FILE").filter(|value| !value.is_empty())
        else {
            return;
        };
        let _ = std::fs::write(path, status);
    }

    #[test]
    fn acquire_cleanup_guard_real_mutex_lifecycle() {
        // End-to-end on the shared name: self session-detection plus the
        // GUI-visible hold/release cycle. Skips (not fails) where the
        // environment cannot provide the normal starting state.
        //
        // A runner that deliberately hosts this test in a real session 0
        // (a CI service context) sets FRAMEWORK_EXPECT_SESSION_ZERO=1,
        // which turns the session-0 skip below into an assertion: the
        // guard must self-refuse there, and acquiring must *not* succeed
        // when the runner believes it is session 0. Without that env var
        // the skip behaviour is unchanged. Both session-0 exits also
        // record a sentinel verdict for the service-style executor that
        // cannot see the harness result any other way.
        let expect_session_zero =
            std::env::var_os("FRAMEWORK_EXPECT_SESSION_ZERO").is_some_and(|v| v == "1");
        let _serial = SINGLE_INSTANCE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let guard = match acquire_cleanup_guard() {
            Ok(guard) => {
                // The failure message stays static on purpose: every
                // interpolation of a `current_session_id()` result is
                // treated as a tainted sink by the static scanner, and the
                // assertion is about the refusal outcome, not the id value.
                assert!(
                    !expect_session_zero,
                    "FRAMEWORK_EXPECT_SESSION_ZERO=1 demands the session-0 self-refusal, \
                     but acquiring the guard succeeded in this interactive session"
                );
                guard
            }
            Err(CleanupGuardDenied::SessionZero) => {
                if expect_session_zero {
                    // The expected outcome for a session-0 runner: the
                    // refusal is the assertion, and the hold/release cycle
                    // below needs an interactive session, so stop here.
                    // Requiring a readable id of 0 keeps a merely
                    // unreadable session from passing as a real session 0.
                    // The id value stays out of the message on purpose:
                    // `assert_eq!` prints its operands on failure, so the
                    // comparison moves into the condition and the static
                    // message states the expectation (Some(0)) instead.
                    let sid = current_session_id();
                    assert!(
                        sid == Some(0),
                        "FRAMEWORK_EXPECT_SESSION_ZERO=1 requires a readable session id \
                         of 0 (expected Some(0); the actual id is deliberately not printed)"
                    );
                    eprintln!("observed the expected session-0 self-refusal");
                    let _sentinel = S0_SENTINEL_TEST_LOCK
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    record_session_zero_verdict("session-0-ok\n");
                    return;
                }
                // Session 0 without the expectation variable: normal skip
                // locally, but for a service-hosted run it means the gate
                // never reached the process, so record that self-diagnosis
                // for the executor polling the sentinel.
                let _sentinel = S0_SENTINEL_TEST_LOCK
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                record_session_zero_verdict("skipped-without-env\n");
                eprintln!("skipping: test process runs in session 0");
                return;
            }
            Err(
                denied @ (CleanupGuardDenied::AlreadyHeld | CleanupGuardDenied::AcquireFailed(_)),
            ) => {
                // Session-0 detection runs before any mutex contact, so a
                // real session-0 runner can only ever observe SessionZero.
                // Reaching here while the runner claims session 0 means the
                // claim is false: fail loudly rather than skip to green.
                assert!(
                    !expect_session_zero,
                    "FRAMEWORK_EXPECT_SESSION_ZERO=1 demands the session-0 self-refusal, \
                     but acquiring failed for a non-session reason: {denied:?}"
                );
                eprintln!("skipping: the real GUI holds the single-instance mutex");
                return;
            }
        };
        assert!(
            gui_instance_running(),
            "the probe must report the guard as a running GUI"
        );
        assert!(
            acquire_cleanup_guard().is_err(),
            "a second acquire must be refused while the guard lives"
        );
        drop(guard);
        assert!(
            acquire_cleanup_guard().is_ok(),
            "dropping the guard must let the next acquire win"
        );
    }

    #[test]
    fn s0_verdict_sentinel_writes_verbatim_and_stays_quiet_without_path() {
        let _serial = S0_SENTINEL_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("verdict.txt");
        let prev = std::env::var_os("FRAMEWORK_S0_RESULT_FILE");
        // SAFETY: FRAMEWORK_S0_RESULT_FILE has exactly one reader,
        // record_session_zero_verdict, and every reader and writer of the
        // variable (this test and the two wires inside
        // acquire_cleanup_guard_real_mutex_lifecycle) holds
        // S0_SENTINEL_TEST_LOCK across the access, so no concurrent test
        // observes a half-applied mutation. std::env locks all access on
        // Windows, and a concurrent spawn only inherits an env snapshot.
        unsafe {
            std::env::set_var("FRAMEWORK_S0_RESULT_FILE", &file);
        }
        record_session_zero_verdict("session-0-ok\n");
        assert_eq!(
            std::fs::read(&file).unwrap(),
            b"session-0-ok\n",
            "the verdict must land verbatim"
        );
        record_session_zero_verdict("skipped-without-env\n");
        assert_eq!(
            std::fs::read(&file).unwrap(),
            b"skipped-without-env\n",
            "a later verdict must fully replace the earlier one"
        );
        // Unset, empty, and unwritable paths must all be quiet no-ops: a
        // panic or a stray file here would defeat the fail-loud contract
        // the CI executor relies on.
        let before = std::fs::read_dir(dir.path()).unwrap().count();
        unsafe {
            std::env::remove_var("FRAMEWORK_S0_RESULT_FILE");
        }
        record_session_zero_verdict("session-0-ok\n");
        unsafe {
            std::env::set_var("FRAMEWORK_S0_RESULT_FILE", "");
        }
        record_session_zero_verdict("session-0-ok\n");
        let ghost = dir.path().join("missing-dir").join("verdict.txt");
        unsafe {
            std::env::set_var("FRAMEWORK_S0_RESULT_FILE", &ghost);
        }
        record_session_zero_verdict("session-0-ok\n");
        assert!(!ghost.exists(), "a failed write must stay silent");
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            before,
            "without a usable path the helper must not touch the filesystem"
        );
        unsafe {
            match prev {
                Some(v) => std::env::set_var("FRAMEWORK_S0_RESULT_FILE", v),
                None => std::env::remove_var("FRAMEWORK_S0_RESULT_FILE"),
            }
        }
    }

    #[test]
    fn task_xml_sets_startup_critical_settings() {
        let xml = build_task_xml("\"C:\\app\\framework-crate.exe\"", "--minimized", "DOM\\u");

        // schtasks defaults would silently skip a battery-powered logon.
        assert!(xml.contains("<DisallowStartIfOnBatteries>false<"));
        assert!(xml.contains("<StopIfGoingOnBatteries>false<"));
        // PT72H would stop the tray app three days after logon.
        assert!(xml.contains("<ExecutionTimeLimit>PT0S<"));
        assert!(xml.contains("<RestartOnFailure>"));
        assert!(xml.contains("<RunLevel>HighestAvailable<"));
        assert!(xml.contains("<LogonType>InteractiveToken<"));
        // Command and Arguments stay separate so the path is never re-parsed.
        assert!(xml.contains("<Command>&quot;C:\\app\\framework-crate.exe&quot;<"));
        assert!(xml.contains("<Arguments>--minimized<"));
        assert!(xml.contains("<UserId>DOM\\u<"));
    }

    #[test]
    fn startup_task_rejects_dangerous_paths_offline() {
        // Runs without elevation, unlike the schtasks round-trip test below.
        let base = r"C:\app\framework-crate.exe";
        assert!(
            super::build_startup_task(base, r"DOM\u").is_ok(),
            "a plain path must be accepted"
        );

        for bad in [
            r#"C:\a"b.exe"#,
            r"C:\a&b.exe",
            r"C:\a|b.exe",
            r"C:\a;b.exe",
            r"C:\a%b.exe",
            r"C:\a^b.exe",
            r"C:\a`b.exe",
            r"C:\a$b.exe",
            r"C:\a(b).exe",
            r"C:\a<b>.exe",
            r"C:\a*b.exe",
            r"C:\a?b.exe",
            r"C:\a{b}.exe",
            r"C:\a!b.exe",
            r"C:\a'b.exe",
            "C:\\a\nb.exe",
            "C:\\a\rb.exe",
            "C:\\a\u{202E}b.exe",
            "C:\\a\u{7}b.exe",
            r"C:\app\",
        ] {
            assert!(
                super::build_startup_task(bad, r"DOM\u").is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn user_writable_dir_predicate_flags_risky_locations() {
        assert!(path_is_in_user_writable_dir(
            r"C:\Users\u\Downloads\framework-crate.exe"
        ));
        assert!(path_is_in_user_writable_dir(
            r"C:\Users\u\desktop\framework-crate.exe"
        ));
        assert!(path_is_in_user_writable_dir(r"C:\build\tmp\fc.exe"));
        assert!(path_is_in_user_writable_dir(
            r"C:\Users\u\AppData\Local\Temp\fc.exe"
        ));
        assert!(!path_is_in_user_writable_dir(
            r"C:\Program Files\Framework Crate\framework-crate.exe"
        ));
    }

    #[test]
    fn risky_dir_warns_but_still_validates() {
        // The warn path is decided by the pure predicate (no subscriber
        // needed). Behavior is deliberately unchanged for such paths: the
        // task runs as the same user, so rejecting here would break
        // existing setups; only the log level was raised to warn.
        let risky = r"C:\Users\u\Downloads\framework-crate.exe";
        assert!(path_is_in_user_writable_dir(risky), "warn path must fire");
        validate_task_command_path(risky).expect("warn-only: must not reject");
        let safe = r"C:\Program Files\Framework Crate\framework-crate.exe";
        assert!(!path_is_in_user_writable_dir(safe));
        validate_task_command_path(safe).expect("plain path must validate");
    }

    #[test]
    fn startup_task_xml_is_verifiable_without_elevation() {
        let xml =
            super::build_startup_task(r"C:\app\framework-crate.exe", r"DOM\u").expect("valid path");
        // schtasks defaults would silently skip a battery-powered logon.
        assert!(xml.contains("<DisallowStartIfOnBatteries>false<"));
        assert!(xml.contains("<StopIfGoingOnBatteries>false<"));
        // PT72H would stop the tray app three days after logon.
        assert!(xml.contains("<ExecutionTimeLimit>PT0S<"));
        assert!(xml.contains("<RestartOnFailure>"));
        assert!(xml.contains("<RunLevel>HighestAvailable<"));
        assert!(xml.contains("<LogonType>InteractiveToken<"));
        // Command and Arguments stay separate so the path is never re-parsed.
        assert!(xml.contains(r"<Command>&quot;C:\app\framework-crate.exe&quot;<"));
        assert!(xml.contains("<Arguments>--minimized<"));
        assert!(xml.contains(r"<UserId>DOM\u<"));
    }

    #[test]
    fn task_xml_escapes_metacharacters() {
        assert_eq!(
            xml_escape("a&b<c>d\"e'f"),
            "a&amp;b&lt;c&gt;d&quot;e&apos;f"
        );
        let xml = build_task_xml("\"C:\\a&b\\app.exe\"", "--minimized", "D&u");
        assert!(xml.contains("<UserId>D&amp;u<"));
        assert!(!xml.contains("<UserId>D&u<"));
    }

    #[test]
    fn task_xml_encoding_has_utf16le_bom() {
        let bytes = utf16le_with_bom("<?xml version=\"1.0\" encoding=\"UTF-16\"?>");
        // schtasks rejects a UTF-8 document with a parse error on the declaration.
        assert_eq!(&bytes[..2], &[0xFF, 0xFE]);
        let text = String::from_utf16(
            &bytes[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect::<Vec<u16>>(),
        )
        .expect("valid UTF-16");
        assert_eq!(text, "<?xml version=\"1.0\" encoding=\"UTF-16\"?>");
    }

    #[test]
    fn current_user_id_ignores_spoofed_env() {
        // The task principal must come from the token: poison the env
        // first and prove the result is unaffected.
        let prev_user = std::env::var_os("USERNAME");
        let prev_domain = std::env::var_os("USERDOMAIN");
        // SAFETY: no in-process reader resolves the principal from these
        // variables: current_user_id uses the token, never the env.
        // std::env locks all access on Windows, and a concurrent spawn
        // only inherits an env snapshot, so this poisoning cannot UB.
        unsafe {
            std::env::set_var("USERNAME", "spoofed-user-xyz");
            std::env::set_var("USERDOMAIN", "SPOOFED-DOMAIN-XYZ");
        }
        let id = super::current_user_id().expect("token user must resolve");
        assert!(!id.is_empty());
        // NOTE: deliberately not interpolating {id} here: the principal is
        // user-identifying, and even test output should not echo it.
        assert!(
            !id.to_lowercase().contains("spoofed"),
            "principal must not trust env"
        );
        // SAFETY: same keys and same reasoning as the poisoning above:
        // no in-process reader resolves the principal from them, std::env
        // locks all access on Windows, and spawns snapshot the env, so
        // this restore cannot UB any concurrent code.
        unsafe {
            if let Some(v) = prev_user {
                std::env::set_var("USERNAME", v);
            } else {
                std::env::remove_var("USERNAME");
            }
            if let Some(v) = prev_domain {
                std::env::set_var("USERDOMAIN", v);
            } else {
                std::env::remove_var("USERDOMAIN");
            }
        }
    }

    #[test]
    fn task_xml_cleanup_only_removes_old_files() {
        let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(7200);
        assert!(super::task_xml_is_stale(
            now,
            now - std::time::Duration::from_secs(3700)
        ));
        assert!(!super::task_xml_is_stale(
            now,
            now - std::time::Duration::from_secs(60)
        ));
        assert!(!super::task_xml_is_stale(
            now,
            now + std::time::Duration::from_secs(60)
        ));
    }

    #[test]
    fn elevated_task_xml_is_owned_by_administrators() {
        if !super::is_elevated() {
            return;
        }
        let path = super::write_task_xml("<a/>").expect("write");
        assert!(
            super::task_file_owner_is_administrators(std::path::Path::new(&path))
                .expect("owner query")
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn task_xml_paths_are_unique_per_call() {
        // create_new refuses planted paths, so uniqueness must come from
        // the name itself (pid + counter), not from overwriting. Assert
        // only the names: file-existence checks would race the stale-file
        // sweeper that other tests trigger in parallel.
        let a = super::write_task_xml("<a/>").expect("first write");
        let b = super::write_task_xml("<b/>").expect("second write");
        assert_ne!(a, b, "two task documents must not share a path");
        let _ = std::fs::remove_file(&a);
        let _ = std::fs::remove_file(&b);
    }

    #[test]
    fn startup_launch_rejects_portable_exe() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("framework-crate.exe");
        std::fs::write(&exe, b"x").unwrap();
        assert!(!super::startup_location_supported_for(&exe));
        let err = super::require_startup_location_for(&exe).unwrap_err();
        assert!(err.contains("Program Files"), "{err}");
    }

    #[test]
    fn set_startup_launch_rejects_test_exe_outside_program_files() {
        // The test binary lives under target\debug, so the gate must refuse it
        // before schtasks is ever invoked. If someone runs tests from Program
        // Files, skip rather than registering a real task.
        if super::startup_launch_supported() {
            return;
        }
        let err = super::set_startup_launch(true).unwrap_err();
        assert!(err.contains("Program Files"), "{err}");
    }

    #[test]
    #[ignore = "creates and deletes a real scheduled task; run elevated on a disposable machine"]
    fn startup_launch_scheduled_task_round_trip() {
        // Round-trip: enable creates the ONLOGON task, disable deletes it.
        // Registration is only allowed for the installed copy under Program
        // Files; the test binary is normally outside it, so assert the gate
        // instead of registering a task from target\debug.
        if !super::startup_launch_supported() {
            let err = super::set_startup_launch(true).expect_err("portable must be rejected");
            assert!(err.contains("Program Files"), "{err}");
            return;
        }
        match super::set_startup_launch(true) {
            Ok(()) => {
                assert!(
                    super::startup_launch_enabled(),
                    "task should exist after enable"
                );
                super::set_startup_launch(false).expect("disable should succeed");
                assert!(
                    !super::startup_launch_enabled(),
                    "task should be gone after disable"
                );
            }
            Err(_) => {
                eprintln!("skipping startup task round-trip: no elevation");
            }
        }
    }
}
