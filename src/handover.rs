//! Headless `--handover` runtime launched by the FrameworkCrateHandover task.
//!
//! Runs as SYSTEM ~30 s after sign-out (see `system_info::handover_task`).
//! No UI, no single-instance mutex, no tracing: reconnect the EC, hand the
//! fan back to firmware, then handle the charge limit per the task argument
//! intent: `--charge-limit <pct>` re-applies that value, `--no-charge-limit`
//! deliberately skips the write, and an unusable or ambiguous
//! `--charge-limit` argument refuses the write outright (exit 2). A run
//! carrying neither token — bare, or a legacy `--config <path>` pair from a
//! task an older release installed — leaves the limit untouched; that run
//! never opens a config file (the SYSTEM process reads no user-writable
//! file), and the `--config` tokens are accepted and ignored so an
//! installed older task keeps running. The fan handover never depends on
//! the argument outcome: thermal safety outranks a parameter-integrity
//! error. A trace is appended to `%ProgramData%\framework-crate\handover.log`
//! so the run is verifiable after the next sign-in. Each executed exit path
//! (deferred skips excepted) also records a structured result in
//! `handover_status.json` next to the log (see `handover_status`), which the
//! app reads once at startup to surface failures in a warning banner;
//! writing it is a pure side effect that never changes any exit code.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

use crate::cli::EcHw;
use crate::cli::ec_wrapper::ChargeLimitSetOutcome;
use crate::handover_status::{HandoverOutcome, OutcomeTracker, StatusWriter};

/// Exit codes: 0 = done or deliberately skipped, 1 = cannot talk to the EC,
/// 2 = EC connected but a command failed.
const OK: i32 = 0;
const EC_UNAVAILABLE: i32 = 1;
const EC_PARTIAL: i32 = 2;

/// Bound for EC reconnect and the writes. The task itself
/// allows five minutes; without this, a wedged EC ioctl would keep the SYSTEM
/// process alive for the whole limit and leave no trace of what happened.
const EC_PHASE_TIMEOUT: Duration = Duration::from_secs(30);

/// What the task action says about the charge-limit write.
///
/// The four-way distinction is the point: with `Option<u8>` a corrupted
/// `--charge-limit` token was indistinguishable from a run that deliberately
/// carries no limit. The distinction stays load-bearing now that no run
/// ever reads a config file: `Malformed` refuses the write outright (exit
/// 2), `ExplicitNone` is the deliberate opt-out, and `Absent` is a bare or
/// legacy run that simply leaves the limit untouched. A legacy
/// `--config <path>` pair from a task an older release installed carries
/// neither token: it parses as `Absent`, is ignored, and the named file is
/// never opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChargeLimitArg {
    /// `--charge-limit <pct>` with a value that parses as `u8`.
    Value(u8),
    /// `--charge-limit` appeared but is unusable: dangling (no value), a
    /// value outside `u8` (non-numeric or > 255), paired with a
    /// simultaneous `--no-charge-limit` (contradictory intent), or present
    /// in the never-emitted equals form (`--charge-limit=<v>` /
    /// `--no-charge-limit=<v>`). Fail closed: refuse the write; the fan
    /// handover still runs.
    Malformed,
    /// `--no-charge-limit` without `--charge-limit`: deliberate opt-out.
    /// Skip the write, no error.
    ExplicitNone,
    /// Neither token — nor any equals variant of either: bare `--handover`
    /// or a legacy `--handover --config <path>` invocation (the `--config`
    /// tokens are accepted and ignored). Leaves the charge limit untouched.
    Absent,
}

fn parse_charge_limit_arg(args: &[String]) -> ChargeLimitArg {
    // The equals forms are never emitted (the task action only ever builds
    // space-separated arguments) and are never consumed here, yet they read
    // as charge-limit intent: count them as present-but-unusable instead of
    // letting them slip through as if neither token had been given.
    if args
        .iter()
        .any(|a| a.starts_with("--charge-limit=") || a.starts_with("--no-charge-limit="))
    {
        return ChargeLimitArg::Malformed;
    }
    let limit_at = args.iter().position(|a| a == "--charge-limit");
    let explicit_none = args.iter().any(|a| a == "--no-charge-limit");
    match (limit_at, explicit_none) {
        (Some(i), false) => match args.get(i + 1).and_then(|v| v.parse::<u8>().ok()) {
            Some(pct) => ChargeLimitArg::Value(pct),
            None => ChargeLimitArg::Malformed,
        },
        (None, true) => ChargeLimitArg::ExplicitNone,
        // Both tokens at once is ambiguous intent: fails closed.
        (Some(_), true) => ChargeLimitArg::Malformed,
        (None, false) => ChargeLimitArg::Absent,
    }
}

/// `handover.log` lives under ProgramData: the handover runs as SYSTEM and
/// must not write into a user-writable profile directory. Users keep read
/// access through the DACL applied by `ensure_handover_log_dir`, so the
/// trace stays verifiable. The chain (ProgramData, else the temp directory)
/// is the one shared with the app-side status reader
/// ([`crate::handover_status::handover_log_dir`]), so writer and reader can
/// never resolve different locations; the flag tells both sides which one
/// they got, and neither side writes to the unprotected one.
fn log_path_for() -> (PathBuf, bool) {
    let (dir, protected) =
        crate::handover_status::handover_log_dir(std::env::var_os("ProgramData"));
    (dir.join("handover.log"), protected)
}

/// Appends one line. The caller must have secured the parent directory;
/// `FILE_FLAG_OPEN_REPARSE_POINT` additionally prevents a planted file symlink
/// from redirecting the SYSTEM write.
fn append_line(path: &Path, line: &str) {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    if let Ok(mut f) = opts.open(path) {
        let _ = writeln!(f, "{line}");
    }
}

/// Whether an existing log path is a plain single-link file.
///
/// `FILE_FLAG_OPEN_REPARSE_POINT` makes a symlink/junction fail this check
/// instead of being followed; `nNumberOfLinks` rejects a hardlink planted
/// before the directory was secured. Query errors are returned so the caller
/// can disable the trace rather than append as SYSTEM.
fn log_file_is_plain(path: &Path) -> Result<bool, String> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        OPEN_EXISTING,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: null-terminated path; the handle is owned by `file` below.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "cannot inspect {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: handle came from CreateFileW; File closes it.
    let file = unsafe { std::fs::File::from_raw_handle(handle) };
    // SAFETY: BY_HANDLE_FILE_INFORMATION is plain data, so the all-zero
    // value is valid until the query below fills it in.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: live handle and a correctly sized out-parameter.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(format!(
            "cannot inspect {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(
        info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) == 0
            && info.nNumberOfLinks == 1,
    )
}

/// Append-only trace. Disabled when the log directory cannot be secured, so a
/// pre-created junction is never followed by the SYSTEM process, and disabled
/// outright when the directory chain resolves unprotected, so that process
/// never creates anything in user-writable space.
#[derive(Clone)]
struct Trace {
    path: Option<PathBuf>,
    /// Whether the accepted directory came through the protected
    /// (ProgramData) chain with hardening applied. Gates
    /// [`Trace::status_writer`]; see its doc for why the status channel is
    /// limited to that directory.
    protected: bool,
}

impl Trace {
    fn open(path: PathBuf, protected: bool) -> Self {
        let ready = match path.parent() {
            Some(dir) if protected => match crate::system_info::ensure_handover_log_dir(dir) {
                Ok(()) => true,
                Err(e) => {
                    eprintln!("handover: {e}; trace disabled");
                    false
                }
            },
            // Unprotected chain resolution (no `ProgramData`): this would be
            // a SYSTEM process creating the log directory and appending a
            // file inside user-writable space, and none of the gates below
            // is a real audit there — they judge one file against a
            // directory any unprivileged account can plant entries in, and
            // they cannot run at all before the file exists. A debug aid is
            // not worth that footprint, so the branch is refused before
            // anything is created, following the same rule as a rejected
            // gate: no trace, nothing written, quiet, exit code untouched.
            Some(_) => {
                eprintln!("handover: no protected log directory; trace disabled");
                false
            }
            None => false,
        };
        // A pre-created file may still be a symlink/hardlink or carry a
        // permissive DACL from before the directory was secured. Fail closed
        // instead of appending as SYSTEM.
        if ready && protected && path.symlink_metadata().is_ok() {
            match log_file_is_plain(&path) {
                Ok(true) => {}
                Ok(false) => {
                    eprintln!(
                        "handover: {} is not a plain single-link file; trace disabled",
                        path.display()
                    );
                    return Self {
                        path: None,
                        protected: false,
                    };
                }
                Err(e) => {
                    eprintln!("handover: {e}; trace disabled");
                    return Self {
                        path: None,
                        protected: false,
                    };
                }
            }
            match crate::config::has_untrusted_modify_ace(&path) {
                Ok(true) => {
                    eprintln!(
                        "handover: {} has a modify ACE for an untrusted principal; trace disabled",
                        path.display()
                    );
                    return Self {
                        path: None,
                        protected: false,
                    };
                }
                Ok(false) => {}
                Err(e) => {
                    eprintln!(
                        "handover: cannot verify {}: {e}; trace disabled",
                        path.display()
                    );
                    return Self {
                        path: None,
                        protected: false,
                    };
                }
            }
        }
        Self {
            path: ready.then_some(path),
            protected: ready && protected,
        }
    }

    fn line(&self, line: &str) {
        if let Some(path) = &self.path {
            append_line(path, line);
        }
    }

    /// Companion status file for this run, a sibling of
    /// `handover.log`. Enabled only when the trace pipeline accepted the
    /// directory AND that directory came from the protected chain: the
    /// same gates that proved the location safe for SYSTEM writes (dir
    /// hardening, plain-file check, ACL audit) are what the status file
    /// relies on, and the app-side reader resolves the file under
    /// ProgramData and refuses user-owned locations at its own ACL gate.
    /// An unprotected resolution gets no status file either: writing there
    /// would leave a SYSTEM-owned artifact in user-writable space that the
    /// reader no longer even resolves, a feedback channel that looks wired
    /// but is silently dead. [`Trace::open`] already disables the whole trace
    /// on that branch, so this filter is only the second layer: even a trace
    /// constructed without going through those gates gets a disabled writer
    /// (quiet, exit code untouched).
    fn status_writer(&self) -> StatusWriter {
        StatusWriter::new(
            self.path
                .as_ref()
                .filter(|_| self.protected)
                .map(|p| p.with_file_name(crate::handover_status::STATUS_FILE_NAME)),
        )
    }
}

/// Whether another instance of this exe is running in any session.
///
/// The handover runs in session 0, so a per-session mutex cannot see the app in
/// a fast-user-switched or RDP-disconnected session. Enumerating processes
/// catches those cases and also avoids two processes driving the EC at once.
/// Matching the image name alone would let any process that renamed its image
/// to `framework-crate.exe` defer the release forever, so a candidate counts
/// only when its full image path matches this exe as well (see
/// [`is_same_instance`]). A process whose image path cannot be queried
/// (access denied, exited mid-enumeration) does not count: only a confirmed
/// path match proves an instance, keeping the fail direction "unverified =>
/// no instance => proceed with the EC release". The current handover process
/// is excluded by PID.
fn app_process_running() -> Result<bool, String> {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_NO_MORE_FILES, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let exe = std::env::current_exe().map_err(|e| format!("cannot resolve exe path: {e}"))?;
    let exe_name = exe
        .file_name()
        .ok_or_else(|| "exe path has no file name".to_string())?
        .to_string_lossy()
        .into_owned();
    let exe_path = exe.to_string_lossy().into_owned();
    // SAFETY: system-wide snapshot; the handle is closed below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        // Existing fail direction, unchanged: an `Err` here lands in
        // `handover_blocked`, which falls back to the session check and
        // ultimately still runs the release when nothing can be confirmed.
        // The failed enumeration itself is not proof that an instance
        // exists, so it never blocks on its own; under a failed
        // enumeration the release is held back only when the fallback
        // finds an active user session.
        return Err(format!(
            "cannot enumerate processes: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: PROCESSENTRY32W is plain data, so the all-zero value is valid;
    // dwSize is stamped immediately below before the first enumeration call.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut result = Ok(false);
    // SAFETY: entry is correctly sized and the snapshot is live.
    let mut has_entry = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    loop {
        if !has_entry {
            // SAFETY: GetLastError read immediately after Process32FirstW /
            // Process32NextW returned FALSE, while the error is still the
            // enumeration's own.
            let err = unsafe { GetLastError() };
            if err != ERROR_NO_MORE_FILES {
                result = Err(format!(
                    "cannot enumerate processes: {}",
                    std::io::Error::from_raw_os_error(err as i32)
                ));
            }
            break;
        }
        if entry.th32ProcessID != std::process::id() {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
            // Cheap name pre-filter; only same-named processes get their
            // image path queried.
            if name.eq_ignore_ascii_case(&exe_name) {
                // A path that cannot be queried or differs leaves the
                // candidate uncounted: a renamed or spoofed image must never
                // defer the fan release, so this precision can only make the
                // release run, never block it.
                if process_image_path(entry.th32ProcessID)
                    .is_some_and(|path| is_same_instance(&exe_name, &exe_path, &name, &path))
                {
                    result = Ok(true);
                    break;
                }
            }
        }
        // SAFETY: same live snapshot and entry buffer.
        has_entry = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    // SAFETY: snapshot came from CreateToolhelp32Snapshot.
    unsafe { CloseHandle(snapshot) };
    result
}

/// Pure decision core of [`app_process_running`]: an enumerated process counts
/// as another instance of this exe only when both the image name and the full
/// image path match. Paths compare case-insensitively because NTFS lookups
/// are case-insensitive; no other normalization is applied — an unverifiable
/// candidate simply is not a match, so this can only permit the EC release,
/// never defer it.
fn is_same_instance(exe_name: &str, exe_path: &str, other_name: &str, other_path: &str) -> bool {
    exe_name.eq_ignore_ascii_case(other_name) && exe_path.eq_ignore_ascii_case(other_path)
}

/// Full image path of `pid` via `QueryFullProcessImageNameW`, or `None` when
/// the process cannot be opened or queried (access denied, protected process,
/// exited mid-enumeration).
///
/// `PROCESS_QUERY_LIMITED_INFORMATION` is the least-privileged query right and
/// suffices for the image path without debug privileges. The buffer is sized
/// to the maximum path the Windows namespace can hold, so a legal path never
/// needs a retry loop.
fn process_image_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    // SAFETY: the handle is checked before use and closed on every path;
    // `buf` is mutable, lives across the call, and its length is passed as
    // the in/out character capacity.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32 * 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
        windows_sys::Win32::Foundation::CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        // On success `len` is the number of UTF-16 units written, without the
        // NUL terminator.
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// Whether the handover should yield to the running app.
///
/// Primary check: another instance of this exact exe, in any session (image
/// name and full image path both matched). If process enumeration fails, fall
/// back to the old WTSActive check; both checks are fail-open when they cannot
/// answer, because leaving the fan pinned is worse than a possible transient
/// clobber.
///
/// 【VERIFY-ONLY / 設計凍結 — 未经實體驗證不得改動本偵測】
/// A planned migration wanted to replace the process enumeration with a
/// probe of the GUI's single-instance mutex
/// (`system_info::gui_instance_running`). That swap is blocked on this
/// process, not on the code: the handover runs as SYSTEM in session 0
/// (`--handover` branch in `main.rs`; SYSTEM task registered in
/// `system_info::handover_task`), while `Local\` named objects live in the
/// caller's session namespace. Whether a session 0 probe of the GUI's mutex
/// name can even observe an interactive session's instance is empirical,
/// and a wrong answer here silently disables the handover forever (the
/// blocked state only ever defers the handover; it never executes it).
/// Hardware validation checklist before any migration:
///   1. sign out with the GUI running in the user session and confirm the
///      probe reports "running" (handover defers) and resumes after the
///      session is gone;
///   2. repeat with a fast-user-switched and with an RDP-disconnected
///      session (the exact gaps process enumeration closes today);
///   3. confirm a false "not running" cannot appear between winlogon
///      killing session processes and the task's 30 s delay;
///   4. keep the process-enumeration path as fallback for one release.
fn handover_blocked() -> Option<String> {
    match app_process_running() {
        Ok(true) => Some("another Framework Crate instance is running".to_string()),
        Ok(false) => None,
        Err(e) => {
            if user_session_active() {
                Some(format!(
                    "a user session is active (process check failed: {e})"
                ))
            } else {
                None
            }
        }
    }
}

/// Fallback session check used only when process enumeration fails.
///
/// Only `WTSActive` sessions count; a disconnected session is not counted and
/// can therefore be missed by this fallback. The primary check above detects
/// the app process itself, including in disconnected sessions.
fn user_session_active() -> bool {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSActive, WTSEnumerateSessionsW,
        WTSFreeMemory,
    };
    let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count: u32 = 0;
    // SAFETY: null server handle means local; the array is freed below.
    let ok =
        unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info, &mut count) };
    if ok == 0 || info.is_null() {
        return false;
    }
    // SAFETY: the API returned `count` initialized entries at `info`.
    let active = unsafe { std::slice::from_raw_parts(info, count as usize) }
        .iter()
        .any(|session| session.State == WTSActive);
    // SAFETY: array allocated by WTSEnumerateSessionsW.
    unsafe { WTSFreeMemory(info as *mut core::ffi::c_void) };
    active
}

pub fn run(args: &[String]) -> i32 {
    let charge_limit = parse_charge_limit_arg(args);
    let (log_path, protected) = log_path_for();
    let trace = Trace::open(log_path, protected);
    let status = trace.status_writer();
    let epoch_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    trace.line(&format!(
        "handover: start epoch_ms={epoch_ms} pid={} charge_limit={:?}",
        std::process::id(),
        charge_limit,
    ));
    if let Some(reason) = handover_blocked() {
        trace.line(&format!("handover: {reason}; skipping"));
        // A deferred run touches the status file not at all: it is neither
        // a success that may clear a record nor a failure that may replace
        // one, and writing anything here would silently erase an earlier,
        // still-unacknowledged failure the next app start should show.
        return OK;
    }

    // EC driver calls have no internal timeout. Run the hardware phase on a
    // worker so a wedged ioctl cannot leave the SYSTEM task hanging for the
    // full five-minute Task Scheduler limit.
    let (tx, rx) = channel();
    let worker_trace = trace.clone();
    let worker_status = status.clone();
    std::thread::spawn(move || {
        let rc = run_ec_phase(charge_limit, &worker_trace, &worker_status);
        // Writing the status file is the worker's last act before sending
        // the result, so whenever recv() yields Ok(rc) the file already
        // carries this run's outcome.
        let _ = tx.send(rc);
    });
    match rx.recv_timeout(EC_PHASE_TIMEOUT) {
        Ok(rc) => rc,
        Err(RecvTimeoutError::Timeout) => {
            trace.line(&format!(
                "handover: timed out after {}s; EC may be wedged",
                EC_PHASE_TIMEOUT.as_secs()
            ));
            // The hung worker may still wake and overwrite this with its
            // own outcome before the process exits; both records describe
            // the same run, and the exit code here is unchanged either way.
            record_status(
                &status,
                &trace,
                HandoverOutcome::TimedOut,
                "EC phase exceeded its time budget",
            );
            EC_PARTIAL
        }
        Err(RecvTimeoutError::Disconnected) => {
            trace.line("handover: worker exited without a result");
            record_status(
                &status,
                &trace,
                HandoverOutcome::Crash,
                "EC worker thread exited without a result",
            );
            EC_PARTIAL
        }
    }
}

/// Writes this run's outcome to the status file. Purely
/// best-effort: the only observable effect of a write failure is one extra
/// trace line. Exit codes and the handover sequence itself are never
/// influenced by the status channel.
fn record_status(status: &StatusWriter, trace: &Trace, outcome: HandoverOutcome, detail: &str) {
    if let Err(e) = status.write(outcome, detail) {
        trace.line(&format!("handover: status write failed: {e}"));
    }
}

/// EC-facing decision core of a handover run, as an `EcHw` seam so the
/// argument decision is testable without hardware: resolve the charge-limit
/// intent, then run the fan handover sequence no matter how the resolution
/// turned out.
///
/// A `Malformed` argument is an authoritative refusal: the run never
/// reports `OK` (exit 2), but it never aborts the fan handover either — a
/// corrupt task parameter must not leave the fan pinned to the OS driver,
/// so thermal safety outranks parameter integrity. A real EC failure keeps
/// its own (more honest) exit code: the refusal only raises `OK`, it never
/// overrides `EC_UNAVAILABLE` from a panic that left nothing applied.
fn run_ec_phase_with(
    ec: &dyn EcHw,
    charge_limit: ChargeLimitArg,
    log: &mut dyn FnMut(&str),
) -> i32 {
    let mut refused = false;
    let limit: Option<u8> = match charge_limit {
        ChargeLimitArg::Value(pct) => Some(pct.clamp(
            crate::style::CHARGE_LIMIT_MIN as u8,
            crate::style::CHARGE_LIMIT_MAX as u8,
        )),
        ChargeLimitArg::ExplicitNone => None,
        ChargeLimitArg::Malformed => {
            refused = true;
            log(
                "handover: malformed --charge-limit argument; refusing the charge-limit write; fan handover continues",
            );
            None
        }
        ChargeLimitArg::Absent => {
            // Bare or legacy run (carries neither token): no authoritative
            // limit exists for this run, so the charge limit stays
            // untouched. No config file is opened — a legacy `--config
            // <path>` pair from an installed older task is ignored here
            // (the registered task action always passes one of the two
            // tokens, so scheduled runs never reach this arm).
            log("handover: no --charge-limit argument; charge limit untouched");
            None
        }
    };
    let mut rc = run_ec_commands(ec, limit, log);
    if refused && rc == OK {
        // The refused write makes this an incomplete run even though every
        // EC command that was reached landed.
        rc = EC_PARTIAL;
    }
    rc
}

fn run_ec_phase(charge_limit: ChargeLimitArg, trace: &Trace, status: &StatusWriter) -> i32 {
    // Panic quarantine (EC dependency mutex poisoning): a poisoned EC
    // dependency mutex makes `EcClient::new()` panic, which used to unwind
    // this worker thread and leave the timeout parent with only "worker
    // exited without a result" (EC_PARTIAL, exit 2). `ec_guard::
    // ec_client_new` catches the panic as an `Err` so it takes the exact
    // branch below that an ioctl connect error already takes (trace +
    // EC_UNAVAILABLE): non-panic paths are unchanged; the panic path now
    // exits 1 instead of 2, replacing the stale "command failed" code with
    // this file's accurate "cannot talk to the EC" code. Safe across the
    // unwind boundary because the closure only creates a fresh client;
    // catching is not detox (the poisoned mutex stays poisoned in this
    // process).
    let ec = match crate::ec_guard::ec_client_new() {
        Ok(ec) => ec,
        Err(e) => {
            trace.line(&format!("handover: EC connect failed: {e}"));
            record_status(
                status,
                trace,
                HandoverOutcome::EcInitFailed,
                "EC connect failed",
            );
            return EC_UNAVAILABLE;
        }
    };
    // EC init can take long enough for the app to start; re-check before
    // writing so the running app's fan control is not clobbered.
    if let Some(reason) = handover_blocked() {
        trace.line(&format!("handover: {reason} before EC writes; skipping"));
        // Deferred: the status file stays untouched (see run()'s note — a
        // skip must never displace an earlier failure record).
        return OK;
    }
    // The decision core below stays untouched: the outcome is derived on
    // the side by classifying its fixed trace lines (every failure branch
    // emits one), so no rc decision depends on the status channel.
    let mut tracker = OutcomeTracker::default();
    let rc = run_ec_phase_with(&ec, charge_limit, &mut |line| {
        if let Some((outcome, detail)) = crate::handover_status::classify_trace_line(line) {
            tracker.raise(outcome, detail);
        }
        trace.line(line);
    });
    let outcome = match tracker.outcome() {
        HandoverOutcome::Success => match rc {
            OK => HandoverOutcome::Success,
            // Defensive floor: every core branch that moves rc off OK
            // emits a classifiable line, so landing here means a future
            // edit added an unclassified failure. Keep the status file
            // honest from the exit code if that ever happens.
            EC_UNAVAILABLE => HandoverOutcome::EcInitFailed,
            _ => HandoverOutcome::WriteFailed,
        },
        other => other,
    };
    record_status(status, trace, outcome, tracker.detail());
    trace.line(&format!("handover: done rc={rc}"));
    rc
}

/// The command sequence `--handover` applies to the EC, as a pure function
/// over the `EcHw` seam, under panic quarantine (the sequence-level
/// counterpart of the connect-point guard above: the same poisoned
/// dependency mutex can strike on any command after connect succeeded).
///
/// A panic mid-sequence must not unwind this worker — that used to leave
/// the timeout parent with only "worker exited without a result"
/// (EC_PARTIAL, exit 2) and no record of which commands had actually
/// landed. Inside the quarantine every step is bookkept so the exit code
/// stays honest per this file's header:
///
/// - nothing completed when the panic struck → [`EC_UNAVAILABLE`]: no
///   command demonstrably landed; do not claim "partially applied";
/// - at least one step completed → [`EC_PARTIAL`]: the EC did move, the
///   sequence is incomplete.
///
/// Never `OK` on a panic. The captured payload text (poison-classified by
/// `ec_guard`, message-only) is logged; the log also names the panicking
/// step plus completed/not-reached steps. Control flow keys off the step
/// bookkeeping, never off the text.
///
/// `completed` means the step's command was accepted by the EC — not that
/// its effect was verified (the charge-limit step also counts as completed
/// on an `Unverified` read-back verdict); readers must not consume it as
/// confirmation.
fn run_ec_commands(ec: &dyn EcHw, limit: Option<u8>, log: &mut dyn FnMut(&str)) -> i32 {
    const STEPS: [&str; 3] = ["autofanctrl", "fan readback", "charge limit"];
    let mut completed: Vec<&'static str> = Vec::new();
    let mut step_idx = 0usize;
    let mut rc = OK;
    let sequence = crate::ec_guard::catch_ec_panic(|| {
        // `step_idx` starts at 0 = autofanctrl: a panic in the first step
        // must be attributed to it (the assignment below only advances it).
        match ec.autofanctrl() {
            Ok(()) => {
                completed.push(STEPS[0]);
                log("handover: autofanctrl ok (fan back to firmware)");
            }
            Err(e) => {
                log(&format!("handover: autofanctrl failed: {e}"));
                rc = EC_PARTIAL;
            }
        }
        // Read the fans back so the log shows what the EC reports after the
        // switch, not just that the command returned success.
        step_idx = 1;
        match ec.thermal() {
            Ok(data) if !data.fans.is_empty() => {
                completed.push(STEPS[1]);
                let rpms: Vec<String> = data
                    .fans
                    .iter()
                    .map(|fan| format!("{}={}rpm", fan.name, fan.rpm))
                    .collect();
                log(&format!("handover: fan readback {}", rpms.join(", ")));
            }
            Ok(_) => {
                completed.push(STEPS[1]);
                log("handover: fan readback returned no fans");
            }
            Err(e) => log(&format!("handover: fan readback failed: {e}")),
        }
        if let Some(pct) = limit {
            step_idx = 2;
            match ec.charge_limit_set(0, pct) {
                Ok(ChargeLimitSetOutcome::Verified) => {
                    completed.push(STEPS[2]);
                    log(&format!("handover: charge limit {pct}% applied"));
                }
                Ok(ChargeLimitSetOutcome::Unverified(reason)) => {
                    // The write command landed; only the confirmation is
                    // missing, so the exit code must not change — but the
                    // trace must not claim "applied" either.
                    completed.push(STEPS[2]);
                    log(&format!(
                        "handover: charge limit {pct}% written, EC did not confirm: {reason}"
                    ));
                }
                Err(e) => {
                    log(&format!("handover: charge limit {pct}% failed: {e}"));
                    rc = EC_PARTIAL;
                }
            }
        }
    });
    if let Err(detail) = sequence {
        let step = STEPS[step_idx];
        log(&format!(
            "handover: EC sequence panicked during {step}: {detail}"
        ));
        log(&format!(
            "handover: steps completed before the panic: [{}]; not reached: [{}]",
            completed.join(", "),
            STEPS[step_idx + 1..].join(", ")
        ));
        rc = if completed.is_empty() {
            EC_UNAVAILABLE
        } else {
            EC_PARTIAL
        };
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Installed tasks from older releases still launch
    /// `--handover --config <path>`. That pair must parse as a plain bare
    /// run (`Absent`): the headless mode never rejects unknown tokens, so
    /// the legacy pair is accepted and ignored and the fan handover still
    /// runs — a hard rejection would be a thermal-safety regression on
    /// machines that have not re-registered the task. The pair must also
    /// not disturb real tokens that follow it.
    #[test]
    fn legacy_config_pair_parses_as_absent() {
        let legacy: Vec<String> = [
            "framework-crate.exe",
            "--handover",
            "--config",
            "C:\\Users\\someone\\c.toml",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(parse_charge_limit_arg(&legacy), ChargeLimitArg::Absent);
        let dangling: Vec<String> = ["x", "--handover", "--config"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(parse_charge_limit_arg(&dangling), ChargeLimitArg::Absent);
        let mixed: Vec<String> = [
            "--handover",
            "--config",
            "C:\\Users\\someone\\c.toml",
            "--charge-limit",
            "80",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(parse_charge_limit_arg(&mixed), ChargeLimitArg::Value(80));
    }

    #[test]
    fn parse_charge_limit_arg_extracts_value() {
        let args: Vec<String> = ["--handover", "--charge-limit", "80"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(parse_charge_limit_arg(&args), ChargeLimitArg::Value(80));
        let invalid: Vec<String> = ["--charge-limit", "abc"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            parse_charge_limit_arg(&invalid),
            ChargeLimitArg::Malformed,
            "an unusable value must not read as an absent token"
        );
        let dangling: Vec<String> = ["--charge-limit"].iter().map(|s| s.to_string()).collect();
        assert_eq!(parse_charge_limit_arg(&dangling), ChargeLimitArg::Malformed);
    }

    #[test]
    fn parse_charge_limit_arg_malformed_values_fail_closed() {
        // Look-alike digits (letter O), out-of-range, signed, fractional and
        // empty values are all unusable: none may be mistaken for the
        // deliberate opt-out or an absent token.
        for bad in ["8O", "256", "-1", "80.0", ""] {
            let mut args: Vec<String> = ["framework-crate.exe", "--handover", "--charge-limit"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            args.push(bad.to_string());
            assert_eq!(
                parse_charge_limit_arg(&args),
                ChargeLimitArg::Malformed,
                "{bad:?} must not parse as a limit"
            );
        }
    }

    #[test]
    fn parse_charge_limit_arg_sentinel_and_absent_shapes() {
        let sentinel: Vec<String> = ["framework-crate.exe", "--handover", "--no-charge-limit"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            parse_charge_limit_arg(&sentinel),
            ChargeLimitArg::ExplicitNone
        );
        // Neither token: bare and legacy `--config` shapes both stay
        // Absent (the `--config` pair carries no charge-limit intent).
        let bare: Vec<String> = ["framework-crate.exe", "--handover"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(parse_charge_limit_arg(&bare), ChargeLimitArg::Absent);
        let manual: Vec<String> = [
            "framework-crate.exe",
            "--handover",
            "--config",
            "C:\\c.toml",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(parse_charge_limit_arg(&manual), ChargeLimitArg::Absent);
    }

    #[test]
    fn parse_charge_limit_arg_both_tokens_are_malformed() {
        // Contradictory intent fails close even when the value is perfect;
        // the order of the two tokens must not matter.
        let limit_first: Vec<String> = ["--handover", "--charge-limit", "80", "--no-charge-limit"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            parse_charge_limit_arg(&limit_first),
            ChargeLimitArg::Malformed
        );
        let none_first: Vec<String> = ["--handover", "--no-charge-limit", "--charge-limit", "80"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            parse_charge_limit_arg(&none_first),
            ChargeLimitArg::Malformed
        );
    }

    #[test]
    fn parse_charge_limit_arg_equals_forms_are_malformed() {
        // The task action only ever emits space-separated arguments, so an
        // equals-form token is a look-alike of real intent. It must fail
        // closed here rather than read as "neither token given" and leave
        // the limit silently untouched.
        let limit_eq: Vec<String> = ["x", "--handover", "--charge-limit=80"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(parse_charge_limit_arg(&limit_eq), ChargeLimitArg::Malformed);
        let none_eq: Vec<String> = ["x", "--handover", "--no-charge-limit=1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(parse_charge_limit_arg(&none_eq), ChargeLimitArg::Malformed);
        // An exact valid pair plus a contradicting equals-form token is
        // ambiguous intent, same rule as the two-token contradiction.
        let mixed: Vec<String> = ["--handover", "--charge-limit", "80", "--charge-limit=90"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(parse_charge_limit_arg(&mixed), ChargeLimitArg::Malformed);
    }

    #[test]
    fn log_path_uses_program_data() {
        let (p, protected) = log_path_for();
        if let Some(base) = std::env::var_os("ProgramData") {
            assert!(protected);
            assert_eq!(
                p,
                PathBuf::from(base)
                    .join("framework-crate")
                    .join("handover.log")
            );
        } else {
            assert!(!protected);
            assert_eq!(p, std::env::temp_dir().join("handover.log"));
        }
    }

    /// The status reader must resolve the very directory the trace writer
    /// picked, on every branch of the shared chain — a divergence would
    /// silently break the startup feedback loop (the writer's record lands
    /// where no reader ever looks). Both sides restrict the channel to the
    /// protected branch, so the pin goes both ways: protected resolutions
    /// match exactly, and an unprotected chain leaves the reader with no
    /// path at all (the writer disabled its whole trace there, so there is
    /// nothing to read either). Pure path resolution, no file touches.
    #[test]
    fn writer_and_reader_resolve_the_same_log_chain() {
        let (log_path, protected) = log_path_for();
        assert_eq!(log_path.file_name().unwrap(), "handover.log");
        match crate::handover_status::status_file_path() {
            Some(status) => {
                assert!(
                    protected,
                    "the reader resolved a path the writer's chain does not protect"
                );
                assert_eq!(
                    log_path.parent(),
                    status.parent(),
                    "writer and reader resolved different directories"
                );
                assert_eq!(
                    status.file_name().unwrap(),
                    crate::handover_status::STATUS_FILE_NAME
                );
            }
            None => assert!(
                !protected,
                "a protected writer must still have a reader on the other end"
            ),
        }
    }

    /// The no-ProgramData branch writes nothing at all. The app-side reader
    /// only resolves and trusts the protected location, so a record in the
    /// fallback was always silent feedback loss, and the log beside it would
    /// be a SYSTEM-created directory and file inside user-writable space —
    /// a footprint no gate can meaningfully audit, because the plain-file
    /// and ACL checks judge one file against a directory any unprivileged
    /// account can plant entries in, and neither can run before that file
    /// exists. The branch is refused before anything is created: no
    /// directory, no log file, no status file, and the disabled writer still
    /// reports success so the run's exit path stays untouched.
    #[test]
    fn unprotected_branch_creates_no_trace_and_no_status_file() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("fallback");
        let trace = Trace::open(nested.join("handover.log"), false);
        trace
            .status_writer()
            .write(HandoverOutcome::WriteFailed, "autofanctrl failed")
            .expect("a disabled writer still reports success");
        assert!(
            trace.path.is_none(),
            "an unprotected resolution must not hand out a log path"
        );
        assert!(
            !trace.protected,
            "an unprotected trace must not claim the protected flag"
        );
        // Trace lines are no-ops from here on, so the branch leaves no
        // SYSTEM footprint at all: not the directory, not the log, not a
        // status file.
        trace.line("handover: this line must never reach a file");
        assert!(
            !nested.exists(),
            "the unprotected branch must create neither the log directory nor \
             any file inside it"
        );
    }

    /// Positive half of the wiring: with the protected flag set, the
    /// writer is enabled and lands the sibling file. Built from the
    /// struct directly because driving `Trace::open` with
    /// `protected == true` would run the real directory hardening (ACL
    /// writes) from a unit test; the write path itself is pinned in
    /// `handover_status`'s writer tests.
    #[test]
    fn status_writer_enabled_for_protected_trace() {
        let dir = tempfile::tempdir().unwrap();
        let trace = Trace {
            path: Some(dir.path().join("handover.log")),
            protected: true,
        };
        trace
            .status_writer()
            .write(HandoverOutcome::WriteFailed, "autofanctrl failed")
            .expect("an enabled writer writes");
        assert!(
            dir.path()
                .join(crate::handover_status::STATUS_FILE_NAME)
                .exists(),
            "a protected run must get the status file"
        );
    }

    #[test]
    fn append_line_appends_to_existing_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("handover.log");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        append_line(&path, "hello");
        append_line(&path, "world");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "hello\nworld\n");
    }

    #[test]
    fn log_file_must_be_a_single_link() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("handover.log");
        std::fs::write(&path, "x").unwrap();
        assert!(log_file_is_plain(&path).expect("inspect plain file"));

        let link = dir.path().join("handover-link.log");
        if std::fs::hard_link(&path, &link).is_err() {
            return; // filesystem without hardlink support
        }
        assert!(
            !log_file_is_plain(&path).expect("inspect linked file"),
            "a pre-planted hardlink must disable the trace"
        );
    }

    #[test]
    fn log_file_inspection_fails_closed_for_missing_path() {
        let dir = tempfile::tempdir().unwrap();
        assert!(log_file_is_plain(&dir.path().join("missing.log")).is_err());
    }

    #[test]
    fn process_probe_ignores_itself() {
        // The test exe has a unique name and is excluded by PID; no other
        // process with this image name should be running.
        assert!(!app_process_running().expect("process snapshot"));
    }

    #[test]
    fn same_instance_requires_name_and_full_path() {
        // Same directory, differing case: NTFS is case-insensitive, match.
        assert!(is_same_instance(
            "framework-crate.exe",
            r"C:\Program Files\Framework Crate\framework-crate.exe",
            "Framework-Crate.EXE",
            r"c:\program files\framework crate\framework-crate.exe",
        ));
        // Same name, different directory (the spoof this closes): no match.
        assert!(!is_same_instance(
            "framework-crate.exe",
            r"C:\Program Files\Framework Crate\framework-crate.exe",
            "framework-crate.exe",
            r"C:\Users\attacker\AppData\Local\Temp\framework-crate.exe",
        ));
        // Same directory, different name: no match.
        assert!(!is_same_instance(
            "framework-crate.exe",
            r"C:\Program Files\Framework Crate\framework-crate.exe",
            "not-me.exe",
            r"C:\Program Files\Framework Crate\not-me.exe",
        ));
    }

    #[test]
    fn process_image_path_resolves_own_process() {
        // Read-only FFI against this test process itself (no hardware, no
        // writes): confirms the OpenProcess + QueryFullProcessImageNameW
        // plumbing that app_process_running relies on.
        let queried = process_image_path(std::process::id()).expect("own image path");
        let current = std::env::current_exe().expect("current exe");
        let queried_name = Path::new(&queried)
            .file_name()
            .expect("queried path has a file name")
            .to_string_lossy()
            .into_owned();
        assert!(
            queried_name.eq_ignore_ascii_case(
                &current
                    .file_name()
                    .expect("current exe has a name")
                    .to_string_lossy()
            )
        );
        assert!(Path::new(&queried).is_absolute(), "image path is absolute");
    }

    fn run_cmds_with_panic(
        mock: &std::sync::Arc<crate::cli::ec_wrapper::tests::MockEc>,
        limit: Option<u8>,
        lines: &std::sync::Mutex<Vec<String>>,
    ) -> i32 {
        run_ec_commands(&**mock, limit, &mut |l| {
            lines.lock().unwrap().push(l.to_string())
        })
    }

    /// Sequence-quarantine regression: a panic in the FIRST
    /// command of the handover sequence (payload: the dependency's real
    /// poisoned-mutex text) must be quarantined, land on EC_UNAVAILABLE
    /// (nothing applied — exit 2 would overstate "partially applied"), and
    /// log the panicking step plus the not-reached steps. Before the fix
    /// this unwound the worker and the timeout parent reported EC_PARTIAL
    /// with no step record.
    #[test]
    fn mid_sequence_panic_at_first_command_reports_ec_unavailable() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        mock.panic_at("autofanctrl");
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_cmds_with_panic(&mock, Some(80), &lines);
        let lines = lines.lock().unwrap();
        let joined = lines.join("\n");
        assert_eq!(rc, EC_UNAVAILABLE, "log:\n{joined}");
        assert!(joined.contains("panicked during autofanctrl"), "{joined}");
        assert!(joined.contains("permanently dead"), "{joined}");
        assert!(
            joined.contains("not reached: [fan readback, charge limit]"),
            "{joined}"
        );
        assert!(
            joined.contains("completed before the panic: []"),
            "nothing landed, the completed record must be empty: {joined}"
        );
        // A panic report must never claim application success.
        assert!(!joined.contains("applied"), "{joined}");
    }

    /// Sequence-quarantine regression (late panic): with earlier commands
    /// landed, a panic at
    /// the last command is honestly EC_PARTIAL with a completed record —
    /// never OK, and never EC_UNAVAILABLE (the EC demonstrably moved).
    #[test]
    fn mid_sequence_panic_after_landed_commands_reports_ec_partial() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        mock.panic_at("charge_limit_set");
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_cmds_with_panic(&mock, Some(80), &lines);
        let lines = lines.lock().unwrap();
        let joined = lines.join("\n");
        assert_eq!(rc, EC_PARTIAL, "log:\n{joined}");
        assert!(joined.contains("panicked during charge limit"), "{joined}");
        assert!(
            joined.contains("completed before the panic: [autofanctrl, fan readback]"),
            "{joined}"
        );
        // FIFO order of the commands that did run is unchanged.
        assert_eq!(
            *mock.ops.lock().unwrap(),
            vec![
                "autofanctrl".to_string(),
                "thermal".to_string(),
                "charge_limit_set(0,80)".to_string()
            ]
        );
    }

    /// Exit-code honesty is payload-independent: the same panicking step
    /// yields the same rc whether the payload is the poisoned-mutex text
    /// or any other panic — the classification text never drives control
    /// flow (annotation #4 as an executable contract).
    #[test]
    fn panic_exit_code_is_identical_for_poison_and_plain_payloads() {
        let poison = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        poison.panic_at("autofanctrl"); // payload: the real PoisonError text
        let lines_p = std::sync::Mutex::new(Vec::new());
        let rc_poison = run_cmds_with_panic(&poison, Some(80), &lines_p);

        let plain = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        plain.panic_at_plain("autofanctrl"); // same step, non-poison payload
        let lines_n = std::sync::Mutex::new(Vec::new());
        let rc_plain = run_cmds_with_panic(&plain, Some(80), &lines_n);

        let joined_p = lines_p.lock().unwrap().join("\n");
        let joined_n = lines_n.lock().unwrap().join("\n");
        // Same step position => same exit code, regardless of payload;
        // only the message differs (hint on the poison payload alone).
        assert_eq!(rc_poison, rc_plain, "poison log:\n{joined_p}");
        assert_eq!(rc_poison, EC_UNAVAILABLE);
        assert!(joined_p.contains("permanently dead"), "{joined_p}");
        assert!(!joined_n.contains("permanently dead"), "{joined_n}");
        // Step bookkeeping lines are byte-identical.
        let step_p: Vec<&str> = joined_p
            .lines()
            .filter(|l| l.contains("not reached"))
            .collect();
        let step_n: Vec<&str> = joined_n
            .lines()
            .filter(|l| l.contains("not reached"))
            .collect();
        assert_eq!(step_p, step_n);
    }

    /// No panic, no error: the sequence still returns OK and applies in
    /// order (guard against the quarantine changing normal semantics).
    /// With the scripted mock's default `Unverified` verdict (no EC to
    /// read back from), the trace must stay honest and the exit code OK.
    #[test]
    fn clean_sequence_keeps_ok_and_fifo_order() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_cmds_with_panic(&mock, Some(80), &lines);
        assert_eq!(rc, OK);
        assert_eq!(
            *mock.ops.lock().unwrap(),
            vec![
                "autofanctrl".to_string(),
                "thermal".to_string(),
                "charge_limit_set(0,80)".to_string()
            ]
        );
        let joined = lines.lock().unwrap().join("\n");
        assert!(
            joined.contains("charge limit 80% written, EC did not confirm:"),
            "{joined}"
        );
        assert!(
            !joined.contains("charge limit 80% applied"),
            "an unconfirmed write must not be logged as applied: {joined}"
        );
    }

    /// An `Unverified` charge-limit verdict keeps the run's exit code at
    /// OK (the write itself landed) while the trace names the reason, and
    /// the step still counts as completed for panic attribution.
    #[test]
    fn unverified_charge_step_logs_reason_and_keeps_rc() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        mock.script_charge_limit_outcome(ChargeLimitSetOutcome::Unverified(
            "read command not supported".to_string(),
        ));
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_cmds_with_panic(&mock, Some(80), &lines);
        assert_eq!(rc, OK, "the write landed; only confirmation is missing");
        let joined = lines.lock().unwrap().join("\n");
        assert!(
            joined.contains(
                "handover: charge limit 80% written, EC did not confirm: read command not supported"
            ),
            "{joined}"
        );
        assert!(!joined.contains("charge limit 80% applied"), "{joined}");
    }

    /// A `Verified` verdict keeps logging the applied wording (guard
    /// against the honest-logging change swallowing real successes).
    #[test]
    fn verified_charge_step_still_logs_applied() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        mock.script_charge_limit_verified();
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_cmds_with_panic(&mock, Some(80), &lines);
        assert_eq!(rc, OK);
        let joined = lines.lock().unwrap().join("\n");
        assert!(joined.contains("charge limit 80% applied"), "{joined}");
    }

    fn run_phase_with_mock(
        mock: &std::sync::Arc<crate::cli::ec_wrapper::tests::MockEc>,
        arg: ChargeLimitArg,
        lines: &std::sync::Mutex<Vec<String>>,
    ) -> i32 {
        run_ec_phase_with(&**mock, arg, &mut |l| {
            lines.lock().unwrap().push(l.to_string())
        })
    }

    /// End-to-end over the `EcHw` seam: a corrupt `--charge-limit` token is
    /// an authoritative refusal — the trace names the refusal, the run
    /// exits EC_PARTIAL, the fan handover ops still run, and
    /// `charge_limit_set` is never called.
    #[test]
    fn malformed_charge_limit_arg_refuses_write_and_keeps_fan_handover() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_phase_with_mock(&mock, ChargeLimitArg::Malformed, &lines);
        assert_eq!(rc, EC_PARTIAL, "a refused write must never exit OK");
        assert_eq!(
            *mock.ops.lock().unwrap(),
            vec!["autofanctrl".to_string(), "thermal".to_string()],
            "the fan handover steps must run as usual, with no charge-limit write"
        );
        let joined = lines.lock().unwrap().join("\n");
        assert!(
            joined.contains("refusing the charge-limit write"),
            "{joined}"
        );
    }

    /// The registered sentinel shape (`--no-charge-limit`): deliberate skip
    /// — no write, no error, fan handover as usual.
    #[test]
    fn explicit_no_charge_limit_skips_write() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_phase_with_mock(&mock, ChargeLimitArg::ExplicitNone, &lines);
        assert_eq!(rc, OK);
        assert_eq!(
            *mock.ops.lock().unwrap(),
            vec!["autofanctrl".to_string(), "thermal".to_string()]
        );
        let joined = lines.lock().unwrap().join("\n");
        assert!(
            !joined.contains("no --charge-limit argument"),
            "the sentinel is an explicit opt-out, not a bare run: {joined}"
        );
    }

    /// Legacy shapes (a bare `--handover`, or a `--handover --config
    /// <path>` pair reaching this core as `Absent`): the charge limit is
    /// left untouched and the fan handover still runs unconditionally.
    #[test]
    fn absent_arg_leaves_limit_untouched() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_phase_with_mock(&mock, ChargeLimitArg::Absent, &lines);
        assert_eq!(
            rc, OK,
            "leaving the limit untouched is the designed outcome"
        );
        assert_eq!(
            *mock.ops.lock().unwrap(),
            vec!["autofanctrl".to_string(), "thermal".to_string()],
            "fan back to firmware, no charge-limit write"
        );
        let joined = lines.lock().unwrap().join("\n");
        assert!(
            joined.contains("handover: no --charge-limit argument; charge limit untouched"),
            "{joined}"
        );
    }

    /// Full legacy-launch regression over the argument layer: an installed
    /// older task points `--config` at an unparseable booby-trap file. The
    /// pair parses as a bare run, the named file is never opened — its
    /// bytes stay untouched and no `.toml.corrupt` backup is produced
    /// beside it (a SYSTEM process must never write into the argument's
    /// directory) — the run resolves to "no limit", and the fan handover
    /// lands. The sentinel content must not surface in the trace either.
    /// Scope note: this is an argument-layer assertion (parse + decision
    /// core); the "no config I/O anywhere in the core" red line is pinned
    /// by `core_source_opens_no_config_file` (source scan), not by this run.
    #[test]
    fn legacy_config_launch_reads_no_file_and_still_hands_fan_back() {
        let dir = tempfile::tempdir().unwrap();
        let trap = dir.path().join("config.toml");
        const TRAP: &str = "SENTINEL_TRAP_UNPARSEABLE = [\n";
        std::fs::write(&trap, TRAP).unwrap();
        let mut args: Vec<String> = ["framework-crate.exe", "--handover", "--config"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        args.push(trap.to_string_lossy().into_owned());
        assert_eq!(parse_charge_limit_arg(&args), ChargeLimitArg::Absent);
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_phase_with_mock(&mock, ChargeLimitArg::Absent, &lines);
        assert_eq!(rc, OK);
        assert_eq!(
            *mock.ops.lock().unwrap(),
            vec!["autofanctrl".to_string(), "thermal".to_string()],
            "autofanctrl must lead the command sequence regardless of the argument shape"
        );
        assert_eq!(
            std::fs::read_to_string(&trap).unwrap(),
            TRAP,
            "the file named by a legacy --config pair must not be touched"
        );
        assert!(
            !dir.path().join("config.toml.corrupt").exists(),
            "a legacy --config pair must not provoke a corrupt-config backup"
        );
        let joined = lines.lock().unwrap().join("\n");
        assert!(!joined.contains("SENTINEL_TRAP"), "{joined}");
    }

    /// Argument-supplied limits keep the pre-existing clamp behavior at
    /// the resolution point (out-of-band values clamp, they are not
    /// rejected).
    #[test]
    fn value_arg_clamps_before_write() {
        let high = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        let lines_h = std::sync::Mutex::new(Vec::new());
        assert_eq!(
            run_phase_with_mock(&high, ChargeLimitArg::Value(200), &lines_h),
            OK
        );
        assert!(
            high.ops
                .lock()
                .unwrap()
                .contains(&"charge_limit_set(0,100)".to_string())
        );
        let low = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        let lines_l = std::sync::Mutex::new(Vec::new());
        assert_eq!(
            run_phase_with_mock(&low, ChargeLimitArg::Value(10), &lines_l),
            OK
        );
        assert!(
            low.ops
                .lock()
                .unwrap()
                .contains(&"charge_limit_set(0,25)".to_string())
        );
    }

    // ---- Wording anchors: core trace lines <-> handover_status::classify_trace_line ----
    //
    // classify_trace_line derives the banner category from the core's fixed
    // failure wordings. A core edit drifting one character of a failure line
    // degrades the banner silently (the tracker's exit-code floor absorbs the
    // miss and no CI signal fires), so every failure branch is mirrored here
    // through the fake `EcHw` executor: the full line capture of each run must
    // match exactly one expectation per line AND classify to its pinned
    // category (success shapes pin `None` as negative anchors). Added or
    // removed lines on a mirrored run are drift too. Wording the seam cannot
    // reach (connect failure / timeout / worker death) falls back to the
    // static source anchor at the end of this section.

    /// One expected trace line of a mirror run: how the core emits it
    /// (prefix plus optional suffix, tolerant of in-line interpolation like
    /// the embedded RPM or percentage values) and the category
    /// `classify_trace_line` must assign to it.
    struct MirrorLine {
        prefix: &'static str,
        suffix: Option<&'static str>,
        category: Option<HandoverOutcome>,
    }

    fn mirror(prefix: &'static str, category: Option<HandoverOutcome>) -> MirrorLine {
        MirrorLine {
            prefix,
            suffix: None,
            category,
        }
    }

    /// Exact-set mirror assertion: capture count equals expectation count;
    /// every line matches exactly one expectation (no ambiguous matcher, no
    /// duplicate emission); every expectation is claimed; and every matched
    /// pair classifies to the pinned category. Wording drift, an added
    /// unclassified failure line, a removed line, and a success line that
    /// newly misclassifies all turn this red.
    fn assert_mirror_lines(expected: &[MirrorLine], lines: &[String]) {
        let joined = lines.join("\n");
        assert_eq!(
            lines.len(),
            expected.len(),
            "core emitted a different line set than mirrored:\n{joined}"
        );
        let mut claimed = vec![false; expected.len()];
        for line in lines {
            let mut hits = expected.iter().enumerate().filter(|(_, e)| {
                line.starts_with(e.prefix) && e.suffix.as_ref().is_none_or(|s| line.ends_with(s))
            });
            let (idx, exp) = hits.next().unwrap_or_else(|| {
                panic!("captured line matches no mirror expectation: {line}\nfull run:\n{joined}")
            });
            assert!(
                hits.next().is_none(),
                "two mirror expectations match {line}: give them distinguishable prefixes"
            );
            assert!(
                !claimed[idx],
                "core emitted the {} line twice: {line}",
                exp.prefix
            );
            claimed[idx] = true;
            let got = crate::handover_status::classify_trace_line(line).map(|(o, _)| o);
            assert_eq!(got, exp.category, "classification drift for: {line}");
        }
        for (idx, hit) in claimed.iter().enumerate() {
            assert!(hit, "mirrored line never emitted: {}", expected[idx].prefix);
        }
    }

    /// Empty fan list (the `thermal()`-returned-`Ok`-without-fans branch):
    /// no read-back confirmation exists, so the line classifies as
    /// ReadbackMismatch even though the exit code stays OK — the exit
    /// code and the status channel are deliberately independent. This
    /// replaces the former "clean run classifies no failure line" pin
    /// over the same mock run: pinning that line to `None` pinned a
    /// behaviour where the run stored `Success` and displaced an earlier
    /// stored failure. The two success-shaped lines around it keep their
    /// `None` negative anchors, so the category raise provably comes from
    /// the fan line alone.
    #[test]
    fn mirror_empty_fan_readback_classifies_readback_mismatch() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        mock.script_charge_limit_verified();
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_phase_with_mock(&mock, ChargeLimitArg::Value(80), &lines);
        assert_eq!(rc, OK);
        assert_mirror_lines(
            &[
                mirror("handover: autofanctrl ok (fan back to firmware)", None),
                mirror(
                    "handover: fan readback returned no fans",
                    Some(HandoverOutcome::ReadbackMismatch),
                ),
                mirror("handover: charge limit 80% applied", None),
            ],
            &lines.lock().unwrap(),
        );
    }

    /// Read-back unconfirmed: the `written, EC did not confirm` line maps to
    /// ReadbackMismatch and the exit code stays OK. The second run forces the
    /// arm order: an Unverified reason embedding the write arm's `% failed: `
    /// wording must still read as ReadbackMismatch (the reason text is
    /// EC-side content, so the core can legitimately emit it).
    #[test]
    fn mirror_unconfirmed_write_classifies_readback_mismatch() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_phase_with_mock(&mock, ChargeLimitArg::Value(80), &lines);
        assert_eq!(rc, OK, "the write landed; only the confirmation is missing");
        assert_mirror_lines(
            &[
                mirror("handover: autofanctrl ok (fan back to firmware)", None),
                mirror(
                    "handover: fan readback returned no fans",
                    Some(HandoverOutcome::ReadbackMismatch),
                ),
                mirror(
                    "handover: charge limit 80% written, EC did not confirm: ",
                    Some(HandoverOutcome::ReadbackMismatch),
                ),
            ],
            &lines.lock().unwrap(),
        );

        let adversarial = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        adversarial.script_charge_limit_outcome(ChargeLimitSetOutcome::Unverified(
            "read-back reports charge limit 90% failed: stale ioctl".to_string(),
        ));
        let lines2 = std::sync::Mutex::new(Vec::new());
        let rc = run_phase_with_mock(&adversarial, ChargeLimitArg::Value(80), &lines2);
        assert_eq!(rc, OK);
        assert_mirror_lines(
            &[
                mirror("handover: autofanctrl ok (fan back to firmware)", None),
                mirror(
                    "handover: fan readback returned no fans",
                    Some(HandoverOutcome::ReadbackMismatch),
                ),
                mirror(
                    "handover: charge limit 80% written, EC did not confirm: ",
                    Some(HandoverOutcome::ReadbackMismatch),
                ),
            ],
            &lines2.lock().unwrap(),
        );
    }

    /// Per-command failure (rc != 0), autofanctrl arm: WriteFailed, run
    /// honestly EC_PARTIAL. The charge-limit line still lands Unverified in
    /// the same run and must keep its own category.
    #[test]
    fn mirror_autofanctrl_failure_classifies_write_failed() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        mock.fail_writes
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_phase_with_mock(&mock, ChargeLimitArg::Value(80), &lines);
        assert_eq!(rc, EC_PARTIAL);
        assert_mirror_lines(
            &[
                mirror(
                    "handover: autofanctrl failed: ",
                    Some(HandoverOutcome::WriteFailed),
                ),
                mirror(
                    "handover: fan readback returned no fans",
                    Some(HandoverOutcome::ReadbackMismatch),
                ),
                mirror(
                    "handover: charge limit 80% written, EC did not confirm: ",
                    Some(HandoverOutcome::ReadbackMismatch),
                ),
            ],
            &lines.lock().unwrap(),
        );
    }

    /// Fan read-back failure: ReadbackMismatch (no confirmation returned);
    /// the exit code deliberately stays OK, which is exactly why the trace
    /// wording is the only signal here — and why this line is anchored.
    #[test]
    fn mirror_fan_readback_failure_classifies_readback_mismatch() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        mock.fail_thermal
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_phase_with_mock(&mock, ChargeLimitArg::Value(80), &lines);
        assert_eq!(
            rc, OK,
            "a missing read-back alone must not move the exit code"
        );
        assert_mirror_lines(
            &[
                mirror("handover: autofanctrl ok (fan back to firmware)", None),
                mirror(
                    "handover: fan readback failed: ",
                    Some(HandoverOutcome::ReadbackMismatch),
                ),
                mirror(
                    "handover: charge limit 80% written, EC did not confirm: ",
                    Some(HandoverOutcome::ReadbackMismatch),
                ),
            ],
            &lines.lock().unwrap(),
        );
    }

    /// Per-command failure (rc != 0), charge-limit arm: the
    /// `charge limit {pct}% failed:` wording maps to WriteFailed. `fail_writes`
    /// drains per failed call, so the run fails autofanctrl as well (its line
    /// and category are mirrored here too, in emission order).
    #[test]
    fn mirror_charge_limit_failure_classifies_write_failed() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        mock.fail_writes
            .store(2, std::sync::atomic::Ordering::SeqCst);
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_phase_with_mock(&mock, ChargeLimitArg::Value(80), &lines);
        assert_eq!(rc, EC_PARTIAL);
        assert_mirror_lines(
            &[
                mirror(
                    "handover: autofanctrl failed: ",
                    Some(HandoverOutcome::WriteFailed),
                ),
                mirror(
                    "handover: fan readback returned no fans",
                    Some(HandoverOutcome::ReadbackMismatch),
                ),
                mirror(
                    "handover: charge limit 80% failed: ",
                    Some(HandoverOutcome::WriteFailed),
                ),
            ],
            &lines.lock().unwrap(),
        );
    }

    /// Rejected argument: the refusing line maps to ChargeLimitSkipped.
    /// The empty-fan line of the same run raises its own (lower-ranked)
    /// ReadbackMismatch; ChargeLimitSkipped still wins the run category
    /// in the tracker, so the banner wording is unaffected.
    #[test]
    fn mirror_malformed_arg_classifies_charge_limit_skipped() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_phase_with_mock(&mock, ChargeLimitArg::Malformed, &lines);
        assert_eq!(rc, EC_PARTIAL, "a refused write must never exit OK");
        assert_mirror_lines(
            &[
                mirror(
                    "handover: malformed --charge-limit",
                    Some(HandoverOutcome::ChargeLimitSkipped),
                ),
                mirror("handover: autofanctrl ok (fan back to firmware)", None),
                mirror(
                    "handover: fan readback returned no fans",
                    Some(HandoverOutcome::ReadbackMismatch),
                ),
            ],
            &lines.lock().unwrap(),
        );
    }

    /// Bare/legacy run: the fixed "no argument" line is the designed
    /// outcome, not a failure — it must classify to `None` so no banner
    /// fires, and it is emitted exactly once ahead of the fan handover
    /// lines. The legacy config wordings no longer occur in a mirror run
    /// (the core reads no config file); their classifier arms are pinned
    /// classifier-side in `handover_status::tests` for old logs only.
    #[test]
    fn mirror_absent_arg_classifies_no_banner() {
        let mock = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        let lines = std::sync::Mutex::new(Vec::new());
        let rc = run_phase_with_mock(&mock, ChargeLimitArg::Absent, &lines);
        assert_eq!(
            rc, OK,
            "the fan handover landed; only the limit is untouched"
        );
        assert_mirror_lines(
            &[
                mirror(
                    "handover: no --charge-limit argument; charge limit untouched",
                    None,
                ),
                mirror("handover: autofanctrl ok (fan back to firmware)", None),
                mirror(
                    "handover: fan readback returned no fans",
                    Some(HandoverOutcome::ReadbackMismatch),
                ),
            ],
            &lines.lock().unwrap(),
        );
    }

    /// Panic quarantine: the panic report line maps to Crash; the step
    /// bookkeeping line beside it must stay `None` (its `[...]` lists shift
    /// between the early and late panic, and both shapes are anchored).
    #[test]
    fn mirror_panic_quarantine_classifies_crash() {
        let early = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        early.panic_at("autofanctrl");
        let lines_e = std::sync::Mutex::new(Vec::new());
        let rc = run_cmds_with_panic(&early, Some(80), &lines_e);
        assert_eq!(rc, EC_UNAVAILABLE);
        assert_mirror_lines(
            &[
                mirror(
                    "handover: EC sequence panicked during autofanctrl: ",
                    Some(HandoverOutcome::Crash),
                ),
                mirror(
                    "handover: steps completed before the panic: []; not reached: [fan readback, charge limit]",
                    None,
                ),
            ],
            &lines_e.lock().unwrap(),
        );

        let late = std::sync::Arc::new(crate::cli::ec_wrapper::tests::MockEc::new());
        late.panic_at_plain("charge_limit_set");
        let lines_l = std::sync::Mutex::new(Vec::new());
        let rc = run_cmds_with_panic(&late, Some(80), &lines_l);
        assert_eq!(rc, EC_PARTIAL);
        assert_mirror_lines(
            &[
                mirror("handover: autofanctrl ok (fan back to firmware)", None),
                mirror(
                    "handover: fan readback returned no fans",
                    Some(HandoverOutcome::ReadbackMismatch),
                ),
                mirror(
                    "handover: EC sequence panicked during charge limit: ",
                    Some(HandoverOutcome::Crash),
                ),
                mirror(
                    "handover: steps completed before the panic: [autofanctrl, fan readback]; not reached: []",
                    None,
                ),
            ],
            &lines_l.lock().unwrap(),
        );
    }

    /// Timing fallback for the branches the `EcHw` seam cannot reach at unit
    /// level (they run in `run()`/`run_ec_phase`, around the seam): read this
    /// module's own source (production half only) and pin (a) every fixed
    /// wording `classify_trace_line` consumes is still emitted, and (b) the
    /// three lines whose category `record_status` assigns directly — connect
    /// failure, timeout, worker death — keep their wording and their pairing
    /// with the outcome they carry. Unlike the mirrors above this reads text,
    /// not a live run, precisely so the seam-less branches cannot drift into
    /// a silent banner downgrade either.
    #[test]
    fn core_source_still_emits_every_classifier_dependent_wording() {
        let src = include_str!("handover.rs");
        let (production, _) = src
            .split_once("#[cfg(test)]")
            .expect("this module must have a tests mod to slice at");
        // Anti-truncation guard for the slice itself: `split_once` keeps
        // the half before the FIRST `#[cfg(test)]`, so a future cfg(test)
        // item inserted earlier in the production half would silently cut
        // the scanned area and turn every check below green against a
        // stale prefix. The command sequence's own definition must
        // therefore still be inside the slice — a red here means the
        // scan area was cut, not (only) that the function was renamed.
        assert!(
            production.contains("fn run_ec_commands"),
            "the production slice no longer contains the handover command \
             sequence; the wording scan below may be reading a truncated area"
        );
        // Every fixed string classify_trace_line matches on that the core
        // still emits: its three arms against the charge-limit line family
        // plus the five plain prefixes. The classifier's two legacy config
        // arms are deliberately absent here — the core no longer emits that
        // wording (it reads no config file), and they stay pinned
        // classifier-side for old logs only (handover_status::tests).
        for wording in [
            "handover: charge limit ",
            "% written, EC did not confirm: ",
            "% failed: ",
            "handover: autofanctrl failed:",
            "handover: fan readback failed:",
            "handover: fan readback returned no fans",
            "handover: malformed --charge-limit",
            "handover: EC sequence panicked during ",
        ] {
            assert!(
                production.contains(wording),
                "classify_trace_line depends on {wording:?}; the core no longer emits it verbatim"
            );
        }
        // The three direct categories the parent/wrapper assigns on the spot
        // instead of through the classifier: pin each trace line's wording
        // and its record_status outcome pairing on the same branch.
        for (wording, outcome) in [
            (
                "handover: EC connect failed: ",
                "HandoverOutcome::EcInitFailed",
            ),
            ("handover: timed out after ", "HandoverOutcome::TimedOut"),
            (
                "handover: worker exited without a result",
                "HandoverOutcome::Crash",
            ),
        ] {
            let at = production
                .find(wording)
                .unwrap_or_else(|| panic!("{wording:?} disappeared from the core"));
            let tail = &production[at..];
            let call = tail
                .find("record_status(")
                .unwrap_or_else(|| panic!("{wording:?} no longer feeds a record_status call"));
            let window = tail
                .get(call..call + "record_status(".len() + 200)
                .unwrap_or(&tail[call..]);
            assert!(
                window.contains(outcome),
                "{wording:?} no longer pairs with {outcome}"
            );
        }
        // Retired wordings, pinned absent: the headless core must never
        // emit the legacy config lines again (it opens no config file), so
        // the classifier's legacy arms can never be fed by a current
        // build — and no current run can produce a ConfigMissing or
        // ConfigInvalid status record from a trace line.
        for retired in [
            "handover: config file not found (",
            "handover: config load failed",
        ] {
            assert!(
                !production.contains(retired),
                "{retired:?} must stay retired: the headless mode reads no config file"
            );
        }
    }

    /// Red-line scan: the headless core opens no config file, full stop.
    /// The production half of this module must not mention any config
    /// loading or config-path symbol — the loader (`config::` + `load`,
    /// `load_` + `from`) nor the path resolver (`config_` + `path(`).
    /// Reintroducing any config I/O into the SYSTEM process turns this
    /// red. Symbols are assembled by concatenation so not one byte of a
    /// scanned symbol exists contiguously anywhere in this file, keeping
    /// the scan honest regardless of where the slice boundary lands.
    #[test]
    fn core_source_opens_no_config_file() {
        let src = include_str!("handover.rs");
        let (production, _) = src
            .split_once("#[cfg(test)]")
            .expect("this module must have a tests mod to slice at");
        assert!(
            production.contains("fn run_ec_commands"),
            "the production slice no longer contains the handover command \
             sequence; the symbol scan below may be reading a truncated area"
        );
        for symbol in [
            String::from("config::") + "load",
            String::from("load_") + "from",
            String::from("config_") + "path(",
        ] {
            assert!(
                !production.contains(&symbol),
                "{symbol:?} must not appear in the headless core: the SYSTEM \
                 handover process opens no config file"
            );
        }
    }
}
