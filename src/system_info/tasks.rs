//! Headless removal of Framework Crate scheduled tasks.
//!
//! Kept separate from `--uninstall-cleanup`: hardware restore and task removal
//! have different failure modes and different elevation requirements. The
//! installer calls both; a portable copy can run them manually before deleting
//! the exe.

use std::path::PathBuf;

use super::handover_task::HANDOVER_TASK_NAME;
use super::startup_task::{STARTUP_TASK_NAME, decode_console_bytes, schtasks_output};

/// Deletes both app-owned tasks. Idempotent: an absent task is success.
pub(crate) fn remove_tasks() -> Result<(), String> {
    let mut failures = Vec::new();
    for name in [STARTUP_TASK_NAME, HANDOVER_TASK_NAME] {
        if let Err(e) = delete_task(name) {
            failures.push(format!("{name}: {e}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

fn delete_task(name: &str) -> Result<(), String> {
    let out = schtasks_output(&["/Delete", "/TN", name, "/F"])?;
    if out.status.success() {
        return Ok(());
    }
    let detail = schtasks_error_detail(&out);
    // `schtasks` does not expose a stable not-found exit code (the text is
    // localized), so confirm against the Task Scheduler file. If that check
    // cannot answer, fail closed instead of reporting a stale task deleted.
    match task_file_exists(name) {
        Ok(false) => Ok(()),
        Ok(true) => Err(format!("{detail}; task {name} still exists")),
        Err(e) => Err(format!(
            "{detail}; cannot verify whether task {name} still exists: {e}"
        )),
    }
}

fn schtasks_error_detail(output: &std::process::Output) -> String {
    let stderr = decode_console_bytes(&output.stderr);
    let stdout = decode_console_bytes(&output.stdout);
    if !stderr.trim().is_empty() {
        stderr.trim().to_string()
    } else if !stdout.trim().is_empty() {
        stdout.trim().to_string()
    } else {
        format!(
            "schtasks failed with no output (exit code {})",
            output.status.code().unwrap_or(-1)
        )
    }
}

/// Task Scheduler stores root-folder tasks as files under
/// `%SystemRoot%\System32\Tasks\<name>`.
fn task_file_path(name: &str) -> Result<PathBuf, String> {
    Ok(windows_dir()?.join("System32").join("Tasks").join(name))
}

fn task_file_exists(name: &str) -> Result<bool, String> {
    let path = task_file_path(name)?;
    match std::fs::metadata(&path) {
        Ok(meta) => Ok(meta.is_file()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot inspect {}: {e}", path.display())),
    }
}

fn windows_dir() -> Result<PathBuf, String> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;

    let mut buf = vec![0u16; 260];
    // SAFETY: buf offers 260 writable UTF-16 units (MAX_PATH) and the
    // length passed is exactly buf.len(); a zero return is handled below.
    let mut len = unsafe {
        // SAFETY: the buffer is valid for `buf.len()` UTF-16 units.
        GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32)
    };
    if len == 0 {
        return Err(format!(
            "cannot resolve the Windows directory: {}",
            std::io::Error::last_os_error()
        ));
    }
    if len as usize >= buf.len() {
        buf.resize(len as usize + 1, 0);
        // SAFETY: the buffer was just resized to len+1, so it offers at
        // least as many writable units as the length passed.
        len = unsafe {
            // SAFETY: the resized buffer is valid for `buf.len()` units.
            GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32)
        };
        if len == 0 || len as usize >= buf.len() {
            return Err("cannot resolve the Windows directory".to_string());
        }
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(
        &buf[..len as usize],
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_file_path_uses_system32_tasks() {
        let path = task_file_path("FrameworkCrateTest").unwrap();
        assert!(
            path.ends_with(
                std::path::Path::new("System32")
                    .join("Tasks")
                    .join("FrameworkCrateTest")
            )
        );
    }

    #[test]
    fn windows_directory_is_absolute() {
        let dir = windows_dir().unwrap();
        assert!(dir.is_absolute(), "{}", dir.display());
        assert!(dir.exists(), "{}", dir.display());
    }

    #[test]
    fn deleting_an_absent_task_is_success() {
        // Unique name, so this never touches the app's real tasks. `schtasks`
        // returns a localized non-zero error for a missing task; the file
        // check must classify it as already deleted.
        let name = format!("FrameworkCrateMissing-{}", std::process::id());
        delete_task(&name).expect("absent task should be idempotent");
    }
}
