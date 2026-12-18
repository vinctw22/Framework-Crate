//! Shared executable-location gate for scheduled-task actions.
//!
//! Both the SYSTEM handover task and the per-user logon task embed an
//! executable path. Validating one path and registering another would let a
//! standard user swap a junction after the check, so callers must use the
//! canonical path returned here for the task document as well.

use std::path::{Path, PathBuf};

/// Directories standard users cannot replace the action exe in.
/// CSIDL_PROGRAM_FILES / CSIDL_PROGRAM_FILESX86; resolved through the shell
/// API, never from environment variables a user can override.
const PROTECTED_EXE_FOLDERS: [i32; 2] = [0x0026, 0x002A];

/// Result of the Program Files / ACL gate.
pub(super) enum ExeLocation {
    /// Canonical path inside a protected Program Files root with a clean ACL
    /// chain. This is the path that must be embedded in the task action.
    Allowed(PathBuf),
    /// Outside Program Files: portable copies cannot own a privileged task.
    Portable,
}

/// Resolves `exe` and checks that it and every directory up to the Program
/// Files root are protected by the owner/modify-ACE allowlist.
///
/// Returns `Allowed(canonical)` for a safe installed copy, `Portable` when the
/// exe is outside Program Files, and `Err` when the path or ACL cannot be
/// verified (fail closed).
pub(super) fn validate_program_files_exe(exe: &Path) -> Result<ExeLocation, String> {
    let canonical =
        std::fs::canonicalize(exe).map_err(|e| format!("cannot resolve exe path: {e}"))?;

    let mut roots = Vec::with_capacity(PROTECTED_EXE_FOLDERS.len());
    for csidl in PROTECTED_EXE_FOLDERS {
        if let Some(dir) = super::startup_task::known_folder(csidl)
            && let Ok(dir) = std::fs::canonicalize(dir)
        {
            roots.push(dir);
        }
    }
    if roots.is_empty() {
        return Err("cannot resolve a Program Files directory for the task".to_string());
    }

    let Some(root) = roots.iter().find(|root| path_is_under(&canonical, root)) else {
        return Ok(ExeLocation::Portable);
    };
    check_exe_acl_chain(&canonical, root)?;
    Ok(ExeLocation::Allowed(canonical))
}

/// Component-wise, case-insensitive "is `path` inside `root`". String
/// `starts_with` alone would accept `C:\Program Files Evil`.
fn path_is_under(path: &Path, root: &Path) -> bool {
    let path = path.to_string_lossy().to_lowercase();
    let root = root.to_string_lossy().to_lowercase();
    let root = root.trim_end_matches(['\\', '/']);
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('\\') || rest.starts_with('/'))
}

/// Case-insensitive path equality for canonical Windows paths.
fn paths_equal_ci(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

/// Rejects a path whose owner or modify ACEs are not Administrators, SYSTEM,
/// or TrustedInstaller.
fn reject_untrusted_acl(path: &Path) -> Result<(), String> {
    let untrusted = crate::config::has_untrusted_modify_ace(path)
        .map_err(|e| format!("cannot verify the ACL of {}: {e}", path.display()))?;
    if untrusted {
        return Err(format!(
            "{} grants modify access to an untrusted principal; refusing to register a privileged task that runs a replaceable exe",
            path.display()
        ));
    }
    Ok(())
}

/// Walks from the exe's directory up to the Program Files root and checks
/// every object on the way, then the exe itself.
///
/// A writable ancestor is enough to replace the whole subtree, so checking
/// only the exe and its parent is not sufficient. Fail-closed: a query error
/// aborts registration rather than assuming the path is safe.
fn check_exe_acl_chain(exe: &Path, root: &Path) -> Result<(), String> {
    let mut dir = exe
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", exe.display()))?
        .to_path_buf();
    loop {
        reject_untrusted_acl(&dir)?;
        if paths_equal_ci(&dir, root) {
            break;
        }
        dir = dir
            .parent()
            .ok_or_else(|| {
                format!(
                    "{} is not inside the protected root {}",
                    exe.display(),
                    root.display()
                )
            })?
            .to_path_buf();
    }
    reject_untrusted_acl(exe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_root_check_is_component_wise_and_case_insensitive() {
        let root = Path::new(r"C:\Program Files");
        assert!(path_is_under(
            Path::new(r"C:\Program Files\App\framework-crate.exe"),
            root
        ));
        assert!(path_is_under(
            Path::new(r"c:\program files\app\framework-crate.exe"),
            root
        ));
        assert!(!path_is_under(
            Path::new(r"C:\Program Files Evil\framework-crate.exe"),
            root
        ));
        assert!(!path_is_under(
            Path::new(r"C:\Users\Jane\framework-crate.exe"),
            root
        ));
    }

    #[test]
    fn temp_exe_is_portable() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("framework-crate.exe");
        std::fs::write(&exe, b"x").unwrap();
        assert!(matches!(
            validate_program_files_exe(&exe),
            Ok(ExeLocation::Portable)
        ));
    }
}
