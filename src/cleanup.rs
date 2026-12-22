//! Headless hardware restore for the uninstaller.
//!
//! Runs before the uninstaller removes files. Restores firmware fan control,
//! the EC/BIOS charge limit, and the persisted BIOS CPU power limits. It never
//! deletes or rewrites the user config under `%APPDATA%\framework-crate`.
//!
//! The installer protects its own run with the `AppMutex`, but a manually
//! invoked `--uninstall-cleanup` bypasses that protection and would act as a
//! second EC writer next to a running GUI. This mode therefore refuses to
//! touch the EC while the single-instance mutex is held, unless `--force`
//! explicitly overrides the gate.

use crate::cli::{EcClient, EcHw};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;

const CLEANUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Escape hatch: run the restore even though a GUI instance was detected.
/// Only meaningful together with `--uninstall-cleanup`; no other mode acts
/// on it, so combining it with other flags needs no special handling.
const FORCE_FLAG: &str = "--force";

fn force_requested(args: &[String]) -> bool {
    args.iter().any(|arg| arg == FORCE_FLAG)
}

/// Entry point for the headless `--uninstall-cleanup` mode.
pub fn run(args: &[String]) -> i32 {
    run_with(args, run_inner)
}

/// [`run`] with the hardware restore injected, so tests can verify the
/// running-GUI gate without an EC behind it.
fn run_with(args: &[String], restore: impl FnOnce() -> i32 + Send + 'static) -> i32 {
    let force = force_requested(args);
    // The gate runs before *any* EC contact: the GUI owns the EC dispatcher,
    // and an uncoordinated second writer would violate the single-writer
    // invariant. A failed or uncertain probe counts as "GUI running"
    // (fail closed), so the only path to the EC without the mutex free is
    // an explicit `--force`.
    if !force && crate::system_info::gui_instance_running() {
        // Explicit eprintln in addition to fallback_log so the refusal
        // reaches stderr even when log initialization itself failed.
        eprintln!(
            "framework-crate: uninstall-cleanup refused: a running Framework Crate was \
             detected (or its state could not be confirmed) and the EC must not be written \
             from two processes. Quit Framework Crate from the tray first, or re-run with \
             --force to override."
        );
        crate::fallback_log(
            "uninstall-cleanup: refused - a running Framework Crate was detected (or its state \
             could not be confirmed) and the EC must not be written from two processes. Quit \
             Framework Crate from the tray first, or re-run with --force to override.",
        );
        return 1;
    }
    if force {
        crate::fallback_log("uninstall-cleanup: --force given; running-GUI gate bypassed");
    }
    crate::fallback_log("uninstall-cleanup: start");
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let _ = tx.send(restore());
    });
    let rc = match rx.recv_timeout(CLEANUP_TIMEOUT) {
        Ok(rc) => rc,
        Err(RecvTimeoutError::Timeout) => {
            crate::fallback_log("uninstall-cleanup: timed out; EC may be wedged");
            1
        }
        Err(RecvTimeoutError::Disconnected) => {
            crate::fallback_log("uninstall-cleanup: worker exited without a result");
            1
        }
    };
    crate::fallback_log(&format!("uninstall-cleanup: done rc={rc}"));
    rc
}

fn run_inner() -> i32 {
    let mut rc = 0;

    match EcClient::new() {
        Ok(ec) => {
            if let Err(e) = ec.autofanctrl() {
                crate::fallback_log(&format!("uninstall-cleanup: fan restore failed: {e}"));
                rc = 1;
            } else {
                crate::fallback_log("uninstall-cleanup: fan restored to firmware");
            }

            if let Err(e) = ec.charge_limit_restore() {
                crate::fallback_log(&format!(
                    "uninstall-cleanup: charge limit restore failed: {e}"
                ));
                rc = 1;
            } else {
                match ec.charge_limit_get() {
                    Ok((min, max)) => crate::fallback_log(&format!(
                        "uninstall-cleanup: charge limit disabled; EC reports min={min}% max={max}%"
                    )),
                    Err(e) => crate::fallback_log(&format!(
                        "uninstall-cleanup: charge limit disabled; readback failed: {e}"
                    )),
                }
            }
        }
        Err(e) => {
            crate::fallback_log(&format!("uninstall-cleanup: EC connect failed: {e}"));
            rc = 1;
        }
    }

    match crate::cpu_power::CpuPowerState::restore_persisted_bios_defaults() {
        Ok(()) => crate::fallback_log("uninstall-cleanup: CPU power restored to BIOS defaults"),
        Err(e) => {
            crate::fallback_log(&format!("uninstall-cleanup: CPU power left unchanged: {e}"));
            rc = 1;
        }
    }

    // AMD writes are opt-in and experimental, but the first-run snapshot is
    // the factory profile. Restore it when one was captured. This only reads
    // the config; it never deletes or rewrites it.
    match crate::config::load() {
        Ok(cfg) => {
            let ac = crate::cpu_power::read_ac_present().unwrap_or(true);
            if let Some(initial) = cfg.cpu_power.amd_initial(ac) {
                match crate::cpu_power::apply_amd_limits((*initial).to_request()) {
                    Ok(_) => crate::fallback_log(
                        "uninstall-cleanup: AMD CPU power restored to initial profile",
                    ),
                    Err(e) => {
                        crate::fallback_log(&format!(
                            "uninstall-cleanup: AMD CPU power restore failed: {e}"
                        ));
                        rc = 1;
                    }
                }
            }
        }
        Err(e) => crate::fallback_log(&format!(
            "uninstall-cleanup: config load failed; AMD CPU power untouched: {e}"
        )),
    }

    rc
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Holds `SINGLE_INSTANCE_MUTEX` exactly like a running GUI does, for as
    /// long as the returned value is alive. When a real GUI already holds it
    /// the acquire yields `Ok(None)`, which means the same thing to the gate:
    /// the mutex is held and every probe must report "running". The value is
    /// kept unread; dropping it releases the mutex.
    fn hold_single_instance_mutex()
    -> Result<Option<crate::system_info::SingleInstanceGuard>, std::io::Error> {
        crate::system_info::SingleInstanceGuard::acquire(crate::system_info::SINGLE_INSTANCE_MUTEX)
    }

    fn args_of(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn force_requested_exact_flag_only() {
        assert!(force_requested(&args_of(&[
            "--uninstall-cleanup",
            "--force"
        ])));
        assert!(force_requested(&args_of(&["--force"])));
        assert!(!force_requested(&args_of(&["--uninstall-cleanup"])));
        assert!(!force_requested(&args_of(&[])));
        // Exact, case-sensitive match like the other headless flags.
        assert!(!force_requested(&args_of(&["--force=now"])));
        assert!(!force_requested(&args_of(&["--FORCE"])));
    }

    #[test]
    fn run_refuses_while_gui_holds_mutex_without_touching_ec() {
        let _serial = crate::system_info::SINGLE_INSTANCE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _hold = hold_single_instance_mutex();
        let ec_backend_called = Arc::new(AtomicBool::new(false));
        let probe_flag = ec_backend_called.clone();
        // The placeholder backend stands in for the hardware restore; the
        // gate must refuse before the worker thread ever calls it.
        let rc = run_with(&args_of(&["--uninstall-cleanup"]), move || {
            probe_flag.store(true, Ordering::SeqCst);
            0
        });
        assert_ne!(rc, 0, "a held mutex must exit with a non-zero code");
        assert!(
            !ec_backend_called.load(Ordering::SeqCst),
            "refusal must happen before any EC backend call"
        );
    }

    #[test]
    fn force_bypasses_gate_and_runs_restore_once() {
        // Its mutex hold is observable to the sibling probe/refusal tests,
        // so it takes the same serialisation lock even though --force makes
        // the gate outcome itself independent of the mutex state.
        let _serial = crate::system_info::SINGLE_INSTANCE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _hold = hold_single_instance_mutex();
        let ec_backend_called = Arc::new(AtomicBool::new(false));
        let probe_flag = ec_backend_called.clone();
        let rc = run_with(&args_of(&["--uninstall-cleanup", "--force"]), move || {
            probe_flag.store(true, Ordering::SeqCst);
            7
        });
        assert!(
            ec_backend_called.load(Ordering::SeqCst),
            "--force must reach the restore step"
        );
        assert_eq!(rc, 7, "the injected restore result must pass through");
    }
}
