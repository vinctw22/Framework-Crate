//! Headless hardware restore for the uninstaller.
//!
//! Runs before the uninstaller removes files. Restores firmware fan control,
//! the EC/BIOS charge limit, and the persisted BIOS CPU power limits. It never
//! deletes or rewrites the user config under `%APPDATA%\framework-crate`.
//!
//! The installer protects its own run with the `AppMutex`, but a manually
//! invoked `--uninstall-cleanup` bypasses that protection and would act as a
//! second EC writer next to a running GUI. This mode therefore acquires the
//! GUI's single-instance mutex as a held guard before any EC contact and
//! keeps it until the restore finishes: a GUI starting inside that window
//! loses its own single-instance race and exits instead of writing the EC
//! alongside cleanup. A mutex held by someone else, a failed acquire, or a
//! session that cannot confirm the GUI state (session 0) makes the mode exit
//! 1 without touching hardware, unless `--force` bypasses the gate outright.

use crate::cli::{EcClient, EcHw};
use crate::system_info::{CleanupGuardDenied, SingleInstanceGuard};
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
/// running-GUI gate without an EC behind it. Uses the real cleanup guard;
/// tests that need specific gate outcomes (session 0, forced denials) go
/// through [`run_with_guard`] instead.
fn run_with(args: &[String], restore: impl FnOnce() -> i32 + Send + 'static) -> i32 {
    run_with_guard(args, restore, crate::system_info::acquire_cleanup_guard)
}

/// [`run_with`] with the guard acquisition injected as well, so tests can
/// drive every gate branch without hardware or a faked session.
fn run_with_guard(
    args: &[String],
    restore: impl FnOnce() -> i32 + Send + 'static,
    acquire_guard: impl FnOnce() -> Result<SingleInstanceGuard, CleanupGuardDenied>,
) -> i32 {
    let force = force_requested(args);
    // The gate runs before *any* EC contact and stays held until `restore`
    // has run: acquiring (not merely probing) the GUI's single-instance
    // mutex means a GUI starting mid-cleanup loses its own single-instance
    // race and exits, so the EC never gains a second writer next to
    // cleanup (no probe-then-write window). A held mutex, any failed
    // acquire, and a session that cannot confirm the GUI state (session 0
    // cannot see the user's `Local\` namespace) all refuse the run (fail
    // closed); only an explicit `--force` skips the gate entirely.
    let _guard = if force {
        crate::fallback_log("uninstall-cleanup: --force given; running-GUI gate bypassed");
        // Informational only: --force is the approved blind bypass, but if
        // a GUI is (or may be) running the operator should know the restore
        // may race it. Zero-side-effect probe, never gates.
        if crate::system_info::gui_instance_running() {
            crate::fallback_log(
                "uninstall-cleanup: --force in effect; a running Framework Crate was detected \
                 (or its state could not be confirmed)",
            );
        }
        None
    } else {
        match acquire_guard() {
            Ok(guard) => Some(guard),
            Err(denied) => {
                // Explicit eprintln in addition to fallback_log so the refusal
                // reaches stderr even when log initialization itself failed.
                eprintln!(
                    "framework-crate: uninstall-cleanup refused: a running Framework Crate was \
                     detected (or its state could not be confirmed) and the EC must not be \
                     written from two processes. Quit Framework Crate from the tray first, or \
                     re-run with --force to override."
                );
                crate::fallback_log(
                    "uninstall-cleanup: refused - a running Framework Crate was detected (or \
                     its state could not be confirmed) and the EC must not be written from two \
                     processes. Quit Framework Crate from the tray first, or re-run with \
                     --force to override.",
                );
                match denied {
                    CleanupGuardDenied::SessionZero => {
                        eprintln!(
                            "framework-crate: this process runs in session 0, where the GUI's \
                             instance state cannot be confirmed from here."
                        );
                        crate::fallback_log(
                            "uninstall-cleanup: running in session 0; the GUI instance state \
                             cannot be confirmed from this session",
                        );
                    }
                    CleanupGuardDenied::AcquireFailed(e) => crate::fallback_log(&format!(
                        "uninstall-cleanup: single-instance guard could not be acquired: {e}"
                    )),
                    CleanupGuardDenied::AlreadyHeld => {}
                }
                return 1;
            }
        }
    };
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
    // `_guard` lives until this function returns, i.e. until the worker has
    // sent its result: every EC write inside `restore` happened while the
    // mutex was held. On the timeout path the worker may still run; the
    // guard is dropped on return here (RAII closes the mutex handle), and
    // `std::process::exit` in `main.rs` follows within a few instructions,
    // which is also what ends a still-running worker.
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
        // The refusal path logs via fallback_log: pin the sink to a temp
        // dir before its first use so the real %APPDATA% base stays
        // untouched (see `redirect_fallback_log_to_temp`).
        crate::redirect_fallback_log_to_temp();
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
    fn run_refuses_in_session_zero_without_touching_ec() {
        crate::redirect_fallback_log_to_temp();
        // The injected gate stands in for the session-0 self-refusal; it
        // never touches the mutex, so no serialisation lock is needed.
        let ec_backend_called = Arc::new(AtomicBool::new(false));
        let probe_flag = ec_backend_called.clone();
        let rc = run_with_guard(
            &args_of(&["--uninstall-cleanup"]),
            move || {
                probe_flag.store(true, Ordering::SeqCst);
                0
            },
            || Err(CleanupGuardDenied::SessionZero),
        );
        assert_ne!(rc, 0, "session 0 must exit with a non-zero code");
        assert!(
            !ec_backend_called.load(Ordering::SeqCst),
            "the session-0 refusal must happen before any EC backend call"
        );
    }

    #[test]
    fn force_bypasses_gate_and_runs_restore_once() {
        crate::redirect_fallback_log_to_temp();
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

    #[test]
    fn force_never_acquires_the_guard() {
        crate::redirect_fallback_log_to_temp();
        // --force is the approved full bypass: the injected gate would
        // panic if the force path touched it at all.
        let rc = run_with_guard(
            &args_of(&["--uninstall-cleanup", "--force"]),
            || 3,
            || panic!("--force must not acquire the cleanup guard"),
        );
        assert_eq!(rc, 3, "--force must pass through even past a dead gate");
    }

    #[test]
    fn guard_is_held_while_restore_runs_and_released_after() {
        crate::redirect_fallback_log_to_temp();
        // Guard lifecycle: across the whole restore phase (the EC writes)
        // the acquired guard must keep the GUI's probe and its own acquire
        // losing; once run_with returns, the next acquire must win.
        // Same env-gate discipline as `acquire_cleanup_guard_real_mutex_lifecycle`
        // in the startup-task tests: a runner that deliberately hosts this
        // test in a real session 0 (FRAMEWORK_EXPECT_SESSION_ZERO=1) must
        // see the self-refusal, never a silent skip. Without that env var
        // the skip behaviour is unchanged.
        let expect_session_zero =
            std::env::var_os("FRAMEWORK_EXPECT_SESSION_ZERO").is_some_and(|v| v == "1");
        let _serial = crate::system_info::SINGLE_INSTANCE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let guard = match crate::system_info::acquire_cleanup_guard() {
            Ok(guard) => {
                assert!(
                    !expect_session_zero,
                    "FRAMEWORK_EXPECT_SESSION_ZERO=1 demands the session-0 self-refusal, \
                     but acquiring the guard succeeded"
                );
                guard
            }
            Err(CleanupGuardDenied::SessionZero) => {
                if expect_session_zero {
                    // The refusal is the expected outcome here too; the
                    // lifecycle below needs an interactive session, so
                    // stop here.
                    eprintln!("observed the expected session-0 self-refusal");
                    return;
                }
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
        let observed = Arc::new(std::sync::Mutex::new(None));
        let observe = observed.clone();
        let rc = run_with_guard(
            &args_of(&["--uninstall-cleanup"]),
            move || {
                // Stands in for the EC writes: while they run, the mutex
                // must stay held exactly like a running GUI holds it.
                let probe_running = crate::system_info::gui_instance_running();
                let reacquire_denied = crate::system_info::acquire_cleanup_guard().is_err();
                *observe.lock().unwrap() = Some((probe_running, reacquire_denied));
                0
            },
            move || Ok(guard),
        );
        let Some((probe_running, reacquire_denied)) = *observed.lock().unwrap() else {
            panic!("the restore step must have run and observed the guard");
        };
        assert_eq!(rc, 0, "an acquired guard must let the restore run");
        assert!(
            probe_running,
            "the guard must report as a running GUI during the restore"
        );
        assert!(
            reacquire_denied,
            "a second acquire must be refused during the restore"
        );
        // run_with returned, so its guard binding dropped: a GUI can win
        // again. (Same environment assumption as the skip above: no real
        // GUI may launch inside this window.)
        assert!(
            crate::system_info::acquire_cleanup_guard().is_ok(),
            "returning from the cleanup run must release the mutex"
        );
    }
}
