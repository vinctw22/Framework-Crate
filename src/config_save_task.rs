use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::watch;
use tracing::{error, warn};

use crate::app::AppState;
use crate::types::{Config, SettingU8};
use crate::util::read_lock;

/// Config file I/O timeout (longer than EC_IO_TIMEOUT to avoid losing saves on slow disks).
const CONFIG_SAVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Debounce window to coalesce rapid slider changes.
const DEBOUNCE_MS: u64 = 100;

type BatteryKey = Option<SettingU8>;

fn battery_key(cfg: &Config) -> BatteryKey {
    cfg.battery.charge_limit_max_pct
}

fn apply_battery_state(key: BatteryKey, applied: bool) -> Option<BatteryKey> {
    applied.then_some(key)
}

/// Handles the join result of a bounded config save. A timeout or a panic both
/// mean the save may not have hit disk, so the background save-failure flag is
/// set for either; the UI warning must never stay dark on a slow-disk or
/// anti-virus stall. The error text comes verbatim from
/// [`crate::util::spawn_blocking_with_timeout`], so a timeout is no longer
/// mislabeled as a panic in the log.
fn note_bounded_save_outcome(context: &str, outcome: Result<(), String>, save_failed: &AtomicBool) {
    if let Err(e) = outcome {
        warn!("Config save ({context}) did not complete: {e}");
        save_failed.store(true, Ordering::Relaxed);
    }
}

/// Dedicated handover-task sync worker consuming charge-limit change triggers.
/// Exactly one `sync_handover_task` runs at a time — concurrent
/// `schtasks /Create /F` invocations can clobber each other — and pending
/// triggers are drained after each run, so a slider burst collapses into one
/// trailing sync. Because the sync re-reads mode and config under its own lock,
/// the trailing run always captures the final intent. Returns once every
/// sender has been dropped.
fn run_handover_sync_worker(
    rx: &std::sync::mpsc::Receiver<()>,
    mut sync: impl FnMut() -> Result<(), String>,
) {
    while rx.recv().is_ok() {
        while rx.try_recv().is_ok() {}
        // Centralize panic capture here, at the single writer: if the worker
        // died, every later charge-limit change would leave the task
        // unreconciled with only a one-shot "worker gone" log per change.
        // The worker holds no state across calls, so continuing after a panic
        // is always sound — mirroring the poisoned-lock `into_inner` tolerance
        // of HANDOVER_SYNC_LOCK: a panic degrades one sync, never the lane.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut sync)) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!("handover task sync failed: {e}"),
            Err(payload) => error!(
                "handover task sync panicked ({}); worker survives, the next charge-limit change retries",
                crate::ec_guard::panic_payload_text(&payload)
            ),
        }
    }
}

async fn apply_battery_when_ready(cfg: &Config, state: &AppState) -> bool {
    for _ in 0..50 {
        if state.lifecycle.shutdown.load(Ordering::Acquire) {
            return false;
        }
        {
            let ec = read_lock(&state.system.ec_client);
            if ec.as_ref().is_some() {
                return apply_battery_settings(cfg, state).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

async fn apply_battery_settings(cfg: &Config, state: &AppState) -> bool {
    // Skip EC writes during shutdown.
    if state.lifecycle.shutdown.load(Ordering::Acquire) {
        return false;
    }
    let ec = { read_lock(&state.system.ec_client) };
    let Some(ref ec) = *ec else { return false };
    if let Some(ref limit) = cfg.battery.charge_limit_max_pct {
        let pct = if limit.enabled { limit.value } else { 100 };
        let ec_clone = Arc::clone(ec);
        // min_pct=0: EC ignores software minimum; hardware enforces ~25%.
        let res: Result<crate::cli::ec_wrapper::ChargeLimitSetOutcome, String> =
            match crate::ec_serial::exec(
                "charge-limit-apply",
                CONFIG_SAVE_TIMEOUT,
                ec_clone,
                move |ec| ec.charge_limit_set(0, pct),
            )
            .await
            {
                Ok(inner) => inner,
                Err(e) => Err(e.to_string()),
            };
        match res {
            Ok(crate::cli::ec_wrapper::ChargeLimitSetOutcome::Verified) => {}
            Ok(crate::cli::ec_wrapper::ChargeLimitSetOutcome::Unverified(reason)) => {
                // The write landed; only the EC confirmation is missing.
                // Keep the setting applied (retrying cannot give firmware
                // a read command it lacks) but record that it went
                // unconfirmed instead of logging a silent success.
                warn!("Charge limit {pct}% written, EC did not confirm: {reason}");
            }
            Err(e) => {
                warn!("Failed to set charge limit: {e}");
                return false;
            }
        }
    }
    true
}

pub fn spawn(mut config_rx: watch::Receiver<(Arc<Config>, u64)>, state: AppState) {
    tokio::spawn(async move {
        // Apply persisted charge limit once EC is ready; retry until available or shutdown.
        let (initial_cfg, _ver) = config_rx.borrow().clone();
        let initial_key = battery_key(&initial_cfg);
        // The startup path registers the task; only later limit changes need
        // another sync. The save task is the debounce point, so dragging the
        // charge-limit slider does not run schtasks on every step.
        let mut last_handover_key = initial_key;
        let mut last_battery: Option<BatteryKey> = Some(initial_key);
        // Keep out of sync if apply failed so next change retries.
        if initial_key.is_some() && !apply_battery_when_ready(&initial_cfg, &state).await {
            last_battery = None;
        }

        // Debounce changes to avoid redundant disk writes.
        // One handover-sync worker for the whole task lifetime: syncs never
        // overlap (single schtasks writer) and new triggers while a sync runs
        // merge into one trailing run (see run_handover_sync_worker).
        let (handover_tx, handover_rx) = std::sync::mpsc::channel::<()>();
        let handover_mode = state.fan.mode.clone();
        let handover_config = state.lifecycle.config.clone();
        std::thread::spawn(move || {
            run_handover_sync_worker(&handover_rx, move || {
                crate::system_info::sync_handover_task(&handover_mode, &handover_config)
            })
        });

        loop {
            // Retry battery apply periodically if still pending; do not block forever.
            let changed = if last_battery.is_none() {
                match tokio::time::timeout(Duration::from_secs(5), config_rx.changed()).await {
                    Ok(r) => r,
                    Err(_) => {
                        let (cfg, _ver) = config_rx.borrow().clone();
                        if apply_battery_settings(&cfg, &state).await {
                            last_battery = Some(battery_key(&cfg));
                        }
                        continue;
                    }
                }
            } else {
                config_rx.changed().await
            };
            if changed.is_err() {
                break;
            }

            // Drain rapid changes within debounce window.
            let mut latest = config_rx.borrow().clone();
            loop {
                match tokio::time::timeout(Duration::from_millis(DEBOUNCE_MS), config_rx.changed())
                    .await
                {
                    Ok(Ok(())) => {
                        latest = config_rx.borrow().clone();
                    }
                    Ok(Err(_)) => {
                        // Channel closed; save latest and exit (versioned).
                        let (cfg_arc, ver) = latest;
                        let save_failed = Arc::clone(&state.lifecycle.bg_config_save_failed);
                        let join_failed = Arc::clone(&state.lifecycle.bg_config_save_failed);
                        let outcome = crate::util::spawn_blocking_with_timeout(
                            CONFIG_SAVE_TIMEOUT,
                            move || {
                                if let Err(e) = crate::config::save_versioned(&cfg_arc, ver, true) {
                                    warn!("Failed to save config on channel close: {}", e);
                                    save_failed.store(true, Ordering::Relaxed);
                                }
                            },
                        )
                        .await;
                        note_bounded_save_outcome("channel-close save", outcome, &join_failed);
                        return;
                    }
                    Err(_) => {
                        // Debounce timeout — save the latest value
                        break;
                    }
                }
            }

            // Versioned: newer shutdown save supersedes this older snapshot.
            let (cfg_arc, ver) = latest;
            let cfg_for_battery = Arc::clone(&cfg_arc);
            let save_failed = Arc::clone(&state.lifecycle.bg_config_save_failed);
            let join_failed = Arc::clone(&state.lifecycle.bg_config_save_failed);
            let outcome =
                crate::util::spawn_blocking_with_timeout(CONFIG_SAVE_TIMEOUT, move || {
                    if let Err(e) = crate::config::save_versioned(&cfg_arc, ver, true) {
                        warn!("Failed to save config: {}", e);
                        save_failed.store(true, Ordering::Relaxed);
                    } else {
                        save_failed.store(false, Ordering::Relaxed);
                    }
                })
                .await;
            note_bounded_save_outcome("debounced save", outcome, &join_failed);

            let key = battery_key(&cfg_for_battery);
            // Refresh the SYSTEM task's captured charge limit only after the
            // debounced save, not on every slider step.
            if last_handover_key != key {
                last_handover_key = key;
                // Trigger the single worker: the EC charge-limit apply below
                // must not wait for Task Scheduler, and the worker merges
                // bursts into one trailing sync on its own.
                if handover_tx.send(()).is_err() {
                    warn!("handover task sync worker gone; charge limit task not refreshed");
                }
            }
            if last_battery.as_ref() != Some(&key) {
                let applied = apply_battery_settings(&cfg_for_battery, &state).await;
                last_battery = apply_battery_state(key, applied);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::*;

    fn default_config() -> Config {
        Config::default()
    }

    #[test]
    fn battery_key_default() {
        let cfg = default_config();
        let key = battery_key(&cfg);
        assert_eq!(key, None);
    }

    #[test]
    fn battery_key_with_limit() {
        let mut cfg = default_config();
        cfg.battery.charge_limit_max_pct = Some(SettingU8 {
            enabled: true,
            value: 80,
        });
        let key = battery_key(&cfg);
        assert_eq!(
            key,
            Some(SettingU8 {
                enabled: true,
                value: 80
            })
        );
    }

    #[test]
    fn battery_key_equal_for_same_config() {
        let mut cfg1 = default_config();
        cfg1.battery.charge_limit_max_pct = Some(SettingU8 {
            enabled: true,
            value: 75,
        });

        let mut cfg2 = default_config();
        cfg2.battery.charge_limit_max_pct = Some(SettingU8 {
            enabled: true,
            value: 75,
        });

        assert_eq!(battery_key(&cfg1), battery_key(&cfg2));
    }

    #[test]
    fn failed_battery_apply_keeps_the_setting_pending_for_retry() {
        let key = Some(SettingU8 {
            enabled: true,
            value: 80,
        });
        assert_eq!(apply_battery_state(key, true), Some(key));
        assert_eq!(apply_battery_state(key, false), None);
    }

    #[test]
    fn battery_key_different_when_limit_differs() {
        let mut cfg1 = default_config();
        cfg1.battery.charge_limit_max_pct = Some(SettingU8 {
            enabled: true,
            value: 75,
        });

        let mut cfg2 = default_config();
        cfg2.battery.charge_limit_max_pct = Some(SettingU8 {
            enabled: true,
            value: 80,
        });

        assert_ne!(battery_key(&cfg1), battery_key(&cfg2));
    }

    /// The slider burst scenario: one sync in flight while seven further
    /// charge-limit changes queue up. The worker must never overlap syncs
    /// (single schtasks writer), fold the burst into exactly one trailing
    /// sync, and that trailing sync must capture the final value — the XML's
    /// captured limit can never lag behind the last intent.
    #[test]
    fn handover_sync_worker_merges_burst_into_one_trailing_sync() {
        use std::sync::atomic::{AtomicU64, AtomicUsize};
        const BURST: u64 = 8;
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let calls = Arc::new(AtomicUsize::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let overlapped = Arc::new(AtomicBool::new(false));
        // Stand-in for the live config the real sync re-reads under its lock.
        let live_limit = Arc::new(AtomicU64::new(1));
        let captured = Arc::new(AtomicU64::new(0));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        let (calls_w, in_flight_w) = (Arc::clone(&calls), Arc::clone(&in_flight));
        let (overlapped_w, live_w, captured_w) = (
            Arc::clone(&overlapped),
            Arc::clone(&live_limit),
            Arc::clone(&captured),
        );
        let worker = std::thread::spawn(move || {
            run_handover_sync_worker(&rx, || {
                let n = calls_w.fetch_add(1, Ordering::SeqCst) + 1;
                if in_flight_w.fetch_add(1, Ordering::SeqCst) != 0 {
                    overlapped_w.store(true, Ordering::SeqCst);
                }
                captured_w.store(live_w.load(Ordering::SeqCst), Ordering::SeqCst);
                if n == 1 {
                    // Hold the first sync while the burst queues up behind it.
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                }
                in_flight_w.fetch_sub(1, Ordering::SeqCst);
                Ok(())
            })
        });

        tx.send(()).unwrap();
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("first sync must start");
        for value in 2..=BURST {
            live_limit.store(value, Ordering::SeqCst);
            tx.send(()).unwrap();
        }
        release_tx.send(()).unwrap();
        drop(tx); // Worker exits once the pending triggers are drained.
        worker.join().unwrap();

        assert!(
            !overlapped.load(Ordering::SeqCst),
            "syncs must never overlap"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "burst must fold to one trailing sync"
        );
        assert_eq!(
            captured.load(Ordering::SeqCst),
            BURST,
            "trailing sync must capture the final value"
        );
    }

    /// Idle-path regression: with no burst, each trigger still produces
    /// exactly one sync, and the worker exits once all senders are dropped
    /// (config-save task end must not leak the thread).
    #[test]
    fn handover_sync_worker_syncs_once_per_trigger_and_exits_with_senders() {
        use std::sync::atomic::AtomicUsize;
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let calls = Arc::new(AtomicUsize::new(0));
        let (notif_tx, notif_rx) = std::sync::mpsc::channel::<()>();
        let calls_w = Arc::clone(&calls);
        let worker = std::thread::spawn(move || {
            run_handover_sync_worker(&rx, || {
                calls_w.fetch_add(1, Ordering::SeqCst);
                let _ = notif_tx.send(());
                Ok(())
            })
        });

        tx.send(()).unwrap();
        notif_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tx.send(()).unwrap();
        notif_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "one trigger must produce one sync, not zero"
        );

        drop(tx);
        // join() only returns if the worker returned on sender drop.
        worker.join().unwrap();
    }

    /// A failed schtasks run is only logged (matching the old detached-thread
    /// behavior); the worker must stay alive so the next change still syncs.
    #[test]
    fn handover_sync_worker_survives_failed_sync() {
        use std::sync::atomic::AtomicUsize;
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let attempts = Arc::new(AtomicUsize::new(0));
        let (done_tx, done_rx) = std::sync::mpsc::channel::<usize>();
        let attempts_w = Arc::clone(&attempts);
        let worker = std::thread::spawn(move || {
            run_handover_sync_worker(&rx, move || {
                let n = attempts_w.fetch_add(1, Ordering::SeqCst) + 1;
                done_tx.send(n).unwrap();
                if n == 1 {
                    Err("schtasks refused".to_string())
                } else {
                    Ok(())
                }
            })
        });

        tx.send(()).unwrap();
        assert_eq!(done_rx.recv_timeout(Duration::from_secs(5)).unwrap(), 1);
        tx.send(()).unwrap();
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            2,
            "worker must keep running after a failed sync"
        );
        drop(tx);
        worker.join().unwrap();
    }

    /// A panicking sync must degrade exactly one attempt: the single writer
    /// survives and later triggers still sync the live value (worker death
    /// would silently stop reconciling the handover task).
    #[test]
    fn handover_sync_worker_survives_panicking_sync() {
        use std::sync::atomic::{AtomicU64, AtomicUsize};
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let attempts = Arc::new(AtomicUsize::new(0));
        let live_limit = Arc::new(AtomicU64::new(1));
        let captured = Arc::new(AtomicU64::new(0));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<usize>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<usize>();
        let (attempts_w, live_w, captured_w) = (
            Arc::clone(&attempts),
            Arc::clone(&live_limit),
            Arc::clone(&captured),
        );
        let worker = std::thread::spawn(move || {
            run_handover_sync_worker(&rx, move || {
                let n = attempts_w.fetch_add(1, Ordering::SeqCst) + 1;
                // Announce entry before the panic so the test can tell
                // "attempt 1 consumed its trigger" from "attempt 2 merged".
                let _ = entered_tx.send(n);
                if n == 1 {
                    panic!("simulated crash inside schtasks reply parsing");
                }
                captured_w.store(live_w.load(Ordering::SeqCst), Ordering::SeqCst);
                done_tx.send(n).unwrap();
                Ok(())
            })
        });

        // Attempt 1 dies mid-sync (announced, then panics before any done).
        tx.send(()).unwrap();
        assert_eq!(entered_rx.recv_timeout(Duration::from_secs(5)).unwrap(), 1);
        // A later change must still land, on the live value.
        live_limit.store(7, Ordering::SeqCst);
        tx.send(()).unwrap();
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            2,
            "worker must run syncs after a panicking one"
        );
        assert_eq!(captured.load(Ordering::SeqCst), 7);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);

        // And keep running normally on further triggers.
        live_limit.store(9, Ordering::SeqCst);
        tx.send(()).unwrap();
        assert_eq!(done_rx.recv_timeout(Duration::from_secs(5)).unwrap(), 3);
        assert_eq!(
            captured.load(Ordering::SeqCst),
            9,
            "trailing value stays current"
        );
        drop(tx);
        worker.join().unwrap();
    }

    /// Test log sink: keeps the rendered lines so the warning text itself can
    /// be asserted (custom `MakeWriter` per the `log_dedup` precedent; the
    /// crate offers no blanket impl for a shared in-memory buffer).
    #[derive(Clone)]
    struct LogBuf(Arc<std::sync::Mutex<Vec<u8>>>);
    struct LogBufGuard(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for LogBufGuard {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mut guard = self.0.lock().unwrap_or_else(|p| p.into_inner());
            guard.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
        type Writer = LogBufGuard;
        fn make_writer(&'a self) -> Self::Writer {
            LogBufGuard(Arc::clone(&self.0))
        }
    }

    /// A bounded save that times out must set the background save-failure
    /// flag (UI warning) and must be logged as a timeout, never mislabeled
    /// as a panic. Drives the real timeout arm with a tiny budget.
    #[test]
    fn bounded_save_timeout_marks_failure_and_logs_timeout_not_panic() {
        let logs = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(LogBuf(Arc::clone(&logs)))
            .finish();
        // Thread-local default so the warn! below lands in `logs`.
        let _guard = tracing::subscriber::set_default(subscriber);

        let failed = AtomicBool::new(false);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let outcome = rt.block_on(crate::util::spawn_blocking_with_timeout(
            Duration::from_millis(10),
            || std::thread::sleep(Duration::from_millis(500)),
        ));
        note_bounded_save_outcome("debounced save", outcome, &failed);
        drop(_guard);

        assert!(
            failed.load(Ordering::Relaxed),
            "timeout must flag the background save"
        );
        let text = String::from_utf8_lossy(&logs.lock().unwrap()).to_lowercase();
        assert!(
            text.contains("timed out"),
            "log must name the timeout, got {text:?}"
        );
        assert!(
            !text.contains("panic"),
            "timeout must not be logged as a panic, got {text:?}"
        );
    }

    /// A completed bounded save (Ok join) never touches the flag — the
    /// failure path must not regress into a blanket "always failed".
    #[test]
    fn bounded_save_completion_leaves_flag_untouched() {
        let failed = AtomicBool::new(true);
        note_bounded_save_outcome("debounced save", Ok(()), &failed);
        assert!(
            failed.load(Ordering::Relaxed),
            "Ok outcome must not clear or set the flag"
        );
    }
}
