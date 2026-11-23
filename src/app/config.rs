use super::stop_sync_task;
use super::{App, Message, next_config_version};
use crate::style::*;
use crate::types::{Config, FanControlMode};
use crate::util::{read_lock, with_write_lock};
use iced::Task;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;
use tracing::{debug, warn};

/// Shared clamp for unified and per-fan curve point drags. Dragging into
/// the locked zone pins duty at 100; locked points are uneditable
/// (`None`); temperature clamps between editable neighbors so points
/// cannot cross and collapse control points.
fn clamp_curve_point(points: &[[u32; 2]], idx: usize, temp: u32, duty: u32) -> Option<(u32, u32)> {
    let mut duty = duty.clamp(0, 100);
    if temp >= crate::types::CURVE_TEMP_LOCK_START {
        duty = 100;
    }
    // Locked points (100,110) are not editable.
    if let Some(&[t, _]) = points.get(idx)
        && t >= crate::types::CURVE_TEMP_LOCK_START
    {
        return None;
    }
    // Clamp temperature between neighbors to avoid duplicate temps collapsing control points.
    // Editable range is 0..99; 100-110 is locked 100%.
    let orig_temp = points.get(idx).map(|p| p[0] as i64).unwrap_or(temp as i64);
    let max_t = crate::types::CURVE_TEMP_EDIT_MAX as i64;
    let mut others: Vec<i64> = points
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != idx)
        .map(|(_, p)| p[0] as i64)
        .filter(|&t| t < crate::types::CURVE_TEMP_LOCK_START as i64)
        .collect();
    others.sort_unstable();
    let mut lo: i64 = -1; // nothing below ??allow down to 0
    let mut hi: i64 = max_t + 1; // editable max is 99, locked 100 above
    for &t in &others {
        if t < temp as i64 {
            lo = lo.max(t);
        } else {
            hi = hi.min(t);
        }
    }
    let temp = if hi - lo <= 1 {
        // No valid slot between neighbors (gap <=1) would force a
        // duplicate that validate would silently drop; keep original.
        orig_temp.clamp(0, max_t) as u32
    } else {
        let min_t = (lo + 1).max(0);
        let max_allowed = (hi - 1).min(max_t);
        (temp.clamp(0, crate::types::CURVE_TEMP_EDIT_MAX) as i64).clamp(min_t, max_allowed) as u32
    };
    Some((temp, duty))
}

impl App {
    /// Reconciles the SYSTEM handover task on a worker thread. Both the fan
    /// mode and charge limit are read under the sync lock, so a burst of
    /// changes can never apply an older snapshot after a newer one.
    #[cfg(not(test))]
    pub(crate) fn sync_handover_task_async(&self) {
        // Coalesce a slider drag into one `schtasks /Create /F`. Only the
        // newest generation keeps running after the debounce.
        static HANDOVER_SYNC_GENERATION: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        const HANDOVER_SYNC_DEBOUNCE_MS: u64 = 250;
        let generation = HANDOVER_SYNC_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
        let mode = self.state.fan.mode.clone();
        let config = self.state.lifecycle.config.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(HANDOVER_SYNC_DEBOUNCE_MS));
            if HANDOVER_SYNC_GENERATION.load(Ordering::SeqCst) != generation {
                return;
            }
            if let Err(e) = crate::system_info::sync_handover_task(&mode, &config) {
                warn!("handover task sync failed: {e}");
            }
        });
    }

    pub(crate) fn handle_config_message(&mut self, message: &Message) -> Option<Task<Message>> {
        match *message {
            Message::FanModeChanged(mode) => {
                self.state
                    .fan
                    .mode
                    .store(mode.to_u8() as u64, Ordering::Release);
                self.mutate_config(|cfg| {
                    if mode == FanControlMode::Curve && cfg.fan.curve.is_none() {
                        cfg.fan.curve = Some(crate::types::GlobalCurveConfig::default());
                    }
                    if mode == FanControlMode::Manual && cfg.fan.manual.is_none() {
                        cfg.fan.manual = Some(crate::types::ManualConfig { duty_pct: 50 });
                    }
                    cfg.fan.mode = mode;
                });
                self.update_curve_full_points();
                self.save_config();
                #[cfg(not(test))]
                self.sync_handover_task_async();
                Some(Task::none())
            }
            Message::FanDutyChanged(duty) => {
                let duty = duty.clamp(0, 100);
                self.mutate_config(|cfg| {
                    cfg.fan.manual = Some(crate::types::ManualConfig { duty_pct: duty });
                });
                // Do not update last_applied_duty here; it tracks actual EC writes.
                self.mark_dirty();
                self.save_config();
                Some(Task::none())
            }
            Message::FanUnifiedDutyToggled(unified) => {
                self.state
                    .fan
                    .unified_duty
                    .store(unified, Ordering::Release);
                self.mutate_config(|cfg| {
                    cfg.fan.unified_duty = unified;
                });
                self.save_config();
                Some(Task::none())
            }
            Message::FanPerDutyChanged(fan_idx, duty) => {
                let duty = duty.clamp(0, 100);
                with_write_lock(&self.state.fan.per_fan_duty, |guard| {
                    let duties = Arc::make_mut(guard);
                    if fan_idx < duties.len() {
                        duties[fan_idx] = duty;
                    }
                });
                self.mutate_config(|cfg| {
                    // Copy live duties to preserve values for newly added fans.
                    let live = read_lock(&self.state.fan.per_fan_duty);
                    cfg.fan.per_fan_duty = (*live).clone();
                });
                self.mark_dirty();
                self.save_config();
                Some(Task::none())
            }
            Message::FanCurvePointMoved(idx, temp, duty) => {
                let points: Vec<[u32; 2]> = {
                    let cfg = read_lock(&self.state.lifecycle.config);
                    cfg.fan
                        .curve
                        .as_ref()
                        .map(|c| c.curve.points.clone())
                        .unwrap_or_default()
                };
                let Some((temp, duty)) = clamp_curve_point(&points, idx, temp, duty) else {
                    return Some(Task::none());
                };
                self.mutate_config(|cfg| {
                    if let Some(ref mut curve) = cfg.fan.curve
                        && idx < curve.curve.points.len()
                    {
                        curve.curve.points[idx] = [temp, duty];
                        // Keep in-memory points consistent with the runtime
                        // monotonic curve so the editor line and labels do
                        // not disagree.
                        crate::types::enforce_monotonic_duties(&mut curve.curve.points);
                    }
                });
                self.pending_curve_update = true;
                self.last_curve_edit_ts = Instant::now();
                self.mark_dirty();
                self.save_config();
                Some(Task::none())
            }
            Message::FanPerFanCurvePointMoved(fan_idx, idx, temp, duty) => {
                let points: Vec<[u32; 2]> = {
                    let cfg = read_lock(&self.state.lifecycle.config);
                    cfg.fan
                        .curve
                        .as_ref()
                        .map(|c| {
                            c.per_fan_points
                                .get(fan_idx)
                                .cloned()
                                .unwrap_or_else(|| c.curve.points.clone())
                        })
                        .unwrap_or_default()
                };
                let Some((temp, duty)) = clamp_curve_point(&points, idx, temp, duty) else {
                    return Some(Task::none());
                };
                self.mutate_config(|cfg| {
                    if let Some(ref mut curve) = cfg.fan.curve {
                        // Grow defensively: a fan can appear mid-round before
                        // the seeder sizes the slots.
                        if curve.per_fan_points.len() <= fan_idx {
                            curve
                                .per_fan_points
                                .resize(fan_idx + 1, curve.curve.points.clone());
                        }
                        if let Some(slot) = curve.per_fan_points.get_mut(fan_idx)
                            && idx < slot.len()
                        {
                            slot[idx] = [temp, duty];
                            crate::types::enforce_monotonic_duties(slot);
                        }
                    }
                });
                self.pending_curve_update = true;
                self.last_curve_edit_ts = Instant::now();
                self.mark_dirty();
                self.save_config();
                Some(Task::none())
            }
            Message::FanCurveHysteresisChanged(h) => {
                self.mutate_config(|cfg| {
                    if let Some(ref mut curve) = cfg.fan.curve {
                        curve.curve.hysteresis_c = h;
                    }
                });
                self.mark_dirty();
                self.save_config();
                Some(Task::none())
            }
            Message::FanCurveRateLimitChanged(r) => {
                self.mutate_config(|cfg| {
                    if let Some(ref mut curve) = cfg.fan.curve {
                        curve.curve.rate_limit_pct_per_step = r;
                    }
                });
                self.mark_dirty();
                self.save_config();
                Some(Task::none())
            }
            Message::CurvePollMsChanged(ms) => {
                let ms = ms.clamp(
                    crate::types::CURVE_POLL_MS_MIN,
                    crate::types::CURVE_POLL_MS_MAX,
                );
                self.mutate_config(|cfg| {
                    if let Some(ref mut curve) = cfg.fan.curve {
                        curve.poll_ms = ms;
                    }
                });
                // Background loop reads poll interval directly; no tick reschedule needed.
                self.mark_dirty();
                self.save_config();
                Some(Task::none())
            }
            Message::ChargeLimitToggled(enabled) => {
                self.mutate_config(|cfg| {
                    let limit =
                        cfg.battery
                            .charge_limit_max_pct
                            .get_or_insert(crate::types::SettingU8 {
                                enabled: false,
                                value: CHARGE_LIMIT_MIN as u8,
                            });
                    limit.enabled = enabled;
                    if limit.value < CHARGE_LIMIT_MIN as u8 {
                        limit.value = CHARGE_LIMIT_MIN as u8;
                    }
                });
                self.save_config();
                #[cfg(not(test))]
                self.sync_handover_task_async();
                Some(Task::none())
            }
            Message::ChargeLimitChanged(value) => {
                self.mutate_config(|cfg| {
                    let limit =
                        cfg.battery
                            .charge_limit_max_pct
                            .get_or_insert(crate::types::SettingU8 {
                                enabled: false,
                                value: CHARGE_LIMIT_MIN as u8,
                            });
                    limit.value = value.clamp(CHARGE_LIMIT_MIN, CHARGE_LIMIT_MAX) as u8;
                });
                self.mark_dirty();
                self.save_config();
                #[cfg(not(test))]
                self.sync_handover_task_async();
                Some(Task::none())
            }
            Message::SensorToggled(idx, enabled) => {
                let (name, all_keys) = {
                    let cache = read_lock(&self.state.thermal.sensor_cache);
                    (cache.keys.get(idx).cloned(), cache.keys.clone())
                };
                let Some(name) = name else {
                    return Some(Task::none());
                };
                self.mutate_config(|cfg| {
                    if cfg.telemetry.selected_sensors.is_empty() {
                        cfg.telemetry.selected_sensors = all_keys.clone();
                    }
                    if enabled {
                        if !cfg.telemetry.selected_sensors.contains(&name) {
                            cfg.telemetry.selected_sensors.push(name);
                        }
                    } else {
                        cfg.telemetry.selected_sensors.retain(|s| s != &name);
                    }
                });
                self.rebuild_sensor_cache();
                self.save_config();
                Some(Task::none())
            }
            Message::CurveSensorSelected(idx) => {
                let name = {
                    let cache = read_lock(&self.state.thermal.sensor_cache);
                    cache.keys.get(idx).cloned()
                };
                let Some(name) = name else {
                    return Some(Task::none());
                };
                self.mutate_config(|cfg| {
                    if let Some(curve) = cfg.fan.curve.as_mut() {
                        // Curve is driven by single selected sensor.
                        curve.curve.sensors = vec![name];
                    }
                });
                self.mark_dirty();
                self.save_config();
                Some(Task::none())
            }
            Message::PollRateChanged(ms) => {
                let ms = ms.clamp(crate::types::POLL_MS_MIN, crate::types::POLL_MS_MAX);
                self.mutate_config(|cfg| {
                    cfg.telemetry.poll_ms = ms;
                });
                self.state.lifecycle.poll_ms.store(ms, Ordering::Relaxed);
                self.save_config();
                Some(Task::none())
            }
            Message::UiRefreshRateChanged(ms) => {
                let ms = ms.clamp(
                    crate::types::UI_REFRESH_MS_MIN,
                    crate::types::UI_REFRESH_MS_MAX,
                );
                self.mutate_config(|cfg| {
                    cfg.telemetry.ui_refresh_ms = ms;
                });
                self.tick_interval_ms = ms;
                self.last_tick = Instant::now();
                self.save_config();
                Some(Task::none())
            }
            _ => None,
        }
    }
}

impl App {
    pub(crate) fn save_config(&mut self) {
        self.mark_dirty();
        // A new save attempt may fail differently; let the banner reappear.
        self.config_save_dismissed = false;
        let cfg = read_lock(&self.state.lifecycle.config);
        let ver = next_config_version();
        if self.config_tx.send((Arc::clone(&cfg), ver)).is_ok() {
            self.config_save_failed = false;
        } else {
            debug!("Config save channel dropped — falling back to sync save");
            // Fallback synchronous save when channel is dropped.
            let cfg_owned: Config = (*cfg).clone();
            drop(cfg);
            if let Err(e) = crate::config::save_versioned(&cfg_owned, ver, true) {
                warn!("Fallback sync config save failed: {}", e);
                self.config_save_failed = true;
                self.state
                    .lifecycle
                    .bg_config_save_failed
                    .store(true, Ordering::Relaxed);
            } else {
                self.config_save_failed = false;
                self.state
                    .lifecycle
                    .bg_config_save_failed
                    .store(false, Ordering::Relaxed);
            }
        }
    }

    /// Synchronous config save for shutdown paths.
    pub(crate) fn save_config_now(&mut self) {
        let cfg = read_lock(&self.state.lifecycle.config);
        let ver = next_config_version();
        if let Err(e) = crate::config::save_versioned(&cfg, ver, true) {
            warn!("Failed to save config: {}", e);
        }
        #[cfg(not(test))]
        self.sync_handover_on_shutdown();
    }

    /// Final task refresh on quit. The charge-limit sync normally runs in the
    /// debounced save task, so a change followed immediately by quit could
    /// otherwise leave stale task arguments. Bounded so a wedged Task
    /// Scheduler cannot hold the quit path indefinitely.
    #[cfg(not(test))]
    fn sync_handover_on_shutdown(&self) {
        let mode = self.state.fan.mode.clone();
        let config = self.state.lifecycle.config.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = crate::system_info::sync_handover_task(&mode, &config);
            let _ = tx.send(result);
        });
        match rx.recv_timeout(std::time::Duration::from_secs(2)) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!("handover task shutdown sync failed: {e}"),
            Err(_) => warn!("handover task shutdown sync timed out"),
        }
    }

    /// Mutates config under write lock; caller must persist with save_config().
    pub(crate) fn mutate_config(&self, f: impl FnOnce(&mut Config)) {
        with_write_lock(&self.state.lifecycle.config, |guard| {
            f(Arc::make_mut(guard));
        });
    }

    pub(crate) fn update_curve_full_points(&mut self) {
        let cfg = read_lock(&self.state.lifecycle.config);
        let pts: &[[u32; 2]] = cfg
            .fan
            .curve
            .as_ref()
            .map(|c| c.curve.points.as_slice())
            .unwrap_or(&[]);
        if self.last_curve_points.as_slice() != pts {
            self.last_curve_points = pts.to_vec();
            let new_full = Arc::new(crate::types::curve_full_points(pts));
            with_write_lock(&self.state.fan.curve_full_points, |guard| {
                *guard = new_full;
            });
        }
        let per_fan: Vec<Vec<[u32; 2]>> = cfg
            .fan
            .curve
            .as_ref()
            .map(|c| {
                c.per_fan_points
                    .iter()
                    .map(|p| crate::types::curve_full_points(p))
                    .collect()
            })
            .unwrap_or_default();
        if read_lock(&self.state.fan.per_fan_curve_full_points).as_ref() != &per_fan {
            with_write_lock(&self.state.fan.per_fan_curve_full_points, |guard| {
                *guard = Arc::new(per_fan);
            });
        }
    }

    /// Applies an imported config: replaces the stored config, persists it,
    /// and re-seeds every derived copy (fan atomics, poll cadence, theme,
    /// chart window) the same way startup and the per-field handlers do.
    /// Hardware converges through the existing paths (fan atomics are read
    /// every poll round; charge limit goes out via the save-task watcher).
    /// Callers must ensure no calibration run is active (see the import
    /// handler): importing mid-run would race the wizard for EC writes and
    /// lose to its finish.
    pub(crate) fn apply_imported_config(&mut self, cfg: &Config) -> Option<Task<Message>> {
        let cfg = cfg.clone();
        let old_tables = read_lock(&self.state.lifecycle.config)
            .fan
            .calibration_tables
            .clone();
        self.mutate_config(|c| *c = cfg);
        let applied = read_lock(&self.state.lifecycle.config).clone();
        self.state
            .fan
            .mode
            .store(applied.fan.mode.to_u8() as u64, Ordering::Release);
        self.state
            .fan
            .unified_duty
            .store(applied.fan.unified_duty, Ordering::Release);
        with_write_lock(&self.state.fan.per_fan_duty, |guard| {
            *guard = Arc::new(applied.fan.per_fan_duty.clone());
        });
        // Keep the in-memory custom-limit flag in sync or the snapshot badge
        // (views) drifts from config until the next infer pass.
        self.pl_custom_applied
            .store(applied.pl_custom_applied, Ordering::Release);
        // Refresh the sensor dropdown cache so newly imported sensor
        // selections show immediately instead of staying stale.
        self.rebuild_sensor_cache();
        // Force fan re-convergence: without this a Curve↔Manual↔Disabled
        // switch would wait up to 30s for the periodic re-assert.
        self.state
            .lifecycle
            .fan_reset_pending
            .store(true, Ordering::Release);
        // Keep the quit/ramp baseline truthful: `fan_reset_pending` makes the
        // next poll re-assert the mode, but a quit before that round reads
        // `last_applied_duty`. Store the imported target instead of zeroing
        // it (Curve has no fixed target until the next temperature read, so
        // keep the previous baseline there).
        let fan_count = self.state.fan.fan_count.load(Ordering::Acquire) as usize;
        let target: u64 = match applied.fan.mode {
            FanControlMode::Disabled => 0,
            FanControlMode::Manual => if applied.fan.unified_duty {
                applied.fan.manual.as_ref().map(|m| m.duty_pct).unwrap_or(0)
            } else {
                applied
                    .fan
                    .per_fan_duty
                    .iter()
                    .take(fan_count.max(1))
                    .copied()
                    .max()
                    .unwrap_or(0)
            }
            .into(),
            FanControlMode::Curve => self.state.fan.last_applied_duty.load(Ordering::Acquire),
        };
        self.state
            .fan
            .last_applied_duty
            .store(target, Ordering::Release);
        self.state
            .lifecycle
            .poll_ms
            .store(applied.telemetry.poll_ms, Ordering::Relaxed);
        self.tick_interval_ms = applied.telemetry.ui_refresh_ms;
        self.last_tick = Instant::now();
        self.chart_window_seconds = applied.telemetry.chart_window_seconds;
        with_write_lock(&self.state.thermal.history, |hist| {
            Arc::make_mut(hist).set_window();
        });
        self.theme =
            crate::style::ThemeId::parse(&applied.theme).unwrap_or(crate::style::ThemeId::Default);
        // A new table makes any previous "Calibrated N fans" line stale.
        if old_tables != applied.fan.calibration_tables {
            self.calibration_status = None;
        }
        self.update_curve_full_points();
        self.save_config();
        #[cfg(not(test))]
        self.sync_handover_task_async();
        self.reset_power_state_after_import()
    }

    /// An import replaces the persisted policy, but the live apply/sync state
    /// still belongs to the previous file. Invalidate in-flight profile work,
    /// reset retry latches, and stop a keep-alive thread that the imported
    /// file no longer wants (or cannot immediately replace).
    fn reset_power_state_after_import(&mut self) -> Option<Task<Message>> {
        let current = self.current_power_source();
        let keep = self.keep_limits_enabled();
        let has_profile = current.is_some_and(|ac| {
            let cfg = read_lock(&self.state.lifecycle.config);
            cfg.cpu_power
                .profile(ac)
                .or_else(|| cfg.cpu_power.initial(ac))
                .is_some()
        });
        // Invalidate every in-flight Intel/AMD profile result. A newer start
        // increments this again and therefore wins over the imported state.
        self.sync_intent.fetch_add(1, Ordering::AcqRel);
        let stop_sync = if self.state.cpu_power.sync_enabled.load(Ordering::Acquire)
            && (!keep || !has_profile)
        {
            let intent = self.sync_intent.fetch_add(1, Ordering::AcqRel) + 1;
            Some(stop_sync_task(
                self.state.cpu_power.clone(),
                Arc::clone(&self.sync_intent),
                intent,
            ))
        } else {
            None
        };

        self.pl_active_source = None;
        self.pl_profile_busy = false;
        self.pl_profile_retry_at_ms = 0;
        self.pl_profile_retry_failures = 0;
        self.pl_reset_disable_keep = false;
        self.pl_capture_in_flight = false;
        self.pl_capture_source = None;
        self.pl_fields_primed = false;

        self.amd_apply_busy = false;
        self.amd_inflight = 0;
        self.amd_active_source = None;
        self.amd_last_reassert_ms = 0;
        self.amd_reset_disable_keep = false;
        self.amd_apply_failures = 0;
        self.amd_fields_primed = false;

        self.load_pl_fields_for_source();
        self.load_amd_fields_for_source();
        stop_sync
    }
}
