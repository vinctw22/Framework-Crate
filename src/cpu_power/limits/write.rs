//! MSR power-limit write path, read-back verification, and rollback.

use std::sync::atomic::{AtomicBool, Ordering};
use tracing::debug;

use super::super::bios::BiosDefaults;
use super::super::ffi::{IoctlFailure, PawnioHandle, exec_ioctl, open_handle};
use super::super::modules::load_intel_msr_blob;
use super::super::types::PowerLimitParams;
use super::decode::{
    Readback, classify_readback, decode_power_limit, encode_power_limit, encode_time_window,
    encoded_watts, readback_time_clamp_mismatch, readback_time_mismatch,
};
use super::validate::validate_limit_params;

/// A register that PL1/PL2 can be written to.
///
/// MSR 0x610 and MCHBAR+0x59A0 differ only in these values, so the encoding,
/// the read-back verification, the rollback and the lock detection live in
/// one place instead of being maintained twice. The struct deliberately does
/// not carry the PawnIO handle: the ioctl is injected at the call site (the
/// real `exec_ioctl` in production, a scripted fake in tests) so the whole
/// write/verify/rollback sequence can run without a module or driver.
struct LimitTarget {
    address: u64,
    write_ioctl: &'static str,
    read_ioctl: &'static str,
    /// "MSR" or "MMIO". Prefixes the result messages so a failure names the
    /// register that was targeted.
    label: &'static str,
    /// Why the write ioctl failed. The two modules fail differently: the MSR
    /// blob is usually missing outright, while the MCHBAR blob may load fine
    /// and still not implement the qword write.
    write_failed: &'static str,
}

/// MSR_PKG_POWER_LIMIT (0x610) as reached through the IntelMSR module.
const MSR_PKG_POWER_LIMIT: LimitTarget = LimitTarget {
    address: 0x610, // MSR_PKG_POWER_LIMIT
    write_ioctl: "ioctl_write_msr",
    read_ioctl: "ioctl_read_msr",
    label: "MSR",
    write_failed: "ioctl_write_msr failed — is IntelMSR module loaded?",
};

static TIME_CLAMP_WARNED: AtomicBool = AtomicBool::new(false);

/// The qword ioctl seam every register access in this module goes through:
/// the same shape as `exec_ioctl`, so production wires the real PawnIO call
/// and tests can script a fake register.
type Ioctl<'a> = &'a mut dyn FnMut(&str, &[u64], &mut [u64]) -> Result<usize, IoctlFailure>;

/// One target's qword register access with the ioctl bound to it.
struct RegisterIo<'a> {
    target: &'a LimitTarget,
    ioctl: Ioctl<'a>,
}

impl RegisterIo<'_> {
    /// Reads the register's current qword.
    fn read(&mut self) -> Result<u64, String> {
        let mut out = [0u64; 1];
        (*self.ioctl)(self.target.read_ioctl, &[self.target.address], &mut out)
            .map_err(|_| format!("{} read failed", self.target.label))?;
        Ok(out[0])
    }

    /// Writes a qword. Callers replace the generic failure with the
    /// `write_failed` text when the ioctl itself is the diagnosis.
    fn write(&mut self, value: u64) -> Result<(), String> {
        let mut out = [0u64; 1];
        (*self.ioctl)(
            self.target.write_ioctl,
            &[self.target.address, value],
            &mut out,
        )
        .map_err(|_| format!("{} write ioctl failed", self.target.label))
        .map(|_| ())
    }
}

/// What happened when the pre-write value was written back after a failed
/// post-write verification.
enum RollbackOutcome {
    /// A fresh read shows the register holds the pre-write value again.
    Restored,
    /// The register does not hold the pre-write value; `raw` is what the
    /// fresh read says it holds now.
    NotRestored { raw: u64 },
    /// The rollback write or its verification read failed, so the register
    /// state is unknown; `reason` says why.
    Unconfirmed { reason: String },
}

/// Renders a live register qword the way the read-back verification reads
/// it — `decode_power_limit` per 32-bit half, the same decode
/// `classify_readback` uses — so a failure text can name the limit state
/// the firmware actually left behind.
fn describe_register(raw: u64, power_unit: f64) -> String {
    let (pl1, pl1_en, ..) = decode_power_limit(raw, power_unit);
    let (pl2, pl2_en, ..) = decode_power_limit(raw >> 32, power_unit);
    format!("PL1={pl1:.2}W(en={pl1_en}) PL2={pl2:.2}W(en={pl2_en}) raw=0x{raw:016X}")
}

/// Composes the final error of a failed post-write verification together
/// with the rollback attempt. A partially refused write would otherwise
/// leave the register in a combination nobody asked for (worst case PL1
/// above PL2), so the caller has to be able to tell "restored", "not
/// restored — here is what the register holds now" and "could not confirm"
/// apart, and a failed rollback never swallows its own reason.
fn rollback_error(base: String, outcome: RollbackOutcome, power_unit: f64) -> String {
    match outcome {
        RollbackOutcome::Restored => {
            format!("{base}; the register was restored to its pre-write value")
        }
        RollbackOutcome::NotRestored { raw } => format!(
            "{base}; rollback did not restore the pre-write value — the register now reads {}",
            describe_register(raw, power_unit)
        ),
        RollbackOutcome::Unconfirmed { reason } => format!(
            "{base}; rollback to the pre-write value was attempted but not confirmed: {reason}"
        ),
    }
}

/// Writes `original` back and re-reads the register to confirm the restore
/// landed. The confirmation is exact equality with the captured qword:
/// every field the firmware refuses keeps the value it had at capture, so
/// any difference means the register is not where the write path found it.
fn attempt_rollback(reg: &mut RegisterIo<'_>, original: u64) -> RollbackOutcome {
    if let Err(reason) = reg.write(original) {
        return RollbackOutcome::Unconfirmed { reason };
    }
    match reg.read() {
        Err(reason) => RollbackOutcome::Unconfirmed { reason },
        Ok(now) if now == original => RollbackOutcome::Restored,
        Ok(now) => RollbackOutcome::NotRestored { raw: now },
    }
}

/// Encodes PL1/PL2, writes them to `target`, then verifies the write landed
/// and restores the pre-write value on every failed post-write check.
///
/// The register can refuse a qword write in part — one half or an enabled
/// bit landing while the rest is dropped — which without a rollback would
/// leave a limit combination the user never asked for (worst case PL1 above
/// PL2) sitting in the register behind a generic failure, and a background
/// re-assert would keep re-reading that state every round. A failed call
/// therefore either leaves the register where it found it, or honestly
/// reports that it could not.
fn write_power_limits(
    target: &LimitTarget,
    params: &PowerLimitParams,
    ioctl: Ioctl<'_>,
) -> Result<(), String> {
    validate_limit_params(params)?;
    if params.power_unit <= 0.0 || params.time_unit <= 0.0 {
        return Err("invalid RAPL units (power_unit or time_unit is zero)".to_string());
    }
    let (pl1_y, pl1_z) = encode_time_window(params.pl1_time_s, params.time_unit);
    let (pl2_y, pl2_z) = encode_time_window(params.pl2_time_s, params.time_unit);

    let pl1_enc = encode_power_limit(
        params.pl1_watts,
        params.pl1_enabled,
        params.pl1_clamped,
        params.power_unit,
        pl1_y,
        pl1_z,
    );
    let pl2_enc = encode_power_limit(
        params.pl2_watts,
        params.pl2_enabled,
        params.pl2_clamped,
        params.power_unit,
        pl2_y,
        pl2_z,
    );

    let new_val = ((pl2_enc as u64) << 32) | (pl1_enc as u64);
    let mut reg = RegisterIo { target, ioctl };

    // Capture the pre-write value before anything is written. A capture
    // failure proves the register is untouched, so this error carries no
    // rollback wording and no rollback is claimed.
    let original = reg.read().map_err(|_| {
        format!(
            "{} read before write failed — no write was attempted",
            target.label
        )
    })?;

    reg.write(new_val)
        .map_err(|_| target.write_failed.to_string())?;

    // Verify the write landed by re-reading the register. The CPU silently
    // drops the write when the limit is BIOS-locked; from here on every
    // failure restores `original` before returning.
    let rb = match reg.read() {
        Ok(value) => value,
        Err(_) => {
            // The write may have landed and the register cannot be
            // inspected, so its state is unknown: write the captured value
            // back once, best effort, and state honestly that the restore
            // cannot be confirmed (the read that just failed would only
            // fail again, so it is not retried).
            let reason = reg.write(original).err().unwrap_or_else(|| {
                "the register could not be re-read to confirm the restore".to_string()
            });
            return Err(rollback_error(
                format!("{} write succeeded but read-back failed", target.label),
                RollbackOutcome::Unconfirmed { reason },
                params.power_unit,
            ));
        }
    };

    if let Readback::Mismatch {
        pl1_watts,
        pl1_enabled,
        pl2_watts,
        pl2_enabled,
    } = classify_readback(rb, pl1_enc, pl2_enc, params)
    {
        debug!(
            "{} read-back mismatch: wrote PL1={:.2}W(en={}) PL2={:.2}W(en={}), read PL1={:.2}W(en={}) PL2={:.2}W(en={})",
            target.label,
            encoded_watts(pl1_enc, params.power_unit),
            params.pl1_enabled,
            encoded_watts(pl2_enc, params.power_unit),
            params.pl2_enabled,
            pl1_watts,
            pl1_enabled,
            pl2_watts,
            pl2_enabled
        );
        return Err(rollback_error(
            format!(
                "{} write not reflected in read-back — register may be locked",
                target.label
            ),
            attempt_rollback(&mut reg, original),
            params.power_unit,
        ));
    }

    if readback_time_mismatch(rb, pl1_enc, pl2_enc, params) {
        return Err(rollback_error(
            format!(
                "{} time window not reflected in read-back — firmware may be clamping it",
                target.label
            ),
            attempt_rollback(&mut reg, original),
            params.power_unit,
        ));
    }

    // Accepted-with-clamp: the hardware state is the firmware's own and was
    // not refused, so unlike the branches above this stays a warning and
    // keeps the write.
    if readback_time_clamp_mismatch(rb, pl1_enc, pl2_enc, params)
        && !TIME_CLAMP_WARNED.swap(true, Ordering::Relaxed)
    {
        tracing::warn!(
            "{} time/clamp fields differ from the request; firmware may clamp the time window",
            target.label
        );
    }

    debug!(
        "{} PL1/PL2 written: PL1={:.1}W({:.1}s) PL2={:.1}W({:.1}s) raw=0x{:016X}",
        target.label,
        params.pl1_watts,
        params.pl1_time_s,
        params.pl2_watts,
        params.pl2_time_s,
        new_val
    );
    Ok(())
}

/// Writes MSR_PKG_POWER_LIMIT (0x610) via IntelMSR.
pub(in crate::cpu_power) fn write_msr_pl1_pl2(
    msr_handle: &PawnioHandle,
    params: &PowerLimitParams,
) -> Result<(), String> {
    let mut ioctl = |name: &str, inputs: &[u64], outputs: &mut [u64]| {
        exec_ioctl(msr_handle, name, inputs, outputs)
    };
    write_power_limits(&MSR_PKG_POWER_LIMIT, params, &mut ioctl)
}

/// Writes MSR 0x610 (opens IntelMSR handle internally).
pub fn write_msr_pl1_pl2_public(params: PowerLimitParams) -> Result<(), String> {
    let msr_blob = load_intel_msr_blob()?;
    let msr_handle = open_handle(&msr_blob)?;
    write_msr_pl1_pl2(&msr_handle, &params)
}

/// Restores the MSR halves of the persisted BIOS snapshot.
///
/// The official IntelMCHBAR module exposes only read ioctls, so the MMIO
/// mirror (MCHBAR+0x59A0) cannot be written without a custom module. Reset
/// therefore restores MSR only; the UI states this explicitly.
pub fn write_bios_defaults(bios: &BiosDefaults) -> Result<(), String> {
    let (power_unit, time_unit) = super::super::read::read_rapl_units()?;
    write_msr_pl1_pl2_public(PowerLimitParams {
        pl1_watts: bios.pl1_watts,
        pl1_enabled: bios.pl1_enabled,
        pl1_clamped: bios.pl1_clamped,
        pl1_time_s: bios.pl1_time_s,
        pl2_watts: bios.pl2_watts,
        pl2_enabled: bios.pl2_enabled,
        pl2_clamped: bios.pl2_clamped,
        pl2_time_s: bios.pl2_time_s,
        max_time_s: None,
        power_unit,
        time_unit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0.125W per RAPL power unit step, 0.9765625us per time unit step, the
    /// values the About panel reads back from the CPU.
    const POWER_UNIT: f64 = 0.125;
    const TIME_UNIT: f64 = 0.0009765625;
    /// The Y/Z time-window fields of both halves (bits 17..=23), the fields
    /// a firmware may clamp while accepting watts and enabled.
    const TIME_FIELDS: u64 = (0x7F << 17) | ((0x7F << 17) << 32);

    fn params(pl1_watts: f64, pl2_watts: f64) -> PowerLimitParams {
        PowerLimitParams {
            pl1_watts,
            pl1_enabled: true,
            pl1_clamped: false,
            pl1_time_s: 28.0,
            pl2_watts,
            pl2_enabled: true,
            pl2_clamped: false,
            pl2_time_s: 28.0,
            max_time_s: None,
            power_unit: POWER_UNIT,
            time_unit: TIME_UNIT,
        }
    }

    /// A plausible pre-existing register state: enabled limits, no time
    /// window fields (Y=0, Z=0), the way a BIOS default can read back.
    fn register(pl1_watts: f64, pl2_watts: f64) -> u64 {
        let pl1 = encode_power_limit(pl1_watts, true, false, POWER_UNIT, 0, 0);
        let pl2 = encode_power_limit(pl2_watts, true, false, POWER_UNIT, 0, 0);
        ((pl2 as u64) << 32) | pl1 as u64
    }

    /// The qword the write path encodes for `params`.
    fn expected_qword(p: &PowerLimitParams) -> u64 {
        let (pl1_y, pl1_z) = encode_time_window(p.pl1_time_s, p.time_unit);
        let (pl2_y, pl2_z) = encode_time_window(p.pl2_time_s, p.time_unit);
        let pl1 = encode_power_limit(
            p.pl1_watts,
            p.pl1_enabled,
            p.pl1_clamped,
            p.power_unit,
            pl1_y,
            pl1_z,
        );
        let pl2 = encode_power_limit(
            p.pl2_watts,
            p.pl2_enabled,
            p.pl2_clamped,
            p.power_unit,
            pl2_y,
            pl2_z,
        );
        ((pl2 as u64) << 32) | pl1 as u64
    }

    /// Scriptable stand-in for the MSR ioctl pair: one fake qword, a write
    /// mask so the firmware can refuse fields partially, per-call failures
    /// for missing-module and short-read paths, and a mid-sequence override
    /// for a firmware agent rewriting the register behind the write path.
    /// The MSR sequence is indexed per call: 0 capture read, 1 write,
    /// 2 verification read, 3 rollback write, 4 rollback verification read.
    struct FakeMsr {
        reg: u64,
        accepted: u64,
        fail_calls: Vec<usize>,
        override_at: Option<(usize, u64)>,
        calls: Vec<String>,
    }

    impl FakeMsr {
        fn new(initial: u64) -> Self {
            Self {
                reg: initial,
                accepted: u64::MAX,
                fail_calls: Vec::new(),
                override_at: None,
                calls: Vec::new(),
            }
        }

        fn call(
            &mut self,
            name: &str,
            inputs: &[u64],
            outputs: &mut [u64],
        ) -> Result<usize, IoctlFailure> {
            let index = self.calls.len();
            self.calls.push(name.to_string());
            if let Some((at, value)) = self.override_at
                && at == index
            {
                self.reg = value;
            }
            if self.fail_calls.contains(&index) {
                return Err(IoctlFailure::Failed);
            }
            if name == MSR_PKG_POWER_LIMIT.write_ioctl {
                let value = inputs[1];
                self.reg = (self.reg & !self.accepted) | (value & self.accepted);
                outputs[0] = 0;
            } else {
                outputs[0] = self.reg;
            }
            Ok(1)
        }

        /// The call sequence shortened to "read"/"write" for assertions.
        fn names(&self) -> Vec<&str> {
            self.calls
                .iter()
                .map(|c| {
                    if c.as_str() == MSR_PKG_POWER_LIMIT.read_ioctl {
                        "read"
                    } else {
                        "write"
                    }
                })
                .collect()
        }
    }

    fn write_with(fake: &mut FakeMsr, p: &PowerLimitParams) -> Result<(), String> {
        let mut ioctl =
            |name: &str, inputs: &[u64], outputs: &mut [u64]| fake.call(name, inputs, outputs);
        write_power_limits(&MSR_PKG_POWER_LIMIT, p, &mut ioctl)
    }

    #[test]
    fn successful_write_captures_then_verifies() {
        let mut fake = FakeMsr::new(register(15.0, 20.0));
        let p = params(28.0, 35.0);
        write_with(&mut fake, &p).expect("write should succeed");
        // One capture read, the write, the verification read — nothing else.
        assert_eq!(fake.names(), ["read", "write", "read"]);
        assert_eq!(fake.reg, expected_qword(&p));
    }

    #[test]
    fn capture_failure_touches_nothing_and_claims_no_rollback() {
        let mut fake = FakeMsr::new(register(15.0, 20.0));
        fake.fail_calls = vec![0];
        let err = write_with(&mut fake, &params(28.0, 35.0)).unwrap_err();
        assert!(
            err.contains("read before write failed — no write was attempted"),
            "{err}"
        );
        assert!(
            !err.contains("rollback"),
            "must not claim a rollback: {err}"
        );
        assert_eq!(fake.names(), ["read"]);
        assert_eq!(fake.reg, register(15.0, 20.0));
    }

    #[test]
    fn write_failure_does_not_attempt_rollback() {
        // The write ioctl itself failed, so nothing landed and there is
        // nothing to restore: exactly one read and one write, and the
        // documented module-level diagnosis is kept.
        let mut fake = FakeMsr::new(register(15.0, 20.0));
        fake.fail_calls = vec![1];
        let err = write_with(&mut fake, &params(28.0, 35.0)).unwrap_err();
        assert_eq!(err, MSR_PKG_POWER_LIMIT.write_failed);
        assert_eq!(fake.names(), ["read", "write"]);
        assert_eq!(fake.reg, register(15.0, 20.0));
    }

    #[test]
    fn mismatch_rolls_back_and_reports_the_restore() {
        // A fully BIOS-locked register: every write is dropped, the state
        // never left the pre-write value, and the failure must say so.
        let mut fake = FakeMsr::new(register(15.0, 20.0));
        fake.accepted = 0;
        let err = write_with(&mut fake, &params(28.0, 35.0)).unwrap_err();
        assert!(err.contains("write not reflected in read-back"), "{err}");
        assert!(err.contains("restored to its pre-write value"), "{err}");
        assert_eq!(fake.names(), ["read", "write", "read", "write", "read"]);
        assert_eq!(fake.reg, register(15.0, 20.0));
    }

    #[test]
    fn failed_rollback_reports_the_live_register_value() {
        // The mismatch is detected and the rollback write is sent, but a
        // firmware agent rewrites the register just before the rollback is
        // verified — the error has to show what the register holds now,
        // decoded, so the UI can tell which state survived.
        let mut fake = FakeMsr::new(register(15.0, 20.0));
        fake.accepted = 0;
        fake.override_at = Some((4, register(45.0, 55.0)));
        let err = write_with(&mut fake, &params(28.0, 35.0)).unwrap_err();
        assert!(err.contains("did not restore the pre-write value"), "{err}");
        assert!(err.contains("PL1=45.00W(en=true)"), "{err}");
        assert!(err.contains("PL2=55.00W(en=true)"), "{err}");
        assert!(err.contains("raw=0x"), "{err}");
    }

    #[test]
    fn readback_failure_rolls_back_best_effort_and_says_unconfirmed() {
        // The write may have landed but the register cannot be read, so the
        // state is unknown: one restore write is sent and the message says
        // honestly that the restore cannot be confirmed.
        let mut fake = FakeMsr::new(register(15.0, 20.0));
        fake.fail_calls = vec![2];
        let err = write_with(&mut fake, &params(28.0, 35.0)).unwrap_err();
        assert!(
            err.contains("write succeeded but read-back failed"),
            "{err}"
        );
        assert!(
            err.contains("attempted but not confirmed: the register could not be re-read to confirm the restore"),
            "{err}"
        );
        assert_eq!(fake.names(), ["read", "write", "read", "write"]);
        assert_eq!(fake.reg, register(15.0, 20.0));
    }

    #[test]
    fn readback_failure_keeps_the_rollback_error_visible() {
        // Both the verification read and the rollback write fail: the
        // rollback reason must be appended, never swallowed.
        let mut fake = FakeMsr::new(register(15.0, 20.0));
        fake.fail_calls = vec![2, 3];
        let err = write_with(&mut fake, &params(28.0, 35.0)).unwrap_err();
        assert!(
            err.contains("attempted but not confirmed: MSR write ioctl failed"),
            "{err}"
        );
        assert_eq!(fake.names(), ["read", "write", "read", "write"]);
    }

    #[test]
    fn time_window_mismatch_rolls_back() {
        // Firmware keeps watts and enabled but refuses the time-window
        // fields even though the request is inside the firmware max: the
        // time check fails the write, so the pre-write value comes back.
        let mut p = params(28.0, 35.0);
        p.max_time_s = Some(30.0);
        let mut fake = FakeMsr::new(register(15.0, 20.0));
        fake.accepted = !TIME_FIELDS;
        let err = write_with(&mut fake, &p).unwrap_err();
        assert!(
            err.contains("time window not reflected in read-back"),
            "{err}"
        );
        assert!(err.contains("restored to its pre-write value"), "{err}");
        assert_eq!(fake.names(), ["read", "write", "read", "write", "read"]);
        assert_eq!(fake.reg, register(15.0, 20.0));
    }

    #[test]
    fn clamp_difference_only_warns_and_keeps_the_write() {
        // Firmware refuses just the PL2 clamped bit (register bit 48) but
        // accepted the request itself: advisory warning, Ok, and no
        // rollback — rolling back would undo an accepted write.
        let mut p = params(28.0, 35.0);
        p.pl2_clamped = true;
        let mut fake = FakeMsr::new(register(15.0, 20.0));
        fake.accepted = !(1u64 << 48);
        let result = write_with(&mut fake, &p);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(fake.names(), ["read", "write", "read"]);
    }

    #[test]
    fn rollback_error_text_keeps_each_outcome_distinct() {
        let base = "MSR write not reflected in read-back — register may be locked".to_string();
        let restored = rollback_error(base.clone(), RollbackOutcome::Restored, POWER_UNIT);
        assert!(restored.contains("restored to its pre-write value"));
        let stuck = rollback_error(
            base.clone(),
            RollbackOutcome::NotRestored {
                raw: register(45.0, 55.0),
            },
            POWER_UNIT,
        );
        assert!(stuck.contains("did not restore the pre-write value"));
        assert!(stuck.contains("PL1=45.00W(en=true) PL2=55.00W(en=true)"));
        let unconfirmed = rollback_error(
            base,
            RollbackOutcome::Unconfirmed {
                reason: "MSR write ioctl failed".to_string(),
            },
            POWER_UNIT,
        );
        assert!(unconfirmed.contains("not confirmed: MSR write ioctl failed"));
    }
}
