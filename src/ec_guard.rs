//! Panic quarantine for the EC control plane (poisoned dependency mutex).
//!
//! `framework_lib` 0.6.7's Windows EC transport calls `DeviceIoControl(…).
//! unwrap()` while holding the process-lifetime lazy_static `DEVICE` mutex
//! (`std::sync::Mutex`): the first failing ioctl therefore panics while the
//! lock is held, and the mutex stays poisoned for the rest of the process.
//! From then on every `DEVICE.lock().unwrap()` — reached both through
//! `EcClient::new()`'s read-only `check_mem_magic()` probe and through every
//! dispatched EC op — panics with `PoisonError`; the condition never
//! self-heals. Upstream fixed the ioctl unwrap on `main` but has not
//! released it (0.6.7 is still the latest), so until 0.6.8 lands this module
//! is the application-side buffer:
//!
//! - [`ec_client_new`] wraps `EcClient::new()` at every client-creation
//!   point (app startup, background poll init, the SYSTEM `--handover`
//!   worker, the uninstall-cleanup worker) in `catch_unwind`, so a panic
//!   follows the `Err` branch an ioctl error already takes instead of
//!   killing the call site's thread or skipping its error aggregation.
//! - [`catch_ec_panic`] quarantines the multi-command EC sequences that
//!   run outside the dispatcher (`--handover`, `--cleanup`): a poison that
//!   strikes mid-sequence is captured where it happens, and the caller's
//!   step bookkeeping — never the payload text — decides the exit code.
//! - [`worker_panic_reply_text`] strengthens the dispatcher's existing
//!   panic -> `JobReply::Failed` conversion (`ec_serial`): a poisoned-mutex
//!   payload is escalated into an explicit permanent-failure message, and
//!   the condition is logged once per process via `error!`.
//! - [`global_is_poisoned`] is the process-wide flag every capture point
//!   sets; escalation of later replies keys on this flag, not on message
//!   strings. Poison-classified text is for humans only: no control flow
//!   (exit codes, retries, branch selection) may parse it — the executable
//!   contract is `handover::tests::panic_exit_code_is_identical_for_poison_and_plain_payloads`.
//!
//! Catching is not detox: the poisoned dependency mutex cannot be restored
//! in this process. Nothing here pretends to recover it — a restart is still
//! required; these helpers only keep panics from interrupting processes and
//! make the dead state explicit in messages.

use std::any::Any;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::cli::EcClient;

/// Message text appended whenever a panic payload carries the
/// poisoned-mutex signature: the control plane cannot recover in-process.
const POISONED_HINT: &str = "EC control plane is permanently dead in this process \
                             (EC dependency mutex poisoned); restart Framework Crate to recover";

/// Extracts printable text from a panic payload. String-shaped payloads
/// (string-literal panics, formatted `panic!`s, and the converted
/// `PoisonError` text that `lock().unwrap()` panics with) keep their exact
/// text; any other payload type can only be described by a placeholder.
///
/// Quirk of the pinned toolchain (verified empirically on 1.101.0,
/// x86_64-pc-windows-msvc, and pinned by
/// [`real_poisoned_mutex_payload_is_detected`]): `catch_unwind` hands back
/// a `Box` that *wraps another `Box<dyn Any + Send>`*, with the real
/// payload inside. Peel the outer box (bounded, so a pathological chain
/// of boxes can never make this recurse for long) before downcasting;
/// if a future toolchain stops double-boxing, the direct downcast below
/// takes over unchanged.
pub(crate) fn panic_payload_text(mut payload: &(dyn Any + Send)) -> String {
    for _ in 0..4 {
        if let Some(inner) = payload.downcast_ref::<Box<dyn Any + Send>>() {
            // `&**inner` (not `inner`) so the next iteration describes the
            // boxed *contents*: assigning `inner` directly would trait-object
            // coerce to the Box value itself and peel nothing.
            payload = &**inner;
            continue;
        }
        if let Some(text) = payload.downcast_ref::<String>() {
            return text.clone();
        }
        if let Some(text) = payload.downcast_ref::<&str>() {
            return (*text).to_string();
        }
        break;
    }
    "<non-string panic payload>".to_string()
}

/// True when panic text carries the poisoned-mutex signature. The marker
/// is the `poison` word root: `Mutex::lock().unwrap()` on a poisoned mutex
/// panics with `called `Result::unwrap()` on an `Err` value: PoisonError { .. }`
/// — only the type name, not the word "poisoned" — while hand-written
/// poisoning messages may say "poisoned" or "poisoning". One root covers
/// every case and suffix variant; ordinary EC failures never mention poison.
pub(crate) fn is_poisoned_panic_text(text: &str) -> bool {
    text.to_ascii_lowercase().contains("poison")
}

/// Latch for the one-time `error!` report of a poisoned control plane.
static POISON_REPORTED: AtomicBool = AtomicBool::new(false);

/// Process-wide "EC control plane is permanently dead" flag.
///
/// Set whenever any capture point (this module's init/sequence quarantines,
/// the dispatcher worker via [`classify_ec_panic`]) observes a poisoned
/// mutex payload. Reading this flag — not parsing message text — is the
/// authoritative escalation source: once the driver dependency's global
/// mutex is poisoned it stays poisoned for the rest of the process, so
/// every later EC panic gets the permanent-state reply shape regardless of
/// how much payload detail the transport kept.
static GLOBAL_EC_POISONED: AtomicBool = AtomicBool::new(false);

pub(crate) fn mark_global_poisoned() {
    GLOBAL_EC_POISONED.store(true, Ordering::SeqCst);
}

pub(crate) fn global_is_poisoned() -> bool {
    GLOBAL_EC_POISONED.load(Ordering::SeqCst)
}

fn claim_first_report(latch: &AtomicBool) -> bool {
    latch
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok()
}

/// Maps a captured panic detail to the reply text a caller shows: poison
/// details get the permanent-failure hint appended and trigger one `error!`
/// per process (later occurrences keep the message without re-logging);
/// everything else keeps the plain `<prefix><detail>` shape.
///
/// The poison suffix is message-only: callers must never branch on it.
/// Exit codes and retry decisions key off the captured position, never off
/// this text.
fn classify_ec_panic(prefix: &str, detail: &str) -> String {
    if is_poisoned_panic_text(detail) {
        mark_global_poisoned();
        if claim_first_report(&POISON_REPORTED) {
            tracing::error!(
                "EC control plane permanently dead in this process: the EC driver dependency's \
                 global mutex is poisoned (known case: framework_lib 0.6.7 EC ioctl calls \
                 unwrapping while holding it). Every EC operation now fails; restart \
                 Framework Crate after checking the EC driver state."
            );
        }
        return format!("{prefix}{detail}; {POISONED_HINT}");
    }
    format!("{prefix}{detail}")
}

/// Panic -> reply message for the dispatcher's single conversion point.
/// Non-poison panics keep the existing `EC task panicked: <detail>` shape;
/// a poisoned-mutex detail additionally carries the permanent-failure hint.
pub(crate) fn worker_panic_reply_text(detail: &str) -> String {
    classify_ec_panic("EC task panicked: ", detail)
}

/// Same shape as [`worker_panic_reply_text`] but asserting the permanent
/// state from the process-wide poison flag rather than from this panic's
/// payload text — the flag was set by whoever captured the fatal payload
/// (that capture already logged the one-time `error!`), so text plays no
/// part here and the hint is appended unconditionally.
pub(crate) fn worker_poisoned_reply_text(detail: &str) -> String {
    format!("EC task panicked: {detail}; {POISONED_HINT}")
}

/// Runs a synchronous, direct-FFI EC command section with panic quarantine,
/// converting any panic into an already-classified `Err(String)`.
///
/// Used by the `--handover` and `--cleanup` EC command sequences, where a
/// panic from the dependency's poisoned mutex (or any other EC-side panic)
/// must not unwind the process worker and silently skip the remaining
/// safety steps. Non-EC subsystems stay outside the wrapped section, so
/// their panics keep their normal disposition; nothing here classifies or
/// recovers foreign panics.
///
/// Like every other capture in this module: catching is not detox — a
/// poisoned mutex stays poisoned for the rest of the process. The returned
/// text is for logs and messages only; control flow keys off the caller's
/// step bookkeeping.
pub(crate) fn catch_ec_panic<R, F: FnOnce() -> R>(ec_section: F) -> Result<R, String> {
    // AssertUnwindSafe rationale: the wrapped sections mutate only local,
    // push-atomic step bookkeeping (Vec of &'static str, i32 accumulators)
    // whose pushes either complete or do not happen at all across an
    // unwind, plus the dependency's mutex-guarded `DEVICE` state, whose
    // invariant std upholds during unwinding (guards release, poisoning is
    // recorded). No cross-boundary compound invariant is exposed here.
    std::panic::catch_unwind(AssertUnwindSafe(ec_section)).map_err(|payload| {
        classify_ec_panic("EC command panicked: ", &panic_payload_text(&payload))
    })
}

/// Runs an EC client-creation closure with panic quarantine, mapping a
/// panic into the same `Err(String)` shape the init already returns on an
/// ioctl failure, with the capture fact stated in the message.
fn catch_init_panic<T, F: FnOnce() -> T>(init: F) -> Result<T, String> {
    // AssertUnwindSafe rationale (also the rationale at every call site of
    // `ec_client_new`): the closure only creates a fresh EC client — a new
    // `CrosEc` value plus the read-only `check_mem_magic()` probe. It
    // either produces a new value or leaves process state untouched; the
    // one global it reaches is the dependency's mutex-guarded `DEVICE`
    // handle cache, whose invariant std upholds during unwinding (the lock
    // guard releases, poisoning is recorded for the next acquirer). No
    // corrupted compound invariant is exposed across the unwind boundary.
    // Catching is not detox: if the panic came from the poisoned mutex it
    // stays poisoned for the rest of this process — this only stops the
    // panic from interrupting the caller.
    std::panic::catch_unwind(AssertUnwindSafe(init)).map_err(|payload| {
        format!(
            "EC init panicked (poisoned control plane?): {}",
            panic_payload_text(&payload)
        )
    })
}

/// `EcClient::new()` with the dependency's poisoned-mutex panic mode
/// quarantined: a panic surfaces as `Err` whose text names the capture.
/// Call sites (app startup, background poll init, SYSTEM handover,
/// uninstall cleanup) keep their existing error branches unchanged. See
/// the module docs for why the dependency panics at all and for the
/// catch-is-not-detox caveat.
pub(crate) fn ec_client_new() -> Result<EcClient, String> {
    // `?` propagates the outer Err (the captured panic); the inner value is
    // `EcClient::new`'s own Result, returned verbatim.
    catch_init_panic(EcClient::new)?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A poisoned std mutex must be detected from its real payload text.
    /// `framework_lib` 0.6.7 poisons its global `DEVICE` mutex in exactly
    /// this shape, so this pins detection to the payload the pinned
    /// toolchain actually produces, not to a remembered message string —
    /// including the 1.101.0 `catch_unwind` double-boxing that
    /// [`panic_payload_text`] must peel before downcasting.
    #[test]
    fn real_poisoned_mutex_payload_is_detected() {
        let mutex = std::sync::Mutex::new(0u32);
        let poison = std::panic::catch_unwind(|| {
            let _locked = mutex.lock().unwrap();
            panic!("poison holder");
        });
        assert!(poison.is_err());
        let payload = std::panic::catch_unwind(|| mutex.lock().unwrap())
            .expect_err("re-locking a poisoned mutex must panic");
        let text = panic_payload_text(&payload);
        assert!(
            text.contains("PoisonError"),
            "extractor must reach the inner payload text, got: {text}"
        );
        assert!(
            is_poisoned_panic_text(&text),
            "real poisoned payload must be detected, got: {text}"
        );
    }

    #[test]
    fn poisoned_signature_covers_case_variants() {
        for text in [
            // The real text std's `unwrap()` panics with (Debug-formatted
            // PoisonError), plus hand-written message variants.
            "called `Result::unwrap()` on an `Err` value: PoisonError { .. }",
            "poisoned lock: another task failed inside",
            "Poisoned lock: another task failed inside",
            "POISONED",
            "PoisonError { inner: .. }",
            "POISONERROR",
            "task panicked after poisoning the global mutex",
        ] {
            assert!(is_poisoned_panic_text(text), "must detect: {text}");
        }
    }

    #[test]
    fn poisoned_signature_does_not_false_positive() {
        for text in [
            "EC task panicked: injected dispatch-closure panic",
            "EC writes closed",
            "EC initialization failed: DeviceError(\"Failed to initialize\")",
            "EC reply type mismatch for thermal",
            "Hardware I/O timed out after 1500ms",
        ] {
            assert!(!is_poisoned_panic_text(text), "must not detect: {text}");
        }
    }

    #[test]
    fn worker_panic_reply_escalates_only_poisoned_detail() {
        let escalated = worker_panic_reply_text("poisoned lock: another task failed inside");
        assert!(escalated.contains("EC task panicked:"));
        assert!(
            escalated.contains("permanently dead") && escalated.contains("restart Framework Crate"),
            "poisoned detail must carry the permanent-failure hint: {escalated}"
        );
        let plain = worker_panic_reply_text("injected dispatch-closure panic");
        assert_eq!(plain, "EC task panicked: injected dispatch-closure panic");
        assert!(!plain.contains("permanently dead"));
    }

    /// The catch layer behind `ec_client_new` (the production entry needs a
    /// real EC, so the generic core is exercised with injected sources):
    /// success passes through, a fake panic source becomes `Err` whose text
    /// states the capture fact and keeps the payload.
    #[test]
    fn catch_init_panic_turns_fake_panic_into_err_with_capture_fact() {
        assert_eq!(catch_init_panic(|| 7u8), Ok(7));
        let panicked: Result<u8, String> =
            catch_init_panic(|| panic!("simulated poisoned DEVICE mutex"));
        let err = panicked.expect_err("a panicking init must surface as Err");
        assert!(
            err.starts_with("EC init panicked (poisoned control plane?): "),
            "{err}"
        );
        assert!(err.contains("simulated poisoned DEVICE mutex"), "{err}");
    }

    #[test]
    fn catch_init_panic_end_to_end_with_real_poisoned_mutex() {
        let mutex = std::sync::Mutex::new(0u32);
        let _ = std::panic::catch_unwind(|| {
            let _locked = mutex.lock().unwrap();
            panic!("poison holder");
        });
        let panicked: Result<std::sync::MutexGuard<'_, u32>, String> =
            catch_init_panic(|| mutex.lock().unwrap());
        let err = panicked.expect_err("init reaching the poisoned mutex must surface as Err");
        assert!(
            is_poisoned_panic_text(&err),
            "captured text must carry the poisoned payload: {err}"
        );
    }

    #[test]
    fn poisoned_report_latch_claims_only_once() {
        let latch = AtomicBool::new(false);
        assert!(claim_first_report(&latch), "first report claims");
        assert!(!claim_first_report(&latch), "later reports must not re-log");
        assert!(!claim_first_report(&latch));
    }

    #[test]
    fn worker_panic_reply_text_shapes_are_unchanged() {
        // The dispatcher e2e contract (ec_serial) asserts on these exact
        // prefixes/suffixes: the classify refactor must keep both shapes.
        let plain = worker_panic_reply_text("boom at ec_serial.rs:1");
        assert!(
            plain.starts_with("EC task panicked: ") && !plain.contains(POISONED_HINT),
            "{plain}"
        );
        let poison = worker_panic_reply_text(
            "called `Result::unwrap()` on an `Err` value: PoisonError { .. }",
        );
        assert!(poison.starts_with("EC task panicked: "), "{poison}");
        assert!(poison.contains("permanently dead"), "{poison}");
        assert!(poison.contains("restart Framework Crate"), "{poison}");
    }

    #[test]
    fn catch_ec_panic_captures_and_classifies_without_escapes() {
        // Normal return passes the value through untouched.
        assert_eq!(catch_ec_panic(|| 7_u8), Ok(7));

        // Poison payload: quarantined, hint appended, no escape.
        let poison = catch_ec_panic(|| {
            panic!("called `Result::unwrap()` on an `Err` value: PoisonError {{ .. }}")
        });
        let err = poison.expect_err("poisoned panic must be quarantined");
        assert!(err.starts_with("EC command panicked: "), "{err}");
        assert!(err.contains("permanently dead"), "{err}");

        // Non-poison payload: quarantined with the plain prefix, no hint.
        let other = catch_ec_panic(|| panic!("regular driver bug"));
        let err = other.expect_err("any panic must be quarantined");
        assert_eq!(err, "EC command panicked: regular driver bug");
    }
}
