//! Structured exit feedback for the headless `--handover` run.
//!
//! The sign-out handover runs as SYSTEM ~30 s after sign-out, so a failed
//! run used to be visible only as one line in `handover.log` — a user who
//! never opens the log never learns the charge limit was not applied. This
//! module is the feedback half of that loop: the handover process writes a
//! flat JSON status file next to `handover.log` (atomic tempfile+replace,
//! same directory, same security gates), and the app reads it once at
//! startup, surfacing only failure outcomes through the existing warning
//! banner.
//!
//! Record lifecycle: a failure is stored, a success overwrites it, and a
//! deferred run (Skipped) never touches the file at all, so an
//! unacknowledged failure survives deferrals until a real run replaces it.
//! On the reader side, stored `Success` and `Skipped` both mean "nothing
//! to show" (the latter only exists in files from older builds), and the
//! file plus its directory must pass the same strict ACL audit that gates
//! SYSTEM task paths — every failure there is treated exactly like a
//! missing file (fail-closed, quiet, never deleted), so a pre-planted
//! file or junction cannot forge a banner.
//!
//! Format: `serde_json` is not a dependency and none may be added, so the
//! writer/parser pair follows the committed precedent in
//! `cpu_power::modules` (`integrity_marker_json` / `parse_integrity_marker`):
//! a flat JSON object whose parser is the strict inverse of the writer —
//! escapes, control bytes and duplicate keys in string values are parse
//! errors, unknown keys are ignored for forward compatibility. Every string
//! the writer embeds passes [`sanitize_trace`] first (control chars, `"`
//! and `\` removed, ≤ [`TRACE_MAX_CHARS`] chars), so the writer never needs
//! JSON escaping and trace content (written by a SYSTEM process) can never
//! forge a JSON field or inject line breaks into the UI.
//! Free-form paths are never stored: only fixed category tags plus a
//! sanitized one-line detail.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Status file name, resolved inside the `handover.log` directory by both
/// writers (handover process) and readers (app startup).
pub(crate) const STATUS_FILE_NAME: &str = "handover_status.json";

/// Canonical directory chain for the handover artifacts (`handover.log`
/// and this status file), shared by the write side (`handover::log_path_for`)
/// and the read side ([`status_file_path`]): `%ProgramData%\framework-crate`
/// when `ProgramData` resolves (the protected, hardened location), the temp
/// directory otherwise (`protected == false`, a location no artifact of
/// either kind is written to — see [`status_file_path_in`] and
/// `handover::Trace::open`). One function on both sides so writer and reader
/// can never drift into different chains and silently break the feedback
/// loop. Pure over the `ProgramData` value so tests pin the chain without
/// touching the environment.
///
/// The flag is a chain tag, not an ACL verdict: `true` means "the ProgramData
/// branch", where the write side hardens the directory and both sides audit
/// it, `false` means the temp branch, which neither side writes to or reads
/// from any more. Callers keep applying their own gates on top.
pub(crate) fn handover_log_dir(program_data: Option<std::ffi::OsString>) -> (PathBuf, bool) {
    match program_data {
        Some(base) => (PathBuf::from(base).join("framework-crate"), true),
        None => (std::env::temp_dir(), false),
    }
}

/// Sanitized trace cap in characters. Long enough for one trace line's
/// essence, short enough that the banner stays a single visual row.
const TRACE_MAX_CHARS: usize = 120;

/// Terminal category of a handover run, stored as a fixed tag.
///
/// Severity ranks (higher wins when a run hit several failures): the rank
/// order below is the banner's tie-break. `TimedOut` and `Crash` never
/// co-occur with worker-side categories (the parent detects them after the
/// worker channel yields nothing), the ranks exist for totality only.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandoverOutcome {
    /// The EC phase ran to completion; nothing was refused or unconfirmed.
    #[default]
    Success,
    /// Nothing ran: another app instance or an active user session deferred
    /// the handover (exit stayed 0, but the threshold was never touched).
    Skipped,
    /// Legacy (kept for reading old status files, never produced again):
    /// a manual/legacy run's config file did not exist, so the charge limit
    /// fell back to untouched. Current builds never read a config file in
    /// the headless mode, so this tag is only ever deserialized from status
    /// files written by older releases.
    ConfigMissing,
    /// Legacy (kept for reading old status files, never produced again):
    /// the config load failed (corrupt/invalid), charge limit left
    /// untouched. Current builds never read a config file in the headless
    /// mode, so this tag is only ever deserialized from status files
    /// written by older releases.
    ConfigInvalid,
    /// An EC read-back did not return usable confirmation: the fan readback
    /// failed, or a charge-limit write landed but the EC did not confirm it
    /// (`ChargeLimitSetOutcome::Unverified`). The applied state is unknown.
    ReadbackMismatch,
    /// A `--charge-limit` task argument was rejected (malformed/ambiguous):
    /// the write was refused outright and the config fallback never ran.
    ChargeLimitSkipped,
    /// A write command the EC was asked to perform failed (`autofanctrl` or
    /// `charge_limit_set` returned `Err`).
    WriteFailed,
    /// The EC could not be connected at all (`EcClient::new` failed).
    EcInitFailed,
    /// The EC phase blew the worker timeout budget (wedged ioctl).
    TimedOut,
    /// The EC worker thread died without returning a result (detectable
    /// panic). A hard process crash cannot be recorded by definition.
    Crash,
}

impl HandoverOutcome {
    /// Stable file tag. Must stay in lockstep with [`Self::parse`].
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Success => "Success",
            Self::Skipped => "Skipped",
            Self::ConfigMissing => "ConfigMissing",
            Self::ConfigInvalid => "ConfigInvalid",
            Self::ReadbackMismatch => "ReadbackMismatch",
            Self::ChargeLimitSkipped => "ChargeLimitSkipped",
            Self::WriteFailed => "WriteFailed",
            Self::EcInitFailed => "EcInitFailed",
            Self::TimedOut => "TimedOut",
            Self::Crash => "Crash",
        }
    }

    fn parse(tag: &str) -> Option<Self> {
        Some(match tag {
            "Success" => Self::Success,
            "Skipped" => Self::Skipped,
            "ConfigMissing" => Self::ConfigMissing,
            "ConfigInvalid" => Self::ConfigInvalid,
            "ReadbackMismatch" => Self::ReadbackMismatch,
            "ChargeLimitSkipped" => Self::ChargeLimitSkipped,
            "WriteFailed" => Self::WriteFailed,
            "EcInitFailed" => Self::EcInitFailed,
            "TimedOut" => Self::TimedOut,
            "Crash" => Self::Crash,
            _ => return None,
        })
    }

    fn rank(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Skipped => 1,
            Self::ConfigMissing => 2,
            Self::ConfigInvalid => 3,
            Self::ReadbackMismatch => 4,
            Self::ChargeLimitSkipped => 5,
            Self::WriteFailed => 6,
            Self::EcInitFailed => 7,
            Self::TimedOut => 8,
            Self::Crash => 9,
        }
    }
}

/// Run-category accumulator for one EC phase run. Pure bookkeeping: raising
/// an outcome never reads or alters an exit code.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct OutcomeTracker {
    outcome: HandoverOutcome,
    detail: String,
}

impl OutcomeTracker {
    /// Record a failure category; a higher-ranked category replaces the
    /// current one (and its detail), lower/equal ranks are ignored so the
    /// banner reports the most consequential failure of the run.
    pub(crate) fn raise(&mut self, outcome: HandoverOutcome, detail: impl Into<String>) {
        if outcome.rank() > self.outcome.rank() {
            self.outcome = outcome;
            self.detail = detail.into();
        }
    }

    pub(crate) fn outcome(&self) -> HandoverOutcome {
        self.outcome
    }

    pub(crate) fn detail(&self) -> &str {
        &self.detail
    }
}

/// Unicode directional-format (bidi) embedding/override code points:
/// LRE, RLE, PDF, LRO, RLO. They render invisibly and re-order the text
/// around them, so a single-line banner can be visually forged (a stored
/// failure rendered to read like something else) without carrying any
/// control byte that `char::is_control` would catch.
const BIDI_EMBEDDING_OR_OVERRIDE: (char, char) = ('\u{202A}', '\u{202E}');
/// Directional isolates: LRI, RLI, FSI, PDI — the modern successors of
/// the range above, with the same invisible re-ordering effect.
const BIDI_ISOLATE: (char, char) = ('\u{2066}', '\u{2069}');
/// Zero-width space, non-joiner, joiner: hide or fuse adjacent visible
/// characters (e.g. splice a space out of a fixed tag).
const ZERO_WIDTH: (char, char) = ('\u{200B}', '\u{200D}');
/// Byte-order mark / zero-width no-break space.
const ZERO_WIDTH_NO_BREAK_SPACE: char = '\u{FEFF}';
/// Word joiner: renders invisibly while fusing the characters around it,
/// so a banner can display text that differs from the stored string.
const WORD_JOINER: char = '\u{2060}';
/// Soft hyphen: invisible as stored, yet renderers may display a hyphen
/// at a line-break opportunity — the displayed text likewise diverges
/// from the actual string.
const SOFT_HYPHEN: char = '\u{00AD}';
/// Direction marks (LRM, RLM, ALM): a single mark locally reverses the
/// surrounding flow of text, so the displayed order diverges from the
/// actual string.
const LEFT_TO_RIGHT_MARK: char = '\u{200E}';
/// Right-to-left mark: see [`LEFT_TO_RIGHT_MARK`].
const RIGHT_TO_LEFT_MARK: char = '\u{200F}';
/// Arabic letter mark: see [`LEFT_TO_RIGHT_MARK`].
const ARABIC_LETTER_MARK: char = '\u{061C}';

/// Whether `ch` is an invisible formatting character beyond the C0/C1
/// control ranges that [`char::is_control`] already covers — the strip
/// list of [`sanitize_trace`], kept out of the hot loop so the code-point
/// choices stay individually commentable.
fn invisible_format_char(ch: char) -> bool {
    (BIDI_EMBEDDING_OR_OVERRIDE.0..=BIDI_EMBEDDING_OR_OVERRIDE.1).contains(&ch)
        || (BIDI_ISOLATE.0..=BIDI_ISOLATE.1).contains(&ch)
        || (ZERO_WIDTH.0..=ZERO_WIDTH.1).contains(&ch)
        || ch == ZERO_WIDTH_NO_BREAK_SPACE
        || ch == WORD_JOINER
        || ch == SOFT_HYPHEN
        || ch == LEFT_TO_RIGHT_MARK
        || ch == RIGHT_TO_LEFT_MARK
        || ch == ARABIC_LETTER_MARK
}

/// Sanitization chokepoint for every free-text string that may reach the
/// status file and from there the UI banner. Removes CR/LF and every other
/// control character (C0 and C1, incl. DEL), the invisible bidi and
/// zero-width formatting characters ([`invisible_format_char`], so
/// stripped text renders as it reads), plus `"` and `\` so sanitized
/// strings can be embedded in the hand-rolled flat JSON writer without any
/// escaping — the exact inverse parser therefore never has to accept an
/// escape (no `\uXXXX` smuggling). Truncates to [`TRACE_MAX_CHARS`]
/// characters after stripping (char-safe, never a UTF-8 boundary cut).
pub(crate) fn sanitize_trace(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(TRACE_MAX_CHARS * 4));
    let mut kept = 0usize;
    for ch in raw.chars() {
        if kept >= TRACE_MAX_CHARS {
            break;
        }
        if ch.is_control() || ch == '"' || ch == '\\' || invisible_format_char(ch) {
            continue;
        }
        out.push(ch);
        kept += 1;
    }
    out
}

/// Parsed/serializable status file content. Field `trace` is always
/// sanitized — [`HandoverStatus::parse`] re-sanitizes on ingest so even a
/// third-party-written file cannot deliver unsanitized text to the banner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HandoverStatus {
    pub(crate) outcome: HandoverOutcome,
    pub(crate) timestamp_ms: u64,
    pub(crate) pid: u32,
    pub(crate) app_version: String,
    pub(crate) trace: String,
}

impl HandoverStatus {
    /// Snapshot for the current process with the sanitized detail line.
    pub(crate) fn now(outcome: HandoverOutcome, detail: &str) -> Self {
        Self {
            outcome,
            timestamp_ms: crate::util::current_time_ms(),
            pid: std::process::id(),
            app_version: sanitize_trace(env!("CARGO_PKG_VERSION")),
            trace: sanitize_trace(detail),
        }
    }

    /// Writer side: fixed key order, numeric fields unquoted, every string
    /// already sanitized so no escaping is needed (parser: [`Self::parse`]).
    fn to_json(&self) -> String {
        format!(
            "{{\n  \"result\": \"{}\",\n  \"timestamp_ms\": {},\n  \"pid\": {},\n  \"app_version\": \"{}\",\n  \"trace\": \"{}\"\n}}\n",
            self.outcome.as_str(),
            self.timestamp_ms,
            self.pid,
            self.app_version,
            self.trace,
        )
    }

    /// Strict inverse of [`Self::to_json`] (plus forward-compatible unknown
    /// keys). Any malformed byte, escape, duplicate key, unknown result
    /// tag or missing required field is `None`; callers treat that exactly
    /// like a missing file (quiet ignore, never delete).
    fn parse(raw: &str) -> Option<Self> {
        let bytes = raw.as_bytes();
        let mut pos = 0usize;
        skip_ws(bytes, &mut pos);
        if bytes.get(pos) != Some(&b'{') {
            return None;
        }
        pos += 1;
        let mut result: Option<HandoverOutcome> = None;
        let mut timestamp_ms: Option<u64> = None;
        let mut pid: Option<u32> = None;
        let mut app_version: Option<String> = None;
        let mut trace: Option<String> = None;
        let mut seen: Vec<&str> = Vec::new();
        loop {
            skip_ws(bytes, &mut pos);
            if bytes.get(pos) == Some(&b'}') {
                pos += 1;
                break;
            }
            let key = parse_json_string(raw, bytes, &mut pos)?;
            // Duplicate keys (even of unknown names) are a hard rejection:
            // accepting them lets a crafted file smuggle a second value.
            if seen.contains(&key) {
                return None;
            }
            seen.push(key);
            skip_ws(bytes, &mut pos);
            if bytes.get(pos) != Some(&b':') {
                return None;
            }
            pos += 1;
            skip_ws(bytes, &mut pos);
            match key {
                "result" => {
                    let tag = parse_json_string(raw, bytes, &mut pos)?;
                    result = Some(HandoverOutcome::parse(tag)?);
                }
                "timestamp_ms" => {
                    timestamp_ms = parse_json_number(bytes, &mut pos)?.parse().ok();
                }
                "pid" => {
                    pid = parse_json_number(bytes, &mut pos)?.parse().ok();
                }
                "app_version" => {
                    app_version = Some(parse_json_string(raw, bytes, &mut pos)?.to_string());
                }
                "trace" => {
                    trace = Some(parse_json_string(raw, bytes, &mut pos)?.to_string());
                }
                // Forward compatibility: unknown keys must still consume a
                // well-formed value.
                _ => {
                    if bytes.get(pos) == Some(&b'"') {
                        parse_json_string(raw, bytes, &mut pos)?;
                    } else if matches!(bytes.get(pos), Some(b'0'..=b'9')) {
                        parse_json_number(bytes, &mut pos)?;
                    } else {
                        return None;
                    }
                }
            }
            skip_ws(bytes, &mut pos);
            match bytes.get(pos) {
                Some(&b',') => pos += 1,
                Some(&b'}') => {
                    pos += 1;
                    break;
                }
                _ => return None,
            }
        }
        skip_ws(bytes, &mut pos);
        if pos != bytes.len() {
            return None;
        }
        Some(Self {
            outcome: result?,
            timestamp_ms: timestamp_ms?,
            pid: pid?,
            app_version: app_version?,
            // Defense in depth: never trust an on-disk trace to be sanitized.
            trace: sanitize_trace(&trace?),
        })
    }
}

/// Trace-line classifier used at the handover exit merge points. The
/// decision core (`run_ec_phase_with` / `run_ec_commands`) stays untouched:
/// every failure branch inside it already emits a fixed trace prefix, so
/// the wrapper in `handover::run_ec_phase` derives the outcome category
/// from the line without the core knowing about it. Detail strings are
/// fixed per category (never the raw line): legacy trace lines interpolated
/// argv-derived paths, and no path may ever reach the status file.
/// Success-shaped lines (`applied`/`ok`/`fan readback <rpms>`) map to
/// `None`.
pub(crate) fn classify_trace_line(line: &str) -> Option<(HandoverOutcome, &'static str)> {
    if let Some(rest) = line.strip_prefix("handover: charge limit ") {
        // "…% failed: {e}" vs "…% written, EC did not confirm: {reason}";
        // checked before the failure arm so a read-back reason containing
        // "failed" cannot be misread as a write failure.
        if rest.contains("% written, EC did not confirm: ") {
            Some((
                HandoverOutcome::ReadbackMismatch,
                "charge limit written, EC did not confirm",
            ))
        } else if rest.contains("% failed: ") {
            Some((HandoverOutcome::WriteFailed, "charge limit write failed"))
        } else {
            None
        }
    } else if line.starts_with("handover: autofanctrl failed:") {
        Some((HandoverOutcome::WriteFailed, "autofanctrl failed"))
    } else if line.starts_with("handover: fan readback failed:") {
        Some((
            HandoverOutcome::ReadbackMismatch,
            "fan readback returned no confirmation",
        ))
    } else if line.starts_with("handover: fan readback returned no fans") {
        // `thermal()` answered with an empty fan list: no read-back
        // confirmation exists, the same honesty gap as a failed readback.
        // The exit code stays OK for this branch, so before this arm such
        // a run stored a `Success` record — which, unlike the trace, is a
        // lifecycle state: it displaced an earlier stored failure and
        // silenced the banner for it. The fixed detail distinguishes it
        // from the failed-readback arm while staying a constant string.
        Some((
            HandoverOutcome::ReadbackMismatch,
            "fan readback returned no fans",
        ))
    } else if line.starts_with("handover: config file not found (") {
        // Legacy line family: the headless core no longer emits these
        // (it never reads a config file), so these arms classify wording
        // only older builds wrote. Kept as a deliberate superset (see the
        // one-way anchoring note in the tests).
        Some((
            HandoverOutcome::ConfigMissing,
            "config file not found; charge limit untouched",
        ))
    } else if line.starts_with("handover: config load failed") {
        Some((
            HandoverOutcome::ConfigInvalid,
            "config load failed; charge limit untouched",
        ))
    } else if line.starts_with("handover: malformed --charge-limit") {
        Some((
            HandoverOutcome::ChargeLimitSkipped,
            "malformed --charge-limit argument; write refused",
        ))
    } else if line.starts_with("handover: EC sequence panicked during ") {
        Some((
            HandoverOutcome::Crash,
            "EC worker panicked during command sequence",
        ))
    } else {
        None
    }
}

impl HandoverStatus {
    /// Banner text: fixed wording + category tag + UTC timestamp + the
    /// sanitized trace. No field here is a free-form path (paths are never
    /// stored), and the trace went through [`sanitize_trace`] twice at most.
    pub(crate) fn banner_text(&self) -> String {
        let when = format_epoch_ms_utc(self.timestamp_ms);
        if self.trace.is_empty() {
            format!(
                "Sign-out EC handover did not complete ({}): charge limit may not be applied. Time: {}",
                self.outcome.as_str(),
                when,
            )
        } else {
            format!(
                "Sign-out EC handover did not complete ({}): charge limit may not be applied. Time: {} | Detail: {}",
                self.outcome.as_str(),
                when,
                self.trace,
            )
        }
    }
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while matches!(bytes.get(*pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        *pos += 1;
    }
}

/// Quoted string without escapes or control bytes (writer never emits
/// either); returns the inner slice. Slicing `raw` at these positions is
/// always on a UTF-8 boundary because quote bytes cannot appear inside a
/// multi-byte sequence.
fn parse_json_string<'a>(raw: &'a str, bytes: &[u8], pos: &mut usize) -> Option<&'a str> {
    if bytes.get(*pos) != Some(&b'"') {
        return None;
    }
    *pos += 1;
    let start = *pos;
    while let Some(&byte) = bytes.get(*pos) {
        match byte {
            b'"' => {
                let value = raw.get(start..*pos)?;
                *pos += 1;
                return Some(value);
            }
            b'\\' => return None,
            0x00..=0x1f | 0x7f => return None,
            _ => *pos += 1,
        }
    }
    None
}

/// Unsigned decimal literal; returns the digit slice (overflow is resolved
/// by the caller's `parse`).
fn parse_json_number<'a>(bytes: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    // SAFETY-free digit scan: find the first non-digit, slice without
    // touching string boundaries (digits are ASCII).
    let start = *pos;
    while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
        *pos += 1;
    }
    if start == *pos {
        return None;
    }
    std::str::from_utf8(bytes.get(start..*pos)?).ok()
}

/// Renders epoch milliseconds as `YYYY-MM-DD HH:MM:SS UTC` using the
/// days-from-civil algorithm (no chrono dependency; validated against
/// pinned vectors in tests).
fn format_epoch_ms_utc(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
    )
}

/// Howard Hinnant's `civil_from_days`: (year, month, day) from days since
/// 1970-01-01 (works for negative values too).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Best-effort status writer bound to the run's status path. `None`
/// disables it silently (trace pipeline refused the directory); a write
/// failure is reported to the caller for one log line and never changes
/// the process exit code.
#[derive(Debug, Clone)]
pub(crate) struct StatusWriter {
    path: Option<PathBuf>,
}

impl StatusWriter {
    pub(crate) fn new(path: Option<PathBuf>) -> Self {
        Self { path }
    }

    pub(crate) fn write(&self, outcome: HandoverOutcome, detail: &str) -> Result<(), String> {
        // A deferred run (Skipped) is not an outcome of an EC attempt at
        // all: storing it would displace the record of an earlier,
        // unacknowledged failure whose banner must survive the deferral.
        // Callers never pass Skipped; a caller that did still leaves the
        // file untouched, so the invariant lives here rather than at
        // every call site. Success and failure semantics are unchanged.
        if outcome == HandoverOutcome::Skipped {
            return Ok(());
        }
        let Some(path) = self.path.as_deref() else {
            return Ok(()); // disabled: no path accepted for this run
        };
        let status = HandoverStatus::now(outcome, detail);
        write_atomic(path, &status.to_json())
    }
}

/// tempfile+replace per the config atomic-save pattern (`config::io`),
/// with the handover-specific pre-checks: refuse a symlinked destination
/// outright, `create_new` + symlink reject on the temp, and cleanup on
/// failure. Reuses `config::atomic_replace` (MoveFileExW
/// REPLACE_EXISTING|WRITE_THROUGH); its deep fallback path (only reached
/// when both MoveFileExW and rename fail) names the backup `*.toml.bak-*`
/// regardless of destination extension — a cosmetic wart in a path this
/// file never depends on, the primary move keeps the atomic guarantee.
fn write_atomic(path: &Path, content: &str) -> Result<(), String> {
    use std::io::Write;

    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!("refusing to replace symlink: {}", path.display()));
    }
    let tmp = path.with_extension(format!(
        "json.{}.{}.{}.tmp",
        crate::util::current_time_ms(),
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::SeqCst),
    ));
    let result = (|| -> Result<(), String> {
        if let Ok(meta) = std::fs::symlink_metadata(&tmp)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "refusing to write through symlink: {}",
                tmp.display()
            ));
        }
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| format!("create tmp failed: {e}"))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("write tmp failed: {e}"))?;
        f.sync_all().map_err(|e| format!("sync tmp failed: {e}"))?;
        drop(f);
        crate::config::atomic_replace(&tmp, path, true)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Reader half used at app startup. The path is resolved through the same
/// [`handover_log_dir`] chain the writer uses, restricted to the protected
/// directory (see [`status_file_path_in`]), so reader and writer only ever
/// agree on a location that both sides hardened.
#[cfg(not(test))]
pub(crate) fn read_failure() -> Option<HandoverStatus> {
    let path = status_file_path()?;
    // Fail-closed ACL sanity check before any content is read (see
    // [`status_path_is_trusted`]); a rejected path is handled exactly
    // like a missing file.
    if !status_path_is_trusted(&path) {
        return None;
    }
    read_failure_at(&path)
}

/// Reader-side mirror of the write-side security gates, applied to the
/// status file and its parent directory: both must pass the strict
/// [`crate::config::has_untrusted_modify_ace`] audit (owner and every
/// modify ACE owned by Administrators, SYSTEM or TrustedInstaller). A
/// legitimate record passes — the directory is created protected by the
/// app and the file is written by SYSTEM — while a file or junction
/// planted before the scheduled task ever ran, or a loosened ACE, cannot
/// forge a banner. Fail-closed: every query error (missing path, access
/// denied, malformed descriptor) is `false`, i.e. treat the status file
/// as absent — quiet, no delete, no retry.
fn status_path_is_trusted(path: &Path) -> bool {
    let Some(dir) = path.parent() else {
        return false;
    };
    !crate::config::has_untrusted_modify_ace(dir).unwrap_or(true)
        && !crate::config::has_untrusted_modify_ace(path).unwrap_or(true)
}

/// Resolves the status file through the shared [`handover_log_dir`] chain —
/// the exact directory the writer would have used, never interpolated from
/// argv — restricted to the protected directory, so an unprotected chain
/// resolution returns `None` (see [`status_file_path_in`]). Compiled in test
/// builds too so the write side can pin the mirror against it (see
/// `handover::tests`); resolving a path touches no file.
pub(crate) fn status_file_path() -> Option<PathBuf> {
    status_file_path_in(std::env::var_os("ProgramData"))
}

/// [`status_file_path`] over an explicit `ProgramData` value (the same pure
/// seam [`handover_log_dir`] exposes, so tests pin both branches without
/// touching the environment) and with the location rule applied: the status
/// channel exists only in the protected directory.
///
/// An unprotected resolution therefore yields no path at all. The temp
/// fallback is a location any unprivileged account can create and populate,
/// and the environment value the chain is built from is user-writable for a
/// user-run process, so pointing it somewhere a file can be planted must
/// never be enough to put text on the screen: without a protected directory
/// there is no status channel, and the absence reads exactly like a run that
/// never wrote one (quiet, no banner, nothing deleted). The ACL gate in
/// [`status_path_is_trusted`] stays as the second, independent layer for the
/// protected branch.
fn status_file_path_in(program_data: Option<std::ffi::OsString>) -> Option<PathBuf> {
    let (dir, protected) = handover_log_dir(program_data);
    protected.then(|| dir.join(STATUS_FILE_NAME))
}

/// `Some` only for a stored failure outcome. Missing file, unreadable
/// (reparse/oversized/access denied), non-UTF-8, corrupt JSON, and stored
/// `Success` or `Skipped` all yield `None` — quiet ignore, the file is
/// never deleted. (`Skipped` is never written by current builds; files
/// from older builds must not show a banner either.) The legacy
/// `ConfigMissing`/`ConfigInvalid` tags are never written by current
/// builds either, but a stored one still surfaces: the failure it records
/// really happened and left the charge limit untouched. This is the parse
/// core; the reader-side ACL gate lives in [`read_failure`], split so
/// tests drive parsing without touching the real ProgramData file.
fn read_failure_at(path: &Path) -> Option<HandoverStatus> {
    let bytes = crate::util::read_validated_file_bytes(path).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let status = HandoverStatus::parse(&text)?;
    // Explicit (non-exhaustive) failure list: adding a new outcome variant
    // must force an explicit show/don't-show decision here, not compile
    // quietly into the banner.
    matches!(
        status.outcome,
        HandoverOutcome::ConfigMissing
            | HandoverOutcome::ConfigInvalid
            | HandoverOutcome::ReadbackMismatch
            | HandoverOutcome::ChargeLimitSkipped
            | HandoverOutcome::WriteFailed
            | HandoverOutcome::EcInitFailed
            | HandoverOutcome::TimedOut
            | HandoverOutcome::Crash
    )
    .then_some(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn status_path(dir: &Path) -> PathBuf {
        dir.join(STATUS_FILE_NAME)
    }

    #[test]
    fn outcome_tags_roundtrip_and_reject_unknown() {
        let all = [
            HandoverOutcome::Success,
            HandoverOutcome::Skipped,
            HandoverOutcome::ConfigMissing,
            HandoverOutcome::ConfigInvalid,
            HandoverOutcome::ReadbackMismatch,
            HandoverOutcome::ChargeLimitSkipped,
            HandoverOutcome::WriteFailed,
            HandoverOutcome::EcInitFailed,
            HandoverOutcome::TimedOut,
            HandoverOutcome::Crash,
        ];
        for outcome in all {
            assert_eq!(HandoverOutcome::parse(outcome.as_str()), Some(outcome));
        }
        assert_eq!(HandoverOutcome::parse("Bogus"), None);
        assert_eq!(HandoverOutcome::parse("success"), None, "tags are exact");
    }

    /// The shared directory chain both sides resolve through: protected
    /// ProgramData when present, unprotected temp otherwise (which neither
    /// side writes to or reads from). The write side and the read side call
    /// this same function, so a chain change can only happen to both at
    /// once; the cross-module mirror is pinned in
    /// `handover::tests::writer_and_reader_resolve_the_same_log_chain`.
    #[test]
    fn handover_log_dir_chain_is_program_data_then_temp() {
        let (dir, protected) = handover_log_dir(Some(std::ffi::OsString::from("D:\\pd")));
        assert!(protected, "the ProgramData chain is the protected one");
        assert_eq!(dir, PathBuf::from("D:\\pd").join("framework-crate"));
        let (dir, protected) = handover_log_dir(None);
        assert!(!protected, "the temp fallback is the unprotected branch");
        assert_eq!(dir, std::env::temp_dir());
    }

    /// The status channel exists in the protected directory only. An
    /// unprotected resolution — the branch the chain reports when
    /// `ProgramData` does not resolve, and the only one whose directory is
    /// user-writable space — yields no path at all, so the reader has
    /// nothing to open and cannot be pointed at a planted file; it reads
    /// exactly like a run that never wrote a record. Because
    /// [`status_file_path_in`] returns before building a path, this branch
    /// touches no file and no directory by construction. The protected
    /// branch's resolution is pinned alongside so the fix cannot quietly
    /// delete the working channel, and the reader's own owner-plus-ACL gate
    /// (see the `acl_gate_*` tests) stays the second layer there.
    #[test]
    fn status_channel_resolves_only_in_the_protected_branch() {
        let base = std::ffi::OsString::from("D:\\pd");
        assert_eq!(
            status_file_path_in(Some(base.clone())),
            Some(
                PathBuf::from(base)
                    .join("framework-crate")
                    .join(STATUS_FILE_NAME)
            ),
            "the protected branch must still resolve the writer's sibling"
        );
        assert_eq!(
            status_file_path_in(None),
            None,
            "the unprotected fallback must resolve to no path at all"
        );
        // The environment-driven entry point keeps the same branch rule.
        if std::env::var_os("ProgramData").is_some() {
            assert!(
                status_file_path().is_some(),
                "with a protected directory the channel stays wired"
            );
        } else {
            assert!(
                status_file_path().is_none(),
                "without a protected directory there is no channel to read"
            );
        }
    }

    /// Older builds stored `ConfigMissing`/`ConfigInvalid` from the legacy
    /// config read; current builds never write those tags, but files they
    /// left behind must still parse and still surface (the recorded failure
    /// really happened), exactly like the reader treated them before.
    #[test]
    fn legacy_config_outcomes_still_parse_and_still_surface() {
        for outcome in [
            HandoverOutcome::ConfigMissing,
            HandoverOutcome::ConfigInvalid,
        ] {
            let status = HandoverStatus {
                outcome,
                timestamp_ms: 7,
                pid: 3,
                app_version: "0.9.13".to_string(),
                trace: "stored by an older build".to_string(),
            };
            let parsed =
                HandoverStatus::parse(&status.to_json()).expect("legacy tag must still parse");
            assert_eq!(parsed.outcome, outcome);
            let dir = tempfile::tempdir().unwrap();
            let path = status_path(dir.path());
            std::fs::write(&path, status.to_json()).unwrap();
            let shown = read_failure_at(&path).expect("legacy failure must still surface");
            assert_eq!(shown.outcome, outcome);
            assert!(shown.banner_text().contains(outcome.as_str()));
        }
    }

    #[test]
    fn tracker_keeps_only_the_highest_ranked_failure() {
        let mut t = OutcomeTracker::default();
        assert_eq!(t.outcome(), HandoverOutcome::Success);
        t.raise(HandoverOutcome::ReadbackMismatch, "fan readback failed");
        assert_eq!(t.outcome(), HandoverOutcome::ReadbackMismatch);
        // Lower rank (Skipped) must not displace a real failure ...
        t.raise(HandoverOutcome::Skipped, "ignored");
        assert_eq!(t.outcome(), HandoverOutcome::ReadbackMismatch);
        assert_eq!(t.detail(), "fan readback failed");
        // ... a higher rank (WriteFailed) does, detail included.
        t.raise(HandoverOutcome::WriteFailed, "autofanctrl failed");
        assert_eq!(t.outcome(), HandoverOutcome::WriteFailed);
        assert_eq!(t.detail(), "autofanctrl failed");
    }

    #[test]
    fn sanitize_strips_control_chars_escapes_and_forged_config_line() {
        // A hostile `--config` argv interpolation: a forged line break plus
        // quote/backslash attempts to fake a log or JSON field. Nothing but
        // printable text may survive.
        let forged = "handover: config not found (C:\\Users\\\r\nresult\": \"Success\"\t--config C:\\evil\"\x00\x1b[31m)";
        let out = sanitize_trace(forged);
        assert!(!out.contains('\n') && !out.contains('\r'), "{out}");
        assert!(!out.contains('"') && !out.contains('\\'), "{out}");
        assert!(!out.chars().any(|c| c.is_control()), "{out}");
        // Sanitized output embeds into the writer without escaping:
        let status = HandoverStatus {
            outcome: HandoverOutcome::WriteFailed,
            timestamp_ms: 0,
            pid: 1,
            app_version: "test".to_string(),
            trace: out,
        };
        assert_eq!(
            HandoverStatus::parse(&status.to_json()).as_ref(),
            Some(&status)
        );
    }

    #[test]
    fn sanitize_caps_length_after_stripping() {
        let long = "aé".repeat(300);
        let out = sanitize_trace(&long);
        assert_eq!(out.chars().count(), TRACE_MAX_CHARS);
        // Control chars are dropped before the cap applies, and multibyte
        // chars never get cut at a byte boundary (String would be invalid).
        let padded = format!("{}\u{1}\u{2}\u{3}tail", "x".repeat(TRACE_MAX_CHARS));
        assert_eq!(sanitize_trace(&padded).chars().count(), TRACE_MAX_CHARS);
    }

    #[test]
    fn sanitize_strips_bidi_and_zero_width_format_chars() {
        // A trace line with a right-to-left override plus zero-width and
        // isolate characters spliced in: every one of them renders
        // invisibly while changing how the visible text is laid out, so
        // the banner could be visually forged. Nothing but the visible
        // text may survive.
        let hostile = "handover: charge limit \u{202E}0% applied\u{200B}\u{200C}\u{200D}\u{FEFF}\u{2060}\u{00AD}\u{200E}\u{200F}\u{061C}\u{2066}ok\u{2069}";
        assert!(hostile.contains('\u{202E}'), "the probe must smuggle RLO");
        let out = sanitize_trace(hostile);
        for cp in [
            '\u{200B}', '\u{200C}', '\u{200D}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
            '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{FEFF}', '\u{2060}',
            '\u{00AD}', '\u{200E}', '\u{200F}', '\u{061C}',
        ] {
            assert!(!out.contains(cp), "U+{:04X} survived: {out}", cp as u32);
        }
        assert_eq!(out, "handover: charge limit 0% appliedok");
        // Writer/parser roundtrip keeps the stripped form (the sanitized
        // text still embeds without escaping).
        let status = HandoverStatus {
            outcome: HandoverOutcome::WriteFailed,
            timestamp_ms: 0,
            pid: 1,
            app_version: "test".to_string(),
            trace: out,
        };
        assert_eq!(
            HandoverStatus::parse(&status.to_json()).as_ref(),
            Some(&status)
        );
    }

    #[test]
    fn status_json_roundtrips_all_fields() {
        let status = HandoverStatus {
            outcome: HandoverOutcome::ChargeLimitSkipped,
            timestamp_ms: 1_769_558_400_123,
            pid: 4242,
            app_version: "0.9.14".to_string(),
            trace: "malformed --charge-limit argument".to_string(),
        };
        let json = status.to_json();
        assert_eq!(HandoverStatus::parse(&json).as_ref(), Some(&status));
    }

    #[test]
    fn parse_rejects_garbage_truncation_escapes_duplicates() {
        let status = HandoverStatus {
            outcome: HandoverOutcome::WriteFailed,
            timestamp_ms: 5,
            pid: 7,
            app_version: "0.9.14".to_string(),
            trace: "boom".to_string(),
        };
        let valid = status.to_json();
        assert!(HandoverStatus::parse("not json").is_none());
        assert!(HandoverStatus::parse("").is_none());
        for cut in 1..valid.len() - 1 {
            // Every strict prefix of a valid document must fail (truncated
            // JSON is corruption, never a partial read). The excluded last
            // cut only drops the trailing newline, which is optional ws.
            assert!(
                HandoverStatus::parse(&valid[..cut]).is_none(),
                "prefix of len {cut} accepted"
            );
        }
        assert!(HandoverStatus::parse(&valid.replace("boom", "he\\u0065llo")).is_none());
        assert!(HandoverStatus::parse(&valid.replace("boom", "li\rne")).is_none());
        let dup = valid.replace("\"pid\": 7", "\"pid\": 8, \"pid\": 7");
        assert!(HandoverStatus::parse(&dup).is_none());
        assert!(HandoverStatus::parse(&valid.replace("\"WriteFailed\"", "\"Nope\"")).is_none());
        assert!(HandoverStatus::parse(&valid.replace("\"timestamp_ms\"", "\"ts\"")).is_none());
        assert!(HandoverStatus::parse(&valid.replace(",\n  \"pid\": 7", "")).is_none());
        // Forward compatibility: an unknown key with a well-formed value is
        // ignored, everything else still parses.
        let extended = valid.replace("{\n  \"result\"", "{\n  \"future_key\": 1,\n  \"result\"");
        assert_eq!(HandoverStatus::parse(&extended).as_ref(), Some(&status));
    }

    #[test]
    fn writer_reader_roundtrip_through_tempdir() {
        let dir = tempfile::tempdir().unwrap();
        let path = status_path(dir.path());
        let writer = StatusWriter::new(Some(path.clone()));
        writer
            .write(HandoverOutcome::WriteFailed, "autofanctrl failed: ioctl 5")
            .expect("write to tempdir works");
        let read = read_failure_at(&path).expect("failure outcome is surfaced");
        assert_eq!(read.outcome, HandoverOutcome::WriteFailed);
        assert_eq!(read.trace, "autofanctrl failed: ioctl 5");
        assert_eq!(read.app_version, env!("CARGO_PKG_VERSION"));
        assert!(read.timestamp_ms > 0);
        // Atomic replace leaves no temp file behind.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files: {leftovers:?}");
    }

    #[test]
    fn success_clears_failure_sequence() {
        // Pinned sequence: failure -> a later successful run -> the next
        // app start must show no banner (Success is stored, not skipped).
        let dir = tempfile::tempdir().unwrap();
        let path = status_path(dir.path());
        let writer = StatusWriter::new(Some(path.clone()));
        writer
            .write(HandoverOutcome::EcInitFailed, "EC connect failed")
            .unwrap();
        assert!(read_failure_at(&path).is_some());
        writer.write(HandoverOutcome::Success, "").unwrap();
        assert!(read_failure_at(&path).is_none(), "Success must clear");
        // The file still exists with a Success record (never deleted).
        assert!(path.exists());
    }

    #[test]
    fn deferred_exit_never_touches_the_status_file() {
        // Pinned sequence: failure -> a later deferred run -> the failure
        // record must survive so the next app start still shows the
        // banner; a deferral must never clear an unacknowledged failure.
        let dir = tempfile::tempdir().unwrap();
        let path = status_path(dir.path());
        let writer = StatusWriter::new(Some(path.clone()));
        writer
            .write(HandoverOutcome::WriteFailed, "autofanctrl failed")
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        writer
            .write(HandoverOutcome::Skipped, "deferred: app instance running")
            .expect("a no-op write still reports success");
        assert_eq!(std::fs::read(&path).unwrap(), before, "bytes untouched");
        let read = read_failure_at(&path).expect("failure must survive a deferral");
        assert_eq!(read.outcome, HandoverOutcome::WriteFailed);
        // And with nothing on disk before: a deferral creates no file.
        let fresh = status_path(tempfile::tempdir().unwrap().path());
        let writer = StatusWriter::new(Some(fresh.clone()));
        writer.write(HandoverOutcome::Skipped, "deferred").unwrap();
        assert!(!fresh.exists(), "Skipped must not create the file");
    }

    #[test]
    fn stored_skipped_record_shows_no_banner() {
        // Files written by older builds may still hold a `Skipped`
        // record; the reader must treat it like Success (nothing to
        // show). Current builds never overwrite anything with Skipped
        // (see deferred_exit_never_touches_the_status_file).
        let dir = tempfile::tempdir().unwrap();
        let path = status_path(dir.path());
        let skipped = HandoverStatus {
            outcome: HandoverOutcome::Skipped,
            timestamp_ms: 1,
            pid: 2,
            app_version: "test".to_string(),
            trace: String::new(),
        };
        std::fs::write(&path, skipped.to_json()).unwrap();
        assert!(read_failure_at(&path).is_none(), "Skipped shows nothing");
    }

    #[test]
    fn reader_ignores_missing_garbage_and_unsanitized_trace() {
        let dir = tempfile::tempdir().unwrap();
        let path = status_path(dir.path());
        assert!(read_failure_at(&path).is_none(), "missing file is normal");
        std::fs::write(&path, [0xff_u8, 0xfe, 0x00, 0x01]).unwrap();
        assert!(
            read_failure_at(&path).is_none(),
            "binary garbage is ignored"
        );
        std::fs::write(&path, "{\"result\": \"WriteFailed\"").unwrap();
        assert!(
            read_failure_at(&path).is_none(),
            "truncated JSON is ignored"
        );
        // A third-party file with an unsanitized trace: parse sanitizes on
        // ingest, so the banner can never receive raw control bytes.
        let dirty = String::from(
            "{\n  \"result\": \"WriteFailed\",\n  \"timestamp_ms\": 9,\n  \"pid\": 3,\n  \"app_version\": \"v\",\n  \"trace\": \"a\\u0000b\"\n}\n",
        );
        // \u escapes are rejected outright (the writer never emits them):
        assert!(HandoverStatus::parse(&dirty).is_none());
        // Third-party files cannot deliver unsanitized text either: raw
        // control bytes in a string are rejected outright (the writer never
        // emits them), and a multi-byte C1 control (U+0085) passes the
        // byte-level parser but is stripped by the sanitize-on-ingest.
        let raw = "{\n  \"result\": \"WriteFailed\",\n  \"timestamp_ms\": 9,\n  \"pid\": 3,\n  \"app_version\": \"v\",\n  \"trace\": \"inline\ttab\"\n}\n";
        std::fs::write(&path, raw).unwrap();
        assert!(
            read_failure_at(&path).is_none(),
            "raw control byte in a string is rejected"
        );
        let raw = "{\n  \"result\": \"WriteFailed\",\n  \"timestamp_ms\": 9,\n  \"pid\": 3,\n  \"app_version\": \"v\",\n  \"trace\": \"a\\u{85}b\"\n}\n";
        std::fs::write(&path, raw.replace("\\u{85}", "\u{85}")).unwrap();
        let read = read_failure_at(&path).expect("C1 control parses at byte level");
        assert_eq!(read.trace, "ab", "C1 control stripped on ingest");
    }

    #[test]
    fn disabled_writer_is_a_silent_ok() {
        let writer = StatusWriter::new(None);
        assert!(writer.write(HandoverOutcome::Crash, "detail").is_ok());
    }

    #[test]
    fn writer_refuses_symlink_destination() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("victim.txt");
        std::fs::write(&target, "do not touch").unwrap();
        let link = status_path(dir.path());
        if std::os::windows::fs::symlink_file(&target, &link).is_err() {
            return; // symlinks need privileges this test process lacks
        }
        let writer = StatusWriter::new(Some(link));
        let err = writer
            .write(HandoverOutcome::WriteFailed, "x")
            .expect_err("a planted symlink destination must be refused");
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "do not touch");
    }

    /// Loosens the ACL of `path` like an attacker planting a file would.
    /// Returns false when icacls is unavailable or refuses, in which case
    /// the ACL-shape tests skip — same convention as the symlink test
    /// above for APIs an unprivileged test process cannot drive. A skip
    /// must always `eprintln!` what it did NOT prove: a silent `return`
    /// here reads identical to "gate verified" in CI output.
    fn run_icacls(path: &Path, args: &[&str]) -> bool {
        std::process::Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .is_ok_and(|out| out.status.success())
    }

    #[test]
    fn acl_gate_fails_closed_on_missing_paths() {
        // Fail-closed shape without any ACL forgery: every query error —
        // a status file not yet written, a path that cannot resolve —
        // must read as "not trusted" (== file absent), never as "ok".
        let dir = tempfile::tempdir().unwrap();
        assert!(
            !status_path_is_trusted(&status_path(dir.path())),
            "a not-yet-written status file must read as absent"
        );
        assert!(
            !status_path_is_trusted(Path::new(r"Z:\no-such-dir-4u8x\handover_status.json")),
            "an unresolvable path must read as absent"
        );
    }

    #[test]
    fn acl_gate_accepts_a_trusted_reference_file() {
        // The positive gate shape a legitimate record has: file and
        // directory both owned and ACL'd by trusted principals only.
        // kernel32.dll is that shape on every Windows install; skip on
        // images without it.
        let path = std::path::Path::new(r"C:\Windows\System32\kernel32.dll");
        if !path.exists() {
            return;
        }
        assert!(
            status_path_is_trusted(path),
            "trusted file + directory must pass the gate"
        );
    }

    /// Owner-side complement of the icacls forgery tests, with no icacls
    /// dependency and no skip path: a status file the suite's executor
    /// just wrote is owned by that user (never SYSTEM / Administrators /
    /// TrustedInstaller), so the reader gate must refuse it even though
    /// its DACL is the clean inherited default. This is the real defense
    /// surface for a file pre-planted inside a protected directory — a
    /// user process cannot give its file a trusted owner. Like the
    /// same-shape pin in `config::acl`'s tests, this asserts the
    /// rejection outcome (from an unprivileged process the owner and the
    /// inherited-ACE halves are not individually distinguishable); the
    /// kernel32 baseline above pins the accepting shape. A red run here
    /// means the suite executed as a principal the gate accepts as
    /// owner — the ownership premise, not the gate, broke.
    #[test]
    fn acl_gate_rejects_executor_owned_clean_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = status_path(dir.path());
        let writer = StatusWriter::new(Some(path.clone()));
        writer
            .write(
                HandoverOutcome::WriteFailed,
                "pre-planted by a user process",
            )
            .unwrap();
        assert!(
            !status_path_is_trusted(&path),
            "a user-owned status file must fail the reader gate even with a clean DACL"
        );
        // Refusal reads nothing and destroys nothing.
        assert!(path.exists(), "the gate must never delete the file");
    }

    #[test]
    fn acl_gate_rejects_loose_acl_and_shields_the_banner() {
        // The forged-file scenario the gate exists for: a status file
        // planted with a loose ACE before the scheduled task ever ran.
        // The gate must refuse it, and because read_failure consults the
        // gate before read_failure_at, no banner can be forged from it.
        let dir = tempfile::tempdir().unwrap();
        let path = status_path(dir.path());
        let writer = StatusWriter::new(Some(path.clone()));
        writer
            .write(HandoverOutcome::WriteFailed, "forged")
            .unwrap();
        if !run_icacls(&path, &["/grant", "Everyone:W"]) {
            eprintln!(
                "WARNING: icacls could not grant Everyone:W from this test process; \
                 the forged-ACE file path was NOT exercised and the gate's rejection \
                 was NOT asserted in this run (see the owner-side test for the \
                 icacls-free part of this defense)"
            );
            return; // cannot forge ACLs from this test process
        }
        assert!(
            !status_path_is_trusted(&path),
            "an Everyone-write ACE must fail the reader gate"
        );
        // Refusal reads nothing and destroys nothing.
        assert!(path.exists(), "the gate must never delete the file");
    }

    #[test]
    fn acl_gate_rejects_loose_acl_on_parent_directory() {
        // The directory half of the gate: the real status directory is
        // created protected, and a loosened ACL there means any file
        // inside can be swapped between writes — nothing in it is
        // trustworthy even if the file's own DACL is clean.
        let dir = tempfile::tempdir().unwrap();
        let path = status_path(dir.path());
        let writer = StatusWriter::new(Some(path.clone()));
        writer
            .write(HandoverOutcome::WriteFailed, "forged")
            .unwrap();
        if !run_icacls(dir.path(), &["/grant", "Everyone:(OI)(CI)W"]) {
            eprintln!(
                "WARNING: icacls could not grant Everyone:(OI)(CI)W from this test \
                 process; the loose-parent-directory path was NOT exercised and the \
                 gate's rejection was NOT asserted in this run"
            );
            return; // cannot forge ACLs from this test process
        }
        assert!(
            !status_path_is_trusted(&path),
            "a loose parent directory must fail the reader gate"
        );
    }

    #[test]
    fn classify_maps_failure_trace_lines_to_fixed_details() {
        // Failure-shaped lines from every branch in handover.rs decision
        // core map to their category with a fixed detail (never the raw
        // line: the config-miss line interpolates the --config argv path).
        let cases = [
            (
                "handover: charge limit 80% failed: ioctl 5",
                HandoverOutcome::WriteFailed,
            ),
            (
                "handover: charge limit 80% written, EC did not confirm: readback busy",
                HandoverOutcome::ReadbackMismatch,
            ),
            (
                "handover: autofanctrl failed: ec refused",
                HandoverOutcome::WriteFailed,
            ),
            (
                "handover: fan readback failed: timeout",
                HandoverOutcome::ReadbackMismatch,
            ),
            (
                // An empty fan list is no confirmation either; classifying
                // it as `None` let such a run store `Success` and erase an
                // earlier stored failure (see the arm in classify_trace_line).
                "handover: fan readback returned no fans",
                HandoverOutcome::ReadbackMismatch,
            ),
            (
                "handover: config file not found (C:\\Users\\x\\c.toml); charge limit untouched",
                HandoverOutcome::ConfigMissing,
            ),
            (
                "handover: config load failed; charge limit untouched",
                HandoverOutcome::ConfigInvalid,
            ),
            (
                "handover: malformed --charge-limit argument; refusing the charge-limit write; fan handover continues",
                HandoverOutcome::ChargeLimitSkipped,
            ),
            (
                "handover: EC sequence panicked during fan readback: poisoned",
                HandoverOutcome::Crash,
            ),
        ];
        for (line, expected) in cases {
            let (got, detail) = classify_trace_line(line).unwrap_or_else(|| panic!("miss: {line}"));
            assert_eq!(got, expected, "{line}");
            assert!(
                !detail.contains("C:\\"),
                "path leaked into detail: {detail}"
            );
        }
        // An Unverified reason mentioning "failed" must not be misread as
        // a write failure (arm order check).
        let (got, _) = classify_trace_line(
            "handover: charge limit 80% written, EC did not confirm: verify failed twice",
        )
        .expect("unverified line classifies");
        assert_eq!(got, HandoverOutcome::ReadbackMismatch);
    }

    #[test]
    fn classify_ignores_success_shaped_and_unrelated_lines() {
        // NB: "handover: fan readback returned no fans" used to sit here as
        // a success shape. It is a failure line now (see the
        // classify_maps_failure_trace_lines_to_fixed_details case): an
        // empty fan list confirms nothing, and pinning it to `None` here
        // pinned a stored-Success-erases-an-earlier-failure behaviour.
        for line in [
            "handover: start epoch_ms=1 pid=4 charge_limit=Absent",
            "handover: autofanctrl ok (fan back to firmware)",
            "handover: fan readback Fan1=4500rpm, Fan2=4300rpm",
            "handover: charge limit 80% applied",
            // Legacy bare/legacy runs leave the limit untouched; that is
            // the designed outcome, not a banner.
            "handover: no --charge-limit argument; charge limit untouched",
            "handover: steps completed before the panic: [autofanctrl]; not reached: []",
            "handover: done rc=0",
            "handover: another app instance is running; skipping",
        ] {
            assert!(
                classify_trace_line(line).is_none(),
                "false positive: {line}"
            );
        }
    }

    #[test]
    fn banner_text_carries_category_time_and_detail() {
        let status = HandoverStatus {
            outcome: HandoverOutcome::WriteFailed,
            timestamp_ms: 1_769_558_400_000,
            pid: 1,
            app_version: "0.9.14".to_string(),
            trace: "autofanctrl failed".to_string(),
        };
        let text = status.banner_text();
        assert!(
            text.starts_with("Sign-out EC handover did not complete"),
            "{text}"
        );
        assert!(text.contains("WriteFailed"), "{text}");
        assert!(text.contains("2026-01-28 00:00:00 UTC"), "{text}");
        assert!(text.contains("autofanctrl failed"), "{text}");
        let empty = HandoverStatus {
            trace: String::new(),
            ..status
        };
        assert!(
            !empty.banner_text().contains("Detail:"),
            "{}",
            empty.banner_text()
        );
    }

    #[test]
    fn epoch_ms_formats_utc_vectors() {
        assert_eq!(format_epoch_ms_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(
            format_epoch_ms_utc(1_700_000_000_000),
            "2023-11-14 22:13:20 UTC"
        );
        assert_eq!(
            format_epoch_ms_utc(1_769_558_400_123),
            "2026-01-28 00:00:00 UTC",
            "millis must not leak into the seconds field"
        );
        assert_eq!(
            format_epoch_ms_utc(1_772_000_000_000),
            "2026-02-25 06:13:20 UTC"
        );
    }

    // ---- Wording anchors, classifier side ----

    /// The `written, EC did not confirm` arm must be evaluated before the
    /// `% failed` arm so an Unverified reason that embeds the write arm's
    /// wording cannot degrade into a WriteFailed banner. The probe below is
    /// the one that actually bites: the reason embeds `% failed: ` verbatim,
    /// so a reordered classifier returns WriteFailed here.
    #[test]
    fn classify_readback_arm_precedes_write_arm_end_to_end() {
        let line = "handover: charge limit 80% written, EC did not confirm: read-back reports charge limit 90% failed: stale ioctl";
        let (outcome, _detail) = classify_trace_line(line).expect("unverified line must classify");
        assert_eq!(outcome, HandoverOutcome::ReadbackMismatch, "{line}");
    }

    /// Source anchor on the classifier's own source (production half): the
    /// two arm literals must exist and the written arm's `contains` must
    /// precede the failed arm's, so swapping the arm order — even with the
    /// unit tests adjusted to match — turns this red. Searched with the
    /// surrounding quote bytes so the doc-comment mention of both patterns
    /// (which lists them in the opposite order, with `…` continuations)
    /// can never satisfy the anchors.
    #[test]
    fn classifier_source_orders_readback_arm_before_write_arm() {
        let src = include_str!("handover_status.rs");
        let (production, _) = src
            .split_once("#[cfg(test)]")
            .expect("this module must have a tests mod to slice at");
        // Anti-truncation guard for the slice itself: `split_once` keeps
        // the half before the FIRST `#[cfg(test)]`, so a future cfg(test)
        // item inserted earlier in the production half would silently cut
        // the scanned area (and every arm-order edit inside the classifier
        // would then read green against a stale prefix). The classifier's
        // own definition must therefore still be inside the slice.
        assert!(
            production.contains("fn classify_trace_line"),
            "the production slice no longer contains classify_trace_line; \
             the arm-order anchor below may be reading a truncated scan area"
        );
        let readback = production
            .find("\"% written, EC did not confirm: \"")
            .expect("the read-back arm literal disappeared from classify_trace_line");
        let write = production
            .find("\"% failed: \"")
            .expect("the write-failure arm literal disappeared from classify_trace_line");
        assert!(
            readback < write,
            "the written arm must be checked before the failed arm \
             (an Unverified reason containing the write arm's wording would misclassify)"
        );
    }

    /// Asymmetry declaration and reverse self-check: the wording anchors pin
    /// one direction only — every failure line the core emits must classify.
    /// The converse (every classifier arm backing a currently emitted core
    /// line) is deliberately NOT pinned: a stale arm degrades to dead code,
    /// never to a silent banner, so the classifier may legitimately be a
    /// strict superset. A ghost line the core no longer emits therefore
    /// keeps classifying.
    #[test]
    fn ghost_wording_still_classifies_because_anchoring_is_one_way() {
        let ghost = "handover: autofanctrl failed: retired wording 0xFEED0001";
        let (outcome, _detail) =
            classify_trace_line(ghost).expect("a stale arm must stay a superset, not a miss");
        assert_eq!(outcome, HandoverOutcome::WriteFailed, "{ghost}");
        // The ghost marker exists nowhere in the core source: this really is
        // a superset case, not an unmirrored live line.
        let core_src = include_str!("handover.rs");
        assert!(
            !core_src.contains("0xFEED0001"),
            "the ghost marker leaked into the core source; revisit the one-way note"
        );
    }
}
