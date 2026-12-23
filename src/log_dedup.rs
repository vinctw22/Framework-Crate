//! Duplicate-`WARN` suppression for the rotating application log.
//!
//! While the CPU power panel cannot load the PawnIO module it retries the load
//! once per tick, and each failed retry logs a `WARN` from `cpu_power`. A
//! permanent failure is therefore one line per second, which against the
//! 1 MiB `MAX_LOG_BYTES` cap and the three kept rotations flushes every other
//! diagnostic history out of `app.log` within hours.
//!
//! This module folds those repeats together in the log pipeline instead of at
//! the call sites: it is a `tracing_subscriber::fmt::MakeWriter` sitting in
//! front of `LogSink`, so it sees each event exactly once, already rendered,
//! together with the event's `Metadata`.
//!
//! * The level comes from that `Metadata`, so "only `WARN` can be folded away"
//!   is exact rather than string-matched: `ERROR`, `INFO`, `DEBUG` and `TRACE`
//!   are never counted and never suppressed.
//! * The first occurrence of a message is handed to the sink untouched, so the
//!   bytes already in `app.log` keep their shape.
//! * Thresholds, counting and the key table live here, so the feature is one
//!   `with_writer` call in `main` and one file to delete.
//! * Nothing is owed to the log across calls: a line is committed when its
//!   guard is dropped or flushed, and a write that fails takes back whatever
//!   the table just assumed about that line. A failure can therefore repeat a
//!   line, never lose one.
//!
//! # Coupling to the formatter
//!
//! The de-duplication key is the rendered line minus its timestamp and level
//! prefix, i.e. `target: message`. That couples this module to the default
//! `tracing_subscriber` full formatter that `main` installs with
//! `with_ansi(false)` and the target shown. Anything it does not recognise —
//! no level token, no `": "` target separator, invalid UTF-8, an over-long
//! message — is written through untouched. A formatter change can therefore
//! cost de-duplication, never a log line.

use crate::LogSink;
use std::io;
use std::io::Write;
use std::sync::{Arc, Mutex};

use tracing::{Level, Metadata};
use tracing_subscriber::fmt::MakeWriter;

/// Repeats of one `WARN` message that are folded away before the first summary
/// line is written (T1). At one repeat per second this is roughly a minute of
/// failure per summary line.
pub(crate) const WARN_SUMMARY_AFTER: u64 = 60;

/// Further folded repeats between summary lines once suppression has started
/// (T2). The first summary says "this is happening", the later ones say "still
/// happening, and this often" without needing one line per minute.
pub(crate) const WARN_SUMMARY_EVERY: u64 = 300;

/// Distinct messages tracked at once. The table never grows past this: the
/// least recently sighted entry is evicted, and its pending count is written
/// out first so the tally is not lost.
pub(crate) const MAX_TRACKED_MESSAGES: usize = 64;

/// Longest message that can become a key. Longer lines are written through
/// untouched, which is what bounds the table at
/// `MAX_TRACKED_MESSAGES * MAX_KEY_BYTES` bytes of key text.
const MAX_KEY_BYTES: usize = 256;

/// How far into a rendered line to look for the level token. The default timer
/// renders an ISO 8601 timestamp in far fewer bytes than this, and scanning a
/// bounded window is what keeps a `WARN` inside a message from being mistaken
/// for the level prefix.
const PREFIX_SCAN_WINDOW: usize = 128;

/// Thresholds and table size, passed in rather than read from globals so the
/// tests can use thresholds small enough to reach.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Limits {
    /// T1: folded repeats before the first summary line.
    after: u64,
    /// T2: folded repeats between summary lines.
    every: u64,
    /// Distinct messages tracked at once.
    max_keys: usize,
}

/// What to do with the rendered line that was just observed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    /// Hand the rendered line to the sink unchanged: the first occurrence of a
    /// message, every non-`WARN` event, and every degrade path.
    Write,
    /// Drop the rendered line; this occurrence is folded into a later summary.
    Suppress,
}

/// One observation's decision, resolved without touching the filesystem.
struct Outcome {
    /// Summary lines to write *before* `action`, oldest obligation first: the
    /// count of a message evicted to make room, and/or the summary this very
    /// occurrence reached. Empty unless a summary is due.
    summaries: Vec<Vec<u8>>,
    action: Action,
    /// What this decision changed in the table, so a write that failed can be
    /// taken back. `None` whenever nothing was touched, which is every path that
    /// cannot reach the table.
    undo: Option<Undo>,
}

/// The part of a decision that has to be undone when the line it owed the log
/// never reached it.
///
/// Without this, a `WARN` whose write failed stays in the table as if it had
/// been logged, and every repeat after it is folded away behind a line that
/// nobody can read — the one way this feature could lose a message rather than
/// repeat one.
enum Undo {
    /// The occurrence was a message's first line, so the table gained an entry
    /// for it. If that line is not in the log, the entry goes back to being
    /// untracked and the next sighting walks the first-line path again.
    Untrack {
        /// The entry the occurrence inserted.
        key: String,
        /// The entry displaced to make room for it, carrying the pending count
        /// this decision also tried to report.
        displaced: Option<Entry>,
    },
    /// The occurrence owed a summary line. Its cumulative count has to become
    /// due again so the folded repeats are reported, and `suppressed` stays
    /// where it is: those repeats happened whether or not the summary landed.
    Resummarize {
        /// Which key the summary stood for.
        key: String,
        /// The threshold from before the summary was written.
        next_summary_at: u64,
    },
}

impl Outcome {
    /// The outcome that costs nothing and hides nothing.
    fn write_through() -> Self {
        Self {
            summaries: Vec::new(),
            action: Action::Write,
            undo: None,
        }
    }
}

/// One tracked message.
#[derive(Clone)]
struct Entry {
    /// `target: message`: the rendered line without its timestamp and level
    /// prefix. Different `hr=` values or different module names are different
    /// keys, so each failure mode keeps its own count.
    key: String,
    /// Repeats of `key` folded away since the line for `key` was last written.
    suppressed: u64,
    /// Value of `suppressed` at which the next summary line is due.
    next_summary_at: u64,
    /// Observation tick of the last sighting; the smallest value is evicted.
    seen: u64,
}

/// Bounded table of `WARN` messages and how often each has been folded away.
///
/// Plain data only: no file handles, no allocations that can fail, nothing that
/// can block. That is what lets `WarnDedup` take this lock to decide and do the
/// actual writing outside of it.
///
/// `Clone` exists for the tests: handing them a copy of the table is what keeps
/// them from holding its lock while they call into the code under test.
#[derive(Clone)]
struct Table {
    entries: Vec<Entry>,
    limits: Limits,
    /// Monotonic sighting clock; wrapping is fine because only the ordering is
    /// used, and `u64` cannot reach its wrap in a process lifetime.
    clock: u64,
}

impl Table {
    fn new(limits: Limits) -> Self {
        Self {
            entries: Vec::new(),
            limits,
            clock: 0,
        }
    }

    /// Fold one observed `WARN` line into the table.
    ///
    /// `key` is the normalized message, `prefix` the rendered timestamp and
    /// level of the line currently being observed; summaries reuse `prefix` so
    /// they are stamped with the time they were written rather than the time
    /// the first repeat arrived.
    fn observe(&mut self, key: &str, prefix: &str) -> Outcome {
        // A table that cannot hold a key cannot suppress anything, and must not
        // pretend otherwise.
        if self.limits.max_keys == 0 {
            return Outcome::write_through();
        }
        self.clock = self.clock.wrapping_add(1);
        let seen = self.clock;

        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.key == key) {
            entry.seen = seen;
            entry.suppressed = entry.suppressed.saturating_add(1);
            let due_at = entry.next_summary_at;
            if entry.suppressed < due_at {
                return Outcome {
                    summaries: Vec::new(),
                    action: Action::Suppress,
                    // This occurrence owes the log nothing, so there is nothing
                    // that can fail and have to be taken back.
                    undo: None,
                };
            }
            // The summary carries the running total of folded repeats, so one
            // grep answers "how many times did this actually happen".
            let suppressed = entry.suppressed;
            // `max(1)` keeps the next threshold strictly ahead of the current
            // count even if a caller injects T2 = 0.
            entry.next_summary_at = suppressed.saturating_add(self.limits.every.max(1));
            return Outcome {
                summaries: vec![summary(prefix, key, suppressed)],
                action: Action::Suppress,
                undo: Some(Undo::Resummarize {
                    key: key.to_string(),
                    next_summary_at: due_at,
                }),
            };
        }

        // Fresh message. Make room for it, writing out the count of whatever is
        // displaced so eviction cannot swallow a tally.
        let mut summaries = Vec::new();
        let mut displaced = None;
        if self.entries.len() >= self.limits.max_keys {
            let oldest = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.seen)
                .map(|(index, _)| index);
            if let Some(index) = oldest {
                let evicted = self.entries.remove(index);
                if evicted.suppressed > 0 {
                    summaries.push(summary(prefix, &evicted.key, evicted.suppressed));
                }
                displaced = Some(evicted);
            }
        }
        self.entries.push(Entry {
            key: key.to_string(),
            suppressed: 0,
            next_summary_at: self.limits.after,
            seen,
        });
        Outcome {
            summaries,
            action: Action::Write,
            undo: Some(Undo::Untrack {
                key: key.to_string(),
                displaced,
            }),
        }
    }
}

/// A summary line: the line it stands in for, plus a trailing count. Keeping
/// the original text intact means existing greps for the message still match.
fn summary(prefix: &str, key: &str, suppressed: u64) -> Vec<u8> {
    format!("{prefix} {key} [repeated {suppressed} times, suppressing]\n").into_bytes()
}

/// Split a rendered line into the `prefix` a summary should reuse (everything
/// up to and including the level token) and the de-duplication `key` (the
/// remainder).
///
/// `None` means the line is not recognised and the caller must write it
/// through: guessing here would let one message silence another.
fn split_line(line: &[u8], level: Level) -> Option<(&str, &str)> {
    let token = level.as_str().as_bytes();
    let window = line.get(..line.len().min(PREFIX_SCAN_WINDOW))?;
    let at = window
        .windows(token.len())
        .position(|candidate| candidate == token)?;
    let prefix_end = at.checked_add(token.len())?;
    let prefix = std::str::from_utf8(&line[..prefix_end]).ok()?.trim_end();
    // Trailing whitespace and the line terminator are not part of the message;
    // dropping them here does not touch the bytes that get written.
    let key = std::str::from_utf8(&line[prefix_end..]).ok()?.trim();
    // The full formatter always renders `target: ` after the level, so a line
    // without that separator did not come from it (no target, or a different
    // formatter), and its key would then be shaped differently from every other
    // line's. Pass those through rather than guess: a wrong guess can let one
    // message silence another.
    if !key.contains(": ") || key.len() > MAX_KEY_BYTES {
        return None;
    }
    Some((prefix, key))
}

/// What this wrapper needs from the thing underneath it, as a seam.
///
/// `LogSink` reports exactly two kinds of failure — the disk is full, or the
/// handle is gone because rotation renamed the file out from under it — and
/// neither can be produced from a test on demand. Passing the sink through two
/// methods instead of the concrete type is what lets the failure paths below be
/// exercised against a sink that simply says `Err`.
///
/// One dynamic call per log line, next to the file write it accompanies.
trait LineSink: Send + Sync {
    /// Hand over one whole line. `Err`, including a short count, means the line
    /// is not in the log and the caller must behave as if it had never been
    /// sighted.
    fn write_line(&self, line: &[u8]) -> io::Result<()>;
    /// Push everything already written on its way to the file.
    fn flush(&self) -> io::Result<()>;
}

impl LineSink for LogSink {
    fn write_line(&self, line: &[u8]) -> io::Result<()> {
        // `push` is a single `File::write`, so a short count is a real failure
        // rather than a buffered writer asking for another try.
        match self.push(line) {
            Ok(n) if n == line.len() => Ok(()),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "log sink accepted only part of a line",
            )),
            Err(e) => Err(e),
        }
    }

    fn flush(&self) -> io::Result<()> {
        self.flush_inner()
    }
}

/// `MakeWriter` wrapper that folds duplicate `WARN` lines together on their way
/// to `LogSink`.
pub(crate) struct WarnDedup {
    sink: Arc<dyn LineSink>,
    /// Guards the table only, and is never held across file I/O, so a log line
    /// never waits on the filesystem while holding it. The thresholds live with
    /// the table they govern, so the two can never disagree.
    table: Mutex<Table>,
}

impl WarnDedup {
    /// Wrap `sink` with the production thresholds.
    pub(crate) fn new(sink: Arc<LogSink>) -> Self {
        Self::with_limits(
            sink,
            WARN_SUMMARY_AFTER,
            WARN_SUMMARY_EVERY,
            MAX_TRACKED_MESSAGES,
        )
    }

    /// `new` with explicit thresholds and table size. `new` is what pins the
    /// production values; the tests inject small ones instead of reading
    /// process-global configuration, and a sink of their own to make fail.
    fn with_limits(sink: Arc<dyn LineSink>, after: u64, every: u64, max_keys: usize) -> Self {
        let limits = Limits {
            after,
            every,
            max_keys,
        };
        Self {
            sink,
            table: Mutex::new(Table::new(limits)),
        }
    }

    /// Decide what happens to one fully rendered line, then do it.
    ///
    /// Every decision failure path ends in "write the original line", so an
    /// unfamiliar formatter, a poisoned lock or a busy table can cost
    /// de-duplication but never a log line. Errors from the sink itself are not
    /// reported anywhere for the same reason `LogSink` already keeps them to
    /// itself: its reopen backoff is the recovery, and a logon-scheduled process
    /// has no stderr to report to. They are not ignored — a failed write takes
    /// back whatever the table just assumed about that line, which is what keeps
    /// a repeat from being folded away behind a line the log never got.
    fn publish(&self, level: Option<Level>, line: &[u8]) {
        if line.is_empty() {
            return;
        }
        let outcome = self.decide(level, line);
        let mut failed = false;
        for summary in &outcome.summaries {
            failed |= self.write_raw(summary).is_err();
        }
        if outcome.action == Action::Write {
            failed |= self.write_raw(line).is_err();
        }
        if failed && let Some(undo) = &outcome.undo {
            self.rollback(undo);
        }
    }

    /// Take back one decision whose write failed.
    ///
    /// Rolling back can cost a duplicate summary or, on the eviction path, a
    /// repeated first line: when the eviction summary landed but the first line
    /// it was written next to did not, the whole decision goes back together.
    /// That asymmetry is deliberate — repeating a line is survivable, losing one
    /// is not — and it needs a failing disk and a full table in the same
    /// instant to show up at all.
    ///
    /// A concurrent writer may have folded a repeat into the entry in between,
    /// in which case that repeat is forgotten — and it is not carried into the
    /// tally either. The corner runs both ways: where an eviction summary
    /// reached the disk before the entry it counted came back, those repeats
    /// are counted twice instead. So a failed write costs an extra line or a
    /// tally off in either direction, never a missing message, because the next
    /// sighting walks the first-line path again. That holds while the message
    /// is sighted again: a first line that failed, a repeat swallowed here, and
    /// no later sighting together leave no copy at all, which is the trade
    /// taken over holding lines back for a retry nothing could report.
    fn rollback(&self, undo: &Undo) {
        // Same poison handling as `decide`: the table is plain data, and a
        // count that is slightly off beats losing the next line.
        let mut table = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match undo {
            Undo::Untrack { key, displaced } => {
                // Keys are unique, so this can only remove the entry this
                // decision inserted.
                table.entries.retain(|entry| entry.key != *key);
                // The slot freed by the line above is what this push needs,
                // which is why both halves travel together. A concurrent writer
                // can still have filled the table inside that window, and taking
                // the entry back past the cap would be drift that outlives the
                // failure, so it stays out instead: its count is lost and the
                // message comes back as a first line the next time it is
                // sighted, the same direction of error as everywhere else here.
                // Position is irrelevant because eviction looks at `seen`, not
                // at order of insertion.
                if let Some(entry) = displaced
                    && table.entries.len() < table.limits.max_keys
                {
                    table.entries.push(entry.clone());
                }
            }
            Undo::Resummarize {
                key,
                next_summary_at,
            } => {
                if let Some(entry) = table.entries.iter_mut().find(|entry| entry.key == *key) {
                    entry.next_summary_at = *next_summary_at;
                }
            }
        }
    }

    /// The part that needs the table. The lock is taken here and released on
    /// return, so all writing happens outside of it.
    fn decide(&self, level: Option<Level>, line: &[u8]) -> Outcome {
        // Level filter first, before any counting: an `ERROR` that happens to
        // render like a `WARN` must neither be suppressed nor pollute a tally.
        if level != Some(Level::WARN) {
            return Outcome::write_through();
        }
        let Some((prefix, key)) = split_line(line, Level::WARN) else {
            return Outcome::write_through();
        };

        // Blocking is bounded: the critical section scans at most
        // `max_keys` entries and does no I/O, so it cannot wait on the disk or
        // on a hardware call. Poisoning would mean a panic happened inside this
        // module while holding the lock; the table is plain data whose invariants
        // the compiler already upholds, so reusing it can only skew a count, and
        // losing the log line is the worse option.
        let mut table = self
            .table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        table.observe(key, prefix)
    }

    /// One line straight to the rotating sink, reporting whether it landed.
    fn write_raw(&self, bytes: &[u8]) -> io::Result<()> {
        self.sink.write_line(bytes)
    }

    /// A buffered writer for one event at `level`. `None` means the level is
    /// unknown, in which case nothing the writer is given can be suppressed.
    fn guard(&self, level: Option<Level>) -> LineGuard<'_> {
        LineGuard {
            dedup: self,
            level,
            buf: Vec::new(),
        }
    }
}

impl<'a> MakeWriter<'a> for WarnDedup {
    type Writer = LineGuard<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        // No event metadata, so no level: pass everything through.
        self.guard(None)
    }

    fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
        // The formatter's per-event path. The level comes from the event's own
        // metadata, so the WARN-only rule does not depend on how the level was
        // rendered.
        self.guard(Some(*meta.level()))
    }
}

/// Buffered writer for exactly one rendered event.
///
/// `tracing_subscriber` formats an event into a string, hands the whole line to
/// `write_all`, then drops the writer it got from `make_writer_for`. Buffering
/// and deciding on drop is what lets this module see a complete line, and it
/// keeps one event from being interleaved with another thread's output.
pub(crate) struct LineGuard<'a> {
    dedup: &'a WarnDedup,
    /// `None` when the writer was made without event metadata.
    level: Option<Level>,
    buf: Vec<u8>,
}

impl Write for LineGuard<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    /// Commit what is buffered and push it through to the file.
    ///
    /// The formatter does not flush, it drops the guard, which is the normal
    /// path. A caller that does ask must not have the request swallowed: the
    /// point of a flush is that the bytes are on their way to the log by the
    /// time it returns, and a diagnostic line still sitting in memory here is
    /// one the crash it describes would take with it.
    ///
    /// Like `BufWriter::flush` this hands over everything buffered, including a
    /// partial line, and leaves the buffer empty, so a later write is a new line
    /// rather than a repeat of the committed text.
    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            // The same hand-off `Drop` does: taking the buffer is what keeps the
            // drop that follows this flush from publishing the line twice.
            let line = std::mem::take(&mut self.buf);
            self.dedup.publish(self.level, &line);
        }
        // Empty buffer means nothing of ours to commit, but the request still
        // goes to the sink: an empty flush must not invent a line or a table
        // entry, and it must still flush what an earlier event wrote.
        self.dedup.sink.flush()
    }
}

impl Drop for LineGuard<'_> {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        // Taking the buffer means a second drop, a flush that already committed
        // the line, or a write from a caller that reused the guard cannot
        // publish the same line twice.
        let line = std::mem::take(&mut self.buf);
        self.dedup.publish(self.level, &line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// What `FlakySink` writes into its own byte stream when it is flushed. Only
    /// the flush tests see it: the other ones drop their guards, which commits
    /// without asking the sink to flush.
    const FLUSH_MARKER: &str = "<flush>\n";

    /// A rendered line in exactly the shape `main`'s subscriber produces: ISO
    /// 8601 timestamp, right-padded level, target, message, newline.
    const WARN_LINE: &str = "2026-12-23T03:29:14.123456789+00:00  WARN framework_crate::cpu_power::ffi: pawnio_load returned hr=0xC0000001\n";

    fn warn_line(text: &str) -> String {
        format!(
            "2026-12-23T03:29:14.123456789+00:00  WARN framework_crate::cpu_power::ffi: {text}\n"
        )
    }

    fn error_line(text: &str) -> String {
        format!(
            "2026-12-23T03:29:14.123456789+00:00 ERROR framework_crate::cpu_power::ffi: {text}\n"
        )
    }

    fn info_line(text: &str) -> String {
        format!(
            "2026-12-23T03:29:14.123456789+00:00  INFO framework_crate::cpu_power::ffi: {text}\n"
        )
    }

    /// A sink in a private temp dir plus the wrapper under test. Field order is
    /// the drop order, so the wrapper and the sink let go of the file before
    /// `dir` is removed.
    struct Harness {
        dedup: Arc<WarnDedup>,
        sink: Arc<LogSink>,
        dir: tempfile::TempDir,
    }

    impl Harness {
        fn new(after: u64, every: u64, max_keys: usize) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let sink = Arc::new(LogSink::open(dir.path().join("app.log")).expect("open sink"));
            let dedup = Arc::new(WarnDedup::with_limits(sink.clone(), after, every, max_keys));
            Self { dedup, sink, dir }
        }

        /// One rendered event, handed over the way the formatter does it:
        /// `write_all`, then drop.
        fn publish(&self, level: Option<Level>, line: &[u8]) {
            let mut writer = self.dedup.guard(level);
            writer.write_all(line).expect("buffer event");
            drop(writer);
        }

        /// The log as written, so assertions are made on real file bytes.
        fn text(&self) -> String {
            // The sink must be writing inside the directory that cleans the
            // test up; if this ever differs the assertions read the wrong file.
            debug_assert_eq!(self.sink.path.parent(), Some(self.dir.path()));
            std::fs::read_to_string(&self.sink.path).expect("read log")
        }

        fn lines(&self) -> Vec<String> {
            self.text().lines().map(str::to_string).collect()
        }

        /// What the table holds right now, as a copy rather than a guard: a
        /// `MutexGuard` stays alive until the end of its scope, and the code
        /// under test locks that same mutex, so a test holding one across
        /// another observation deadlocks its own thread.
        fn table(&self) -> Table {
            self.dedup.table.lock().expect("table lock").clone()
        }
    }

    #[test]
    fn first_line_writes_then_repeats_summarize_and_count() {
        let h = Harness::new(3, 5, 8);

        // 12 sightings of the same WARN: 1 written, 11 folded away. Summaries
        // are due at 3 folded repeats and then every 5 more (8, 13, ...).
        for _ in 0..12 {
            h.publish(Some(Level::WARN), WARN_LINE.as_bytes());
        }

        let expected_summary = |count: u64| {
            format!(
                "{} [repeated {count} times, suppressing]",
                WARN_LINE.trim_end()
            )
        };
        assert_eq!(
            h.lines(),
            vec![
                WARN_LINE.trim_end().to_string(),
                expected_summary(3),
                expected_summary(8),
            ],
            "first line untouched, then one summary at T1 and one at T1+T2"
        );
        let table = h.table();
        assert_eq!(table.entries.len(), 1, "one key tracks the whole burst");
        assert_eq!(
            table.entries[0].suppressed, 11,
            "12 sightings, 1 line written"
        );
        assert_eq!(
            table.entries[0].next_summary_at, 13,
            "next summary after 5 more repeats"
        );
    }

    #[test]
    fn error_info_debug_trace_are_never_counted_or_suppressed() {
        let h = Harness::new(2, 2, 8);

        for _ in 0..20 {
            h.publish(
                Some(Level::ERROR),
                error_line("pawnio_load failed").as_bytes(),
            );
            h.publish(
                Some(Level::INFO),
                info_line("pawnio_load failed").as_bytes(),
            );
            h.publish(
                Some(Level::DEBUG),
                info_line("pawnio_load failed").as_bytes(),
            );
            h.publish(
                Some(Level::TRACE),
                info_line("pawnio_load failed").as_bytes(),
            );
        }

        assert_eq!(h.lines().len(), 80, "nothing above WARN may be folded away");
        assert!(
            h.table().entries.is_empty(),
            "only WARN may occupy the table"
        );
    }

    #[test]
    fn interleaved_error_and_warn_with_one_text_stay_independent() {
        let h = Harness::new(3, 100, 8);

        for _ in 0..10 {
            h.publish(
                Some(Level::WARN),
                warn_line("pawnio_load failed").as_bytes(),
            );
            h.publish(
                Some(Level::ERROR),
                error_line("pawnio_load failed").as_bytes(),
            );
        }

        let lines = h.lines();
        let errors = lines.iter().filter(|line| line.contains("ERROR")).count();
        let warns = lines.iter().filter(|line| line.contains(" WARN ")).count();
        assert_eq!(errors, 10, "every ERROR line must reach the log");
        assert_eq!(warns, 2, "the WARN side is one first line plus one summary");
        assert!(
            lines
                .iter()
                .any(|line| line.contains(" WARN ") && line.contains("[repeated 3 times,")),
            "the summary counts only the folded WARN repeats, got {lines:?}"
        );
        let table = h.table();
        assert_eq!(
            table.entries.len(),
            1,
            "the ERROR twin never joins the table"
        );
        assert_eq!(
            table.entries[0].suppressed, 9,
            "10 WARN sightings, 1 line written"
        );
    }

    #[test]
    fn table_stays_bounded_and_eviction_flushes_the_pending_count() {
        // T1 is out of reach on purpose: every count in the table is still
        // pending, so eviction is the only thing that may report it.
        let h = Harness::new(9, 100, 2);

        for _ in 0..3 {
            h.publish(Some(Level::WARN), warn_line("first message").as_bytes());
        }
        for _ in 0..4 {
            h.publish(Some(Level::WARN), warn_line("second message").as_bytes());
        }
        assert_eq!(h.table().entries.len(), 2, "the table is not full yet");
        assert_eq!(
            h.lines().len(),
            2,
            "both first lines written, counts pending"
        );

        // A third message does not fit: the least recently sighted one (the
        // first message) is displaced and its pending count is written out.
        h.publish(Some(Level::WARN), warn_line("third message").as_bytes());

        let lines = h.lines();
        assert_eq!(lines.len(), 4, "3 first lines plus the evicted tally");
        assert!(
            lines
                .iter()
                .any(|line| line.contains("first message [repeated 2 times, suppressing]")),
            "an evicted count must not be lost, got {lines:?}"
        );
        let table = h.table();
        assert_eq!(table.entries.len(), 2, "the table never exceeds its cap");
        assert!(
            table
                .entries
                .iter()
                .all(|entry| !entry.key.contains("first message"))
        );
        let counts: Vec<&str> = table
            .entries
            .iter()
            .map(|entry| {
                if entry.key.contains("second") {
                    "second"
                } else {
                    "third"
                }
            })
            .collect();
        assert_eq!(
            counts,
            vec!["second", "third"],
            "eviction must pick the oldest sighting"
        );
        assert_eq!(
            table
                .entries
                .iter()
                .find(|entry| entry.key.contains("second"))
                .expect("second message")
                .suppressed,
            3,
            "the surviving key keeps its own count"
        );
    }

    /// The eviction rule is least recently *sighted*, not first in first out.
    /// Replacing `min_by_key(|entry| entry.seen)` with insertion order turns
    /// this red: `second message` is the older sighting even though it arrived
    /// second, so it is the key that has to leave, and the summary written for
    /// it has to be its own.
    #[test]
    fn eviction_follows_the_last_sighting_not_the_order_messages_arrived() {
        // T1 out of reach again: only eviction may report a pending count.
        let h = Harness::new(9, 100, 2);

        h.publish(Some(Level::WARN), warn_line("first message").as_bytes());
        h.publish(Some(Level::WARN), warn_line("second message").as_bytes());
        // `second message` gains a folded repeat, so its eviction summary is
        // something the log can show rather than an empty tally.
        h.publish(Some(Level::WARN), warn_line("second message").as_bytes());
        // Now `first message` is the more recently sighted of the two, even
        // though it is the entry that was inserted first.
        h.publish(Some(Level::WARN), warn_line("first message").as_bytes());

        h.publish(Some(Level::WARN), warn_line("third message").as_bytes());

        let lines = h.lines();
        assert!(
            lines
                .iter()
                .any(|line| line.contains("second message [repeated 1 times, suppressing]")),
            "the least recently sighted key must be the one evicted and reported, got {lines:?}"
        );
        assert!(
            !lines
                .iter()
                .any(|line| line.contains("first message [repeated")),
            "a first-in-first-out eviction would displace `first message`, got {lines:?}"
        );
        let keys: Vec<&str> = h
            .table()
            .entries
            .iter()
            .map(|entry| {
                // Only these two can survive.
                if entry.key.contains("first") {
                    "first"
                } else if entry.key.contains("second") {
                    "second"
                } else {
                    "third"
                }
            })
            .collect();
        assert_eq!(
            keys,
            vec!["first", "third"],
            "the touched key must survive an eviction a FIFO would aim at it"
        );
    }

    #[test]
    fn distinct_values_and_names_are_distinct_keys() {
        let h = Harness::new(2, 50, 8);

        // Two integrity-marker failures for different modules and two load
        // failures for different hr values must not share a tally.
        for name in ["PawnIOLib", "PawnIOLib2"] {
            h.publish(
                Some(Level::WARN),
                warn_line(&format!(
                    "module {name} no longer matches the integrity marker; refusing to load it"
                ))
                .as_bytes(),
            );
            h.publish(
                Some(Level::WARN),
                warn_line(&format!(
                    "module {name} no longer matches the integrity marker; refusing to load it"
                ))
                .as_bytes(),
            );
        }
        for hr in ["0xC0000001", "0xC0000022"] {
            h.publish(
                Some(Level::WARN),
                warn_line(&format!("pawnio_load returned hr={hr}")).as_bytes(),
            );
            h.publish(
                Some(Level::WARN),
                warn_line(&format!("pawnio_load returned hr={hr}")).as_bytes(),
            );
        }

        let table = h.table();
        assert_eq!(
            table.entries.len(),
            4,
            "each distinct message is its own key"
        );
        assert!(
            table.entries.iter().all(|entry| entry.suppressed == 1),
            "counts must not leak between keys, got {:?}",
            table
                .entries
                .iter()
                .map(|entry| (&entry.key, entry.suppressed))
                .collect::<Vec<_>>()
        );
        assert_eq!(h.lines().len(), 4, "no summary may fire below T1");
        assert!(h.table().entries.iter().all(|entry| entry.suppressed == 1));
    }

    #[test]
    fn first_occurrence_bytes_are_written_untouched() {
        let h = Harness::new(2, 50, 8);
        // Non-ASCII text and trailing spaces before the newline: both must
        // survive byte for byte even though the key drops the padding.
        let line = "2026-12-23T03:29:14.123456789+00:00  WARN framework_crate::cpu_power::modules: module marker 風扇 ✓   \n";

        h.publish(Some(Level::WARN), line.as_bytes());
        assert_eq!(h.text(), line, "the first line must not be rewritten");
        h.publish(Some(Level::WARN), line.as_bytes());
        assert_eq!(
            h.text(),
            line,
            "padding differences must not create a second key"
        );
        h.publish(Some(Level::WARN), line.as_bytes());
        assert_eq!(
            h.text(),
            format!(
                "{}2026-12-23T03:29:14.123456789+00:00  WARN framework_crate::cpu_power::modules: module marker 風扇 ✓ [repeated 2 times, suppressing]\n",
                line
            ),
            "the summary reports the folded repeats"
        );
    }

    #[test]
    fn unknown_shape_level_or_capacity_degrade_to_writing_through() {
        let h = Harness::new(1, 1, 8);

        // No `": "` target separator: the formatter shape is not recognised.
        for _ in 0..3 {
            h.publish(
                Some(Level::WARN),
                b"2026-12-23T03:29:14Z  WARN no target separator here\n",
            );
        }
        // Over-long message: tracked keys must stay bounded.
        let long = warn_line(&format!("x{}", "y".repeat(MAX_KEY_BYTES)));
        for _ in 0..3 {
            h.publish(Some(Level::WARN), long.as_bytes());
        }
        // A writer made without event metadata has no level.
        for _ in 0..3 {
            h.publish(None, WARN_LINE.as_bytes());
        }
        assert_eq!(
            h.lines().len(),
            9,
            "nothing may be suppressed on the degrade path"
        );
        assert!(
            h.table().entries.is_empty(),
            "unrecognised lines must not be tracked"
        );

        // A table with no room cannot suppress either, however often it repeats.
        let full = Harness::new(1, 1, 0);
        for _ in 0..3 {
            full.publish(Some(Level::WARN), WARN_LINE.as_bytes());
        }
        assert_eq!(full.lines().len(), 3, "max_keys = 0 means write every line");
        assert!(full.table().entries.is_empty());
    }

    #[test]
    fn a_message_without_the_warn_token_is_written_through() {
        let h = Harness::new(1, 1, 8);

        // Rendered at WARN but the token is missing, e.g. a formatter configured
        // without the level. Counting it would silently hide the message.
        for _ in 0..3 {
            h.publish(
                Some(Level::WARN),
                b"2026-12-23T03:29:14Z framework_crate::app: still retrying\n",
            );
        }

        assert_eq!(h.lines().len(), 3);
        assert!(h.table().entries.is_empty());
    }

    /// A sink that can be told to refuse. `LogSink` reports exactly two kinds of
    /// failure, a full disk and a handle that rotation renamed away, and
    /// neither can be produced from a test on demand; both arrive here as the
    /// same `Err`, which is all the code under test reacts to.
    #[derive(Default)]
    struct FlakySink {
        failing: AtomicBool,
        /// What the sink accepted, so the assertions read like the ones made
        /// against a real log file. A flush is recorded in here too, which is
        /// what lets a test tell "the line went in, then the flush" apart from
        /// "the flush happened and the line never arrived" — `LogSink`'s own
        /// flush of a `File` cannot be observed from the outside at all.
        accepted: Mutex<Vec<u8>>,
    }

    impl LineSink for FlakySink {
        fn write_line(&self, line: &[u8]) -> io::Result<()> {
            if self.failing.load(Ordering::Relaxed) {
                return Err(io::Error::other("injected log failure"));
            }
            self.accepted
                .lock()
                .expect("accepted lock")
                .extend_from_slice(line);
            Ok(())
        }

        fn flush(&self) -> io::Result<()> {
            self.accepted
                .lock()
                .expect("accepted lock")
                .extend_from_slice(FLUSH_MARKER.as_bytes());
            Ok(())
        }
    }

    /// `Harness` against that sink: the same observations to assert on, plus a
    /// switch for the failures a temp directory cannot produce.
    struct Flaky {
        dedup: Arc<WarnDedup>,
        sink: Arc<FlakySink>,
    }

    impl Flaky {
        fn new(after: u64, every: u64, max_keys: usize) -> Self {
            let sink = Arc::new(FlakySink::default());
            // `.clone()` rather than `Arc::clone(&sink)`: written the second way
            // the expected `Arc<dyn LineSink>` drives the generic argument and
            // the trait-object coercion never happens.
            let dedup = Arc::new(WarnDedup::with_limits(sink.clone(), after, every, max_keys));
            Self { dedup, sink }
        }

        /// Make the sink refuse, or let it accept again.
        fn fail(&self, on: bool) {
            self.sink.failing.store(on, Ordering::Relaxed);
        }

        /// One rendered event over the guard path, as the formatter hands it
        /// over: `write_all`, then drop.
        fn publish(&self, level: Option<Level>, line: &[u8]) {
            let mut writer = self.dedup.guard(level);
            writer.write_all(line).expect("buffer event");
            drop(writer);
        }

        fn text(&self) -> String {
            String::from_utf8(self.sink.accepted.lock().expect("accepted lock").clone())
                .expect("the tests only write UTF-8")
        }

        fn lines(&self) -> Vec<String> {
            self.text().lines().map(str::to_string).collect()
        }

        fn table(&self) -> Table {
            self.dedup.table.lock().expect("table lock").clone()
        }
    }

    /// A flush is a demand that the bytes are on their way to the log by the
    /// time it returns, and "the line is committed when the guard is dropped"
    /// does not answer it.
    #[test]
    fn flushing_a_guard_lands_the_line_and_its_drop_does_not_repeat_it() -> io::Result<()> {
        let h = Harness::new(9, 9, 8);

        // Nothing buffered: a flush may invent neither a line nor a key.
        h.dedup.guard(Some(Level::WARN)).flush()?;
        assert_eq!(h.text(), "");
        assert!(h.table().entries.is_empty());

        let mut writer = h.dedup.guard(Some(Level::WARN));
        writer.write_all(WARN_LINE.as_bytes())?;
        assert_eq!(h.text(), "", "the line is still buffered, not written");

        writer.flush()?;
        assert_eq!(h.text(), WARN_LINE, "a flush must commit the whole line");

        // Bytes written after a flush are a separate line, and the drop still
        // has to publish them.
        let second = warn_line("after the flush");
        writer.write_all(second.as_bytes())?;
        drop(writer);

        assert_eq!(
            h.lines(),
            vec![
                WARN_LINE.trim_end().to_string(),
                second.trim_end().to_string(),
            ],
            "one copy of each line, in the order they were written"
        );
        Ok(())
    }

    /// The same through a level that is never folded: `flush` must not make an
    /// `ERROR` the exception to the rule, and must not write it twice either.
    #[test]
    fn flushing_a_guard_at_error_level_lands_the_line_without_counting_it() -> io::Result<()> {
        let h = Harness::new(1, 1, 8);
        let line = error_line("pawnio_write_msrs failed");

        let mut writer = h.dedup.guard(Some(Level::ERROR));
        writer.write_all(line.as_bytes())?;
        writer.flush()?;

        assert_eq!(h.text(), line, "an ERROR lands on flush");
        assert!(h.table().entries.is_empty(), "and is never tracked");
        drop(writer);
        assert_eq!(h.text(), line, "the drop must not write it a second time");
        Ok(())
    }

    /// The other half: the request has to reach the sink instead of stopping at
    /// the guard, and the committed line has to be in front of it. Against
    /// `LogSink` this cannot be seen at all, because flushing a `File` has no
    /// observable effect, so it is asserted against the recording sink.
    #[test]
    fn flushing_a_guard_forwards_the_request_to_the_sink_after_the_line() -> io::Result<()> {
        let h = Flaky::new(9, 9, 8);

        // Nothing buffered: the request still goes through, and nothing else.
        h.dedup.guard(Some(Level::WARN)).flush()?;
        assert_eq!(
            h.text(),
            FLUSH_MARKER,
            "an empty flush may neither invent a line nor swallow the request"
        );
        assert!(h.table().entries.is_empty());

        let mut writer = h.dedup.guard(Some(Level::WARN));
        writer.write_all(WARN_LINE.as_bytes())?;
        writer.flush()?;
        assert_eq!(
            h.text(),
            format!("{FLUSH_MARKER}{WARN_LINE}{FLUSH_MARKER}"),
            "the line is committed to the sink before its flush, not after it"
        );
        Ok(())
    }

    /// A first line whose write failed must not leave the key tracked. If it
    /// did, every repeat after it is folded away behind a line the log never
    /// got, which is the one way this feature could lose a message instead of
    /// repeating one.
    #[test]
    fn a_failed_first_write_does_not_fold_away_the_message_it_failed_to_write() {
        let h = Flaky::new(3, 300, 8);

        h.fail(true);
        h.publish(Some(Level::WARN), WARN_LINE.as_bytes());
        assert_eq!(h.text(), "", "the rejected line is not in the log");
        assert!(
            h.table().entries.is_empty(),
            "a key the log never got must not be tracked"
        );

        h.fail(false);
        h.publish(Some(Level::WARN), WARN_LINE.as_bytes());
        assert_eq!(
            h.lines(),
            vec![WARN_LINE.trim_end().to_string()],
            "the next sighting walks the first-line path and writes the original text"
        );
        assert_eq!(h.table().entries[0].suppressed, 0);

        // Suppression resumes from the retry, so the sighting that failed is not
        // counted as well as written: 3 folded repeats, then a summary.
        for _ in 0..3 {
            h.publish(Some(Level::WARN), WARN_LINE.as_bytes());
        }
        let lines = h.lines();
        assert_eq!(lines.len(), 2, "the first line plus its summary");
        assert!(
            lines[1].contains("[repeated 3 times, suppressing]"),
            "the failed sighting must not inflate the tally, got {:?}",
            lines[1]
        );
    }

    /// A summary line is the only trace of the repeats it counts, so one whose
    /// write failed has to become due again. `suppressed` stays where it is,
    /// because those repeats did happen.
    #[test]
    fn a_failed_summary_is_due_again_and_does_not_lose_the_count() {
        let h = Flaky::new(3, 300, 8);

        for _ in 0..3 {
            h.publish(Some(Level::WARN), WARN_LINE.as_bytes());
        }
        assert_eq!(h.lines().len(), 1, "first line written, 2 folded away");

        h.fail(true);
        h.publish(Some(Level::WARN), WARN_LINE.as_bytes());
        assert_eq!(
            h.lines().len(),
            1,
            "the summary the sink refused is not in the log"
        );
        assert_eq!(
            h.table().entries[0].suppressed,
            3,
            "the repeats the refused summary counted did happen"
        );

        h.fail(false);
        h.publish(Some(Level::WARN), WARN_LINE.as_bytes());
        let lines = h.lines();
        assert_eq!(lines.len(), 2, "the refused summary is due again");
        assert!(
            lines[1].contains("[repeated 4 times, suppressing]"),
            "one summary must account for every folded repeat, got {lines:?}"
        );
        assert_eq!(h.table().entries[0].suppressed, 4);
    }

    /// A fresh message only displaces another entry once the table is full, and
    /// the displaced entry travels with the decision that pushed it out: taking
    /// a failed decision back has to put that entry back too, otherwise its
    /// folded count vanishes along with the summary line that was written to
    /// report it. A one-slot table is what forces a displacement at all, and it
    /// is also where the capacity check in front of the push-back earns its
    /// keep: the ordinary case, where this very decision did just free a slot,
    /// has to be allowed through it, so a guard aimed at a concurrent writer
    /// filling the table in the meantime cannot silently start swallowing the
    /// push-back instead.
    #[test]
    fn a_failed_first_write_puts_back_the_entry_it_displaced() {
        // T1 out of reach: the only count this can report is an eviction's.
        let h = Flaky::new(9, 300, 1);

        h.publish(Some(Level::WARN), warn_line("first message").as_bytes());
        // Folded, so the eviction below has a pending count worth asserting on.
        h.publish(Some(Level::WARN), warn_line("first message").as_bytes());

        // `second message` is fresh, so it displaces `first message`, and the
        // sink refuses both the count written for it and the new first line.
        h.fail(true);
        h.publish(Some(Level::WARN), warn_line("second message").as_bytes());

        assert_eq!(
            h.lines(),
            vec![warn_line("first message").trim_end().to_string()],
            "only the one line that was written before the failure is in the log"
        );
        let table = h.table();
        let keys: Vec<&str> = table
            .entries
            .iter()
            .map(|entry| {
                if entry.key.contains("first") {
                    "first"
                } else {
                    "second"
                }
            })
            .collect();
        assert_eq!(
            keys,
            vec!["first"],
            "the failed decision leaves exactly the entry it displaced behind"
        );
        assert_eq!(
            table.entries[0].suppressed, 1,
            "the repeat the refused summary stood for is still owed"
        );
    }

    /// The same failure against a level that is never folded: nothing to roll
    /// back, but the line still has to be attempted every time.
    #[test]
    fn a_failed_error_write_is_attempted_again_on_the_next_event() {
        let h = Flaky::new(1, 1, 8);
        let line = error_line("pawnio_write_msrs failed");

        h.fail(true);
        h.publish(Some(Level::ERROR), line.as_bytes());
        assert_eq!(h.text(), "");
        assert!(h.table().entries.is_empty(), "ERROR never joins the table");

        h.fail(false);
        h.publish(Some(Level::ERROR), line.as_bytes());
        assert_eq!(
            h.text(),
            line,
            "pass-through does not depend on an earlier write having worked"
        );
    }

    #[test]
    fn suppression_survives_concurrent_writers() {
        let h = Harness::new(60, 300, 8);
        let dedup = Arc::clone(&h.dedup);
        let line = WARN_LINE.as_bytes();

        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..50 {
                        let mut writer = dedup.guard(Some(Level::WARN));
                        writer.write_all(line).expect("buffer event");
                        // Dropped here, which is what commits the line.
                    }
                });
            }
        });

        let lines = h.lines();
        assert_eq!(
            lines.len(),
            2,
            "one first line, one summary across 200 sightings"
        );
        assert_eq!(
            lines[0],
            WARN_LINE.trim_end(),
            "the first line is untouched"
        );
        let second = &lines[1];
        assert!(
            second.contains("[repeated 60 times, suppressing]"),
            "the summary must be a whole line, got {second:?}"
        );
        assert_eq!(h.table().entries[0].suppressed, 199);
    }

    /// End-to-end through the real subscriber: proves the WARN-only rule comes
    /// from event metadata and that the parser matches what the formatter
    /// actually renders today. Asserted on the written log: `with_writer` moves
    /// the wrapper into the subscriber, so its table is not reachable from
    /// here, and the table's own invariants are covered by the tests above.
    #[test]
    fn events_through_the_subscriber_are_folded_by_level() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sink = Arc::new(LogSink::open(dir.path().join("app.log")).expect("open sink"));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_env_filter(tracing_subscriber::EnvFilter::new("log_dedup_e2e=warn"))
            .with_writer(WarnDedup::with_limits(sink.clone(), 3, 300, 8))
            .finish();

        // `with_default` owns the subscriber for the duration of the closure
        // and drops it afterwards, so every line is in the file by the time the
        // assertions below read it.
        tracing::subscriber::with_default(subscriber, || {
            for _ in 0..5 {
                tracing::warn!(target: "log_dedup_e2e", "pawnio_load returned hr=0xC0000001");
                tracing::error!(target: "log_dedup_e2e", "pawnio_load returned hr=0xC0000001");
            }
        });

        let lines: Vec<String> = std::fs::read_to_string(&sink.path)
            .expect("read log")
            .lines()
            .map(str::to_string)
            .collect();
        let warns = lines.iter().filter(|line| line.contains(" WARN ")).count();
        let errors = lines.iter().filter(|line| line.contains("ERROR")).count();
        assert_eq!(errors, 5, "every ERROR event must be its own line");
        assert_eq!(warns, 2, "5 WARN events: the first one plus one summary");
        assert_eq!(lines.len(), 7, "nothing else may reach the log");
        let first = lines
            .iter()
            .find(|line| line.contains(" WARN "))
            .expect("a WARN line");
        assert!(
            first.contains(" WARN log_dedup_e2e: pawnio_load returned hr=0xC0000001"),
            "the untouched line must keep the formatter's shape, got {first:?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains(" WARN log_dedup_e2e: pawnio_load returned hr=0xC0000001 [repeated 3 times, suppressing]")),
            "the summary must reuse the rendered shape, got {lines:?}"
        );
        // The timestamps differ per event, which is exactly why they are not
        // part of the key: five WARN events collapsed to two lines, and the
        // summary accounts for the four folded repeats.
    }

    #[test]
    fn thresholds_are_production_values_and_summary_shape_is_stable() {
        assert_eq!(WARN_SUMMARY_AFTER, 60);
        assert_eq!(WARN_SUMMARY_EVERY, 300);
        assert_eq!(MAX_TRACKED_MESSAGES, 64);
        let summary = String::from_utf8(summary("2026-12-23T03:29:14+00:00  WARN", "t: msg", 60))
            .expect("utf-8 summary");
        assert_eq!(
            summary,
            "2026-12-23T03:29:14+00:00  WARN t: msg [repeated 60 times, suppressing]\n"
        );
    }

    /// `new` is the constructor `main` wires into the subscriber, and the
    /// tracing setup itself is `cfg(not(test))`, so this is the only place the
    /// production wiring is checked.
    #[test]
    fn new_uses_the_production_thresholds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sink = Arc::new(LogSink::open(dir.path().join("app.log")).expect("open sink"));

        let dedup = WarnDedup::new(sink);

        assert_eq!(
            dedup.table.lock().expect("table lock").limits,
            Limits {
                after: WARN_SUMMARY_AFTER,
                every: WARN_SUMMARY_EVERY,
                max_keys: MAX_TRACKED_MESSAGES,
            }
        );
    }

    #[test]
    fn split_line_keeps_the_target_and_drops_the_prefix() {
        let (prefix, key) = split_line(WARN_LINE.as_bytes(), Level::WARN).expect("parses");
        assert_eq!(prefix, "2026-12-23T03:29:14.123456789+00:00  WARN");
        assert_eq!(
            key,
            "framework_crate::cpu_power::ffi: pawnio_load returned hr=0xC0000001"
        );

        // A WARN inside the message must not be taken for the level prefix.
        let tricky = b"2026-12-23T03:29:14+00:00  WARN t: WARN inside the message\n";
        let (prefix, key) = split_line(tricky, Level::WARN).expect("parses");
        assert_eq!(prefix, "2026-12-23T03:29:14+00:00  WARN");
        assert_eq!(key, "t: WARN inside the message");

        // The token must appear inside the scanned window.
        let late = format!("{}  WARN t: late\n", format_args!("{:0>300}", "")).into_bytes();
        assert!(split_line(&late, Level::WARN).is_none());
    }
}
