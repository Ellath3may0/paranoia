//! Verbose detail: per-step warnings, failed-command output and panics always go to verbose.log;
//! `--verbose` also prints them to the terminal. Step context is thread-local (one thread per step).
//!
//! The engine calls [`begin`] on a step's thread and [`end`] when it finishes; between them [`note_warn`] and
//! [`note_cmd_fail`] append to that thread's [`StepLog`], which `end` returns for the report. Code running
//! on any other thread (including helper threads spawned by a step) has no step context unless it calls
//! `begin` itself and hands its log back with [`merge`]. The log file, verbose flag and activity table are
//! process-global and mutex/atomic protected; poisoned locks are tolerated.
//!
//! [`init`] also installs a panic hook that stores the message for [`take_panic`] instead of printing it
//! while a step is running, so the progress display is not corrupted.
use crate::infra::ui;
use std::{cell::RefCell, collections::HashMap, fs::OpenOptions, io::Write, path::Path, sync::{atomic::{AtomicBool, AtomicUsize, Ordering}, Mutex, OnceLock}, time::Instant};

/// The open verbose.log, or `None` before [`init`] (or if it could not be opened; logging is then silent).
static FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);
/// Whether `--verbose` was requested.
static VERBOSE: AtomicBool = AtomicBool::new(false);
/// Number of failed commands seen so far, to cap how many are written to the file.
static CMD_LOGGED: AtomicUsize = AtomicUsize::new(0);
/// Time of [`init`]; the origin of the timestamps in the log.
static T0: OnceLock<Instant> = OnceLock::new();
/// Per-step latest output line of a running command and when it was set. Lazily created.
static ACT: Mutex<Option<HashMap<String, (String, Instant)>>> = Mutex::new(None);

/// Warnings and failed commands collected for one step.
#[derive(Default)]
pub struct StepLog {
    /// Messages passed to [`note_warn`] during the step.
    pub warns: Vec<String>,
    /// Failed command records (`cmd args -> exit N` plus output) from [`note_cmd_fail`], at most 50.
    pub fails: Vec<String>,
}

thread_local! {
    /// Name and log of the step running on this thread, if any.
    static STEP: RefCell<Option<(String, StepLog)>> = const { RefCell::new(None) };
    /// Message of the last panic on this thread, taken by [`take_panic`].
    static PANIC: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Opens (appending) the log file at `path`, records the `--verbose` flag, starts the clock and installs the
/// panic hook.
///
/// If the file cannot be opened, file logging is silently disabled. The panic hook replaces the process-wide
/// default: it writes a `panic:` line to the file, remembers the text per thread (for [`take_panic`]) and
/// prints to stderr only when the panicking thread is not inside a step.
pub fn init(path: &Path, verbose: bool) {
    VERBOSE.store(verbose, Ordering::Relaxed);
    let _ = T0.set(Instant::now());
    if let Ok(f) = OpenOptions::new().create(true).append(true).open(path) { *FILE.lock().unwrap_or_else(|e| e.into_inner()) = Some(f); }
    // keep panic text instead of letting the default hook scribble over the progress display
    std::panic::set_hook(Box::new(|info| {
        let msg = info.payload().downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| info.payload().downcast_ref::<String>().cloned()).unwrap_or_default();
        let s = format!("{msg} (at {})", info.location().map_or("?".into(), |l| format!("{}:{}", l.file(), l.line())));
        PANIC.with(|p| *p.borrow_mut() = s.clone());
        write("panic", &s);
        if !in_step() { eprintln!("{s}"); }
    }));
}

/// True if `--verbose` was passed to [`init`].
pub fn verbose() -> bool { VERBOSE.load(Ordering::Relaxed) }
/// True if the calling thread is between [`begin`] and [`end`].
pub fn in_step() -> bool { STEP.with(|s| s.borrow().is_some()) }
/// Returns and clears the calling thread's last panic message (empty if none).
pub fn take_panic() -> String { PANIC.with(|p| std::mem::take(&mut *p.borrow_mut())) }

/// Appends `[  secs s] tag: msg` to verbose.log, with seconds since [`init`]. No-op if the file is not open.
///
/// Never prints to the terminal. Write errors are ignored.
pub fn write(tag: &str, msg: &str) {
    let t = T0.get().map_or(0.0, |t| t.elapsed().as_secs_f64());
    if let Some(f) = FILE.lock().unwrap_or_else(|e| e.into_inner()).as_mut() { let _ = writeln!(f, "[{t:8.1}s] {tag}: {msg}"); }
}

/// Starts step context for `name` on the calling thread, discarding any previous context.
pub fn begin(name: &str) { STEP.with(|s| *s.borrow_mut() = Some((name.to_string(), StepLog::default()))); }
/// Ends the calling thread's step context and returns what it collected (empty if none was active).
///
/// Also clears the step's live activity line, for every thread sharing that step name.
pub fn end() -> StepLog {
    let t = STEP.with(|s| s.borrow_mut().take());
    if let Some((n, _)) = &t { clear_activity(n); }
    t.map(|x| x.1).unwrap_or_default()
}
/// Ends a helper thread's step context (started with `begin(<same step>)`) and returns what it collected, for
/// [`merge`]. Unlike [`end`] it leaves the step's live activity line alone, since the step's own thread is
/// still running and owns that line.
pub fn end_helper() -> StepLog { STEP.with(|s| s.borrow_mut().take()).map(|x| x.1).unwrap_or_default() }
/// Fold the log of a helper thread (started with `begin(<same step>)`, finished with [`end_helper`]) into this step's log.
///
/// No-op if the calling thread has no step context.
pub fn merge(l: StepLog) {
    STEP.with(|s| if let Some((_, mine)) = s.borrow_mut().as_mut() { mine.warns.extend(l.warns); mine.fails.extend(l.fails); });
}
/// Name of the step running on the calling thread, if any.
pub fn current_step() -> Option<String> { STEP.with(|s| s.borrow().as_ref().map(|x| x.0.clone())) }

/// Last line of output a step's command printed (shown under its progress bar so a stall is visible).
///
/// Truncated to 200 chars; the change timestamp is reset on every call.
pub fn set_activity(step: &str, line: &str) { ACT.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new).insert(step.into(), (line.chars().take(200).collect(), Instant::now())); }
/// Forgets the live activity line of `step`.
pub fn clear_activity(step: &str) { if let Some(m) = ACT.lock().unwrap_or_else(|e| e.into_inner()).as_mut() { m.remove(step); } }
/// (text, seconds since it last changed)
///
/// `None` if the step has no activity recorded or the lock is poisoned.
pub fn activity(step: &str) -> Option<(String, u64)> { ACT.lock().ok()?.as_ref()?.get(step).map(|(t, i)| (t.clone(), i.elapsed().as_secs())) }

/// Called by Ctx::warn. Inside a step it is collected for that step's status; outside, shown live with --verbose.
///
/// Always written to verbose.log with tag `warn[<step>]` (`-` outside a step).
pub fn note_warn(m: &str) {
    let name = STEP.with(|s| s.borrow_mut().as_mut().map(|(n, l)| { l.warns.push(m.to_string()); n.clone() }));
    write(&format!("warn[{}]", name.as_deref().unwrap_or("-")), m);
    if name.is_none() && verbose() { ui::line(&format!("  ! {m}")); }
}

/// Called by cmd::exec on a failed command. Probes that are expected to fail land here too, so this goes to the
/// file and the step's list (shown only for failed steps), never live.
///
/// Output is trimmed and cut to 4000 chars. Per step at most 50 records are kept, and only the first 3000
/// failures of the whole run are written to the file.
pub fn note_cmd_fail(name: &str, args: &[&str], code: i32, text: &str) {
    let body: String = text.trim().chars().take(4000).collect();
    let rec = format!("{name} {} -> exit {code}\n{body}", args.join(" "));
    STEP.with(|s| if let Some((_, l)) = s.borrow_mut().as_mut() { if l.fails.len() < 50 { l.fails.push(rec.clone()); } });
    if CMD_LOGGED.fetch_add(1, Ordering::Relaxed) < 3000 { write("cmd", &rec); }
}

/// Indent a block for the terminal, capped at `max` lines.
///
/// Prefixes each kept line with `prefix`; if lines were dropped, appends a final "... N more line(s) in
/// verbose.log" line.
pub fn indent(prefix: &str, text: &str, max: usize) -> String {
    let l: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = l.iter().take(max).map(|x| format!("{prefix}{x}")).collect();
    if l.len() > max { out.push(format!("{prefix}... {} more line(s) in verbose.log", l.len() - max)); }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_helper_ending_leaves_the_steps_live_line_but_the_step_ending_clears_it() {
        let step = "vlog-test-helper-end";
        set_activity(step, "main thread working");
        std::thread::spawn(move || { begin(step); end_helper() }).join().unwrap();
        assert_eq!(activity(step).map(|a| a.0).as_deref(), Some("main thread working"));
        begin(step);
        end();
        assert!(activity(step).is_none());
    }
}
