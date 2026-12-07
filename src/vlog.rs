//! Verbose detail: per-step warnings, failed-command output and panics always go to verbose.log;
//! `--verbose` also prints them to the terminal. Step context is thread-local (one thread per step).
use crate::ui;
use std::{cell::RefCell, fs::OpenOptions, io::Write, path::Path, sync::{atomic::{AtomicBool, AtomicUsize, Ordering}, Mutex, OnceLock}, time::Instant};

static FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);
static VERBOSE: AtomicBool = AtomicBool::new(false);
static CMD_LOGGED: AtomicUsize = AtomicUsize::new(0);
static T0: OnceLock<Instant> = OnceLock::new();

#[derive(Default)]
pub struct StepLog { pub warns: Vec<String>, pub fails: Vec<String> }

thread_local! {
    static STEP: RefCell<Option<(String, StepLog)>> = const { RefCell::new(None) };
    static PANIC: RefCell<String> = const { RefCell::new(String::new()) };
}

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

pub fn verbose() -> bool { VERBOSE.load(Ordering::Relaxed) }
pub fn in_step() -> bool { STEP.with(|s| s.borrow().is_some()) }
pub fn take_panic() -> String { PANIC.with(|p| std::mem::take(&mut *p.borrow_mut())) }

pub fn write(tag: &str, msg: &str) {
    let t = T0.get().map_or(0.0, |t| t.elapsed().as_secs_f64());
    if let Some(f) = FILE.lock().unwrap_or_else(|e| e.into_inner()).as_mut() { let _ = writeln!(f, "[{t:8.1}s] {tag}: {msg}"); }
}

pub fn begin(name: &str) { STEP.with(|s| *s.borrow_mut() = Some((name.to_string(), StepLog::default()))); }
pub fn end() -> StepLog { STEP.with(|s| s.borrow_mut().take().map(|x| x.1).unwrap_or_default()) }

/// Called by Ctx::warn. Inside a step it is collected for that step's status; outside, shown live with --verbose.
pub fn note_warn(m: &str) {
    let name = STEP.with(|s| s.borrow_mut().as_mut().map(|(n, l)| { l.warns.push(m.to_string()); n.clone() }));
    write(&format!("warn[{}]", name.as_deref().unwrap_or("-")), m);
    if name.is_none() && verbose() { ui::line(&format!("  ! {m}")); }
}

/// Called by cmd::exec on a failed command. Probes that are expected to fail land here too, so this goes to the
/// file and the step's list (shown only for failed steps), never live.
pub fn note_cmd_fail(name: &str, args: &[&str], code: i32, text: &str) {
    let body: String = text.trim().chars().take(4000).collect();
    let rec = format!("{name} {} -> exit {code}\n{body}", args.join(" "));
    STEP.with(|s| if let Some((_, l)) = s.borrow_mut().as_mut() { if l.fails.len() < 50 { l.fails.push(rec.clone()); } });
    if CMD_LOGGED.fetch_add(1, Ordering::Relaxed) < 3000 { write("cmd", &rec); }
}

/// Indent a block for the terminal, capped at `max` lines.
pub fn indent(prefix: &str, text: &str, max: usize) -> String {
    let l: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = l.iter().take(max).map(|x| format!("{prefix}{x}")).collect();
    if l.len() > max { out.push(format!("{prefix}... {} more line(s) in verbose.log", l.len() - max)); }
    out.join("\n")
}
