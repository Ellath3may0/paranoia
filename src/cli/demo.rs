//! `--demo-ui`: a developer aid that previews the progress display and report.
//!
//! It runs the real step graph from [`crate::engine::registry`] but replaces every step body with a fake that
//! sleeps, warns, fails or panics, so the hardening code never runs. Selected by [`crate::cli::main`].
use crate::{ctx::Ctx, engine::{registry, runner}, infra::{cmd, vlog}};

/// Runs the real step graph with fake 1.5 s steps (some warn, fail or panic) to preview the display.
///
/// Changes nothing on the system apart from the work directory. Fakes are assigned round-robin in graph
/// order as ok, warn, ok, fail, panic, and the strict step is always included. Resumes at `from` but never
/// before phase 4. Prints a message and returns if the context cannot be created (no root for `/run`).
pub fn run(from: usize, verbose: bool) {
    /// Signature of a step body.
    type F = fn(&Ctx) -> Result<(), String>;
    /// Sleeps 1.5 s to simulate work.
    fn nap() { std::thread::sleep(std::time::Duration::from_millis(1500)); }
    /// Fake step that succeeds after a pause.
    fn ok(_: &Ctx) -> Result<(), String> { nap(); Ok(()) }
    /// Fake step that streams command output and logs a warning, then succeeds.
    fn warn(c: &Ctx) -> Result<(), String> { cmd::run("sh", &["-c", "for i in 1 2 3; do echo streaming line $i; sleep 1; done"]); c.warn("DEMO: something looked off"); Ok(()) }
    /// Fake step that exercises the command timeout, runs a failing command and returns `Err`.
    fn fail(_: &Ctx) -> Result<(), String> { let t = std::time::Instant::now(); let o = cmd::run_t("sh", &["-c", "sleep 30 & sleep 30"], 2); vlog::write("demo", &format!("timeout test: {}s, ok={}, {}", t.elapsed().as_secs(), o.ok, o.text.trim())); cmd::run("ls", &["/nonexistent-demo-path"]); Err("simulated failure: ls exited nonzero".into()) }
    /// Fake step that panics, to show the runner's panic capture.
    fn boom(_: &Ctx) -> Result<(), String> { nap(); panic!("demo panic"); }
    let ctx = match Ctx::new(true, None, "demo".into()) { Ok(c) => c, Err(e) => { eprintln!("demo needs root for /run: {e}"); return; } };
    vlog::init(&ctx.work.join("verbose.log"), verbose);
    let fns: [F; 5] = [ok, warn, ok, fail, boom];
    let v: Vec<runner::Step> = registry::all(true).into_iter().enumerate().map(|(i, mut s)| { s.run = fns[i % 5]; s }).collect();
    runner::run_all(&ctx, &v, from.max(4));
    runner::report(&ctx);
}
