use crate::{ctx::Ctx, engine::{registry, runner}, infra::{cmd, vlog}};

/// Dev aid: run the real step graph with fake 1.5 s steps (some warn, fail or panic) to preview the display. Changes nothing.
pub fn run(from: usize, verbose: bool) {
    type F = fn(&Ctx) -> Result<(), String>;
    fn nap() { std::thread::sleep(std::time::Duration::from_millis(1500)); }
    fn ok(_: &Ctx) -> Result<(), String> { nap(); Ok(()) }
    fn warn(c: &Ctx) -> Result<(), String> { cmd::run("sh", &["-c", "for i in 1 2 3; do echo streaming line $i; sleep 1; done"]); c.warn("DEMO: something looked off"); Ok(()) }
    fn fail(_: &Ctx) -> Result<(), String> { let t = std::time::Instant::now(); let o = cmd::run_t("sh", &["-c", "sleep 30 & sleep 30"], 2); vlog::write("demo", &format!("timeout test: {}s, ok={}, {}", t.elapsed().as_secs(), o.ok, o.text.trim())); cmd::run("ls", &["/nonexistent-demo-path"]); Err("simulated failure: ls exited nonzero".into()) }
    fn boom(_: &Ctx) -> Result<(), String> { nap(); panic!("demo panic"); }
    let ctx = match Ctx::new(true, None, "demo".into()) { Ok(c) => c, Err(e) => { eprintln!("demo needs root for /run: {e}"); return; } };
    vlog::init(&ctx.work.join("verbose.log"), verbose);
    let fns: [F; 5] = [ok, warn, ok, fail, boom];
    let v: Vec<runner::Step> = registry::all(true).into_iter().enumerate().map(|(i, mut s)| { s.run = fns[i % 5]; s }).collect();
    runner::run_all(&ctx, &v, from.max(4));
    runner::report(&ctx);
}
