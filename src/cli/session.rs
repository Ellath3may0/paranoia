use super::args::Options;
use crate::{ctx::Ctx, engine::{phases, registry, runner, watch}, infra::{cmd, prompt, vlog}, process, steps};
use std::process::exit;

/// One full hardening session: startup order, then the parallel step graph, then the optional watch loop.
pub fn run(mut o: Options) {
    process::harden();
    if unsafe { libc::geteuid() } != 0 { process::elevate::elevate(&o.raw); }
    let user = process::identity::invoking_user();
    if !process::memfd::active() { process::memfd::reexec(&o.raw, &user); }

    // dpkg holds the package lock while a maintainer script runs, so any apt call from here would wait on its own parent
    if process::identity::under_package_manager() && !o.no_pkg {
        o.no_pkg = true;
        println!("NOTICE: running under dpkg/apt (package lock held by our parent): forcing --no-apt. Run 'sudo paranoia' again after the install finishes for the package steps.");
    }
    let ctx = match Ctx::new(o.no_pkg, o.baseline_pin.clone(), user) {
        Ok(c) => c,
        Err(e) => { eprintln!("cannot create work dir: {e}"); exit(1); }
    };
    vlog::init(&ctx.work.join("verbose.log"), o.verbose);
    if o.no_pkg { println!("NOTICE: --no-apt: NO package changes will be made. Repairs needing apt are only logged (REPORT-ONLY lines in the final report)."); }
    else { println!("NOTICE: apt-get runs in several steps (reinstalls, snap removal, targeted security upgrade). Steps may pause for the dpkg lock. Do not interrupt."); }
    println!("If this terminal drops the run continues (SIGHUP ignored). Reattach with: tail -f {}/main.log\n", ctx.work.display());
    let (from, np) = (o.from, phases::PHASES.len());
    let banner = |n: usize| println!("\n== Phase {n}/{np} {} ==", phases::name(n));
    if from > 1 { println!("Resuming at phase {from}/{np} ({}): earlier phases are skipped.", phases::name(from)); }
    // always, and cheap: undo attacker-set locks, keep apt away from poisoned hooks and Ubuntu's own apt jobs
    steps::immutable::sweep(&ctx);
    steps::audit::apt_hooks(&ctx);
    cmd::run_t("systemctl", &["stop", "apt-daily.timer", "apt-daily-upgrade.timer", "apt-daily.service", "apt-daily-upgrade.service", "unattended-upgrades.service", "packagekit.service"], 60);
    let _ = std::fs::write("/etc/apt/apt.conf.d/99-no-retries", "Acquire::Retries \"0\";\n"); // CVE-2026-109518
    if from <= 1 {
        banner(1);
        let _ = steps::network::run(&ctx);
    }
    ctx.reindex();
    if from <= 2 {
        banner(2);
        if let Err(e) = steps::shell::run(&ctx) { ctx.warn(format!("shell reset failed: {e}")); }
    }
    if from <= 3 {
        banner(3);
        if !steps::preflight::run(&ctx) { println!("Aborted before password entry."); exit(1); }
    }
    if from <= 4 && !o.no_pw {
        let (u, r) = if o.pw_fd >= 0 { prompt::from_fd(o.pw_fd) } else { (prompt::new_password(&ctx.user), prompt::new_password("root")) };
        if u.is_none() || r.is_none() { eprintln!("No tty for password prompts (use --passwords-fd=N or --no-passwords)."); exit(1); }
        *ctx.pw_user.lock().unwrap() = u;
        *ctx.pw_root.lock().unwrap() = r;
    }
    println!("\nparanoia: {} step(s) total, no_pkg={}", registry::all(o.strict).len(), o.no_pkg);
    runner::run_all(&ctx, &registry::all(o.strict), from.max(4));
    runner::report(&ctx);
    if o.watch > 0 { watch::run(&ctx, o.watch); }
}
