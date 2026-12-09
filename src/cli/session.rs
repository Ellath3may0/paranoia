//! The real run: process setup, startup phases 1 to 4, then hand-off to the engine.
//!
//! ## Startup order (as in [`run`])
//!
//! 1. [`process::harden`]: ignore signals, set umask, make the process non-dumpable.
//! 2. If not euid 0, [`process::elevate::elevate`] (sudo/pkexec; does not return on success).
//! 3. [`process::identity::invoking_user`] resolves the real user.
//! 4. If not yet running from a memfd, [`process::memfd::reexec`] (does not return on success).
//! 5. If the parent is dpkg/apt, force `--no-apt`.
//! 6. Create [`Ctx`] (work dir), init the verbose log, print notices (including a warning on any release but
//!    Ubuntu 22.04).
//! 7. Always: immutable-attribute sweep, `apt_hooks` audit, stop apt timers/unattended-upgrades/packagekit,
//!    write `99-no-retries`.
//! 8. Phase 1 network fix, then `ctx.reindex()` (always), phase 2 shell reset, phase 3 preflight (may abort).
//!    Each of 1 to 3 runs only if `--from` is at or before it.
//! 9. Phase 4 password prompts (if `--from` <= 4 and not `--no-passwords`).
//! 10. [`runner::run_all`] over [`registry::all`] from phase `max(from, 4)`, then [`runner::report`], then
//!     [`watch::run`] if requested.
use super::args::Options;
use crate::{ctx::Ctx, engine::{phases, registry, runner, watch}, infra::{cmd, prompt, util, vlog}, process, steps};
use std::process::exit;

/// Runs one full hardening session: startup order, then the parallel step graph, then the optional watch loop.
///
/// Exits the process with status 1 if the work directory cannot be created, preflight aborts, or password
/// prompts are needed without a tty. Only returns after the report when `--watch` is off.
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
    // reexec only returns when it failed, and we then carry on from the disk copy
    if !process::memfd::active() { ctx.warn("PROCESS: could not re-execute from an in-memory copy, running from the on-disk binary. A package reinstall or tampering during the run could affect it."); }
    if let Some(r) = unsupported_release(&util::read("/etc/os-release")) {
        println!("NOTICE: this is {r}. Paranoia supports Ubuntu 22.04 only: package names, versions and paths may not match.");
        ctx.warn(format!("RELEASE: running on {r}, not Ubuntu 22.04 (the only supported release)"));
    }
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
    if let Err(e) = util::write_file("/etc/apt/apt.conf.d/99-no-retries", "Acquire::Retries \"0\";\n", 0o644) { ctx.warn(format!("could not write /etc/apt/apt.conf.d/99-no-retries ({e}); apt keeps retrying (CVE-2026-109518)")); }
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
        let (u, r) = if o.pw_fd >= 0 { prompt::from_fd(o.pw_fd) } else {
            let u = if ctx.user.is_empty() {
                println!("No invoking user found (not started through sudo or from a login session): only root's password will be set.");
                Some(String::new()) // never used: the passwords step skips an empty user name
            } else { prompt::new_password(&ctx.user) };
            (u, prompt::new_password("root"))
        };
        if u.is_none() || r.is_none() { eprintln!("No tty for password prompts (use --passwords-fd=N or --no-passwords)."); exit(1); }
        *ctx.pw_user.lock().unwrap() = u;
        *ctx.pw_root.lock().unwrap() = r;
    }
    println!("\nparanoia: {} step(s) total, no_pkg={}", registry::all(o.strict).len(), o.no_pkg);
    runner::run_all(&ctx, &registry::all(o.strict), from.max(4));
    runner::report(&ctx);
    if o.watch > 0 { watch::run(&ctx, o.watch); }
}

/// The OS named by `/etc/os-release` text, if it is not Ubuntu 22.04 (the only supported release).
fn unsupported_release(os_release: &str) -> Option<String> {
    let field = |k: &str| os_release.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).map(|v| v.trim().trim_matches('"').to_string());
    let (id, ver) = (field("ID").unwrap_or_default(), field("VERSION_ID").unwrap_or_default());
    if id == "ubuntu" && ver == "22.04" { return None; }
    Some(field("PRETTY_NAME").filter(|n| !n.is_empty()).unwrap_or_else(|| if id.is_empty() { "an unknown OS".into() } else { format!("{id} {ver}") }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ubuntu_22_04_is_a_supported_release() {
        assert_eq!(unsupported_release("PRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nID=ubuntu\n"), None);
        assert_eq!(unsupported_release("PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nVERSION_ID=\"24.04\"\nID=ubuntu\n").as_deref(), Some("Ubuntu 24.04.3 LTS"));
        assert_eq!(unsupported_release("ID=debian\nVERSION_ID=\"12\"\n").as_deref(), Some("debian 12"));
        assert_eq!(unsupported_release("").as_deref(), Some("an unknown OS"));
        assert_eq!(unsupported_release("ID_LIKE=ubuntu\nID=pop\nVERSION_ID=\"22.04\"\n").as_deref(), Some("pop 22.04"), "derivatives are not Ubuntu");
    }
}
