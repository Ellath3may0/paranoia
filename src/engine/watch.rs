//! P3 `--watch[=SECS]`: re-check the cheap, idempotent things forever and print only NEW warnings.
//!
//! Entered from [`crate::cli::session`] after the main run and report. Each pass clears `ctx.findings`, runs
//! the immutable-file sweep, quick preflight, memory-only, network, sysctl, audit and persistence checks and
//! the boot-input audit, and re-applies the firewall if no `hook input` chain exists. Warnings already seen
//! (including those from the main run) are not repeated.
use crate::{infra::cmd, ctx::Ctx, steps::preflight, steps::{audit, firewall, misc, network, persist, sysctl}};
use std::{collections::HashSet, time::Duration};

/// Loops forever, every `secs` seconds re-running checks and printing only warnings not seen before.
///
/// Never returns; stop it with Ctrl-C. Step errors are ignored (only the warnings they emit matter). Note
/// that the watch pass sleeps first, so the first re-check happens after `secs`.
pub fn run(c: &Ctx, secs: u64) -> ! {
    let mut seen: HashSet<String> = c.warnings.lock().unwrap().iter().cloned().collect();
    println!("\n--watch: re-checking every {secs}s (Ctrl-C to stop)");
    loop {
        std::thread::sleep(Duration::from_secs(secs));
        c.findings.lock().unwrap().clear();
        crate::steps::immutable::sweep(c);
        preflight::quick(c);
        let _ = misc::memory_only(c);
        let _ = network::run(c);
        let _ = sysctl::run(c);
        let _ = audit::run(c);
        let _ = persist::run(c);
        crate::system::boot::audit_boot_inputs(c);
        if !cmd::run("nft", &["list", "ruleset"]).text.contains("hook input") {
            c.warn("WATCH: nftables ruleset missing, reapplying");
            let _ = firewall::run(c);
        }
        let w = c.warnings.lock().unwrap().clone();
        for m in w { if seen.insert(m.clone()) { println!("[watch {}] {m}", cmd::run("date", &["+%T"]).text.trim()); } }
    }
}
