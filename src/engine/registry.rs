//! The step graph: which [`Step`]s exist and which must finish before each may start.
//!
//! This module only declares data; [`crate::engine::runner::run_all`] executes it and
//! [`crate::engine::phases::of`] assigns each step to a phase. Each step is a `fn(&Ctx) -> Result<(), String>`
//! from [`crate::steps`]. `after` names must match other step names exactly; an unknown or cyclic name makes
//! that step wait forever, because the runner has no cycle detection.
//!
//! ## Dependencies (`A <- B` means B waits for A)
//!
//! ```text
//! passwords ---------------------------------------------------+
//! kill_sessions -+-> remote_tools -----------------------------+
//!                +-> integrity -+-> fish -> root_shell -> snap -> schedulers -+
//!                |              +-> bootloader --------------------------------+-> upgrade -> purge
//!                +-> sysctl ---------------------------------------------+    |
//!                +-> lpe ------------------------------------------------+    |
//!                                                                         v    v
//! firewall  <- purge, remote_tools, sysctl, lpe, passwords (and strict, with --strict)
//! network_recheck <- firewall
//! permissions, mail_php, temp_files, memory_only, persistence <- network_recheck
//! audit  <- permissions
//! mounts <- memory_only, temp_files
//! daemon_reload <- permissions, mail_php, temp_files, memory_only, audit, persistence, mounts
//! strict (only with --strict) <- purge
//! ```
//!
//! ## Rules
//!
//! - **The firewall waits for every package step** (through `purge`, which follows `upgrade`, which follows
//!   `schedulers` and `bootloader`). It flushes nftables rules mid-run, which would break apt's network access
//!   and the package steps' own connectivity.
//! - **Apt calls are serialised per call, not per step.** The lock lives in [`crate::system::pkg`] and is taken
//!   around each apt invocation, so `bootloader` (which does not need apt) overlaps with the
//!   `fish -> root_shell -> snap -> schedulers` chain. `upgrade` waits for both because kernel installs rebuild
//!   the initramfs and grub, which `bootloader` also touches.
//! - `Step::apt` only marks steps that call `prepare_apt` and print the dpkg-lock notice; it does not itself
//!   serialise anything.
//! - Post-network audits (`permissions`, `mail_php`, ...) run after `network_recheck`.
use crate::{ctx::Ctx, engine::runner::Step, steps::{accounts, apt, audit, firewall, misc, network, perms, reload, sched, strict, sysctl, temp, mounts, persist}};

/// Builds a [`Step`] from its parts; shorthand used only by [`all`].
fn s(name: &'static str, after: &'static [&'static str], apt: bool, run: fn(&Ctx) -> Result<(), String>) -> Step {
    Step { name, after, apt, run }
}

/// Returns every step in declaration order, which mirrors megascript's groups.
///
/// With `want_strict` the extra `strict` step is inserted at index 13 (right after `purge`, before
/// `firewall`) and depends only on `purge`; `firewall` then also waits for `strict`. See the module docs for the dependency graph and the locking rules.
pub fn all(want_strict: bool) -> Vec<Step> {
    let mut v = vec![
        s("passwords", &[], false, accounts::passwords),
        s("kill_sessions", &[], false, accounts::kill_sessions),
        s("remote_tools", &["kill_sessions"], false, firewall::remote_tools),
        s("integrity", &["kill_sessions"], true, perms::integrity),
        s("sysctl", &["kill_sessions"], false, sysctl::run),
        s("lpe", &["kill_sessions"], false, misc::lpe),
        s("fish", &["integrity"], true, accounts::install_fish),
        s("root_shell", &["fish"], false, accounts::root_shell),
        s("snap", &["root_shell"], true, apt::remove_snap),
        s("bootloader", &["integrity"], false, sched::bootloader),
        s("schedulers", &["snap"], true, sched::schedulers),
        s("upgrade", &["schedulers", "bootloader"], true, apt::upgrade),
        s("purge", &["upgrade"], true, apt::purge),
        s("firewall", &["purge", "remote_tools", "sysctl", "lpe", "passwords"], true, firewall::run),
        s("network_recheck", &["firewall"], false, network::run),
        s("permissions", &["network_recheck"], false, perms::permissions),
        s("mail_php", &["network_recheck"], false, misc::mail_php),
        s("temp_files", &["network_recheck"], false, temp::run),
        s("memory_only", &["network_recheck"], false, misc::memory_only),
        s("audit", &["permissions"], false, audit::run),
        s("persistence", &["network_recheck"], false, persist::run),
        s("mounts", &["memory_only", "temp_files"], false, mounts::run),
        s("daemon_reload", &["permissions", "mail_php", "temp_files", "memory_only", "audit", "persistence", "mounts"], false, reload::run),
    ];
    if want_strict {
        v.insert(13, s("strict", &["purge"], true, strict::run));
        // strict downloads packages, and the firewall flushes the rules mid-run, so the firewall must wait for it
        if let Some(f) = v.iter_mut().find(|x| x.name == "firewall") {
            f.after = &["purge", "remote_tools", "sysctl", "lpe", "passwords", "strict"];
        }
    }
    v
}
