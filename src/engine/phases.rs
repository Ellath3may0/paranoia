//! The nine phases of a run, and the mapping from runner steps to phases.
//!
//! Phases serve two purposes: `--from=PHASE` resume and the per-phase progress display in
//! [`crate::engine::runner`]. Phases are numbered from 1 in the order of [`PHASES`].
//!
//! | # | Name | Executed by |
//! |---|---|---|
//! | 1 | `network` | [`crate::cli::session`] directly |
//! | 2 | `shell` | [`crate::cli::session`] directly |
//! | 3 | `preflight` | [`crate::cli::session`] directly (may abort the run) |
//! | 4 | `accounts` | runner steps `passwords`, `kill_sessions` |
//! | 5 | `lockdown` | `remote_tools`, `integrity`, `sysctl`, `lpe` |
//! | 6 | `packages` | `fish`, `root_shell`, `snap`, `bootloader`, `schedulers`, `upgrade`, `purge`, `strict` |
//! | 7 | `firewall` | `firewall`, `network_recheck` |
//! | 8 | `audit` | `permissions`, `mail_php`, `temp_files`, `memory_only`, `audit`, `persistence`, `mounts` |
//! | 9 | `finish` | `daemon_reload` |
//!
//! Only phases 4 to 9 contain registry steps ([`of`]). With `--from=N`, [`crate::engine::runner::run_all`]
//! runs only steps with `of(step) >= N` and treats every earlier step as already done, so dependencies on
//! skipped steps are satisfied immediately. Phases 1 to 3 are skipped by the session code for the same `N`.
/// Phase table as `(short name, description)`; the index plus one is the phase number.
///
/// The short name is what `--from=NAME` accepts.
pub const PHASES: &[(&str, &str)] = &[
    ("network", "network fix"),
    ("shell", "shell profile reset"),
    ("preflight", "rootkit/keylogger checks, password prompts"),
    ("accounts", "passwords, kill other sessions"),
    ("lockdown", "remote tools, sysctl, kernel LPE, binary integrity"),
    ("packages", "fish, snap, bootloader, schedulers, upgrade, purge"),
    ("firewall", "nftables firewall, network re-check"),
    ("audit", "permissions, mail/PHP, temp files, memory-only, audits, mounts"),
    ("finish", "daemon reload"),
];

/// Phase (1-based) a runner step belongs to.
///
/// Unknown step names fall back to phase 4. Phases 1 to 3 are run directly by [`crate::cli::session`].
pub fn of(step: &str) -> usize {
    match step {
        "passwords" | "kill_sessions" => 4,
        "remote_tools" | "integrity" | "sysctl" | "lpe" => 5,
        "fish" | "root_shell" | "snap" | "bootloader" | "schedulers" | "upgrade" | "purge" | "strict" => 6,
        "firewall" | "network_recheck" => 7,
        "permissions" | "mail_php" | "temp_files" | "memory_only" | "audit" | "persistence" | "mounts" => 8,
        "daemon_reload" => 9,
        _ => 4,
    }
}

/// Converts `"6"` or `"packages"` to a phase number.
///
/// Returns `None` for an out-of-range number or an unknown name. The name match lowercases the input
/// only, so it is case-insensitive for the input.
pub fn parse(s: &str) -> Option<usize> {
    if let Ok(n) = s.parse::<usize>() { return (1..=PHASES.len()).contains(&n).then_some(n); }
    PHASES.iter().position(|p| p.0 == s.to_lowercase()).map(|i| i + 1)
}

/// Short name of phase `n` (1-based), or `"?"` if `n` is out of range.
pub fn name(n: usize) -> &'static str { PHASES.get(n.wrapping_sub(1)).map_or("?", |p| p.0) }

/// Prints the numbered phase list to stdout (for `--list-phases`-style help output).
pub fn print_list() {
    println!("Phases (use --from=NUMBER or --from=NAME to resume at one):");
    for (i, (n, d)) in PHASES.iter().enumerate() { println!("  {}  {:<10} {d}", i + 1, n); }
}
