//! The run is split into phases so a later run can resume with `--from=PHASE`.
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

/// Phase (1-based) a runner step belongs to. Phases 1 to 3 run directly from main.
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

/// "6" or "packages" (case-insensitive) to a phase number.
pub fn parse(s: &str) -> Option<usize> {
    if let Ok(n) = s.parse::<usize>() { return (1..=PHASES.len()).contains(&n).then_some(n); }
    PHASES.iter().position(|p| p.0 == s.to_lowercase()).map(|i| i + 1)
}

pub fn name(n: usize) -> &'static str { PHASES.get(n.wrapping_sub(1)).map_or("?", |p| p.0) }

pub fn print_list() {
    println!("Phases (use --from=NUMBER or --from=NAME to resume at one):");
    for (i, (n, d)) in PHASES.iter().enumerate() { println!("  {}  {:<10} {d}", i + 1, n); }
}
