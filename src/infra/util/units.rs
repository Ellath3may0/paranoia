//! Helpers for neutralising systemd units (stop, disable, mask) through `systemctl`.
//!
//! Every call goes through [`crate::infra::cmd`], so it uses the absolute `systemctl` and a timeout. Failures
//! are ignored by these helpers (they are only logged by `cmd`).
use crate::infra::cmd;

/// True if `systemctl cat <name>` succeeds, i.e. systemd knows a unit file (or fragment) with that name.
pub fn unit_exists(name: &str) -> bool { cmd::run("systemctl", &["cat", name]).ok }

/// Stop, disable and mask a unit if it exists.
pub fn kill_unit(name: &str) {
    if unit_exists(name) { cmd::run("systemctl", &["disable", "--now", name]); cmd::run("systemctl", &["mask", name]); }
}

/// `kill_unit` for many units with two systemctl calls instead of two per unit. Names that do not exist are skipped.
///
/// Still runs one `systemctl cat` per name to test existence.
pub fn kill_units(names: &[&str]) {
    let have: Vec<&str> = names.iter().copied().filter(|n| unit_exists(n)).collect();
    mask_units(&have);
}

/// Stop, disable and mask units in batched calls (`disable --now`, then `mask`, each with a 120 s timeout).
/// Units must be real (no template names like `x@.timer`). An empty slice does nothing.
pub fn mask_units(names: &[&str]) {
    if names.is_empty() { return; }
    for verb in [&["disable", "--now"][..], &["mask"][..]] {
        let mut a: Vec<&str> = verb.to_vec();
        a.extend(names);
        cmd::run_t("systemctl", &a, 120);
    }
}
