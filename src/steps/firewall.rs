//! Port of `step_build_nftables_firewall` and `step_disable_remote_access_tools`.
//!
//! Registry steps provided: `remote_tools` ([`remote_tools`], after `kill_sessions`, no apt flag) and
//! `firewall` ([`run`], apt flag; waits for `purge`, `remote_tools`, `sysctl`, `lpe` and `passwords`, plus
//! `strict` when `--strict` is given).
//! Only [`run`] can need apt, and only to install `nftables` when `nft` is missing (reported instead under
//! `--no-apt`, in which case no firewall is applied).
//!
//! Touches: `systemctl` (disable/mask the other firewall units, unmask and enable `nftables`), `iptables*`,
//! `ip6tables*`, `ebtables` and `arptables` (policies reset to ACCEPT and tables flushed), `nft`,
//! `/etc/nftables.conf` (rewritten, mode 0600), and chmod 000 on remote-access binaries
//! ([`crate::infra::util::lock_binary`]). Addresses and ports come from [`crate::config`].
use crate::{infra::cmd, config as cf, ctx::Ctx, system::pkg, infra::util};

/// Formats ports as the comma-separated list used inside an nft set.
fn ports(p: &[u16]) -> String { p.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ") }

/// Builds the complete `/etc/nftables.conf`: default-drop input (established/related, loopback, ICMP and new
/// TCP connections to [`cf::ALLOWED_TCP`] are accepted; invalid packets dropped), default-drop forward and
/// accept-all output. Output is not filtered, so this does not stop exfiltration.
fn conf() -> String {
    format!("#!/usr/sbin/nft -f
flush ruleset

table inet filter {{
  chain input {{
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    ct state invalid drop
    iif \"lo\" accept
    ip protocol icmp accept
    tcp dport {{ {} }} ct state new accept
  }}
  chain forward {{
    type filter hook forward priority 0; policy drop;
  }}
  chain output {{
    type filter hook output priority 0; policy accept;
  }}
}}
", ports(cf::ALLOWED_TCP))
}

/// Step `firewall`: replaces every existing firewall with the single ruleset from `conf()`.
///
/// Installs nftables if needed, clears immutable bits on the files it will write (an attacker may have set
/// `chattr +i`), writes the config and validates it with `nft -c` before touching anything else. Only then does
/// it mask competing managers (ufw, firewalld, iptables, netfilter-persistent, ...) so they cannot overwrite the
/// rules at boot, flush legacy iptables/ebtables/arptables state, and apply the config, which replaces the
/// whole nft ruleset in one atomic transaction (the file begins with `flush ruleset`). Finally it enables the
/// service for the next boot. It runs late because it replaces rules mid-run, which would otherwise break apt
/// in other steps.
///
/// # Errors
/// `Err` if nftables cannot be installed, the config fails validation, or `nft -f` fails. A validation failure
/// changes nothing on the machine. An apply failure leaves the existing nft rules in place but legacy
/// iptables/ebtables rules have already been cleared. Failure to enable the service only warns.
pub fn run(c: &Ctx) -> Result<(), String> {
    if cmd::find("nft").is_none() {
        if c.no_pkg { c.report_only("nft not installed, would run: apt-get install nftables"); return Ok(()); }
        if !pkg::apt(&["install", "nftables"], 0).ok { c.warn("nftables install failed, no firewall applied"); return Err("no nft".into()); }
    }
    for p in ["/etc", "/etc/nftables.conf", "/etc/systemd/system/nftables.service", "/lib/systemd/system/nftables.service", "/usr/lib/systemd/system/nftables.service"] { util::unlock(p); }

    // Write and validate first: no running firewall state has been touched yet, so a bad config leaves the current rules in place.
    let path = "/etc/nftables.conf";
    util::write_file(path, &conf(), 0o600).map_err(|e| e.to_string())?;
    let v = cmd::run("nft", &["-c", "-f", path]);
    if !v.ok { c.warn("nftables config failed validation, no firewall applied and existing rules left unchanged"); c.log(&v.text); return Err("validation".into()); }

    for u in ["ufw", "firewalld", "iptables", "ip6tables", "ebtables", "netfilter-persistent", "shorewall"] { util::kill_unit(u); }
    cmd::run("systemctl", &["unmask", "nftables"]);
    for b in ["iptables", "iptables-legacy", "ip6tables", "ip6tables-legacy"] {
        if cmd::find(b).is_none() { continue; }
        for ch in ["INPUT", "FORWARD", "OUTPUT"] { cmd::run(b, &["-P", ch, "ACCEPT"]); }
        for t in ["filter", "nat", "mangle", "raw", "security"] { for f in ["-F", "-X", "-Z"] { cmd::run(b, &["-t", t, f]); } }
    }
    for b in ["ebtables", "arptables"] { if cmd::find(b).is_some() { cmd::run(b, &["-F"]); cmd::run(b, &["-X"]); } }
    // No separate `nft flush ruleset`: the file starts with `flush ruleset`, and nft applies a file as one atomic
    // transaction, so the old rules are replaced in a single step and are kept if the apply fails.
    let a = cmd::run("nft", &["-f", path]);
    if !a.ok { c.warn(format!("nft failed to apply {path}; existing nft rules are unchanged, legacy iptables/ebtables rules were already cleared")); c.log(&a.text); return Err("apply".into()); }
    if !cmd::run("systemctl", &["enable", "--now", "nftables"]).ok { c.warn("could not enable nftables service"); }
    Ok(())
}

/// Step `remote_tools`: stops, disables and masks the remote-access units in [`cf::REMOTE_UNITS`] and
/// makes the binaries in [`cf::REMOTE_BINS`] unexecutable (mode 000, with a dpkg-statoverride for packaged
/// files so upgrades do not restore them). Always returns `Ok`.
pub fn remote_tools(c: &Ctx) -> Result<(), String> {
    for u in cf::REMOTE_UNITS { util::kill_unit(u); }
    for b in cf::REMOTE_BINS { if let Some(p) = cmd::find(b) { util::lock_binary(c, &p); } }
    Ok(())
}
