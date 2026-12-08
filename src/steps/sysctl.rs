//! Kernel hardening via sysctl, registry step `sysctl` (after `kill_sessions`; no apt).
//!
//! Writes `/etc/sysctl.d/zz-paranoia.conf` and `/etc/security/limits.d/99-nocore.conf` (no core dumps), loads
//! them with `sysctl --system`, then reads every key back from `/proc/sys` because a later sysctl file
//! may override ours (the file is named `zz-` so that it sorts after the distribution files and wins). The `firewall`
//! step waits for this one.
use crate::{infra::{cmd, util}, ctx::Ctx};
use std::fs;

/// Where the settings are written. `sysctl --system` applies the files of all sysctl directories in filename
/// order and the last one wins, so the name must sort after every distribution file. Ubuntu's
/// `/usr/lib/sysctl.d/99-protect-links.conf` sets `fs.protected_fifos = 1`, which a `99-paranoia.conf` would lose to.
const CONF_FILE: &str = "/etc/sysctl.d/zz-paranoia.conf";

/// The name earlier versions used. It sorted before `99-protect-links.conf`, so it is removed on every run.
const OLD_CONF_FILE: &str = "/etc/sysctl.d/99-paranoia.conf";

/// The sysctl file content, one `key = value` per line. A leading `-` marks a key that may be absent on some
/// kernels; it is stripped by the verification loop and tolerated by `sysctl --system` as a leading `-` in the file.
const CONF: &str = "\
net.ipv4.tcp_syncookies = 1
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.sysrq = 0
kernel.yama.ptrace_scope = 2
-dev.tty.legacy_tiocsti = 0
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
-net.mptcp.enabled = 0
-net.ipv4.tcp_migrate_req = 0
-kernel.kexec_load_disabled = 1
-kernel.perf_event_paranoid = 3
-kernel.io_uring_disabled = 2
-kernel.apparmor_restrict_unprivileged_userns = 1
";

/// Installs the `CONF` table, applies it and warns for every key whose live value differs (`overridden elsewhere?`)
/// or, for non-optional keys, cannot be read. `Err` only if the conf file cannot be written.
pub fn run(c: &Ctx) -> Result<(), String> {
    util::unlock(OLD_CONF_FILE);
    let _ = fs::remove_file(OLD_CONF_FILE);
    util::write_file(CONF_FILE, CONF, 0o644).map_err(|e| e.to_string())?;
    if let Err(e) = fs::write("/etc/security/limits.d/99-nocore.conf", "* hard core 0\n") { c.warn(format!("SYSCTL: could not write /etc/security/limits.d/99-nocore.conf (core dumps may stay enabled): {e}")); }
    let o = cmd::run("sysctl", &["--system"]);
    if !o.ok { c.warn("sysctl --system reported errors (see main.log)"); c.log(&o.text); }
    // Weakness 15: verify the live values, later files may override ours.
    for line in CONF.lines() {
        let (optional, line) = match line.strip_prefix('-') { Some(l) => (true, l), None => (false, line) };
        let Some((k, want)) = line.split_once('=') else { continue };
        let (k, want) = (k.trim(), want.trim());
        match fs::read_to_string(format!("/proc/sys/{}", k.replace('.', "/"))) {
            Ok(v) if v.trim() == want => {}
            Ok(v) => c.warn(format!("SYSCTL: {k} is {} not {want} (overridden elsewhere?)", v.trim())),
            Err(_) if optional => {}
            Err(_) => c.warn(format!("SYSCTL: {k} unreadable")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(p: &str) -> &str { p.rsplit('/').next().unwrap() }

    #[test]
    fn our_file_sorts_after_the_distribution_files_that_override_it() {
        // sysctl --system applies files in filename order and the last one wins
        for distro in ["99-protect-links.conf", "99-sysctl.conf", "50-default.conf", "10-network-security.conf"] {
            assert!(name(CONF_FILE) > distro, "{} must sort after {distro}", name(CONF_FILE));
        }
    }

    #[test]
    fn the_old_name_lost_to_the_distribution_file_which_is_why_it_changed() {
        assert!(name(OLD_CONF_FILE) < "99-protect-links.conf");
        assert_ne!(CONF_FILE, OLD_CONF_FILE);
    }

    #[test]
    fn both_files_live_in_etc_sysctl_d() {
        assert!(CONF_FILE.starts_with("/etc/sysctl.d/") && OLD_CONF_FILE.starts_with("/etc/sysctl.d/"));
    }

    #[test]
    fn the_setting_that_was_overridden_is_still_requested() {
        assert!(CONF.lines().any(|l| l == "fs.protected_fifos = 2"));
    }
}
