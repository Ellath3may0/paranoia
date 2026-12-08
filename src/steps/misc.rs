//! Port of `step_mitigate_kernel_lpes`, `step_check_mail_and_php`, `step_stop_memory_only_processes`.
//!
//! Registry steps provided: `lpe` ([`lpe`], after `kill_sessions`), `mail_php` ([`mail_php`]) and
//! `memory_only` ([`memory_only`]), the last two after `network_recheck`. None needs apt, though
//! [`memory_only`] asks dpkg whether a binary is packaged.
//!
//! Touches: `/run/modprobe.d/disable-kernel-lpe-modules.conf`, `modprobe`, `/proc/modules`, `/sys/module/kvm_*`;
//! `postconf`, `doveconf`, `/etc/php/**/php.ini`, Roundcube and web roots (read only); `/proc/<pid>/exe` and
//! `SIGKILL` for suspicious processes. Module and directory lists come from [`crate::config`].
use crate::{infra::cmd, config as cf, ctx::Ctx, infra::util};
use std::{fs, path::Path};

/// Step `lpe`: blocks the kernel modules in [`cf::LPE_MODULES`] (known local-privilege-escalation
/// attack surface) until reboot, and turns off KVM nested virtualization.
///
/// Writes a modprobe config under `/run` (a tmpfs, so the block disappears on reboot and cannot brick boot)
/// with `install <m> /bin/false` plus `blacklist`, unloads loaded modules, and then verifies with `modprobe -n -v` that
/// no module would be loaded (see [`block_state`]); a module that is already blocked by another tool's `install` rule
/// passes and is only logged. Warns about modules built into the kernel (cannot be blocked), modules still
/// loaded because in use, failed block checks, and nested KVM still enabled. It always ends with a summary
/// warning, since this is a stopgap until a patched kernel is installed.
///
/// # Errors
/// `Err` only if the config file cannot be written.
pub fn lpe(c: &Ctx) -> Result<(), String> {
    let rel = util::read("/proc/sys/kernel/osrelease").trim().to_string();
    let builtin = util::read(&format!("/lib/modules/{rel}/modules.builtin"));
    let conf = "/run/modprobe.d/disable-kernel-lpe-modules.conf";
    let _ = fs::create_dir_all("/run/modprobe.d");
    let (mut usable, mut built) = (vec![], vec![]);
    let mut t = String::from("# Temporary kernel LPE mitigations, cleared on reboot (paranoia)\n");
    for (m, why) in cf::LPE_MODULES {
        if builtin.contains(&format!("/{m}.ko")) { built.push(*m); continue; }
        usable.push(*m);
        t.push_str(&format!("# {why}\ninstall {m} /bin/false\nblacklist {m}\n"));
    }
    t.push_str("# Januscape CVE-2026-53359: no nested virtualization\noptions kvm_intel nested=0\noptions kvm_amd nested=0\n");
    util::write_file(conf, &t, 0o644).map_err(|e| e.to_string())?;
    let loaded = || util::read("/proc/modules").lines().filter_map(|l| l.split_whitespace().next().map(String::from)).collect::<Vec<_>>();
    for m in &usable { if loaded().contains(&m.to_string()) { cmd::run("modprobe", &["-r", m]); } }
    for m in ["kvm_intel", "kvm_amd"] { if loaded().iter().any(|l| l == m) { cmd::run("modprobe", &["-r", m]); } } // only the one this CPU uses is loaded

    let now = loaded();
    let still: Vec<&str> = usable.iter().copied().filter(|m| now.contains(&m.to_string())).collect();
    let mut unblocked: Vec<String> = vec![];
    for m in &usable {
        match block_state(&cmd::run("modprobe", &["-n", "-v", m]).text) {
            Block::Ours => {}
            Block::Other(how) => c.log(&format!("KERNEL-LPE: {m} is already blocked by another install rule ({how}); ours is a backup")),
            Block::Open(why) => unblocked.push(format!("{m} (modprobe -n -v: {why})")),
        }
    }
    for f in ["/sys/module/kvm_intel/parameters/nested", "/sys/module/kvm_amd/parameters/nested"] {
        if matches!(util::read(f).trim(), "1" | "Y") { c.warn(format!("KERNEL-LPE: KVM nested virtualization still on ({f}), Januscape not mitigated until reboot or module reload")); }
    }
    if !built.is_empty() { c.warn(format!("KERNEL-LPE: built into the running kernel, cannot be blocked: {}. Boot a patched kernel or add initcall_blacklist=<module>_init to the kernel command line.", built.join(" "))); }
    if !still.is_empty() { c.warn(format!("KERNEL-LPE: blocked but still loaded (in use): {}. Reboot into a patched kernel.", still.join(" "))); }
    if !unblocked.is_empty() { c.warn(format!("KERNEL-LPE: block check FAILED for: {}", unblocked.join("; "))); }
    c.warn(format!("KERNEL-LPE: {} modules blocked until reboot ({conf}). Install a patched kernel before rebooting. Not covered: GhostLock CVE-2026-43499 and any bug with no module to block.", usable.len()));
    Ok(())
}

/// What `modprobe -n -v <module>` says will happen when something asks for the module.
#[derive(Debug, PartialEq, Eq)]
enum Block {
    /// Our `install <module> /bin/false` rule is the one in effect.
    Ours,
    /// Another `install` rule is in effect (the command is kept). The module cannot be loaded either way.
    Other(String),
    /// The module would be loaded, or the output was not understood. Holds the first useful line of output.
    Open(String),
}

/// Classifies the output of `modprobe -n -v <module>` (a dry run that prints what it would do).
///
/// kmod uses the first `install` rule it reads for a module, so a rule from another tool in `/etc/modprobe.d`
/// (for example `install ksmbd /bin/true`) can sit in front of ours. That still blocks the module, so it is not a
/// failure. Only an `insmod` line, or output with no `install` line at all, means the module could be loaded.
fn block_state(out: &str) -> Block {
    let lines: Vec<&str> = out.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if let Some(l) = lines.iter().find(|l| l.starts_with("insmod ")) { return Block::Open((*l).to_string()); }
    match lines.iter().find_map(|l| l.strip_prefix("install ")) {
        Some(cmd) if cmd.contains("/bin/false") => Block::Ours,
        Some(cmd) => Block::Other(cmd.trim().to_string()),
        None => Block::Open(lines.first().map_or("no output".to_string(), |l| (*l).to_string())),
    }
}
/// True if a postfix `mynetworks` value contains `0.0.0.0/0`, `::/0` or an IPv4 prefix shorter than /16,
/// meaning almost anyone may relay mail.
fn broad_net(s: &str) -> bool {
    s.split([' ', ',']).filter(|t| !t.is_empty()).any(|t| {
        t == "0.0.0.0/0" || t == "::/0" || (t.contains('.') && t.split_once('/').and_then(|x| x.1.parse::<u8>().ok()).is_some_and(|n| n < 16))
    })
}

/// True if the text contains a `phpinfo(` call (whitespace allowed before the parenthesis); a bare mention
/// of the word does not count.
fn has_phpinfo(t: &str) -> bool {
    t.match_indices("phpinfo").any(|(i, _)| t[i + 7..].trim_start().starts_with('('))
}

/// Step `mail_php`: report-only audit of mail and PHP web-app configuration.
///
/// Checks postfix for open-relay settings (broad `mynetworks`, no `reject_unauth_destination`, no TLS), dovecot for
/// `ssl = no` or plaintext auth, every `php.ini` for `expose_php`, `display_errors` and `allow_url_include`,
/// leftover Roundcube `installer` directories, `phpinfo()` files under `/var/www` and `/usr/share/roundcube`,
/// and `enable_installer` in `/etc/roundcube`. The installer and phpinfo leftovers expose configuration or
/// allow remote code execution. Always returns `Ok`.
pub fn mail_php(c: &Ctx) -> Result<(), String> {
    if cmd::find("postconf").is_some() {
        let mn = cmd::run("postconf", &["-h", "mynetworks"]).text;
        if broad_net(&mn) { c.warn(format!("POSTFIX mynetworks is very broad (possible open relay): {}", mn.trim())); }
        if !cmd::run("postconf", &["-h", "smtpd_relay_restrictions", "smtpd_recipient_restrictions"]).text.contains("reject_unauth_destination") {
            c.warn("POSTFIX: reject_unauth_destination not in relay/recipient restrictions (possible open relay)");
        }
        let tls = cmd::run("postconf", &["-h", "smtpd_tls_security_level"]).text;
        if !(tls.contains("may") || tls.contains("encrypt")) { c.warn("POSTFIX: smtpd TLS not enabled"); }
    }
    if cmd::find("doveconf").is_some() {
        if cmd::run("doveconf", &["-h", "ssl"]).text.trim() == "no" { c.warn("DOVECOT: ssl = no"); }
        if cmd::run("doveconf", &["-h", "disable_plaintext_auth"]).text.trim() == "no" { c.warn("DOVECOT: disable_plaintext_auth = no"); }
    }
    for f in util::walk("/etc/php").into_iter().filter(|p| p.file_name().is_some_and(|n| n == "php.ini")) {
        for l in util::read(&f.to_string_lossy()).lines() {
            let Some((k, v)) = l.split_once('=') else { continue };
            let (k, v) = (k.trim().to_lowercase(), v.trim().to_lowercase());
            let on = matches!(v.as_str(), "on" | "1");
            if k == "expose_php" && on { c.warn(format!("PHP expose_php is On: {}", f.display())); }
            if k == "display_errors" && (on || v == "stdout") { c.warn(format!("PHP display_errors is On: {}", f.display())); }
            if k == "allow_url_include" && on { c.warn(format!("PHP allow_url_include is On: {}", f.display())); }
        }
    }
    for root in ["/usr/share/roundcube", "/var/lib/roundcube", "/var/www", "/opt"] {
        for f in util::walk(root) {
            let Some(d) = f.parent() else { continue };
            if d.file_name().is_some_and(|n| n == "installer") && d.parent().is_some_and(|p| p.join("program/include/iniset.php").exists() || d.to_string_lossy().contains("oundcube")) {
                let w = format!("ROUNDCUBE installer dir present: {}", d.display());
                if !c.warnings.lock().unwrap().contains(&w) { c.warn(w); }
            }
            if f.extension().is_some_and(|e| e == "php") && (root == "/var/www" || root == "/usr/share/roundcube") && has_phpinfo(&util::read(&f.to_string_lossy())) {
                c.warn(format!("phpinfo() found: {}", f.display()));
            }
        }
    }
    for f in util::files_in("/etc/roundcube") {
        if util::read(&f.to_string_lossy()).lines().any(|l| l.contains("enable_installer") && l.contains("true")) { c.warn("ROUNDCUBE enable_installer is true"); break; }
    }
    Ok(())
}

/// Deleted/memfd binaries, plus (new) unpackaged binaries running from tmp/home dirs. Packaged-but-updated binaries are only reported.
///
/// Step `memory_only`. Malware often runs from a `memfd` or deletes its own file to leave nothing on disk. A
/// process whose `/proc/<pid>/exe` is memfd, deleted or under [`cf::SUSPECT_EXE_DIRS`] is `SIGKILL`ed unless
/// the binary is packaged (owned, or `dpkg -S` knows it). Processes in [`super::accounts::protected`] are spared.
/// A deleted but packaged binary just means an upgrade happened, so only a restart warning is issued. Always returns `Ok`.
pub fn memory_only(c: &Ctx) -> Result<(), String> {
    let ps = super::accounts::procs();
    let keep = super::accounts::protected(c, &ps);
    for p in ps {
        if keep.contains(&p.pid) { continue; }
        let Ok(link) = fs::read_link(format!("/proc/{}/exe", p.pid)) else { continue };
        let exe = link.to_string_lossy().into_owned();
        let bin = exe.strip_suffix(" (deleted)").unwrap_or(&exe).to_string();
        let memfd = exe.starts_with("/memfd:");
        let deleted = exe.ends_with(" (deleted)");
        let suspect_dir = cf::SUSPECT_EXE_DIRS.iter().any(|d| bin.starts_with(d));
        if !(memfd || deleted || suspect_dir) { continue; }
        let packaged = !memfd && (c.is_owned(&bin) || cmd::run("dpkg", &["-S", &bin]).ok);
        if deleted && packaged && !suspect_dir { c.warn(format!("packaged binary updated, restart needed: pid {} ({bin})", p.pid)); continue; }
        if packaged { continue; }
        if Path::new("/proc").join(p.pid.to_string()).exists() {
            unsafe { libc::kill(p.pid as i32, libc::SIGKILL); }
            c.warn(format!("killed {} process {} ({exe})", if suspect_dir && !memfd && !deleted { "unpackaged tmp/home" } else { "memory-only" }, p.pid));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn our_rule_is_recognised() {
        assert_eq!(block_state("install /bin/false \n"), Block::Ours);
        assert_eq!(block_state("install /bin/false"), Block::Ours);
    }

    #[test]
    fn another_tools_install_rule_still_counts_as_blocked() {
        assert_eq!(block_state("install /bin/true \n"), Block::Other("/bin/true".into()));
        assert_eq!(block_state("install /usr/sbin/nologin"), Block::Other("/usr/sbin/nologin".into()));
    }

    #[test]
    fn a_module_that_would_load_is_open() {
        let o = "insmod /lib/modules/5.15.0-203-generic/kernel/fs/ksmbd/ksmbd.ko \n";
        assert_eq!(block_state(o), Block::Open("insmod /lib/modules/5.15.0-203-generic/kernel/fs/ksmbd/ksmbd.ko".into()));
    }

    #[test]
    fn dependencies_that_would_load_count_as_open_even_with_an_install_line() {
        assert!(matches!(block_state("insmod /lib/a.ko\ninstall /bin/false\n"), Block::Open(_)));
    }

    #[test]
    fn unrecognised_or_empty_output_is_open_and_says_so() {
        assert_eq!(block_state(""), Block::Open("no output".into()));
        assert_eq!(block_state("modprobe: FATAL: Module ksmbd not found in directory /lib/modules/5.15.0\n"), Block::Open("modprobe: FATAL: Module ksmbd not found in directory /lib/modules/5.15.0".into()));
    }
}