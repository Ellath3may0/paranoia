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
use std::{collections::HashSet, fs, path::Path};

/// Step `lpe`: blocks the kernel modules in [`cf::LPE_MODULES`] (known local-privilege-escalation
/// attack surface) until reboot, and turns off KVM nested virtualization.
///
/// Writes a modprobe config under `/run` (a tmpfs, so the block disappears on reboot and cannot brick boot)
/// with `install <m> /bin/false` plus `blacklist` (and `alias <m> off` for modules that have softdeps, because
/// kmod 29 ignores `install` for those), unloads loaded modules, and then verifies with `modprobe -n -v` that
/// no module would be loaded (see `block_state`); a module that is already blocked by another tool's `install` rule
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
    let (mut usable, mut built, mut aliased) = (vec![], vec![], vec![]);
    let softdeps = softdep_modules(&rel);
    let mut t = String::from("# Temporary kernel LPE mitigations, cleared on reboot (paranoia)\n");
    for (m, why) in cf::LPE_MODULES {
        if builtin.contains(&format!("/{m}.ko")) { built.push(*m); continue; }
        usable.push(*m);
        t.push_str(&format!("# {why}\ninstall {m} /bin/false\nblacklist {m}\n"));
        if softdeps.contains(&module_key(m)) {
            // on kmod 29 a softdep entry overrides install, so the rule above is ignored for this module
            aliased.push(*m);
            t.push_str(&format!("# {m} has softdeps, which make this kmod ignore the install rule: turn the name off as well
alias {m} off\n"));
        }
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
        match block_state(m, &cmd::run("modprobe", &["-n", "-v", m]).text, aliased.contains(m)) {
            Block::Ours => {}
            Block::Aliased => c.log(&format!("KERNEL-LPE: {m} has softdeps, so kmod ignores install rules for it; it is blocked with `alias {m} off` instead")),
            Block::Other(how) => c.log(&format!("KERNEL-LPE: {m} is already blocked by another install rule ({how}); ours is a backup")),
            Block::Open(why) => {
                let seen = config_mentions(m, 6);
                let conf = if seen.is_empty() { "no modprobe.d file mentions it".to_string() } else { seen.join(" | ") };
                let state = if loaded().iter().any(|l| module_key(l) == module_key(m)) { "loaded" } else { "not loaded" };
                unblocked.push(format!("{m} (modprobe -n -v: {why}; {state}; modprobe.d: {conf})"));
            }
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
    /// No install rule applies, but the name is turned off with `alias <module> off`, which leaves nothing to load.
    /// Used for modules with softdeps, where this kmod ignores install.
    Aliased,
    /// The module would be loaded, or the output was not understood. Holds the first useful line of output.
    Open(String),
}

/// Classifies the output of `modprobe -n -v <module>` (a dry run that prints what it would do).
///
/// kmod loads a module's dependencies first and then runs its `install` command, so a blocked module prints
/// `insmod` lines for its *dependencies* followed by the `install` line:
///
/// ```text
/// insmod /lib/modules/5.15.0-208-generic/kernel/crypto/af_alg.ko
/// install /bin/false
/// ```
///
/// An unblocked module prints the same `insmod` lines followed by an `insmod` of the module itself. So the
/// module is blocked exactly when there is an `install` line. It is open when there is none, and the line shown
/// is the `insmod` of the module itself if there is one.
///
/// kmod also uses the first `install` rule it reads for a module, so a rule from another tool in
/// `/etc/modprobe.d` (for example `install ksmbd /bin/true`) can sit in front of ours. That still blocks the
/// module, so it is reported as [`Block::Other`], not as a failure.
fn block_state(module: &str, out: &str, alias_off: bool) -> Block {
    let lines: Vec<&str> = out.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if let Some(cmd) = lines.iter().find_map(|l| l.strip_prefix("install ")) {
        return if cmd.contains("/bin/false") { Block::Ours } else { Block::Other(cmd.trim().to_string()) };
    }
    let own = lines.iter().find(|l| l.strip_prefix("insmod ").is_some_and(|f| module_of(f) == module_key(module)));
    // with `alias <module> off` nothing at all is loaded for the module, which is what we want
    if alias_off && own.is_none() { return Block::Aliased; }
    Block::Open(own.or(lines.first()).map_or("no output".to_string(), |l| (*l).to_string()))
}
/// The module name a path like `/lib/modules/x/kernel/net/sctp/sctp.ko` stands for, in the form kmod compares
/// (`-` and `_` are the same character). Compressed modules (`.ko.zst`, `.ko.xz`, `.ko.gz`) are handled too.
fn module_of(path: &str) -> String {
    let file = path.trim().rsplit('/').next().unwrap_or("");
    module_key(file.split(".ko").next().unwrap_or(file))
}

/// A module name with `-` replaced by `_`, which is how kmod treats them.
fn module_key(name: &str) -> String { name.replace('-', "_") }
/// Directories `modprobe` reads its configuration from.
const MODPROBE_DIRS: [&str; 4] = ["/etc/modprobe.d", "/run/modprobe.d", "/lib/modprobe.d", "/usr/lib/modprobe.d"];

/// True if a modprobe configuration line names `module` as one of its words (`-` and `_` are the same).
/// Comment lines never count.
fn mentions_module(line: &str, module: &str) -> bool {
    let l = line.trim();
    !l.starts_with('#') && l.split_whitespace().any(|w| module_key(w) == module_key(module))
}

/// The module a modprobe configuration line declares softdeps for (`softdep ksmbd pre: crc32 ...`), normalised, or
/// `None` for any other line.
fn softdep_name(line: &str) -> Option<String> {
    let mut w = line.split_whitespace();
    (w.next()? == "softdep").then(|| w.next().map(module_key))?
}

/// Names of the modules that have `softdep` entries, from the kernel's `modules.softdep` and every modprobe
/// configuration file.
///
/// kmod 29 (Ubuntu 22.04) lets a softdep entry take precedence over `install` (`modprobe.d(5)` says so, and kmod
/// issue 446 reports it for `ksmbd`), so an `install <module> /bin/false` rule is silently ignored for these.
/// Newer kmod releases may honour `install` again; adding `alias <module> off` is harmless either way.
fn softdep_modules(rel: &str) -> HashSet<String> {
    let mut texts = vec![util::read(&format!("/lib/modules/{rel}/modules.softdep"))];
    for d in MODPROBE_DIRS { for f in util::files_in(d) { if f.extension().is_some_and(|e| e == "conf") { texts.push(util::read(&f.to_string_lossy())); } } }
    texts.iter().flat_map(|t| t.lines()).filter_map(softdep_name).collect()
}
/// Lines of the modprobe configuration that mention `module`, as `path:line: text`, at most `max` of them.
///
/// Used to explain a failed block check: it shows whether our own rule was read at all and whether another file
/// says something about the same module.
fn config_mentions(module: &str, max: usize) -> Vec<String> {
    let mut out = vec![];
    for d in MODPROBE_DIRS {
        for f in util::files_in(d) {
            if f.extension().is_none_or(|e| e != "conf") { continue; }
            for (i, l) in util::read(&f.to_string_lossy()).lines().enumerate() {
                if mentions_module(l, module) && out.len() < max { out.push(format!("{}:{}: {}", f.display(), i + 1, l.trim())); }
            }
        }
    }
    out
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

    // Real output of `modprobe -S 5.15.0-208-generic -n -v <module>` on Ubuntu 22.04, with
    // `install <module> /bin/false` in /run/modprobe.d.
    const ALGIF_BLOCKED: &str = "insmod /lib/modules/5.15.0-208-generic/kernel/crypto/af_alg.ko \ninstall /bin/false \n";
    const ESP4_BLOCKED: &str = "install /bin/false \n";
    const SCTP_BLOCKED: &str = "insmod /lib/modules/5.15.0-208-generic/kernel/lib/libcrc32c.ko \ninsmod /lib/modules/5.15.0-208-generic/kernel/net/ipv4/udp_tunnel.ko \ninsmod /lib/modules/5.15.0-208-generic/kernel/net/ipv6/ip6_udp_tunnel.ko \ninstall /bin/false \n";
    // the same module with no rule at all: its dependencies, then the module itself
    const RXRPC_OPEN: &str = "insmod /lib/modules/5.15.0-208-generic/kernel/net/ipv4/udp_tunnel.ko \ninsmod /lib/modules/5.15.0-208-generic/kernel/net/ipv6/ip6_udp_tunnel.ko \ninsmod /lib/modules/5.15.0-208-generic/kernel/net/rxrpc/rxrpc.ko \n";

    // Real `modprobe -S 5.15.0-208-generic -n -v ksmbd` with `install ksmbd /bin/false` configured: ksmbd has softdeps, so
    // kmod 29 ignores the rule and would load the module (no `install` line at all).
    const KSMBD_RULE_IGNORED: &str = "insmod /lib/modules/5.15.0-208-generic/kernel/fs/smbfs_common/cifs_arc4.ko \ninsmod /lib/modules/5.15.0-208-generic/kernel/drivers/infiniband/core/ib_core.ko \ninsmod /lib/modules/5.15.0-208-generic/kernel/crypto/crc32_generic.ko \ninsmod /lib/modules/5.15.0-208-generic/kernel/fs/ksmbd/ksmbd.ko \n";
    #[test]
    fn a_blocked_module_is_recognised_with_or_without_dependencies() {
        assert_eq!(block_state("algif_aead", ALGIF_BLOCKED, false), Block::Ours);
        assert_eq!(block_state("esp4", ESP4_BLOCKED, false), Block::Ours);
        assert_eq!(block_state("sctp", SCTP_BLOCKED, false), Block::Ours);
    }

    #[test]
    fn another_tools_install_rule_still_counts_as_blocked() {
        assert_eq!(block_state("esp4", "install /bin/true \n", false), Block::Other("/bin/true".into()));
        assert_eq!(block_state("ksmbd", "insmod /lib/a/cifs_arc4.ko\ninstall /usr/sbin/nologin", false), Block::Other("/usr/sbin/nologin".into()));
    }

    #[test]
    fn a_module_with_no_rule_is_open_and_the_line_shown_is_the_module_itself() {
        assert_eq!(block_state("rxrpc", RXRPC_OPEN, false), Block::Open("insmod /lib/modules/5.15.0-208-generic/kernel/net/rxrpc/rxrpc.ko".into()));
    }

    #[test]
    fn the_module_is_found_among_its_dependencies_by_name_not_position() {
        let o = "insmod /x/rxrpc.ko\ninsmod /x/udp_tunnel.ko\n";
        assert_eq!(block_state("udp_tunnel", o, false), Block::Open("insmod /x/udp_tunnel.ko".into()));
    }

    #[test]
    fn dashes_underscores_and_compression_suffixes_do_not_matter() {
        assert_eq!(block_state("snd-foo", "insmod /m/snd_foo.ko.zst\n", false), Block::Open("insmod /m/snd_foo.ko.zst".into()));
        assert_eq!(module_of("/lib/modules/6.1/kernel/sound/snd-foo.ko.xz"), "snd_foo");
        assert_eq!(module_key("a-b_c"), "a_b_c");
    }

    #[test]
    fn a_config_line_mentions_a_module_by_whole_word() {
        assert!(mentions_module("install ksmbd /bin/false", "ksmbd"));
        assert!(mentions_module("  blacklist ksmbd", "ksmbd"));
        assert!(mentions_module("softdep snd-foo pre: bar", "snd_foo"));
        assert!(!mentions_module("install ksmbd-tools /bin/true", "ksmbd"));
        assert!(!mentions_module("# install ksmbd /bin/false", "ksmbd"));
        assert!(!mentions_module("", "ksmbd"));
    }

    #[test]
    fn a_module_with_softdeps_ignores_install_and_is_open_without_the_alias() {
        assert_eq!(block_state("ksmbd", KSMBD_RULE_IGNORED, false), Block::Open("insmod /lib/modules/5.15.0-208-generic/kernel/fs/ksmbd/ksmbd.ko".into()));
    }

    #[test]
    fn alias_off_counts_as_blocked_when_nothing_loads_the_module_itself() {
        assert_eq!(block_state("ksmbd", "", true), Block::Aliased);
        assert_eq!(block_state("ksmbd", "insmod /lib/modules/5.15.0-208-generic/kernel/fs/smbfs_common/cifs_arc4.ko\n", true), Block::Aliased);
        assert_eq!(block_state("ksmbd", "modprobe: FATAL: Module ksmbd not found in directory /lib/modules/5.15.0\n", true), Block::Aliased);
    }

    #[test]
    fn alias_off_does_not_hide_a_module_that_would_still_load() {
        assert!(matches!(block_state("ksmbd", KSMBD_RULE_IGNORED, true), Block::Open(_)));
    }

    #[test]
    fn an_install_rule_still_wins_over_the_alias_flag() {
        assert_eq!(block_state("algif_aead", ALGIF_BLOCKED, true), Block::Ours);
    }

    #[test]
    fn softdep_lines_name_their_module() {
        assert_eq!(softdep_name("softdep ksmbd pre: crc32 gcm ccm"), Some("ksmbd".into()));
        assert_eq!(softdep_name("  softdep snd-foo post: bar"), Some("snd_foo".into()));
        assert_eq!(softdep_name("install ksmbd /bin/false"), None);
        assert_eq!(softdep_name("# softdep ksmbd pre: x"), None);
        assert_eq!(softdep_name("softdep"), None);
        assert_eq!(softdep_name(""), None);
    }

    #[test]
    fn unrecognised_or_empty_output_is_open_and_says_so() {
        assert_eq!(block_state("ksmbd", "", false), Block::Open("no output".into()));
        assert_eq!(block_state("ksmbd", "modprobe: FATAL: Module ksmbd not found in directory /lib/modules/5.15.0\n", false), Block::Open("modprobe: FATAL: Module ksmbd not found in directory /lib/modules/5.15.0".into()));
    }
}