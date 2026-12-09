//! Keylogger/rootkit checks that run before any password is typed (startup phase 3).
//!
//! Not a registry step: [`run`] is called from [`crate::cli::session`] after the network fix (phase 1) and
//! shell reset (phase 2), and [`quick`] is called by each `--watch` iteration. Needs apt only when
//! reinstalling tampered authentication packages (skipped under `--no-apt`).
//!
//! ## Abort-prompt gate
//! Checks record problems with [`Ctx::finding`], which collects them in `ctx.findings`. [`run`] prints
//! them and, if any exist, asks `Enter passwords anyway? [y/N]`; answering no makes the session print
//! "Aborted before password entry." and exit, so credentials are never typed on a compromised box. Findings
//! come from: `/etc/ld.so.preload` content or `LD_PRELOAD` in a process, foreign ptrace tracers, known
//! tty-sniffer processes, `pam_tty_audit`, tampered/unpackaged PAM modules, missing required PAM modules, tampered auth packages,
//! unowned kernel modules, modules hidden from `/proc/modules`, and PIDs hidden from `/proc`. Kernel taint
//! flags and eBPF program counts only [`Ctx::warn`] and do not gate.
//!
//! Active responses: removes `/etc/ld.so.preload`, `SIGKILL`s tracers and sniffers, and sets
//! `kernel.yama.ptrace_scope=2` and `legacy_tiocsti=0`. Commands used: `modinfo`, `bpftool`, apt reinstall.
use crate::{infra::cmd, config as cf, ctx::Ctx, system::pkg, infra::util};
use std::{collections::HashSet, fs, path::Path};

/// Numeric entries of `/proc`, i.e. the PIDs visible to userspace.
fn pids() -> Vec<u32> {
    fs::read_dir("/proc").into_iter().flatten().flatten()
        .filter_map(|e| e.file_name().to_string_lossy().parse().ok()).collect()
}
/// Executable path of `pid`, or an empty string if unreadable.
fn exe(pid: u32) -> String { fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.display().to_string()).unwrap_or_default() }
/// Short process name (`/proc/<pid>/comm`) of `pid`, or empty.
fn comm(pid: u32) -> String { util::read(&format!("/proc/{pid}/comm")).trim().to_string() }

/// Removes `/etc/ld.so.preload` (reporting its content as a finding) and flags processes with `LD_PRELOAD`
/// in their environment. Preloaded libraries can hook `read`/`getpass` to capture typed passwords.
fn preload(c: &Ctx) {
    let t = util::read("/etc/ld.so.preload");
    if !t.trim().is_empty() { c.finding(format!("/etc/ld.so.preload existed (removed): {}", t.replace('\n', " "))); }
    util::chattr("/etc/ld.so.preload", false);
    let _ = fs::remove_file("/etc/ld.so.preload");
    for p in pids() {
        if let Ok(e) = fs::read(format!("/proc/{p}/environ")) {
            if e.split(|b| *b == 0).any(|v| v.starts_with(b"LD_PRELOAD=")) { c.finding(format!("pid {p} ({}) has LD_PRELOAD set", exe(p))); }
        }
    }
}

/// Finds processes traced by a process that is not one of our ancestors and `SIGKILL`s the tracer
/// (a debugger attached to a shell or sshd can read keystrokes and secrets from memory).
fn ptrace(c: &Ctx) {
    for p in pids() {
        let st = util::read(&format!("/proc/{p}/status"));
        let Some(tr) = st.lines().find_map(|l| l.strip_prefix("TracerPid:")).and_then(|x| x.trim().parse::<u32>().ok()) else { continue };
        if tr == 0 || c.is_ancestor(tr) { continue; }
        c.finding(format!("pid {p} ({}) is traced by pid {tr} ({}), killing tracer", comm(p), exe(tr)));
        unsafe { libc::kill(tr as i32, libc::SIGKILL); }
    }
}

/// Kills running processes named in [`crate::config::TTY_SNIFFERS`] (never our own ancestors) and flags
/// `pam_tty_audit` usage in `/etc/pam.d`, which records keystrokes of logins.
fn sniffers(c: &Ctx) {
    for p in pids() {
        if c.is_ancestor(p) || !cf::TTY_SNIFFERS.contains(&comm(p).as_str()) { continue; }
        c.finding(format!("tty/key logger process killed: pid {p} ({})", comm(p)));
        unsafe { libc::kill(p as i32, libc::SIGKILL); }
    }
    for f in util::files_in("/etc/pam.d") {
        for l in util::read(&f.to_string_lossy()).lines() {
            if l.contains("pam_tty_audit") { c.finding(format!("pam_tty_audit in use: {}: {l}", f.display())); }
        }
    }
}

/// The configured PAM module directories that exist on this system.
fn pam_dirs() -> impl Iterator<Item = &'static str> { cf::PAM_DIRS.iter().copied().filter(|d| Path::new(d).is_dir()) }

/// Verifies installed [`crate::config::AUTH_PACKAGES`] (reinstalling tampered ones unless `--no-apt`), then
/// checks that every `.so` named in `/etc/pam.d` exists and is package-owned and that the PAM module
/// directories hold no unpackaged files (a trojaned `pam_unix.so` or extra module steals passwords). A
/// module moved aside by a package's diversion is packaged; a local diversion of a module is reported.
fn pam_and_login(c: &Ctx) {
    let have: HashSet<String> = pkg::installed().into_iter().collect();
    let auth: Vec<String> = cf::AUTH_PACKAGES.iter().filter(|p| have.contains(**p)).map(|s| s.to_string()).collect();
    let bad = pkg::tampered(&auth);
    if !bad.is_empty() {
        let names: Vec<String> = bad.iter().map(|b| b.0.clone()).collect();
        if c.no_pkg {
            c.finding(format!("tampered auth packages, NOT reinstalled (--no-apt): {}", names.join(" ")));
        } else {
            c.finding(format!("tampered auth packages, reinstalling: {}", names.join(" ")));
            println!("  NOTICE: apt-get --reinstall on tampered packages (may wait for the dpkg lock)");
            let mut a = vec!["--reinstall", "install"]; a.extend(names.iter().map(|s| s.as_str()));
            c.log(&pkg::apt(&a, 0).text);
            for p in pkg::tampered(&names) { c.finding(format!("STILL TAMPERED after reinstall: {} ({})", p.0, p.1.first().cloned().unwrap_or_default())); }
        }
    }
    // every .so named in pam.d must be packaged; a missing one matters as much as PAM needs it
    let mut mods: std::collections::BTreeMap<String, Need> = std::collections::BTreeMap::new();
    for f in util::files_in("/etc/pam.d") {
        for (m, need) in pam_refs(&util::read(&f.to_string_lossy())) {
            let e = mods.entry(m).or_insert(need);
            *e = (*e).max(need);
        }
    }
    for (m, need) in mods {
        let path = if m.starts_with('/') { Some(m.clone()) } else { pam_dirs().map(|d| format!("{d}/{m}")).find(|p| Path::new(p).exists()) };
        match path {
            Some(p) if Path::new(&p).exists() => if !c.is_owned(&p) { c.finding(format!("unpackaged PAM module in use: {p}")); },
            _ => match need {
                Need::Required => c.finding(format!("PAM module referenced but not found: {m}")),
                Need::Optional => c.warn(format!("PAM: optional module referenced but not found: {m}")),
                Need::IfPresent => {}
            },
        }
    }
    // a package's diversion of a module is legitimate (its moved-aside original counts as owned); a local
    // one replaces a packaged module with whatever the admin, or an attacker, put there
    let dirs: Vec<&str> = pam_dirs().collect();
    let in_pam = |p: &str| dirs.iter().any(|d| Path::new(p).parent() == Some(Path::new(d)));
    for d in pkg::diversions().into_iter().filter(|d| d.by.is_none() && (in_pam(&d.from) || in_pam(&d.to))) {
        c.finding(format!("PAM module locally diverted (dpkg-divert --local): {} moved to {}, so {} is not the packaged file", d.from, d.to, d.from));
    }
    for d in &dirs { for f in util::files_in(d) {
        let s = f.to_string_lossy().into_owned();
        if !c.is_owned(&s) { c.finding(format!("unpackaged file in PAM module dir: {s}")); }
    } }
}

/// How much PAM needs a module it names, ordered from least to most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Need {
    /// The line starts with `-`: PAM skips it silently if the module is missing.
    IfPresent,
    /// The control is `optional`: a missing module is logged by PAM and otherwise ignored.
    Optional,
    /// Any other control: a missing module changes the result of the stack.
    Required,
}

/// The `.so` modules a pam.d file names, each with how much that line needs it. Comment lines are skipped;
/// `@include` lines name no module.
fn pam_refs(text: &str) -> Vec<(String, Need)> {
    let mut v = vec![];
    for l in text.lines().map(str::trim_start) {
        if l.starts_with('#') { continue; }
        let need = if l.starts_with('-') { Need::IfPresent }
            else if l.split_whitespace().nth(1) == Some("optional") { Need::Optional }
            else { Need::Required };
        for w in l.split(|ch: char| !(ch.is_ascii_alphanumeric() || "_./-".contains(ch))) {
            if w.ends_with(".so") { v.push((w.to_string(), need)); }
        }
    }
    v
}

/// Flags loaded kernel modules whose file is not package-owned, modules present in `/sys/module` but hidden
/// from `/proc/modules` (a typical LKM rootkit trick), and, informationally only, kernel taint flags.
fn kernel_modules(c: &Ctx) {
    let listed: HashSet<String> = util::read("/proc/modules").lines().filter_map(|l| l.split_whitespace().next().map(String::from)).collect();
    for m in &listed {
        let f = cmd::run("modinfo", &["-n", m]).text.trim().to_string();
        if f.starts_with('/') && !c.is_owned(&f) { c.finding(format!("kernel module not owned by a package: {m} ({f})")); }
    }
    // loaded per /sys/module but hidden from /proc/modules (rootkit hiding)
    for e in fs::read_dir("/sys/module").into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if Path::new(&format!("/sys/module/{n}/initstate")).exists() && !listed.contains(&n) {
            c.finding(format!("module {n} is live in /sys/module but missing from /proc/modules"));
        }
    }
    let t: u64 = util::read("/proc/sys/kernel/tainted").trim().parse().unwrap_or(0);
    if t & (1 | 1 << 12 | 1 << 13) != 0 { c.warn(format!("PREFLIGHT info: kernel taint flags = {t} (proprietary/out-of-tree/unsigned module loaded)")); }
}

/// Informational only: warns with the count of loaded eBPF programs when `bpftool` exists. Never gates.
fn ebpf(c: &Ctx) {
    if cmd::find("bpftool").is_none() { return; }
    let n = cmd::run("bpftool", &["prog", "show"]).text.lines().filter(|l| l.chars().next().is_some_and(|x| x.is_ascii_digit())).count();
    if n > 0 { c.warn(format!("PREFLIGHT info: {n} eBPF programs loaded (systemd loads some), review with: bpftool prog show")); }
}

/// PIDs that answer kill(pid,0) but have no /proc entry. Rechecked once to dodge exit races.
fn hidden_pids(c: &Ctx) {
    let max: i32 = util::read("/proc/sys/kernel/pid_max").trim().parse().unwrap_or(32768).min(4_194_304);
    let alive = |p: i32| unsafe { libc::kill(p, 0) == 0 || *libc::__errno_location() == libc::EPERM };
    let cand: Vec<i32> = (2..=max).filter(|p| alive(*p) && !Path::new(&format!("/proc/{p}")).exists()).collect();
    if cand.is_empty() { return; }
    std::thread::sleep(std::time::Duration::from_millis(200));
    for p in cand { if alive(p) && !Path::new(&format!("/proc/{p}")).exists() { c.finding(format!("pid {p} exists (kill 0) but is hidden from /proc")); } }
}

/// Immediately sets `ptrace_scope=2` and disables `TIOCSTI` (keystroke injection into terminals) via `/proc/sys`.
fn harden() {
    let _ = fs::write("/proc/sys/kernel/yama/ptrace_scope", "2");
    let _ = fs::write("/proc/sys/dev/tty/legacy_tiocsti", "0"); // kernel 6.2+
}

/// Runs every check, then lets the user abort before any password is typed.
///
/// Returns `true` to continue (no findings, or the user confirmed) and `false` to abort. The slow
/// checks (modules, eBPF, hidden PIDs) run on scoped threads in parallel with the sequential ones.
pub fn run(c: &Ctx) -> bool {
    println!("Pre-flight: keylogger/rootkit checks (before any password is typed)");
    std::thread::scope(|s| {
        s.spawn(|| kernel_modules(c));
        s.spawn(|| ebpf(c));
        s.spawn(|| hidden_pids(c));
        println!("  preload hooks");        preload(c);
        println!("  ptrace taps");          ptrace(c);
        println!("  tty sniffers");         sniffers(c);
        println!("  PAM and login binaries"); pam_and_login(c);
        println!("  ptrace/tty hardening"); harden();
    });
    let f = c.findings.lock().unwrap().clone();
    if f.is_empty() { println!("  clean.\n"); return true; }
    println!("\n--- Pre-flight findings ---");
    for l in &f { println!("{l}"); }
    println!();
    crate::infra::prompt::confirm("Findings above. Enter passwords anyway? [y/N] ")
}

/// Cheap subset for `--watch`: preload, ptrace, sniffers and hidden PIDs. No prompts, no package work.
pub fn quick(c: &Ctx) { preload(c); ptrace(c); sniffers(c); hidden_pids(c); }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pam_lines_say_how_much_they_need_their_module() {
        let t = "# session required pam_x.so\nauth\t[success=1 default=ignore]\tpam_unix.so nullok\nsession    optional   pam_lastlog.so\n-session\toptional\tpam_systemd.so\naccount required /lib/security/pam_abs.so\n@include common-auth\n";
        assert_eq!(pam_refs(t), vec![
            ("pam_unix.so".into(), Need::Required),
            ("pam_lastlog.so".into(), Need::Optional),
            ("pam_systemd.so".into(), Need::IfPresent),
            ("/lib/security/pam_abs.so".into(), Need::Required),
        ]);
    }
}
