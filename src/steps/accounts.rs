//! Password change, session kill, fish/root shell. (Original: `step_change_passwords`,
//! `step_kill_other_sessions`, `step_install_fish`, `step_set_root_shell_to_fish`.)
//!
//! Registry steps provided: `passwords` ([`passwords`], no apt), `kill_sessions` ([`kill_sessions`], no apt),
//! `fish` ([`install_fish`], apt) and `root_shell` ([`root_shell`], no apt).
//!
//! Touches: `chpasswd` (passwords fed on stdin, never argv), `/proc` (process scan, `SIGKILL`),
//! `apt-get update`/`install` through [`crate::system::pkg`], `/etc/shells` and `chsh`.
//! Only [`install_fish`] needs apt; under `--no-apt` it reports instead. [`procs`] and [`protected`] are
//! shared with [`super::misc::memory_only`].
use crate::{infra::cmd, ctx::Ctx, system::pkg, infra::util};
use std::{collections::HashSet, fs};

/// Step `passwords`: sets the passwords collected in startup phase 4 for the invoking user and for root.
///
/// Each password is taken (and so wiped) from the [`Ctx`]. If none was collected (`--no-passwords`, or a run
/// resumed after phase 4) nothing is set and nothing is warned. With no invoking user only root's password is
/// set, with a warning. A missing password or a user name containing `:` (which would corrupt the
/// `user:password` line given to `chpasswd`) only warns. Always returns `Ok`.
pub fn passwords(c: &Ctx) -> Result<(), String> {
    let set = |user: &str, pw: Option<String>| match pw {
        Some(p) if !user.is_empty() && !user.contains(':') => {
            if !cmd::run_in("chpasswd", &[], &format!("{user}:{p}\n")).ok { c.warn(format!("password change failed for {user}")); }
        }
        _ => c.warn(format!("no password set for '{user}'")),
    };
    let (user_pw, root_pw) = (c.pw_user.lock().unwrap().take(), c.pw_root.lock().unwrap().take());
    if user_pw.is_none() && root_pw.is_none() { c.log("no passwords were collected (--no-passwords, or resumed after phase 4): nothing to set"); return Ok(()); }
    if c.user.is_empty() { c.warn("no invoking user was found (not started through sudo or from a login session): only root's password was set"); }
    else { set(&c.user, user_pw); }
    set("root", root_pw);
    Ok(())
}

/// One process as read from `/proc/<pid>/stat` and `/proc/<pid>/status`.
pub struct Proc {
    /// Process id.
    pub pid: u32,
    /// Parent process id.
    pub ppid: u32,
    /// Session id.
    pub sid: u32,
    /// Controlling terminal as a device number (`tty_nr`); 0 means none.
    pub tty: u32,
    /// Command name from `stat` (kernel `comm`, at most 15 bytes).
    pub comm: String,
    /// Real uid (0 if `status` could not be parsed).
    pub uid: u32,
}

/// Snapshot of all processes, read from `/proc` only.
///
/// `/proc` is used instead of utmp or `ps` because utmp is attacker-editable and `ps` is a binary we do not
/// trust. Processes that vanish mid-scan are skipped. The `comm` is found between the first `(` and last `)`
/// because it may itself contain spaces or parentheses.
pub fn procs() -> Vec<Proc> {
    let mut v = vec![];
    for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else { continue };
        let s = util::read(&format!("/proc/{pid}/stat"));
        let (Some(a), Some(b)) = (s.find('('), s.rfind(')')) else { continue };
        let f: Vec<&str> = s[b + 1..].split_whitespace().collect(); // state ppid pgrp session tty_nr
        if f.len() < 5 { continue; }
        let uid = util::read(&format!("/proc/{pid}/status")).lines().find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|x| x.split_whitespace().next()?.parse().ok()).unwrap_or(0);
        v.push(Proc { pid, ppid: f[1].parse().unwrap_or(0), sid: f[3].parse().unwrap_or(0), tty: f[4].parse().unwrap_or(0),
                      comm: s[a + 1..b].to_string(), uid });
    }
    v
}

/// Everything the script must never kill: itself, descendants, own session, ancestors (weakness 10: no utmp, /proc only).
///
/// Also includes running dpkg/apt processes and their descendants, since killing them leaves dpkg
/// half-configured. The descendant closure is computed twice so that children of the later additions are covered.
pub fn protected(c: &Ctx, ps: &[Proc]) -> HashSet<u32> {
    let me = std::process::id();
    let mut keep: HashSet<u32> = [me].into();
    loop {
        let n = keep.len();
        for p in ps { if keep.contains(&p.ppid) { keep.insert(p.pid); } }
        if keep.len() == n { break; }
    }
    if let Some(m) = ps.iter().find(|p| p.pid == me) { for p in ps { if p.sid == m.sid { keep.insert(p.pid); } } }
    keep.extend(c.ancestors.iter().copied());
    // never kill a running dpkg/apt (or its maintainer scripts): that leaves dpkg half-configured
    for p in ps { if ["dpkg", "apt", "apt-get", "aptitude", "dpkg-status"].contains(&p.comm.as_str()) { keep.insert(p.pid); } }
    loop {
        let n = keep.len();
        for p in ps { if keep.contains(&p.ppid) { keep.insert(p.pid); } }
        if keep.len() == n { break; }
    }
    keep
}

/// Step `kill_sessions`: `SIGKILL`s other people's login sessions so an intruder cannot watch or interfere.
///
/// Targets processes on other pty/tty devices (majors 136 and 4, excluding getty/login so consoles keep
/// working), sshd per-session processes (not the listener or pre-auth `[accepted]` ones), detached
/// tmux/screen servers of non-root users, and user `ssh` clients (uid >= 1000, e.g. `ssh -N` tunnels).
/// Everything in [`protected`] and pid 1 is spared. Each kill is logged. Always returns `Ok`.
pub fn kill_sessions(c: &Ctx) -> Result<(), String> {
    let ps = procs();
    let keep = protected(c, &ps);
    let ttys: HashSet<u32> = ps.iter().filter(|p| c.is_ancestor(p.pid) && p.tty != 0).map(|p| p.tty).collect();
    for p in &ps {
        if keep.contains(&p.pid) || p.pid == 1 { continue; }
        let major = (p.tty >> 8) & 0xff;
        let on_tty = p.tty != 0 && (major == 136 || major == 4) && !ttys.contains(&p.tty) && !["agetty", "getty", "login"].contains(&p.comm.as_str());
        // ttyless sessions: ssh -N, sshd session children, detached tmux/screen servers
        let cl = util::read(&format!("/proc/{}/cmdline", p.pid)).replace('\0', " ");
        let sshd_sess = p.comm == "sshd" && cl.starts_with("sshd: ") && !cl.contains("[listener]") && !cl.contains("[accepted]");
        let mux = (p.comm.starts_with("tmux") || p.comm.starts_with("screen") || p.comm == "SCREEN") && p.uid != 0;
        let user_ssh = p.comm == "ssh" && p.uid >= 1000;
        if on_tty || sshd_sess || mux || user_ssh {
            c.log(&format!("kill session proc {} ({}) uid {}", p.pid, p.comm, p.uid));
            unsafe { libc::kill(p.pid as i32, libc::SIGKILL); }
        }
    }
    Ok(())
}

/// Step `fish`: refreshes apt lists, upgrades apt itself, installs fish and registers it in `/etc/shells`.
///
/// Under `--no-apt` it only reports what it would do. Apt failures warn but do not fail the step; the
/// "apt update failed" warning summarises the first error lines to hint at DNS/firewall problems.
/// `/etc/shells` is edited because `chsh` refuses shells not listed there (see [`root_shell`]).
pub fn install_fish(c: &Ctx) -> Result<(), String> {
    if c.no_pkg {
        if cmd::find("fish").is_none() { c.report_only("fish not installed, would run: apt-get update; apt-get install fish"); }
        c.report_only("apt itself should be upgraded (CVE-2026-109518), fixed: 2.4.15ubuntu0.1 (22.04) / 2.8.4ubuntu0.1 (24.04)");
    } else {
        let u = pkg::update_once(false);
        if !u.ok {
            let why: Vec<&str> = u.text.lines().filter(|l| l.starts_with("Err") || l.starts_with("W:") || l.starts_with("E:") || l.contains("timed out")).take(4).collect();
            c.warn(format!("apt update failed ({}). Mirrors unreachable? Check DNS/gateway and that outbound 80/443 is allowed. Installs below may fail or stall until their timeouts.", if why.is_empty() { "see verbose.log".to_string() } else { why.join(" | ") }));
        }
        if !pkg::apt(&["install", "--only-upgrade", "apt"], 0).ok { c.warn("apt self-upgrade failed (CVE-2026-109518)"); }
        if !pkg::apt(&["install", "fish"], 0).ok { c.warn("fish install failed"); }
    }
    if let Some(f) = cmd::find("fish") {
        if !util::read("/etc/shells").lines().any(|l| l == f) {
            let mut t = util::read("/etc/shells"); t.push_str(&format!("{f}\n"));
            if let Err(e) = util::write_file("/etc/shells", &t, 0o644) { c.warn(format!("could not add {f} to /etc/shells ({e}); chsh to fish will fail")); }
        }
    }
    Ok(())
}

/// Step `root_shell`: sets root's login shell to fish with `chsh`, which replaces a possibly backdoored
/// shell setup. Warns and leaves the shell alone if fish is missing or `chsh` fails.
pub fn root_shell(c: &Ctx) -> Result<(), String> {
    match cmd::find("fish") {
        None => c.warn("fish not installed, root shell left unchanged"),
        Some(f) => if !cmd::run("chsh", &["-s", &f, "root"]).ok { c.warn("could not set root shell to fish") },
    }
    Ok(())
}
