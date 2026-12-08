//! P3 persistence sweep (weakness 8). Report-only: unpackaged files in places that execute or load code.
//!
//! Registry step `persistence` (after `network_recheck`; no apt). Reads systemd unit directories, `ld.so.conf*`,
//! udev rules, boot/login script directories, Python startup hooks (`.pth`, `sitecustomize.py`,
//! `usercustomize.py`) and per-user login hooks (ssh rc, zsh, fish, autostart, user systemd). Nothing is
//! modified; every hit is a [`Ctx::warn`] prefixed `PERSIST[tag]`. "Unpackaged" means not in the dpkg
//! ownership index ([`Ctx::is_owned`]). [`unpackaged`] is also reused by [`crate::system::boot`].
use crate::{ctx::Ctx, infra::util};
use std::{fs, path::Path};

/// Warns about every non-symlink file under `dir` that no package owns, tagged `PERSIST[tag]`.
///
/// Symlinks are skipped because systemd `wants/` and mask links are legitimate. For each hit, up to two
/// lines starting with one of the `grep` prefixes (e.g. `Exec`) are appended to the message.
pub fn unpackaged(c: &Ctx, dir: &str, tag: &str, grep: &[&str]) {
    for p in util::walk(dir) {
        if fs::symlink_metadata(&p).map_or(true, |m| m.file_type().is_symlink()) { continue; } // masks and wants links
        let s = p.display().to_string();
        if c.is_owned(&s) { continue; }
        let hits: Vec<String> = util::read(&s).lines().map(str::trim).filter(|l| grep.iter().any(|g| l.starts_with(g))).take(2).map(String::from).collect();
        c.warn(format!("PERSIST[{tag}]: unpackaged {s}{}", if hits.is_empty() { String::new() } else { format!(" ({})", hits.join(" | ")) }));
    }
}

/// Runs the whole persistence sweep; always `Ok`. Report-only. Rebuilds the ownership index first, because
/// packages installed earlier in the run would otherwise look unpackaged.
pub fn run(c: &Ctx) -> Result<(), String> {
    c.reindex(); // packages installed earlier in this run (fish, nftables, ...) must count as owned, or their files are flagged
    for d in ["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/etc/systemd/user", "/etc/systemd/network"] { unpackaged(c, d, "systemd", &["Exec"]); }
    unpackaged(c, "/etc/ld.so.conf.d", "ld", &[]);
    if Path::new("/etc/ld.so.conf").exists() && !c.is_owned("/etc/ld.so.conf") { c.warn("PERSIST[ld]: unpackaged /etc/ld.so.conf"); }
    for d in ["/etc/udev/rules.d", "/usr/lib/udev/rules.d"] { unpackaged(c, d, "udev", &["RUN", "PROGRAM"]); }
    for d in ["/etc/modules-load.d", "/etc/init.d", "/etc/update-motd.d", "/etc/xdg/autostart", "/etc/fish", "/etc/apparmor.d/local", "/etc/pm"] { unpackaged(c, d, "boot/login", &[]); }
    for f in ["/etc/rc.local", "/etc/modules", "/etc/environment.d"] { if Path::new(f).exists() && !c.is_owned(f) && !util::read(f).trim().is_empty() { c.warn(format!("PERSIST[boot]: {f} has content")); } }
    // python startup hooks
    for base in ["/usr/lib", "/usr/local/lib"] {
        for e in fs::read_dir(base).into_iter().flatten().flatten() {
            if !e.file_name().to_string_lossy().starts_with("python") { continue; }
            for p in util::walk(&e.path().to_string_lossy()) {
                let n = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                let s = p.display().to_string();
                if (n.ends_with(".pth") || n == "sitecustomize.py" || n == "usercustomize.py") && !c.is_owned(&s) { c.warn(format!("PERSIST[python]: unpackaged startup hook {s}")); }
            }
        }
    }
    // per-user login hooks beyond bash (bash rc files are reset in shell.rs)
    let mut homes = vec!["/root".to_string()];
    for e in fs::read_dir("/home").into_iter().flatten().flatten() { homes.push(e.path().display().to_string()); }
    for h in homes {
        for f in [".ssh/rc", ".ssh/environment", ".zshrc", ".zprofile", ".xprofile", ".pam_environment", ".config/fish/config.fish", ".config/environment.d", ".config/autostart", ".config/systemd/user"] {
            let p = format!("{h}/{f}");
            if fs::symlink_metadata(&p).is_ok() { c.warn(format!("PERSIST[user]: {p} exists, review")); }
        }
    }
    Ok(())
}
