//! Bootloader verification and scheduler removal. Ports of megascript's `step_check_bootloader` and
//! `step_remove_schedulers`.
//!
//! Registry steps: `bootloader` ([`bootloader`], after `integrity`, no apt flag) and `schedulers`
//! ([`schedulers`], after `snap`, uses apt). `upgrade` waits for both.
//!
//! ## Bootloader
//! Verifies packages matching [`crate::config::BOOT_PREFIXES`] with dpkg md5sums and reinstalls them if they
//! fail (or only reports under `--no-apt`). Then strips `init=`, `rd.break*`, `systemd.unit=` and `single` from
//! `GRUB_CMDLINE*` in `/etc/default/grub`, flags suspicious `/etc/grub.d` scripts, and calls
//! [`crate::system::boot::boot_rebuild`], which runs `update-grub`/`update-initramfs` only when content hashes
//! show it is needed. Reinstall happens *before* the rebuild so the rebuild uses verified files.
//!
//! ## Schedulers (cron, at, anacron, systemd timers)
//! Archive layout under root's home (from `/etc/passwd`, default `/root`):
//! `scheduled_jobs_archive/<YYYYmmdd-HHMMSS>/files/...` (original paths preserved via `cp -a --parents`) and
//! `scheduled_jobs_archive/<timestamp>/JOBS_SUMMARY.txt`; all are mode 0700/0600. Order of operations:
//! 1. write the summary while cron and atd still run (cron entries, `cron.*` listings, `atq`/`at -c`, timers, linger);
//! 2. archive [`crate::config::SCHED_PATHS`], linger state and custom `.timer` files with their services;
//! 3. stop and disable [`crate::config::SCHED_UNITS`];
//! 4. delete custom timers and linger files, mask every other timer not in [`crate::config::KEEP_TIMERS`];
//! 5. delete the job data (the archive keeps copies);
//! 6. purge [`crate::config::SCHED_PKGS`] unless an `apt-get -s purge` simulation shows that a package matching
//!    [`crate::config::SCORED_PACKAGES`] would also be removed; on success pin them to priority -10;
//! 7. lock the [`crate::config::SCHED_BINS`] binaries and warn if `crontab`/`at`/`atd`/`cron` remain executable.
//!
//! Rationale: scheduled jobs are the most common persistence and re-infection mechanism.
use crate::{infra::cmd, config as cf, ctx::Ctx, system::pkg, infra::util};
use std::{fs, path::Path};

/// Installed packages whose name starts with one of [`crate::config::BOOT_PREFIXES`] (grub, kernel, initramfs...).
fn boot_pkgs() -> Vec<String> { pkg::installed_matching(|p| cf::BOOT_PREFIXES.iter().any(|x| p.starts_with(x))) }
/// Joins the first five changed files of a tamper result with `;` for log messages.
fn first5(v: &[(String, Vec<String>)]) -> String { v.iter().flat_map(|x| x.1.iter()).take(5).cloned().collect::<Vec<_>>().join(";") }

/// Removes boot-hijack kernel parameters from the quoted value of one `GRUB_CMDLINE*` line. Lines without a
/// quoted value are returned unchanged. `init=`/`rd.break`/`systemd.unit=`/`single` give a root shell at boot.
fn strip_params(line: &str) -> String {
    // drop init=, rd.break*, systemd.unit= and "single" inside the quoted value
    let (Some(a), Some(b)) = (line.find('"'), line.rfind('"')) else { return line.to_string() };
    if a >= b { return line.to_string(); }
    let kept: Vec<&str> = line[a + 1..b].split_whitespace()
        .filter(|w| !(w.starts_with("init=") || w.starts_with("rd.break") || w.starts_with("systemd.unit=") || *w == "single")).collect();
    format!("{}\"{}\"{}", &line[..a], kept.join(" "), &line[b + 1..])
}

/// Verifies and, if needed, reinstalls boot packages, cleans `/etc/default/grub`, then triggers
/// [`crate::system::boot::boot_rebuild`] and re-checks `/boot/grub/grub.cfg`.
///
/// Rewrites `/etc/default/grub` and chowns `grub.cfg` to root. Warns `UNFIXABLE` if files still fail
/// verification after a reinstall. Always returns `Ok`.
pub fn bootloader(c: &Ctx) -> Result<(), String> {
    let pk = boot_pkgs();
    let bad = pkg::tampered(&pk);
    let mut reinstalled = false;
    if !bad.is_empty() {
        if c.no_pkg { c.report_only(&format!("bootloader/kernel files failed verification, would reinstall: {} (changed: {})", pk.join(" "), first5(&bad))); }
        else {
            c.warn("bootloader/kernel files failed verification, reinstalling");
            pkg::prepare_apt(c);
            let mut a = vec!["--reinstall", "install"]; a.extend(pk.iter().map(|s| s.as_str()));
            c.log(&pkg::apt(&a, 0).text);
            reinstalled = true;
        }
    }
    let orig = util::read("/etc/default/grub");
    let g: String = orig.lines().map(|l| if l.trim_start().starts_with("GRUB_CMDLINE") { strip_params(l) } else { l.to_string() }).map(|l| l + "\n").collect();
    // only rewrite when a parameter was actually stripped; an unreadable or blank file is left alone
    if !orig.trim().is_empty() && g.trim_end() != orig.trim_end() { let _ = util::write_file("/etc/default/grub", &g, 0o644); }
    for f in util::walk("/etc/grub.d") {
        let t = util::read(&f.to_string_lossy());
        if t.contains("init=/") || t.contains("rd.break") { c.warn(format!("suspicious grub.d script: {}", f.display())); }
    }
    let _ = cmd::run("chown", &["root:root", "/boot/grub/grub.cfg"]);
    crate::system::boot::boot_rebuild(c); // update-grub / update-initramfs only when needed
    let cfg = util::read("/boot/grub/grub.cfg");
    if cfg.contains("init=/") || cfg.contains("rd.break") || cfg.contains("systemd.unit=") { c.warn("grub.cfg still has suspicious kernel params"); }
    if reinstalled {
        let bad = pkg::tampered(&boot_pkgs());
        if !bad.is_empty() { c.warn(format!("UNFIXABLE bootloader tampering, inspect manually: {}", first5(&bad))); }
    }
    Ok(())
}

/// The service unit that goes with a timer unit path: the same path with the trailing `.timer` replaced by
/// `.service`. Only the extension changes (a directory such as `/etc/x.timer.d/` is left alone). A path that
/// does not end in `.timer` is returned unchanged.
fn service_for(timer: &str) -> String {
    timer.strip_suffix(".timer").map_or_else(|| timer.to_string(), |base| format!("{base}.service"))
}

/// Copies `p` (if it exists, symlinks included) into `files_dir`, keeping its absolute path via `cp -a --parents`.
fn archive(files_dir: &str, p: &str) {
    if fs::symlink_metadata(p).is_ok() { cmd::run("cp", &["-a", "--parents", p, files_dir]); }
}

/// Archives, disables and removes every scheduler; see the module docs for the archive layout and step order.
///
/// # Errors
/// `Err` only if the archive directory cannot be created, in which case nothing is deleted. Other failures
/// are ignored or warned about (a failed purge leaves the daemons masked and binaries locked).
pub fn schedulers(c: &Ctx) -> Result<(), String> {
    let home = util::read("/etc/passwd").lines().find_map(|l| { let f: Vec<&str> = l.split(':').collect(); (f.first() == Some(&"root")).then(|| f.get(5).unwrap_or(&"/root").to_string()) }).unwrap_or("/root".into());
    let ts = cmd::run("date", &["+%Y%m%d-%H%M%S"]).text.trim().to_string();
    let top = format!("{home}/scheduled_jobs_archive");
    let dir = format!("{top}/{ts}");
    let files = format!("{dir}/files");
    fs::create_dir_all(&files).map_err(|e| e.to_string())?;
    for d in [&top, &dir, &files] { let _ = fs::set_permissions(d, std::os::unix::fs::PermissionsExt::from_mode(0o700)); }

    // 1. summary while atd/cron still run
    let mut sum = String::from("== Active cron-style entries ==\n");
    let mut entries = 0;
    let mut roots: Vec<String> = ["/etc/crontab", "/etc/anacrontab", "/etc/fcrontab"].iter().map(|s| s.to_string()).collect();
    for d in ["/etc/cron.d", "/var/spool/cron", "/var/spool/incron", "/var/spool/fcron", "/etc/incron.d"] { roots.extend(util::walk(d).iter().map(|p| p.display().to_string())); }
    for f in &roots { for l in util::read(f).lines() {
        let t = l.trim(); if t.is_empty() || t.starts_with('#') { continue; }
        entries += 1; sum.push_str(&format!("{f}:{l}\n"));
    } }
    for d in ["hourly", "daily", "weekly", "monthly", "yearly"] { sum.push_str(&format!("\n== /etc/cron.{d} ==\n{}", cmd::run("ls", &["-l", &format!("/etc/cron.{d}")]).text)); }
    let atq = cmd::run("atq", &[]).text;
    sum.push_str(&format!("\n== atq ==\n{atq}\n== at jobs ==\n"));
    for id in atq.lines().filter_map(|l| l.split_whitespace().next()) { sum.push_str(&format!("--- at job {id}\n{}", cmd::run("at", &["-c", id]).text)); }
    sum.push_str(&format!("\n== systemd timers ==\n{}\n== linger ==\n{}", cmd::run("systemctl", &["list-timers", "--all", "--no-pager"]).text, cmd::run("ls", &["-l", "/var/lib/systemd/linger"]).text));
    let sf = format!("{dir}/JOBS_SUMMARY.txt");
    let _ = util::write_file(&sf, &sum, 0o600);

    for p in cf::SCHED_PATHS { archive(&files, p); }
    archive(&files, "/var/lib/systemd/linger");

    // custom (non-symlink) timers
    let mut tdirs: Vec<String> = ["/etc/systemd/system", "/run/systemd/system", "/etc/systemd/user", "/usr/local/lib/systemd/system", "/root/.config/systemd/user"].iter().map(|s| s.to_string()).collect();
    for e in fs::read_dir("/home").into_iter().flatten().flatten() { tdirs.push(format!("{}/.config/systemd/user", e.path().display())); }
    let mut timers = vec![];
    for d in &tdirs { for f in util::walk(d) { if f.extension().is_some_and(|x| x == "timer") { timers.push(f); } } }
    for t in &timers {
        let s = t.to_string_lossy().into_owned();
        archive(&files, &s);
        archive(&files, &service_for(&s));
        if let Some(u) = util::read(&s).lines().find_map(|l| l.strip_prefix("Unit=")) { archive(&files, &format!("{}/{u}", t.parent().unwrap().display())); }
    }
    c.warn(format!("SCHEDULERS: jobs archived to {dir} (JOBS_SUMMARY.txt lists every entry), {entries} active cron-style entries, {} custom timer files. Review for persistence.", timers.len()));

    // 2. daemons
    util::kill_units(cf::SCHED_UNITS);
    // 3. custom timers removed, then all timers except the keep list
    for t in &timers { let _ = fs::remove_file(t); }
    if let Ok(rd) = fs::read_dir("/var/lib/systemd/linger") { for e in rd.flatten() { let _ = fs::remove_file(e.path()); } }
    let mut names = std::collections::BTreeSet::new();
    for o in [cmd::run("systemctl", &["list-unit-files", "--type=timer", "--no-legend", "--plain", "--no-pager"]),
              cmd::run("systemctl", &["list-units", "--all", "--type=timer", "--no-legend", "--plain", "--no-pager"])] {
        for l in o.text.lines() { if let Some(n) = l.split_whitespace().next() { if n.ends_with(".timer") && !n.contains("@.") { names.insert(n.to_string()); } } }
    }
    let doomed: Vec<&str> = names.iter().map(|n| n.as_str()).filter(|n| !cf::KEEP_TIMERS.contains(n)).collect();
    util::mask_units(&doomed);
    // 4. delete job data (archive holds copies)
    for p in cf::SCHED_PATHS { let _ = if Path::new(p).is_dir() { fs::remove_dir_all(p) } else { fs::remove_file(p) }; }

    // 5. purge packages if no scored package would go with them
    let sp = pkg::installed_matching(|p| cf::SCHED_PKGS.contains(&p));
    if !sp.is_empty() {
        if c.no_pkg { c.report_only(&format!("scheduler packages installed, would purge: {}", sp.join(" "))); }
        else {
            let mut a = vec!["-s", "purge"]; a.extend(sp.iter().map(|s| s.as_str()));
            match pkg::simulate_collateral(&a, &sp, cf::SCORED_PACKAGES) {
                Err(why) => c.warn(format!("SCHEDULERS: purge SKIPPED, {why}. Daemons masked and binaries disabled instead.")),
                Ok((blocked, _)) if !blocked.is_empty() => c.warn(format!("SCHEDULERS: purge SKIPPED, it would also remove scored/auth packages: {}. Daemons masked and binaries disabled instead.", blocked.join(" "))),
                Ok((_, extras)) => {
                    let mut a = vec!["purge"]; a.extend(sp.iter().map(|s| s.as_str()));
                    if !pkg::apt(&a, 0).ok { c.warn(format!("SCHEDULERS: apt purge of {} failed (see main.log)", sp.join(" "))); }
                    if !extras.is_empty() { c.warn(format!("SCHEDULERS: purge also removed: {}", extras.join(" "))); }
                    if let Err(e) = util::write_file("/etc/apt/preferences.d/noscheduler.pref", &format!("Package: {}\nPin: release a=*\nPin-Priority: -10\n", cf::SCHED_PKGS.join(" ")), 0o644) { c.warn(format!("SCHEDULERS: could not write the scheduler apt pin ({e}); apt may install them again")); }
                }
            }
        }
    }
    // 6. binaries
    for b in cf::SCHED_BINS { if let Some(p) = cmd::find(b) { util::lock_binary(c, &p); } }
    for b in ["crontab", "at", "atd", "cron"] {
        if let Some(p) = cmd::find(b) {
            if fs::metadata(&p).is_ok_and(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111 != 0) { c.warn(format!("SCHEDULERS: {b} still executable")); }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_params_removes_the_dangerous_parameters() {
        let l = r#"GRUB_CMDLINE_LINUX_DEFAULT="quiet init=/bin/sh splash rd.break=pre-mount systemd.unit=rescue.target single""#;
        assert_eq!(strip_params(l), r#"GRUB_CMDLINE_LINUX_DEFAULT="quiet splash""#);
    }

    #[test]
    fn strip_params_keeps_similar_looking_words() {
        let l = r#"GRUB_CMDLINE_LINUX="console=tty0 singleton initramfs.x""#;
        assert_eq!(strip_params(l), l);
    }

    #[test]
    fn strip_params_keeps_text_outside_the_quotes() {
        let l = r#"GRUB_CMDLINE_LINUX="init=/bin/sh quiet" # emergency"#;
        assert_eq!(strip_params(l), r#"GRUB_CMDLINE_LINUX="quiet" # emergency"#);
    }

    #[test]
    fn strip_params_leaves_unquoted_lines_alone() {
        assert_eq!(strip_params("GRUB_CMDLINE_LINUX=quiet"), "GRUB_CMDLINE_LINUX=quiet");
        assert_eq!(strip_params("GRUB_CMDLINE_LINUX=\""), "GRUB_CMDLINE_LINUX=\"");
    }

    #[test]
    fn service_for_replaces_only_the_extension() {
        assert_eq!(service_for("/etc/systemd/system/backup.timer"), "/etc/systemd/system/backup.service");
        assert_eq!(service_for("/etc/x.timer.d/backup.timer"), "/etc/x.timer.d/backup.service");
        assert_eq!(service_for("/etc/systemd/system/backup.service"), "/etc/systemd/system/backup.service");
    }
}
