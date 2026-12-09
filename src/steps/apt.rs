//! Port of `step_remove_snap`, `step_start_background_upgrade` (now two apt steps) and the purge list.
//!
//! Registry steps provided: `snap` ([`remove_snap`]), `upgrade` ([`upgrade`]) and `purge` ([`purge`]).
//! All are registered with `apt = true`, and all need apt: under `--no-apt` (`c.no_pkg`) each reports what it
//! would do through [`Ctx::report_only`] and changes nothing.
//!
//! Touches: `snap`, `apt-cache`, `apt-get` (via [`crate::system::pkg::apt`]), `apt-mark hold snapd`,
//! `systemctl disable --now snapd*`, `umount -l /snap/*`, several snap data directories,
//! `/etc/apt/preferences.d/nosnap.pref`, and `<work>/skipped_security_upgrades`.
//! Package name lists come from [`crate::config`].
use crate::{infra::cmd, config as cf, ctx::Ctx, system::{boot, pkg}, infra::util};
use std::{collections::HashSet, fs};

/// Set once `snap list` times out: snapd is hung, so further snap calls would only burn their timeouts.
static SNAPD_HUNG: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Runs `snap` with a timeout; after the first timeout (exit 124) every later call fails immediately
/// with a synthetic result so a hung snapd costs one timeout, not dozens.
fn snap_cmd(args: &[&str], secs: u64) -> cmd::Out {
    use std::sync::atomic::Ordering::Relaxed;
    if SNAPD_HUNG.load(Relaxed) { return cmd::Out { ok: false, code: 124, text: "snapd is not responding, skipped".into() }; }
    let o = cmd::run_t("snap", args, secs);
    if o.code == 124 { SNAPD_HUNG.store(true, Relaxed); }
    o
}

/// Names of installed snaps (first column of `snap list`, header skipped); empty if snapd is hung or absent.
fn snaps() -> Vec<String> {
    snap_cmd(&["list"], 15).text.lines().skip(1).filter_map(|l| l.split_whitespace().next().map(String::from)).collect()
}

/// Step `snap`: removes snapd entirely, first migrating any snap on the scored-services list to an apt package.
///
/// Snaps matching [`cf::SCORED_SNAP_NAMES`] are installed from apt when an apt candidate exists (their data
/// is not copied, hence a warning). If one has no candidate, snapd is deliberately kept and the step fails
/// with `Err`, so a scored service is not destroyed. Otherwise all snaps are purged (apps first, then core
/// snaps, then snapd, retrying up to 3 rounds), snapd units are disabled, `/snap/*` mounts are lazily
/// unmounted, the package is purged and held, snap directories are deleted, and a pin file of priority -10
/// stops apt reinstalling it. If the purge fails, snapd is neither held nor pinned (that would only block its
/// security updates). Services of migrated snaps are restarted. snapd is removed because snaps
/// bypass dpkg ownership and apt hardening, and a snap daemon is a persistence vector.
///
/// # Errors
/// `Err` if a scored snap could not be migrated, or if a `snap` binary still exists afterwards.
pub fn remove_snap(c: &Ctx) -> Result<(), String> {
    let have_snapd = pkg::installed().iter().any(|p| p == "snapd");
    if c.no_pkg {
        if cmd::find("snap").is_some() || have_snapd {
            c.report_only(&format!("snap/snapd present, would migrate scored snaps to apt, remove all snaps and purge snapd. Snaps: {}", snaps().join(" ")));
        }
        return Ok(());
    }
    let mut migrated = vec![];
    if cmd::find("snap").is_some() {
        let mut keep = false;
        for s in snaps().into_iter().filter(|s| cf::SCORED_SNAP_NAMES.iter().any(|r| s.contains(r))) {
            let cand = cmd::run("apt-cache", &["policy", &s]).text.lines()
                .any(|l| l.trim().strip_prefix("Candidate:").is_some_and(|v| { let v = v.trim(); !v.is_empty() && !v.starts_with('(') }));
            if cand && pkg::apt(&["install", &s], 0).ok {
                c.warn(format!("migrated snap {s} to apt: copy its config/data manually"));
                migrated.push(s);
            } else { c.warn(format!("scored snap {s} has no apt equivalent: snapd NOT removed")); keep = true; }
        }
        if keep { return Err("scored snap kept".into()); }
        let core = |s: &String| s == "snapd" || s.starts_with("core") || s == "bare";
        for _ in 0..3 {
            let apps: Vec<String> = snaps().into_iter().filter(|s| !core(s)).collect();
            if apps.is_empty() { break; }
            for s in apps { snap_cmd(&["remove", "--purge", &s], 300); }
        }
        for s in snaps().into_iter().filter(|s| s != "snapd") { snap_cmd(&["remove", "--purge", &s], 300); }
        snap_cmd(&["remove", "--purge", "snapd"], 300);
        if SNAPD_HUNG.load(std::sync::atomic::Ordering::Relaxed) { c.warn("snapd did not answer `snap list`; snap removal was skipped and snapd is purged with apt instead"); }
    }
    cmd::run("systemctl", &["disable", "--now", "snapd.service", "snapd.socket", "snapd.seeded.service"]);
    let mut mounts: Vec<String> = util::read("/proc/mounts").lines().filter_map(|l| l.split_whitespace().nth(1)).filter(|m| m.starts_with("/snap/")).map(String::from).collect();
    mounts.sort(); mounts.reverse();
    for m in mounts { cmd::run("umount", &["-l", &m]); }
    pkg::apt(&["purge", "snapd"], 0);
    // a hold or a -10 pin on a snapd that is still installed would only block its security updates
    let purged = !pkg::installed().iter().any(|p| p == "snapd");
    if purged { cmd::run("apt-mark", &["hold", "snapd"]); }
    else { c.warn("apt purge of snapd failed: it is not held or pinned, so it keeps getting security updates"); }
    let mut dirs: Vec<String> = ["/snap", "/var/snap", "/var/lib/snapd", "/var/cache/snapd", "/root/snap"].iter().map(|s| s.to_string()).collect();
    for e in fs::read_dir("/home").into_iter().flatten().flatten() { dirs.push(format!("{}/snap", e.path().display())); }
    for d in dirs { let _ = fs::remove_dir_all(&d); }
    if purged {
        if let Err(e) = util::write_file("/etc/apt/preferences.d/nosnap.pref", "Package: snapd\nPin: release a=*\nPin-Priority: -10\n", 0o644) { c.warn(format!("could not write the snapd apt pin ({e}); apt may install snapd again")); }
    }
    for s in &migrated { cmd::run("systemctl", &["restart", s]); }
    if cmd::find("snap").is_some() { c.warn("snap binary still present"); return Err("snap remains".into()); }
    Ok(())
}

/// Packages an `apt-get -s` run would install or upgrade, each with whether the version comes from a -security
/// pocket.
fn simulated_installs(sim: &str) -> Vec<(String, bool)> {
    sim.lines().filter(|l| l.starts_with("Inst "))
        .filter_map(|l| l.split_whitespace().nth(1).map(|p| (p.to_string(), l.contains("-security")))).collect()
}

/// dpkg's log, which the upgrade reads back to see what happened in which order.
const DPKG_LOG: &str = "/var/log/dpkg.log";

/// What dpkg appended to its log after it was `start` bytes long, or `None` if that is unknown (unreadable, or
/// shorter than `start` because it was rotated).
fn dpkg_log_since(start: u64) -> Option<String> {
    let b = fs::read(DPKG_LOG).ok()?;
    b.get(usize::try_from(start).ok()?..).map(|t| String::from_utf8_lossy(t).into_owned())
}

/// True if a package is one of the upgrade targets: it matches [`cf::THREAT_PREFIXES`].
fn threat(p: &str) -> bool { cf::THREAT_PREFIXES.iter().any(|t| p.starts_with(t)) }

/// Step `upgrade`: targeted security upgrade only (no full upgrade). New kernels still need a reboot.
///
/// Pending `-security` updates are found by simulation (`apt-get -s`, using the current package lists).
/// Those matching `threat` are installed with `--only-upgrade`; the rest are written to
/// `<work>/skipped_security_upgrades` for the user.
///
/// Initramfs work is kept to one build per image. When a new `linux-image` is installed (and initramfs-tools
/// itself is not), the initramfs-tools trigger is held for the apt call
/// ([`boot::hold_initramfs_trigger`]), so `udev` or `kmod` in the same run no longer rebuilds an initrd the
/// kernel's hook has just built, or the running kernel's. dpkg's log of the run then decides whether the newest
/// initrd needs the one rebuild the trigger was for ([`boot::finish_held_upgrade`]). Initrds built during the
/// upgrade are recorded in the boot baseline ([`boot::adopt_upgrade_initrds`]).
///
/// # Errors
/// `Err` if the apt install fails.
pub fn upgrade(c: &Ctx) -> Result<(), String> {
    let sim = simulated_installs(&cmd::run("apt-get", &["-s", "--with-new-pkgs", "upgrade"]).text);
    let sec = sim.iter().filter(|p| p.1).map(|p| p.0.clone());
    let (tgt, skip): (Vec<String>, Vec<String>) = sec.partition(|p| threat(p));
    let _ = fs::write(c.work.join("skipped_security_upgrades"), skip.join("\n"));
    if c.no_pkg {
        c.report_only(&format!("targeted security upgrade skipped, pending (per current lists, no apt update run): {}", if tgt.is_empty() { "none".into() } else { tgt.join(" ") }));
        return Ok(());
    }
    if tgt.is_empty() { return Ok(()); }
    c.log(&format!("targeted security upgrade: {}", tgt.join(" ")));
    // unsafe-io skips per-file fsyncs: a big win for kernel unpacks, and a crash here means rerunning anyway
    let mut a = vec!["-o", "Dpkg::Options::=--force-unsafe-io", "install", "--only-upgrade"]; a.extend(tgt.iter().map(|s| s.as_str()));
    let new_kernel = tgt.iter().any(|p| p.starts_with("linux-image-"));
    let initrds_may_change = new_kernel || tgt.iter().any(|p| boot::initramfs_activator(p));
    let before = if initrds_may_change { boot::initrd_hashes() } else { Default::default() };
    // a conffile of initramfs-tools must not be upgraded while the hold is in it, so leave the trigger alone then
    let hold = if new_kernel && !sim.iter().any(|p| p.0.starts_with("initramfs-tools")) { boot::hold_initramfs_trigger(c) } else { None };
    let log_start = fs::metadata(DPKG_LOG).map(|m| m.len()).ok();
    let started = std::time::Instant::now();
    let o = pkg::apt(&a, 0);
    c.log(&o.text);
    report_slow_dpkg_steps(started.elapsed().as_secs());
    if let Some(h) = hold {
        drop(h);
        boot::finish_held_upgrade(c, log_start.and_then(dpkg_log_since).as_deref());
    }
    if initrds_may_change { boot::adopt_upgrade_initrds(c, &before); }
    if o.ok { Ok(()) } else { Err("targeted upgrade failed (see main.log)".into()) }
}

/// Writes the longest pauses of the dpkg run that just ended, from `/var/log/dpkg.log`, to `verbose.log` (tag
/// `dpkg-slow[upgrade]`). `run_secs` is how long the apt call took; only events within that window count.
///
/// apt is one opaque 200 to 400 s call in the other logs. dpkg timestamps every phase of every package, so this
/// shows where the time went (for example `status half-configured sssd-common` followed by a long wait). Silent
/// if the log cannot be read or nothing paused for 15 s or more.
fn report_slow_dpkg_steps(run_secs: u64) {
    let log = fs::read_to_string("/var/log/dpkg.log").unwrap_or_default();
    for (secs, what) in pkg::slowest_dpkg_steps(&log, run_secs as i64 + 30, 15, 6) {
        crate::infra::vlog::write("dpkg-slow[upgrade]", &format!("{secs}s: {what}"));
    }
}
/// Step `purge`: purges installed packages from [`cf::PURGE_PACKAGES`] (unscored remote-access tools), then
/// runs `apt autoremove --purge`. Runs after the upgrade. Failure to purge only warns.
///
/// Both runs are simulated first (`apt-get -s`). If one would also remove a package matching
/// [`cf::SCORED_PACKAGES`] it is skipped with a warning, the same guard the `schedulers` step has. Other
/// collateral removals (for example `ubuntu-minimal`, which depends on `telnet`) go ahead and are reported. A
/// simulation that fails also skips the run, since nothing is known about what it would remove.
pub fn purge(c: &Ctx) -> Result<(), String> {
    let inst: HashSet<String> = pkg::installed().into_iter().collect();
    let targets: Vec<&str> = cf::PURGE_PACKAGES.iter().copied().filter(|p| inst.contains(*p)).collect();
    if c.no_pkg {
        if !targets.is_empty() { c.report_only(&format!("unscored remote-access packages installed, would purge: {}", targets.join(" "))); }
        return Ok(());
    }
    if !targets.is_empty() {
        let requested: Vec<String> = targets.iter().map(|s| s.to_string()).collect();
        let mut sim = vec!["-s", "purge"]; sim.extend(targets.iter());
        match collateral(&sim, &requested) {
            Err(why) => c.warn(format!("PURGE: remote-access packages NOT purged, {why}")),
            Ok((scored, _)) if !scored.is_empty() => c.warn(format!("PURGE: remote-access packages NOT purged, it would also remove scored/auth packages: {}", scored.join(" "))),
            Ok((_, extras)) => {
                let mut a = vec!["purge"]; a.extend(targets.iter());
                let o = pkg::apt(&a, 0); c.log(&o.text);
                if !o.ok { c.warn("purge of remote-access packages failed (see main.log)"); }
                else if !extras.is_empty() { c.warn(format!("PURGE: also removed (they depended on the purged packages): {}", extras.join(" "))); }
            }
        }
    }
    // autoremove can take packages a scored service pulled in automatically, so it gets the same check
    match collateral(&["-s", "autoremove", "--purge"], &[]) {
        Err(why) => c.warn(format!("PURGE: autoremove NOT run, {why}")),
        Ok((scored, _)) if !scored.is_empty() => c.warn(format!("PURGE: autoremove NOT run, it would remove scored/auth packages: {}", scored.join(" "))),
        Ok((_, extras)) => {
            let o = pkg::apt(&["autoremove", "--purge"], 0); c.log(&o.text);
            if !extras.is_empty() { c.log(&format!("autoremove removed: {}", extras.join(" "))); }
        }
    }
    Ok(())
}

/// `pkg::simulate_collateral` with the scored list ([`cf::SCORED_PACKAGES`]).
///
/// # Errors
/// A reason string if the simulation failed or could not be read, because then nothing is known about what would
/// be removed.
fn collateral(args: &[&str], requested: &[String]) -> Result<(Vec<String>, Vec<String>), String> {
    pkg::simulate_collateral(args, requested, cf::SCORED_PACKAGES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_packages_are_all_targets_because_the_metapackages_pull_them_in_anyway() {
        for p in ["linux-image-5.15.0-208-generic", "linux-modules-5.15.0-208-generic", "linux-image-generic", "linux-generic", "linux-headers-generic", "linux-headers-5.15.0-208"] {
            assert!(threat(p), "{p}");
        }
    }

    #[test]
    fn simulation_lists_every_install_and_marks_the_security_ones() {
        let sim = "\
Inst udev [249.11-0ubuntu3.22] (249.11-0ubuntu3.23 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
Inst linux-image-5.15.0-208-generic (5.15.0-208.218 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
Inst initramfs-tools [0.140ubuntu13.4] (0.140ubuntu13.5 Ubuntu:22.04/jammy-updates [all])
Conf udev (249.11-0ubuntu3.23 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
";
        assert_eq!(simulated_installs(sim), [("udev".to_string(), true), ("linux-image-5.15.0-208-generic".into(), true), ("initramfs-tools".into(), false)]);
    }

    #[test]
    fn ordinary_security_updates_are_targets_only_when_on_the_threat_list() {
        for p in ["openssl", "libssl3", "sudo", "sssd-common", "apache2-bin", "python3.10"] { assert!(threat(p), "{p}"); }
        for p in ["htop", "libreoffice-core", "fonts-dejavu-core", "tzdata"] { assert!(!threat(p), "{p}"); }
    }
}
