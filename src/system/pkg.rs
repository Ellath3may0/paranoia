//! Native dpkg helpers: installed list, owned-path index, md5sums verification, and serialised apt-get calls.
//!
//! Package knowledge is read straight from dpkg's files instead of running `dpkg -l`, `dpkg -S` or
//! `dpkg --verify`, which is faster and does not depend on a trustworthy `PATH` or on lock availability:
//!
//! - **Installed list**: [`installed`] parses `/var/lib/dpkg/status` and keeps stanzas whose files are
//!   installed, including packages on hold.
//! - **Owned-path index**: [`build_owned_index`] unions every `/var/lib/dpkg/info/*.list` into a set of
//!   paths with a leading `/usr` removed (merged-`/usr` normalisation). [`crate::ctx::Ctx`] caches it and
//!   answers [`crate::ctx::Ctx::is_owned`].
//! - **Verification**: [`verify`] and [`tampered`] compare files with `/var/lib/dpkg/info/<pkg>.md5sums`.
//!   Conffiles are not in md5sums and docs/man/locale paths are skipped. md5 here is only dpkg's own
//!   format; it detects accidental or naive changes, not an attacker who also rewrote the md5sums file.
//!   Hashes of our own baseline use sha256 ([`sha256_bytes`], [`sha256_file`]).
//!
//! Apt side: [`apt`] and [`apt_quick`] run `apt-get` through [`crate::infra::cmd::run_t`] while holding a
//! process-wide lock taken **per call**, not per step, so one step's non-apt work can overlap another's
//! apt call but two apt-get processes of ours never run together. [`prepare_apt`] is called before apt steps
//! to clear background apt jobs and an interrupted dpkg. [`update_once`] throttles `apt-get update` to once
//! per 15 minutes of this run.
use md5::{Digest, Md5};
use sha2::Sha256;
use crate::infra::cmd;
use std::{collections::HashSet, fs::File, io::Read, sync::Mutex, time::{Duration, Instant}};

/// Directory holding dpkg's per-package `.list` and `.md5sums` files.
const INFO: &str = "/var/lib/dpkg/info";
/// dpkg's diversion database.
const DIVERSIONS: &str = "/var/lib/dpkg/diversions";

/// One dpkg diversion: `from` is moved aside to `to`. `by` is the diverting package, or `None` for a local
/// diversion an admin made with `dpkg-divert --local`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diversion {
    /// The path the diverted package's file would be installed at.
    pub from: String,
    /// Where that file is installed instead.
    pub to: String,
    /// The diverting package, `None` for a local diversion.
    pub by: Option<String>,
}

/// Every diversion in `/var/lib/dpkg/diversions` (empty if it is missing).
pub fn diversions() -> Vec<Diversion> { diversions_in(&std::fs::read_to_string(DIVERSIONS).unwrap_or_default()) }

/// Parses dpkg diversions text: groups of three lines (from, to, diverting package or `:` for local). A
/// trailing incomplete group is ignored.
fn diversions_in(t: &str) -> Vec<Diversion> {
    let l: Vec<&str> = t.lines().collect();
    l.as_chunks::<3>().0.iter().map(|[f, t, b]| Diversion { from: (*f).into(), to: (*t).into(), by: (*b != ":").then(|| (*b).into()) }).collect()
}

/// `p` with a leading `/usr` stripped, so merged-`/usr` aliases compare equal.
fn unmerged(p: &str) -> &str { p.strip_prefix("/usr").filter(|_| p.starts_with("/usr/")).unwrap_or(p) }

/// Build the set of every path shipped by an installed package, from all `*.list` files.
///
/// A leading `/usr` is stripped (`/usr/bin/ls` becomes `/bin/ls`) so merged-`/usr` aliases compare equal;
/// match [`crate::ctx::Ctx::is_owned`], which normalises the query the same way. Unreadable files and an
/// unreadable directory are skipped, giving a smaller (possibly empty) set rather than an error.
///
/// The moved-to path of a diversion made by a package also counts as owned (when the diverted path does),
/// e.g. `/sbin/initctl.distrib`. Local diversions (`dpkg-divert --local`) do not.
pub fn build_owned_index() -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(rd) = std::fs::read_dir(INFO) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "list") {
                if let Ok(t) = std::fs::read_to_string(&p) {
                    for l in t.lines() { set.insert(unmerged(l).to_string()); }
                }
            }
        }
    }
    // a package's diversion moves another package's file aside, so the moved-to path holds packaged content
    for d in diversions() { if d.by.is_some() && set.contains(unmerged(&d.from)) { set.insert(unmerged(&d.to).to_string()); } }
    set
}

/// Names of installed packages, from `/var/lib/dpkg/status`: any package whose files are
/// installed and configured, including ones on hold or marked for removal. A missing file gives an
/// empty list.
pub fn installed() -> Vec<String> { installed_in(&std::fs::read_to_string("/var/lib/dpkg/status").unwrap_or_default()) }

/// Names of the packages in dpkg status text `t` whose files are installed and configured: the third word of
/// `Status:` is `installed`, `triggers-pending` or `triggers-awaited`, whatever the selection. So packages on
/// hold (`hold ok installed`) and ones marked for removal (`deinstall ok installed`) count, as their files are on
/// disk. Stanzas are blank-line separated. Multi-arch packages are returned by bare `Package:` name, without the
/// `:arch` suffix.
fn installed_in(t: &str) -> Vec<String> {
    let mut out = vec![];
    for stanza in t.split("\n\n") {
        let (mut name, mut ok) = (None, false);
        for l in stanza.lines() {
            if let Some(n) = l.strip_prefix("Package: ") { name = Some(n.trim().to_string()); }
            if let Some(st) = l.strip_prefix("Status: ") {
                ok = matches!(st.split_whitespace().nth(2), Some("installed" | "triggers-pending" | "triggers-awaited"));
            }
        }
        if let (Some(n), true) = (name, ok) { out.push(n); }
    }
    out
}

/// Installed package names (see [`installed`]) for which the predicate `f` is true.
pub fn installed_matching(f: impl Fn(&str) -> bool) -> Vec<String> {
    installed().into_iter().filter(|p| f(p)).collect()
}

/// Lowercase hex md5 of the file at `p`, or `None` if it cannot be opened or read.
pub fn md5_file(p: &str) -> Option<String> { md5_of(p) }
/// Streaming md5 of a file (64 KiB buffer); `None` on any open or read error.
fn md5_of(p: &str) -> Option<String> {
    let mut f = File::open(p).ok()?;
    let mut h = Md5::new();
    let mut b = [0u8; 65536];
    loop {
        let n = f.read(&mut b).ok()?;
        if n == 0 { break; }
        h.update(&b[..n]);
    }
    Some(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Locate the md5sums file of `pkg`: `<pkg>.md5sums`, else the multi-arch `<pkg>:<arch>.md5sums`.
fn md5sums_path(pkg: &str) -> Option<String> { info_path(pkg, "md5sums") }

/// Locate one of dpkg's control files for an installed package (`ext` is `md5sums`, `postinst`, `triggers`, ...):
/// `<pkg>.<ext>`, else the multi-arch `<pkg>:<arch>.<ext>`. `None` if the package has no such file.
pub fn info_path(pkg: &str, ext: &str) -> Option<String> {
    let exact = format!("{INFO}/{pkg}.{ext}");
    if std::path::Path::new(&exact).exists() { return Some(exact); }
    let (prefix, suffix) = (format!("{pkg}:"), format!(".{ext}"));
    std::fs::read_dir(INFO).ok()?.flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.starts_with(&prefix) && n.ends_with(&suffix))
        .map(|n| format!("{INFO}/{n}"))
}

/// Returns "changed /path" or "missing /path" lines. Conffiles are not in md5sums (same as `dpkg --verify` minus ' c ').
///
/// Paths under `/usr/share/{doc,man,info,locale,lintian}/` are skipped. A path that exists but cannot be read
/// is reported as "changed". An md5sums file that cannot be read is reported as "unreadable". A missing or
/// empty md5sums file is reported only if the package ships a regular file that is not a conffile (see
/// `unverifiable`): dpkg writes md5sums for every such package, so deleting it would otherwise hide tampering.
pub fn verify(pkg: &str) -> Vec<String> {
    let Some(f) = md5sums_path(pkg) else { return unverifiable(pkg) };
    let Ok(t) = std::fs::read_to_string(&f) else { return vec![format!("unreadable {f}")] };
    if t.trim().is_empty() { return unverifiable(pkg); }
    let mut bad = vec![];
    for l in t.lines() {
        let Some((hash, rel)) = l.split_once("  ") else { continue };
        let path = format!("/{rel}");
        if ["/usr/share/doc/", "/usr/share/man/", "/usr/share/info/", "/usr/share/locale/", "/usr/share/lintian/"]
            .iter().any(|p| path.starts_with(p)) { continue; }
        if std::fs::symlink_metadata(&path).is_err() { bad.push(format!("missing {path}")); continue; }
        if md5_of(&path).as_deref() != Some(hash) { bad.push(format!("changed {path}")); }
    }
    bad
}

/// Why `pkg`, which has no usable md5sums, cannot be verified: one "no md5sums" line naming a regular file it
/// ships that is not a conffile, or nothing if it ships none (metapackages, conffile-only packages, or a
/// package dpkg does not list).
fn unverifiable(pkg: &str) -> Vec<String> {
    let read = |ext| info_path(pkg, ext).and_then(|f| std::fs::read_to_string(f).ok()).unwrap_or_default();
    let is_file = |p: &str| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file());
    first_unverified_file(&read("list"), &read("conffiles"), is_file)
        .map(|p| vec![format!("no md5sums for {p} (md5sums deleted or emptied?)")]).unwrap_or_default()
}

/// The first path of dpkg file list `list` that is not in `conffiles` and that `is_file` accepts.
fn first_unverified_file<'a>(list: &'a str, conffiles: &str, is_file: impl Fn(&str) -> bool) -> Option<&'a str> {
    let conf: std::collections::HashSet<&str> = conffiles.lines().filter_map(|l| l.split_whitespace().next()).collect(); // newer dpkg may append flags
    list.lines().map(str::trim).find(|p| !p.is_empty() && !conf.contains(p) && is_file(p))
}

/// Parallel verify. Returns (package, every bad file) for each failing package.
///
/// Splits `pkgs` into one chunk per CPU and runs [`verify`] on scoped threads. The result is sorted by
/// package name. Note the per-package list is the full [`verify`] output, not truncated here.
pub fn tampered(pkgs: &[String]) -> Vec<(String, Vec<String>)> {
    let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2);
    let chunk = pkgs.len().div_ceil(n).max(1);
    let mut out = vec![];
    std::thread::scope(|s| {
        let hs: Vec<_> = pkgs.chunks(chunk).map(|c| s.spawn(move || {
            c.iter().filter_map(|p| { let b = verify(p); (!b.is_empty()).then(|| (p.clone(), b)) }).collect::<Vec<_>>()
        })).collect();
        for h in hs { if let Ok(mut v) = h.join() { out.append(&mut v); } }
    });
    out.sort();
    out
}

/// Warns about every non-symlink file under `dir` that no package owns, tagged `PERSIST[tag]`.
///
/// Symlinks are skipped because systemd `wants/` and mask links are legitimate. For each hit, up to two
/// lines starting with one of the `grep` prefixes (e.g. `Exec`) are appended to the message. Used by
/// [`crate::steps::persist`] and by [`crate::system::boot::audit_boot_inputs`]. It lives in this layer so
/// `system::boot` can use it without calling up into `steps`.
pub fn unpackaged(c: &crate::ctx::Ctx, dir: &str, tag: &str, grep: &[&str]) {
    use crate::infra::util;
    for p in util::walk(dir) {
        if std::fs::symlink_metadata(&p).map_or(true, |m| m.file_type().is_symlink()) { continue; } // masks and wants links
        let s = p.display().to_string();
        if c.is_owned(&s) { continue; }
        let hits: Vec<String> = util::read(&s).lines().map(str::trim).filter(|l| grep.iter().any(|g| l.starts_with(g))).take(2).map(String::from).collect();
        c.warn(format!("PERSIST[{tag}]: unpackaged {s}{}", if hits.is_empty() { String::new() } else { format!(" ({})", hits.join(" | ")) }));
    }
}

/// Names of the packages a simulated apt run (`apt-get -s ...`) would remove: the second word of each
/// `Remv <name> [<version>]` line, or `Purg <name> [<version>]` line. A plain `remove` simulation prints
/// `Remv`, but `purge` and `autoremove --purge` print `Purg`; reading only `Remv` made every collateral check
/// see nothing. Configuration-only (`Conf`) and install (`Inst`) lines are ignored.
pub fn simulated_removals(sim: &str) -> Vec<String> {
    sim.lines().filter(|l| l.starts_with("Remv ") || l.starts_with("Purg ")).filter_map(|l| l.split_whitespace().nth(1).map(String::from)).collect()
}

/// The number apt reports in its summary line (`0 upgraded, 0 newly installed, 3 to remove and 77 not upgraded.`)
/// as packages to remove, or `None` if the line is absent.
pub fn simulated_remove_count(sim: &str) -> Option<usize> {
    sim.lines().find_map(|l| l.split_once(" to remove and ")?.0.rsplit(' ').next()?.parse().ok())
}

/// [`simulated_removals`], but an error if apt's own summary says packages would be removed and none were
/// recognised. That means the output format was not understood, and a collateral check must not treat it as "nothing
/// would be removed".
pub fn checked_removals(sim: &str) -> Result<Vec<String>, String> {
    let r = simulated_removals(sim);
    match simulated_remove_count(sim) {
        Some(n) if n > 0 && r.is_empty() => Err(format!("apt reports {n} package(s) to remove but none could be read from its output")),
        _ => Ok(r),
    }
}

/// Simulates `apt-get <args>` (the caller includes `-s`) and returns `(scored, others)`: the packages it would
/// remove besides `requested`, split by `scored` (see [`split_collateral`]).
///
/// # Errors
/// A reason string if the simulation failed or its output was not understood, because then nothing is known about
/// what would be removed.
pub fn simulate_collateral(args: &[&str], requested: &[String], scored: &[&str]) -> Result<(Vec<String>, Vec<String>), String> {
    let o = cmd::run_t("apt-get", args, 120);
    if !o.ok { return Err(format!("the simulation `apt-get {}` failed: {}", args.join(" "), o.text.lines().last().unwrap_or("no output").trim())); }
    Ok(split_collateral(&checked_removals(&o.text)?, requested, scored))
}

/// Splits the packages a run would remove into `(scored, others)`.
///
/// `scored` holds those whose name contains any of the `scored` substrings, which must not be removed as
/// collateral damage. `others` holds the rest. Packages in `requested` are in neither list: removing them is the
/// point. An architecture suffix (`name:amd64`) is ignored when comparing with `requested`.
pub fn split_collateral(removals: &[String], requested: &[String], scored: &[&str]) -> (Vec<String>, Vec<String>) {
    let base = |p: &str| p.split(':').next().unwrap_or(p).to_string();
    removals.iter().filter(|p| !requested.iter().any(|r| base(r) == base(p)))
        .cloned().partition(|p| scored.iter().any(|s| p.contains(s)))
}
/// Seconds since 1970-01-01 for a civil date and time, ignoring time zones and leap seconds. Only differences
/// between two of these are ever used, so the zone does not matter (Howard Hinnant's days-from-civil algorithm).
fn civil_secs(y: i64, m: i64, d: i64, hh: i64, mm: i64, ss: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86_400 + hh * 3_600 + mm * 60 + ss
}

/// Splits one `/var/log/dpkg.log` line (`2026-12-09 00:31:10 status installed libc6:amd64 2.35-0ubuntu3.19`) into
/// its timestamp (see [`civil_secs`]) and the text after it. `None` for lines without a leading timestamp.
fn dpkg_log_event(line: &str) -> Option<(i64, &str)> {
    let (date, rest) = line.split_once(' ')?;
    let (time, text) = rest.split_once(' ')?;
    let mut d = date.split('-').map(|x| x.parse::<i64>().ok());
    let mut t = time.split(':').map(|x| x.parse::<i64>().ok());
    let (y, mo, da) = (d.next()??, d.next()??, d.next()??);
    let (h, mi, s) = (t.next()??, t.next()??, t.next()??);
    Some((civil_secs(y, mo, da, h, mi, s), text))
}

/// The longest pauses between consecutive events in a dpkg log, longest first, as `(seconds, "<before> -> <after>")`.
///
/// Only events within `window_secs` of the last event are considered (the run that just ended), and only gaps of at
/// least `min_gap` seconds. The text names the event before the pause and the one after it, so it shows which
/// package and which phase (unpack, configure, trigger) the time went to. At most `top` entries.
pub fn slowest_dpkg_steps(log: &str, window_secs: i64, min_gap: i64, top: usize) -> Vec<(i64, String)> {
    let ev: Vec<(i64, &str)> = log.lines().filter_map(dpkg_log_event).collect();
    let Some(last) = ev.last().map(|e| e.0) else { return vec![] };
    let recent: Vec<&(i64, &str)> = ev.iter().filter(|e| e.0 >= last - window_secs).collect();
    let mut gaps: Vec<(i64, String)> = recent.windows(2).map(|w| (w[1].0 - w[0].0, format!("{} -> {}", w[0].1, w[1].1))).filter(|g| g.0 >= min_gap).collect();
    gaps.sort_by_key(|g| std::cmp::Reverse(g.0));
    gaps.truncate(top);
    gaps
}
/// Serialises our own apt-get calls (held per call, not per step, so non-apt work in a step can overlap).
///
/// Not re-entrant: do not call [`apt`], [`apt_quick`] or [`prepare_apt`] while holding the guard.
static APT_LOCK: Mutex<()> = Mutex::new(());
/// Take [`APT_LOCK`], ignoring poisoning (a panicked holder must not block every later apt call).
fn apt_lock() -> std::sync::MutexGuard<'static, ()> { APT_LOCK.lock().unwrap_or_else(|e| e.into_inner()) }

/// apt-get with the standard non-interactive options ([`crate::config::APT_OPTS`]).
///
/// Holds the apt lock for the whole call. `secs` is the timeout passed to [`crate::infra::cmd::run_t`];
/// `0` means a default cap of 240 s for `update` and 1800 s for anything else. Apt itself waits up to 300 s
/// for the dpkg lock (`DPkg::Lock::Timeout`). Callers should run [`prepare_apt`] first.
pub fn apt(args: &[&str], secs: u64) -> cmd::Out {
    let _g = apt_lock();
    // never wait forever: 0 means the default cap (4 min for update, 30 min for anything that installs)
    let secs = if secs > 0 { secs } else if args.first() == Some(&"update") { 240 } else { 1800 };
    let mut a: Vec<&str> = crate::config::APT_OPTS.to_vec();
    a.extend(args);
    without_own_mask_noise(cmd::run_t("apt-get", &a, secs))
}

/// Short-leash apt-get for early steps: 90 s lock wait, no pty, caller supplies the total cap.
///
/// Unlike [`apt`] it uses `--force-confnew`, 15 s network timeouts, and does not use
/// [`crate::config::APT_OPTS`]. Holds the apt lock for the whole call. `secs` is used as given (no default
/// for 0).
pub fn apt_quick(args: &[&str], secs: u64) -> cmd::Out {
    let _g = apt_lock();
    let mut a = vec!["-y", "-o", "Dpkg::Options::=--force-confnew", "-o", "DPkg::Lock::Timeout=90", "-o", "Dpkg::Use-Pty=0",
        "-o", "Acquire::Retries=0", "-o", "Acquire::http::Timeout=15", "-o", "Acquire::https::Timeout=15"];
    a.extend(args);
    without_own_mask_noise(cmd::run_t("apt-get", &a, secs))
}

/// Drops the one error line that apt prints because [`prepare_apt`] masks `packagekit.service` for the run.
///
/// apt's PackageKit hook (`/etc/apt/apt.conf.d/20packagekit`) asks D-Bus to activate PackageKit after every dpkg
/// run. The mask makes that fail with `GDBus.Error:org.freedesktop.systemd1.UnitMasked: Unit packagekit.service is
/// masked.`, which is the intended outcome (PackageKit must not start and take the dpkg lock) but reads like a
/// failure in the logs. Only a line naming both the `UnitMasked` error and `packagekit.service` is removed; every
/// other line, including other masked-unit errors, is kept exactly.
pub fn strip_mask_noise(text: &str) -> String {
    text.split_inclusive('\n').filter(|l| !(l.contains("GDBus.Error:org.freedesktop.systemd1.UnitMasked") && l.contains("packagekit.service"))).collect()
}

/// `o` with [`strip_mask_noise`] applied to its text.
fn without_own_mask_noise(mut o: cmd::Out) -> cmd::Out { o.text = strip_mask_noise(&o.text); o }

/// When the last successful `apt-get update` of this run finished (monotonic clock).
static LAST_UPDATE: Mutex<Option<Instant>> = Mutex::new(None);

/// apt-get update at most once per 15 min of THIS run (monotonic clock, so it cannot be time-stomped).
///
/// Within the window it returns a synthetic successful [`crate::infra::cmd::Out`] without running anything.
/// `quick` selects [`apt_quick`] (120 s cap) instead of [`apt`] (default 240 s cap). Only a successful update
/// restarts the window; a failed one is retried by the next caller. The throttle mutex is held during the
/// update, so concurrent callers wait for it and then reuse its result.
pub fn update_once(quick: bool) -> cmd::Out {
    let mut g = LAST_UPDATE.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_some_and(|t| t.elapsed().as_secs() < 900) { return cmd::Out { ok: true, code: 0, text: "apt lists already refreshed earlier in this run".into() }; }
    let o = if quick { apt_quick(&["update"], 120) } else { apt(&["update"], 0) };
    if o.ok { *g = Some(Instant::now()); }
    o
}

/// Lowercase hex sha256 of a byte slice.
pub fn sha256_bytes(b: &[u8]) -> String { let mut h = Sha256::new(); h.update(b); h.finalize().iter().map(|x| format!("{x:02x}")).collect() }
/// Lowercase hex sha256 of the file at `p` (streamed), or `None` if it cannot be opened or read.
pub fn sha256_file(p: &str) -> Option<String> {
    let mut f = File::open(p).ok()?;
    let mut h = Sha256::new();
    let mut b = [0u8; 65536];
    loop { let n = f.read(&mut b).ok()?; if n == 0 { break; } h.update(&b[..n]); }
    Some(h.finalize().iter().map(|x| format!("{x:02x}")).collect())
}

/// `(pid, comm)` of every process in `/proc` whose `comm` name satisfies `f`. Processes that vanish mid-scan are skipped.
fn pids_with_comm(f: impl Fn(&str) -> bool) -> Vec<(u32, String)> {
    std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| {
        let pid: u32 = e.file_name().to_string_lossy().parse().ok()?;
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?.trim().to_string();
        f(&comm).then_some((pid, comm))
    }).collect()
}

/// Called before every apt step: get Ubuntu's own apt jobs out of the way, wait out a foreign dpkg,
/// and finish an interrupted dpkg run. Otherwise apt can sit silently on a lock.
///
/// Side effects, all while holding the apt lock:
/// 1. Once per process, runtime-masks `packagekit.service` and `unattended-upgrades.service` (gone on reboot).
/// 2. If background apt jobs (`unattended-upgr`, `packagekitd`, `apt.systemd.dai`, `aptd`) are running,
///    warns, stops the apt-daily units, then sends SIGTERM and after 3 s SIGKILL to the survivors.
/// 3. Waits up to 120 s for a foreign `dpkg`/`apt`/`apt-get`/`aptitude` process to exit, then warns and goes on.
/// 4. If `dpkg --audit` reports problems or `/var/lib/dpkg/updates` is non-empty, runs `dpkg --configure -a`
///    (600 s cap) and logs its output.
pub fn prepare_apt(c: &crate::ctx::Ctx) {
    let _g = apt_lock();
    // dbus re-activates packagekit after every stop, so mask it for this boot (runtime mask, gone on reboot) once
    static MASKED: std::sync::Once = std::sync::Once::new();
    MASKED.call_once(|| {
        let units: Vec<&str> = ["packagekit.service", "unattended-upgrades.service"].into_iter().filter(|u| crate::infra::util::unit_exists(u)).collect();
        if !units.is_empty() { let mut a = vec!["mask", "--runtime", "--now"]; a.extend(units); cmd::run_t("systemctl", &a, 60); }
    });
    let act = |m: &str| if let Some(s) = crate::infra::vlog::current_step() { crate::infra::vlog::set_activity(&s, m); };
    let bg = |c: &str| ["unattended-upgr", "packagekitd", "apt.systemd.dai", "aptd"].contains(&c);
    let found = pids_with_comm(bg);
    if !found.is_empty() {
        c.warn(format!("APT: stopping background apt jobs holding the package lock: {}", found.iter().map(|(p, n)| format!("{n}({p})")).collect::<Vec<_>>().join(" ")));
        act("stopping background apt jobs");
        cmd::run_t("systemctl", &["stop", "unattended-upgrades.service", "packagekit.service", "apt-daily.service", "apt-daily-upgrade.service"], 20);
        for (p, _) in pids_with_comm(bg) { unsafe { libc::kill(p as i32, libc::SIGTERM); } }
        std::thread::sleep(Duration::from_secs(3));
        for (p, _) in pids_with_comm(bg) { unsafe { libc::kill(p as i32, libc::SIGKILL); } }
    }
    let busy = || pids_with_comm(|n| ["dpkg", "apt", "apt-get", "aptitude"].contains(&n));
    let t = Instant::now();
    while let Some((p, n)) = busy().first().cloned() {
        if t.elapsed().as_secs() >= 120 { c.warn(format!("APT: {n} (pid {p}) still running after 120s, apt may wait on its lock or fail")); break; }
        act(&format!("waiting for {n} (pid {p}) to finish ({}s)", t.elapsed().as_secs()));
        std::thread::sleep(Duration::from_secs(2));
    }
    let audit = cmd::run_t("dpkg", &["--audit"], 60).text;
    if !audit.trim().is_empty() || std::fs::read_dir("/var/lib/dpkg/updates").is_ok_and(|d| d.flatten().next().is_some()) {
        c.warn(format!("APT: interrupted dpkg state found, running dpkg --configure -a ({})", audit.lines().find(|l| !l.trim().is_empty()).unwrap_or("pending updates").trim()));
        act("dpkg --configure -a");
        let o = cmd::run_t("dpkg", &["--configure", "-a"], 600);
        c.log(&o.text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diversions_parse_in_threes_and_mark_local_ones() {
        let d = diversions_in("/sbin/initctl\n/sbin/initctl.distrib\n:\n/lib\n/lib.usr-is-merged\nbase-files\n/half\n");
        assert_eq!(d, vec![
            Diversion { from: "/sbin/initctl".into(), to: "/sbin/initctl.distrib".into(), by: None },
            Diversion { from: "/lib".into(), to: "/lib.usr-is-merged".into(), by: Some("base-files".into()) },
        ]);
        assert_eq!(unmerged("/usr/lib/x/y"), "/lib/x/y");
        assert_eq!(unmerged("/usr"), "/usr");
    }

    #[test]
    fn a_package_without_md5sums_is_unverified_only_if_it_ships_a_plain_file() {
        let list = "/.\n/etc\n/etc/foo.conf\n/usr/bin\n/usr/bin/foo\n";
        let files = |p: &str| p == "/etc/foo.conf" || p == "/usr/bin/foo";
        assert_eq!(first_unverified_file(list, "/etc/foo.conf\n", files), Some("/usr/bin/foo"));
        assert_eq!(first_unverified_file("/.\n/etc\n/etc/foo.conf\n", "/etc/foo.conf remove-on-upgrade\n", files), None, "conffile-only package");
        assert_eq!(first_unverified_file("/.\n/usr\n/usr/share\n", "", |_| false), None, "metapackage: directories only");
        assert_eq!(first_unverified_file("", "", |_| true), None, "package dpkg does not list");
    }

    #[test]
    fn held_and_deselected_packages_still_count_as_installed() {
        let st = "Package: sudo\nStatus: install ok installed\nVersion: 1\n\n\
Package: linux-image-generic\nStatus: hold ok installed\n\n\
Package: telnet\nStatus: deinstall ok installed\n\n\
Package: man-db\nStatus: install ok triggers-pending\n\n\
Package: snapd\nStatus: hold ok not-installed\n\n\
Package: nginx\nStatus: deinstall ok config-files\n\n\
Package: half\nStatus: install reinstreq half-installed\n";
        assert_eq!(installed_in(st), ["sudo", "linux-image-generic", "telnet", "man-db"]);
    }

    // Real `apt-get -s purge curl` output (Ubuntu): a purge simulation prints "Purg" lines, not "Remv" lines
    const SIM_PURGE: &str = "NOTE: This is only a simulation!\n      apt-get needs root privileges for real execution.\nReading package lists...\nBuilding dependency tree...\nReading state information...\nSolving dependencies...\nThe following packages will be REMOVED:\n  curl* ubuntu-wsl*\n0 upgraded, 0 newly installed, 2 to remove and 101 not upgraded.\nPurg ubuntu-wsl [1.570.4]\nPurg curl [8.18.0-1ubuntu2.8]\n";
    // Real `apt-get -s remove curl`: a remove simulation prints "Remv"
    const SIM_REMOVE: &str = "Reading package lists...\nThe following packages will be REMOVED:\n  curl ubuntu-wsl\n0 upgraded, 0 newly installed, 2 to remove and 101 not upgraded.\nRemv ubuntu-wsl [1.570.4]\nRemv curl [8.18.0-1ubuntu2.8]\n";
    // Real `apt-get -s autoremove --purge` with nothing to do
    const SIM_NOTHING: &str = "Reading package lists...\nBuilding dependency tree...\nReading state information...\nSolving dependencies...\n0 upgraded, 0 newly installed, 0 to remove and 101 not upgraded.\n";
    fn names(v: &[&str]) -> Vec<String> { v.iter().map(|s| s.to_string()).collect() }

    #[test]
    fn simulated_removals_reads_purg_and_remv_lines() {
        assert_eq!(simulated_removals(SIM_PURGE), names(&["ubuntu-wsl", "curl"]));
        assert_eq!(simulated_removals(SIM_REMOVE), names(&["ubuntu-wsl", "curl"]));
        assert_eq!(simulated_removals("Inst foo [1] (2 x)\nConf foo (2 x)\n"), Vec::<String>::new());
        assert_eq!(simulated_removals(""), Vec::<String>::new());
    }

    #[test]
    fn the_remove_count_is_read_from_the_summary_line() {
        assert_eq!(simulated_remove_count(SIM_PURGE), Some(2));
        assert_eq!(simulated_remove_count(SIM_NOTHING), Some(0));
        assert_eq!(simulated_remove_count("Reading package lists...\n"), None);
    }

    #[test]
    fn checked_removals_accepts_real_output() {
        assert_eq!(checked_removals(SIM_PURGE).unwrap(), names(&["ubuntu-wsl", "curl"]));
        assert_eq!(checked_removals(SIM_NOTHING).unwrap(), Vec::<String>::new());
        assert_eq!(checked_removals("").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn checked_removals_refuses_output_it_cannot_read() {
        // the summary promises 2 removals but no line has a prefix we know: the old bug, now an error instead of "nothing"
        let unknown = "0 upgraded, 0 newly installed, 2 to remove and 101 not upgraded.\nDele ubuntu-wsl [1.570.4]\nDele curl [8.18.0]\n";
        let e = checked_removals(unknown).unwrap_err();
        assert!(e.contains("2 package(s) to remove"), "{e}");
    }
    #[test]
    fn requested_packages_are_not_collateral() {
        let (scored, others) = split_collateral(&simulated_removals(SIM_PURGE), &names(&["curl"]), &["ssh", "sssd"]);
        assert!(scored.is_empty());
        assert_eq!(others, names(&["ubuntu-wsl"]));
    }

    #[test]
    fn scored_packages_are_picked_out_by_substring() {
        let rem = names(&["telnet", "openssh-server", "libsss-idmap0", "sssd-common", "squashfs-tools"]);
        let (scored, others) = split_collateral(&rem, &names(&["telnet"]), &["ssh", "sssd"]);
        assert_eq!(scored, names(&["openssh-server", "sssd-common"]));
        assert_eq!(others, names(&["libsss-idmap0", "squashfs-tools"]));
    }

    #[test]
    fn an_architecture_suffix_does_not_hide_a_requested_package() {
        let (scored, others) = split_collateral(&names(&["telnet:amd64"]), &names(&["telnet"]), &["ssh"]);
        assert!(scored.is_empty() && others.is_empty());
    }

    #[test]
    fn nothing_requested_means_everything_removed_is_collateral() {
        let (scored, others) = split_collateral(&names(&["squashfs-tools", "dovecot-core"]), &[], &["dovecot"]);
        assert_eq!((scored, others), (names(&["dovecot-core"]), names(&["squashfs-tools"])));
    }

    #[test]
    fn our_own_packagekit_mask_error_is_dropped() {
        let before = "packages have been installed but needrestart is suspended\nError: GDBus.Error:org.freedesktop.systemd1.UnitMasked: Unit packagekit.service is masked.\n\nReading package lists...\n";
        assert_eq!(strip_mask_noise(before), "packages have been installed but needrestart is suspended\n\nReading package lists...\n");
    }

    #[test]
    fn other_errors_and_other_masked_units_are_kept() {
        let t = "Error: GDBus.Error:org.freedesktop.systemd1.UnitMasked: Unit nftables.service is masked.\nE: dpkg was interrupted\nFailed to restart packagekit.service: Unit is masked\n";
        assert_eq!(strip_mask_noise(t), t);
    }

    #[test]
    fn text_without_the_noise_is_unchanged_including_a_missing_final_newline() {
        assert_eq!(strip_mask_noise("a\nb"), "a\nb");
        assert_eq!(strip_mask_noise(""), "");
        assert_eq!(strip_mask_noise("Error: GDBus.Error:org.freedesktop.systemd1.UnitMasked: Unit packagekit.service is masked."), "");
    }

    #[test]
    fn civil_secs_matches_known_epoch_values() {
        assert_eq!(civil_secs(1970, 1, 1, 0, 0, 0), 0);
        assert_eq!(civil_secs(2000, 3, 1, 0, 0, 0), 951_868_800);
        assert_eq!(civil_secs(2024, 2, 29, 12, 0, 0), 1_709_208_000);
        assert_eq!(civil_secs(2026, 12, 9, 0, 31, 10) - civil_secs(2026, 12, 8, 23, 59, 50), 10 + 31 * 60 + 10, "across midnight");
        assert_eq!(civil_secs(2026, 3, 1, 0, 0, 0) - civil_secs(2026, 2, 28, 0, 0, 0), 86_400, "February has 28 days in 2026");
    }

    #[test]
    fn a_dpkg_log_line_is_split_into_time_and_event() {
        let (t, text) = dpkg_log_event("2026-12-09 00:31:10 status installed libc6:amd64 2.35-0ubuntu3.19").unwrap();
        assert_eq!(t, civil_secs(2026, 12, 9, 0, 31, 10));
        assert_eq!(text, "status installed libc6:amd64 2.35-0ubuntu3.19");
        assert!(dpkg_log_event("not a log line").is_none());
        assert!(dpkg_log_event("2026-12-09 nonsense status x").is_none());
        assert!(dpkg_log_event("").is_none());
    }

    const DPKG_LOG: &str = "\
2026-12-08 22:00:00 status installed old:amd64 1.0
2026-12-09 00:23:50 startup packages configure
2026-12-09 00:23:51 status unpacked libc6:amd64 2.35-0ubuntu3.19
2026-12-09 00:23:53 status half-configured libc6:amd64 2.35-0ubuntu3.19
2026-12-09 00:24:20 status installed libc6:amd64 2.35-0ubuntu3.19
2026-12-09 00:24:21 status half-configured sssd-common:amd64 2.6.3-1ubuntu3.10
2026-12-09 00:27:21 status installed sssd-common:amd64 2.6.3-1ubuntu3.10
2026-12-09 00:27:25 status half-configured linux-image-5.15.0-208-generic:amd64 5.15.0-208.218
2026-12-09 00:28:45 status installed linux-image-5.15.0-208-generic:amd64 5.15.0-208.218
";

    #[test]
    fn the_slowest_pauses_come_first_and_name_both_events() {
        let g = slowest_dpkg_steps(DPKG_LOG, 600, 15, 6);
        assert_eq!(g.iter().map(|x| x.0).collect::<Vec<_>>(), [180, 80, 27]);
        assert!(g[0].1.contains("half-configured sssd-common") && g[0].1.contains("installed sssd-common"), "{}", g[0].1);
        assert!(g[1].1.contains("linux-image"), "{}", g[1].1);
    }

    #[test]
    fn events_before_the_window_and_short_gaps_are_ignored() {
        // the 2-hour pause before the run is outside a 10 minute window, and gaps under 100 s are dropped
        let g = slowest_dpkg_steps(DPKG_LOG, 600, 100, 6);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].0, 180);
        assert!(slowest_dpkg_steps(DPKG_LOG, 600, 15, 6).iter().all(|x| x.0 < 3600));
    }

    #[test]
    fn top_limits_the_count_and_an_empty_log_gives_nothing() {
        assert_eq!(slowest_dpkg_steps(DPKG_LOG, 600, 1, 2).len(), 2);
        assert!(slowest_dpkg_steps("", 600, 1, 6).is_empty());
        assert!(slowest_dpkg_steps("garbage\nmore garbage\n", 600, 1, 6).is_empty());
    }}
