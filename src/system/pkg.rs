//! Native dpkg helpers: installed list, owned-path index, md5sums verification.
use md5::{Digest, Md5};
use sha2::Sha256;
use crate::infra::cmd;
use std::{collections::HashSet, fs::File, io::Read, sync::Mutex, time::{Duration, Instant}};

const INFO: &str = "/var/lib/dpkg/info";

pub fn build_owned_index() -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(rd) = std::fs::read_dir(INFO) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().map_or(false, |x| x == "list") {
                if let Ok(t) = std::fs::read_to_string(&p) {
                    for l in t.lines() {
                        set.insert(l.strip_prefix("/usr").filter(|_| l.starts_with("/usr/")).unwrap_or(l).to_string());
                    }
                }
            }
        }
    }
    set
}

/// Names of packages with status "install ok installed".
pub fn installed() -> Vec<String> {
    let t = std::fs::read_to_string("/var/lib/dpkg/status").unwrap_or_default();
    let mut out = vec![];
    for stanza in t.split("\n\n") {
        let (mut name, mut ok) = (None, false);
        for l in stanza.lines() {
            if let Some(n) = l.strip_prefix("Package: ") { name = Some(n.trim().to_string()); }
            if l == "Status: install ok installed" { ok = true; }
        }
        if let (Some(n), true) = (name, ok) { out.push(n); }
    }
    out
}

pub fn installed_matching(f: impl Fn(&str) -> bool) -> Vec<String> {
    installed().into_iter().filter(|p| f(p)).collect()
}

pub fn md5_file(p: &str) -> Option<String> { md5_of(p) }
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

fn md5sums_path(pkg: &str) -> Option<String> {
    let exact = format!("{INFO}/{pkg}.md5sums");
    if std::path::Path::new(&exact).exists() { return Some(exact); }
    let prefix = format!("{pkg}:");
    std::fs::read_dir(INFO).ok()?.flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.starts_with(&prefix) && n.ends_with(".md5sums"))
        .map(|n| format!("{INFO}/{n}"))
}

/// Returns "changed /path" or "missing /path" lines. Conffiles are not in md5sums (same as `dpkg --verify` minus ' c ').
pub fn verify(pkg: &str) -> Vec<String> {
    let Some(f) = md5sums_path(pkg) else { return vec![] };
    let t = std::fs::read_to_string(f).unwrap_or_default();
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

/// Parallel verify. Returns (package, first few bad files) for each failing package.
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

/// Serialises our own apt-get calls (held per call, not per step, so non-apt work in a step can overlap).
static APT_LOCK: Mutex<()> = Mutex::new(());
fn apt_lock() -> std::sync::MutexGuard<'static, ()> { APT_LOCK.lock().unwrap_or_else(|e| e.into_inner()) }

/// apt-get with the standard non-interactive options (waits up to 30 min for the dpkg lock).
pub fn apt(args: &[&str], secs: u64) -> cmd::Out {
    let _g = apt_lock();
    // never wait forever: 0 means the default cap (4 min for update, 30 min for anything that installs)
    let secs = if secs > 0 { secs } else if args.first() == Some(&"update") { 240 } else { 1800 };
    let mut a: Vec<&str> = crate::config::APT_OPTS.to_vec();
    a.extend(args);
    cmd::run_t("apt-get", &a, secs)
}

/// Short-leash apt-get for early steps: 90 s lock wait, no pty, caller supplies the total cap.
pub fn apt_quick(args: &[&str], secs: u64) -> cmd::Out {
    let _g = apt_lock();
    let mut a = vec!["-y", "-o", "Dpkg::Options::=--force-confnew", "-o", "DPkg::Lock::Timeout=90", "-o", "Dpkg::Use-Pty=0",
        "-o", "Acquire::Retries=0", "-o", "Acquire::http::Timeout=15", "-o", "Acquire::https::Timeout=15"];
    a.extend(args);
    cmd::run_t("apt-get", &a, secs)
}


static LAST_UPDATE: Mutex<Option<Instant>> = Mutex::new(None);

/// apt-get update at most once per 15 min of THIS run (monotonic clock, so it cannot be time-stomped).
pub fn update_once(quick: bool) -> cmd::Out {
    let mut g = LAST_UPDATE.lock().unwrap_or_else(|e| e.into_inner());
    if g.map_or(false, |t| t.elapsed().as_secs() < 900) { return cmd::Out { ok: true, code: 0, text: "apt lists already refreshed earlier in this run".into() }; }
    let o = if quick { apt_quick(&["update"], 120) } else { apt(&["update"], 0) };
    if o.ok { *g = Some(Instant::now()); }
    o
}

pub fn sha256_bytes(b: &[u8]) -> String { let mut h = Sha256::new(); h.update(b); h.finalize().iter().map(|x| format!("{x:02x}")).collect() }
pub fn sha256_file(p: &str) -> Option<String> {
    let mut f = File::open(p).ok()?;
    let mut h = Sha256::new();
    let mut b = [0u8; 65536];
    loop { let n = f.read(&mut b).ok()?; if n == 0 { break; } h.update(&b[..n]); }
    Some(h.finalize().iter().map(|x| format!("{x:02x}")).collect())
}

fn pids_with_comm(f: impl Fn(&str) -> bool) -> Vec<(u32, String)> {
    std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| {
        let pid: u32 = e.file_name().to_string_lossy().parse().ok()?;
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?.trim().to_string();
        f(&comm).then_some((pid, comm))
    }).collect()
}

/// Called before every apt step: get Ubuntu's own apt jobs out of the way, wait out a foreign dpkg,
/// and finish an interrupted dpkg run. Otherwise apt can sit silently on a lock.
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
    if !audit.trim().is_empty() || std::fs::read_dir("/var/lib/dpkg/updates").map_or(false, |d| d.flatten().next().is_some()) {
        c.warn(format!("APT: interrupted dpkg state found, running dpkg --configure -a ({})", audit.lines().find(|l| !l.trim().is_empty()).unwrap_or("pending updates").trim()));
        act("dpkg --configure -a");
        let o = cmd::run_t("dpkg", &["--configure", "-a"], 600);
        c.log(&o.text);
    }
}
