//! Shared run state passed to every step as `&Ctx`.
//!
//! Owns the work directory and its log file, the collected warnings and preflight findings, the prompted
//! passwords, the process-ancestor list and the lazily built dpkg owned-path index. Everything mutable is
//! behind a `Mutex` or `RwLock`, so steps running in parallel threads can share one `Ctx`.
//!
//! Used by nearly every module above layer 0. Invariant: the work directory is mode 0700 and is wiped on
//! each [`Ctx::new`], so nothing in it survives from an earlier run.
use std::{collections::HashSet, fs::{File, OpenOptions}, io::Write, os::unix::fs::PermissionsExt,
          path::PathBuf, sync::{Mutex, RwLock}};

/// Run-wide context: options, scratch space, and the sinks for warnings, findings and the log.
pub struct Ctx {
    /// `--no-apt`: steps must not run apt and report what they would have done via [`Ctx::report_only`].
    pub no_pkg: bool,
    /// Offline-recorded sha256 of the baseline file (--baseline-sha256).
    pub baseline_pin: Option<String>,
    /// Scratch directory ([`crate::config::WORK_DIR`]), mode 0700, recreated at startup.
    pub work: PathBuf,
    /// Name of the invoking (non-root) user.
    pub user: String,
    /// PIDs of this process and all its parents up to (excluding) PID 1, so steps never kill themselves
    /// or the shell/sudo that started them.
    pub ancestors: Vec<u32>,
    /// Every warning in order of arrival; printed in the final report.
    pub warnings: Mutex<Vec<String>>,
    /// New password for the invoking user, once prompted (phase 4); taken by `steps::accounts`.
    pub pw_user: Mutex<Option<String>>,
    /// New password for root, once prompted (phase 4); taken by `steps::accounts`.
    pub pw_root: Mutex<Option<String>>,
    /// Preflight findings (also copied into [`Ctx::warnings`]); a non-empty list gates the password prompt.
    pub findings: Mutex<Vec<String>>,
    /// Append-only `main.log` in the work directory.
    log: Mutex<File>,
    /// Cached set of dpkg-owned paths (`/usr` prefix stripped); `None` until first use or [`Ctx::reindex`].
    owned: RwLock<Option<HashSet<String>>>,
}

impl Ctx {
    /// Create the context and a fresh work directory.
    ///
    /// Side effects: deletes and recreates [`crate::config::WORK_DIR`] with mode 0700 and opens
    /// `main.log` inside it for appending.
    ///
    /// # Errors
    /// Fails if the directory, its permissions or the log file cannot be created.
    pub fn new(no_pkg: bool, baseline_pin: Option<String>, user: String) -> std::io::Result<Self> {
        let work = PathBuf::from(crate::config::WORK_DIR);
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work)?;
        std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700))?;
        let log = OpenOptions::new().create(true).append(true).open(work.join("main.log"))?;
        Ok(Ctx {
            no_pkg, baseline_pin, work, user, ancestors: ancestors(),
            warnings: Mutex::new(vec![]), pw_user: Mutex::new(None), pw_root: Mutex::new(None), findings: Mutex::new(vec![]),
            log: Mutex::new(log), owned: RwLock::new(None),
        })
    }
    /// Append one line to `main.log`; write errors and a poisoned lock are ignored.
    pub fn log(&self, m: &str) {
        if let Ok(mut f) = self.log.lock() { let _ = writeln!(f, "{m}"); }
    }
    /// Record a warning: logged as `WARN ...`, passed to the live display, and kept for the final report.
    pub fn warn(&self, m: impl Into<String>) {
        let m = m.into();
        self.log(&format!("WARN {m}"));
        crate::infra::vlog::note_warn(&m);
        if let Ok(mut w) = self.warnings.lock() { w.push(m); }
    }
    /// Preflight finding: kept separately (gates the password prompt) and also shown in the final report.
    pub fn finding(&self, m: impl Into<String>) {
        let m = m.into();
        if let Ok(mut f) = self.findings.lock() { f.push(m.clone()); }
        self.warn(format!("PREFLIGHT: {m}"));
    }
    /// True if `pid` is this process or one of its parents (see [`Ctx::ancestors`]).
    pub fn is_ancestor(&self, pid: u32) -> bool { self.ancestors.contains(&pid) }
    /// Warn that an action was skipped because it would change the system (e.g. under `--no-apt`).
    pub fn report_only(&self, m: &str) { self.warn(format!("REPORT-ONLY (not done): {m}")); }
    /// Rebuild the owned-path index (call after packages were installed or removed).
    ///
    /// Reads every `/var/lib/dpkg/info/*.list` (see [`crate::system::pkg::build_owned_index`]).
    /// A poisoned index lock is recovered, since the index is only ever replaced whole.
    pub fn reindex(&self) { *self.owned.write().unwrap_or_else(|e| e.into_inner()) = Some(crate::system::pkg::build_owned_index()); }
    /// True if an installed package ships PATH (symlinks resolved, /usr merged).
    ///
    /// The path is canonicalised (falling back to the literal path) and `/usr` is stripped, so `/bin/ls` and
    /// `/usr/bin/ls` compare equal. Builds the index on first use. Thread-safe; concurrent first callers may
    /// both build it.
    pub fn is_owned(&self, p: &str) -> bool {
        let r = std::fs::canonicalize(p).unwrap_or_else(|_| PathBuf::from(p));
        let s = r.to_string_lossy();
        let s: &str = s.strip_prefix("/usr").unwrap_or(&*s);
        if let Some(set) = self.owned.read().unwrap_or_else(|e| e.into_inner()).as_ref() { return set.contains(s); }
        self.reindex();
        self.owned.read().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|x| x.contains(s))
    }
}

/// PIDs from this process up through its parents (read from `/proc/<pid>/status` `PPid:`), stopping at PID 1.
fn ancestors() -> Vec<u32> {
    let mut v = vec![];
    let mut pid = std::process::id();
    while pid > 1 {
        v.push(pid);
        let st = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        pid = st.lines().find_map(|l| l.strip_prefix("PPid:")).and_then(|x| x.trim().parse().ok()).unwrap_or(0);
    }
    v
}
