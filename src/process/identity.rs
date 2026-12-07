//! Who started the run, and whether a package manager is our ancestor.
//!
//! The invoking user matters because the tool runs as root but must still know which human account to
//! protect and prompt a password for. Used by [`crate::cli::session`].
use std::env;

/// Returns the invoking user's name, or an empty string if it cannot be determined.
///
/// Order: `MH_USER` (set by [`crate::process::memfd::reexec`], so it survives the re-exec), then `SUDO_USER`,
/// then the kernel `loginuid` mapped to a name through `/etc/passwd`. The loginuid is the one source an
/// unprivileged caller cannot spoof through the environment. `MH_USER` is trusted as-is.
pub fn invoking_user() -> String {
    if let Ok(u) = env::var("MH_USER") { return u; }
    if let Ok(u) = env::var("SUDO_USER") { if !u.is_empty() { return u; } }
    let uid = std::fs::read_to_string("/proc/self/loginuid").unwrap_or_default().trim().to_string();
    let pw = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    pw.lines().find_map(|l| { let f: Vec<&str> = l.split(':').collect(); (f.len() > 2 && f[2] == uid).then(|| f[0].to_string()) })
        .unwrap_or_default()
}

/// True if dpkg or apt is one of our ancestors (we are inside a maintainer script).
///
/// Walks the `PPid` chain through `/proc/<pid>/status` up to pid 1 and matches the process names `dpkg`,
/// `apt`, `apt-get` and `aptitude`. Unreadable entries end the walk and yield `false`.
pub fn under_package_manager() -> bool {
    let mut pid = std::process::id();
    while pid > 1 {
        let st = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let name = st.lines().find_map(|l| l.strip_prefix("Name:")).map(|s| s.trim().to_string()).unwrap_or_default();
        if pid != std::process::id() && ["dpkg", "apt", "apt-get", "aptitude"].contains(&name.as_str()) { return true; }
        pid = st.lines().find_map(|l| l.strip_prefix("PPid:")).and_then(|x| x.trim().parse().ok()).unwrap_or(0);
    }
    false
}
