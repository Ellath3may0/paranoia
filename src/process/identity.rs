use std::env;

/// Invoking user from SUDO_USER, else the kernel loginuid (not env-spoofable).
pub fn invoking_user() -> String {
    if let Ok(u) = env::var("MH_USER") { return u; }
    if let Ok(u) = env::var("SUDO_USER") { if !u.is_empty() { return u; } }
    let uid = std::fs::read_to_string("/proc/self/loginuid").unwrap_or_default().trim().to_string();
    let pw = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    pw.lines().find_map(|l| { let f: Vec<&str> = l.split(':').collect(); (f.len() > 2 && f[2] == uid).then(|| f[0].to_string()) })
        .unwrap_or_default()
}

/// True if dpkg or apt is one of our ancestors (we are inside a maintainer script).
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
