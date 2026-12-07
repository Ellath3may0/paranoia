//! Who started the run, and whether a package manager is our ancestor.
//!
//! The invoking user matters because the tool runs as root but must still know which human account to
//! protect and prompt a password for. Used by [`crate::cli::session`].
use std::env;

/// Returns the invoking user's name, or an empty string if it cannot be determined.
///
/// Order: `MH_USER` (set by [`crate::process::memfd::reexec`], so it survives the re-exec, and only honoured
/// once we are running from the memfd copy), then `SUDO_USER`, then the kernel `loginuid` mapped to a name
/// through `/etc/passwd`. Every candidate must be an account in
/// `/etc/passwd`; a bogus value falls through to the next source.
///
/// The environment is still the caller's, so `MH_USER` and `SUDO_USER` can name any existing account. That is
/// the limit of what can be checked here: the value only chooses whose password the operator is prompted for.
pub fn invoking_user() -> String {
    let env_user = |k: &str| env::var(k).ok();
    let memfd_user = if super::memfd::active() { env_user("MH_USER") } else { None };
    let loginuid = std::fs::read_to_string("/proc/self/loginuid").unwrap_or_default();
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    pick_user(memfd_user.as_deref(), env_user("SUDO_USER").as_deref(), loginuid.trim(), &passwd)
}

/// Chooses the invoking user from the candidates, in order, accepting only a name that is an account in `passwd`.
///
/// A candidate that is empty, contains `:` or a newline, or is not the first field of a `passwd` line is
/// skipped, so a bogus environment value falls through to the next source instead of reaching `chpasswd`.
/// `loginuid` is a numeric uid (`4294967295` means "unset") and is mapped to the account's name.
fn pick_user(memfd_user: Option<&str>, sudo_user: Option<&str>, loginuid: &str, passwd: &str) -> String {
    let accounts: Vec<Vec<&str>> = passwd.lines().map(|l| l.split(':').collect()).filter(|f: &Vec<&str>| f.len() > 2).collect();
    let known = |n: &str| !n.is_empty() && accounts.iter().any(|f| f[0] == n);
    for c in [memfd_user, sudo_user].into_iter().flatten() { if known(c) { return c.to_string(); } }
    if loginuid != "4294967295" {
        if let Some(f) = accounts.iter().find(|f| f[2] == loginuid) { return f[0].to_string(); }
    }
    String::new()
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

#[cfg(test)]
mod tests {
    use super::pick_user;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/fish\n";

    #[test]
    fn prefers_the_memfd_user_then_sudo_then_loginuid() {
        assert_eq!(pick_user(Some("alice"), Some("bob"), "0", PASSWD), "alice");
        assert_eq!(pick_user(None, Some("bob"), "1000", PASSWD), "bob");
        assert_eq!(pick_user(None, None, "1000", PASSWD), "alice");
    }

    #[test]
    fn skips_names_that_are_not_accounts() {
        assert_eq!(pick_user(Some("mallory"), Some("bob"), "1000", PASSWD), "bob");
        assert_eq!(pick_user(Some("mallory"), Some("eve"), "1001", PASSWD), "bob");
    }

    #[test]
    fn rejects_separators_and_empty_names() {
        assert_eq!(pick_user(Some("root:x"), None, "4294967295", PASSWD), "");
        assert_eq!(pick_user(Some("alice\nroot"), None, "4294967295", PASSWD), "");
        assert_eq!(pick_user(Some(""), Some(""), "4294967295", PASSWD), "");
    }

    #[test]
    fn unset_loginuid_gives_no_user() {
        assert_eq!(pick_user(None, None, "4294967295", PASSWD), "");
        assert_eq!(pick_user(None, None, "", PASSWD), "");
    }

    #[test]
    fn an_unknown_loginuid_gives_no_user() { assert_eq!(pick_user(None, None, "4242", PASSWD), ""); }
}
