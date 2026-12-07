//! Account lookups that read `/etc/passwd` and `/etc/group` directly.
//!
//! Deliberately bypasses NSS (sssd, ldap, ...) so a compromised or misconfigured NSS module cannot influence
//! the answer. Users or groups that exist only in NSS are not found.
use super::files::read;

/// (uid, gid) from /etc/passwd only (never NSS/sssd).
///
/// `None` if the user is absent, the file is unreadable, or the ids are not numeric. First match wins.
pub fn user_ids(name: &str) -> Option<(u32, u32)> {
    read("/etc/passwd").lines().find_map(|l| { let f: Vec<&str> = l.split(':').collect();
        (f.len() > 3 && f[0] == name).then(|| Some((f[2].parse().ok()?, f[3].parse().ok()?)))? })
}
/// gid of group `name` from /etc/group only (never NSS). `None` if absent, unreadable or non-numeric.
pub fn group_id(name: &str) -> Option<u32> {
    read("/etc/group").lines().find_map(|l| { let f: Vec<&str> = l.split(':').collect(); (f.len() > 2 && f[0] == name).then(|| f[2].parse().ok())? })
}
