use super::files::read;

/// (uid, gid) from /etc/passwd only (never NSS/sssd).
pub fn user_ids(name: &str) -> Option<(u32, u32)> {
    read("/etc/passwd").lines().find_map(|l| { let f: Vec<&str> = l.split(':').collect();
        (f.len() > 3 && f[0] == name).then(|| Some((f[2].parse().ok()?, f[3].parse().ok()?)))? })
}
pub fn group_id(name: &str) -> Option<u32> {
    read("/etc/group").lines().find_map(|l| { let f: Vec<&str> = l.split(':').collect(); (f.len() > 2 && f[0] == name).then(|| f[2].parse().ok())? })
}
