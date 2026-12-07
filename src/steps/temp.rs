//! Temporary-file cleanup, registry step `temp_files` (after `network_recheck` and `memory_only`; no apt).
//!
//! Empties `/tmp`, `/var/tmp`, `/dev/shm`, `/var/crash` and `/root/.cache`, where droppers and staged payloads
//! usually live. Entries used by running services are preserved (see [`run`]). The `mounts` step waits for it.
//!
//! `/dev/shm` holds POSIX shared memory and semaphores that live services keep open, so an entry there is only
//! removed if no process has it open or mapped.
use crate::ctx::Ctx;
use std::{collections::HashSet, fs, path::Path};

/// Deletes every entry in `dir` whose name does not start with one of the `keep` prefixes and is not in
/// `in_use`. Symlinks are removed, never followed. Errors are ignored.
fn wipe(dir: &str, keep: &[&str], in_use: &HashSet<String>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if keep.iter().any(|k| n.starts_with(k)) || in_use.contains(&n) { continue; }
        let p = e.path();
        // symlink_metadata: never follow links
        let is_dir = fs::symlink_metadata(&p).map(|m| m.is_dir()).unwrap_or(false);
        let _ = if is_dir { fs::remove_dir_all(&p) } else { fs::remove_file(&p) };
    }
}

/// The first path component under `dir` of `path`, if `path` is inside `dir` (`/dev/shm/x/y` gives `x`).
/// A trailing ` (deleted)` marker, as printed by the kernel for unlinked files, is ignored.
fn entry_under(dir: &str, path: &str) -> Option<String> {
    let path = path.strip_suffix(" (deleted)").unwrap_or(path);
    let rest = path.strip_prefix(dir)?.strip_prefix('/')?;
    let first = rest.split('/').next()?;
    (!first.is_empty()).then(|| first.to_string())
}

/// The path column of one `/proc/<pid>/maps` line, or `None` for anonymous mappings.
///
/// The earlier columns (address, permissions, offset, device, inode) never contain `/`, so the path starts at
/// the first one. Paths may contain spaces, so everything after it is kept.
fn maps_path(line: &str) -> Option<&str> { line.find('/').map(|i| &line[i..]) }

/// Names of the entries directly under `dir` that some process has open (`/proc/<pid>/fd`) or mapped
/// (`/proc/<pid>/maps`). POSIX shared memory and semaphores are kept alive by one of the two.
fn in_use(dir: &str) -> HashSet<String> {
    let mut used = HashSet::new();
    for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
        if !e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()) { continue; }
        let p = e.path();
        for f in fs::read_dir(p.join("fd")).into_iter().flatten().flatten() {
            if let Ok(t) = fs::read_link(f.path()) { if let Some(n) = entry_under(dir, &t.to_string_lossy()) { used.insert(n); } }
        }
        for l in fs::read_to_string(p.join("maps")).unwrap_or_default().lines() {
            if let Some(n) = maps_path(l).and_then(|m| entry_under(dir, m)) { used.insert(n); }
        }
    }
    used
}

/// Wipes the temp directories. In `/tmp` and `/var/tmp` it keeps `systemd-private-*`, `mkinitramfs*`, `dpkg*`,
/// `apt*` and `needrestart*` so running services and package tools are not broken. In `/dev/shm` it keeps what
/// a running process has open or mapped. Always `Ok`.
pub fn run(_c: &Ctx) -> Result<(), String> {
    let keep = ["systemd-private-", "mkinitramfs", "dpkg", "apt", "needrestart"];
    let none = HashSet::new();
    wipe("/tmp", &keep, &none);
    wipe("/var/tmp", &keep, &none);
    wipe("/dev/shm", &[], &in_use("/dev/shm"));
    wipe("/var/crash", &[], &none);
    if Path::new("/root/.cache").exists() { let _ = fs::remove_dir_all("/root/.cache"); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_under_returns_the_first_component() {
        assert_eq!(entry_under("/dev/shm", "/dev/shm/sem.foo").as_deref(), Some("sem.foo"));
        assert_eq!(entry_under("/dev/shm", "/dev/shm/dir/inner").as_deref(), Some("dir"));
    }

    #[test]
    fn entry_under_ignores_the_deleted_marker() {
        assert_eq!(entry_under("/dev/shm", "/dev/shm/PostgreSQL.123 (deleted)").as_deref(), Some("PostgreSQL.123"));
    }

    #[test]
    fn entry_under_rejects_other_paths() {
        assert_eq!(entry_under("/dev/shm", "/dev/shmx/a"), None);
        assert_eq!(entry_under("/dev/shm", "/dev/shm"), None);
        assert_eq!(entry_under("/dev/shm", "/dev/shm/"), None);
        assert_eq!(entry_under("/dev/shm", "/tmp/a"), None);
        assert_eq!(entry_under("/dev/shm", "socket:[12345]"), None);
    }

    #[test]
    fn maps_path_reads_the_path_column() {
        let l = "7f2c4a000000-7f2c4a001000 rw-s 00000000 00:19 4242                       /dev/shm/sem.my lock";
        assert_eq!(maps_path(l), Some("/dev/shm/sem.my lock"));
        assert_eq!(maps_path("7ffd1c1f4000-7ffd1c215000 rw-p 00000000 00:00 0                          [stack]"), None);
        assert_eq!(maps_path("7f2c4a000000-7f2c4a001000 rw-p 00000000 00:00 0"), None);
    }

    #[test]
    fn in_use_sees_a_file_this_process_holds_open() {
        if !Path::new("/dev/shm").is_dir() { return; }
        let name = format!("paranoia-test-{}", std::process::id());
        let path = format!("/dev/shm/{name}");
        let Ok(held) = fs::File::create(&path) else { return };
        let seen = in_use("/dev/shm").contains(&name);
        drop(held);
        let _ = fs::remove_file(&path);
        assert!(seen, "an open file in /dev/shm was not reported as in use");
        assert!(!in_use("/dev/shm").contains(&name), "a closed, removed file was still reported");
    }

    #[test]
    fn wipe_keeps_prefixes_and_names_in_use() {
        let d = std::env::temp_dir().join(format!("paranoia-wipe-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("sub")).unwrap();
        for f in ["apt-keep", "busy", "junk"] { fs::write(d.join(f), "x").unwrap(); }
        fs::write(d.join("sub/inner"), "x").unwrap();
        let busy: HashSet<String> = ["busy".to_string()].into();
        wipe(d.to_str().unwrap(), &["apt"], &busy);
        let left: HashSet<String> = fs::read_dir(&d).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        let _ = fs::remove_dir_all(&d);
        assert_eq!(left, ["apt-keep".to_string(), "busy".to_string()].into());
    }
}
