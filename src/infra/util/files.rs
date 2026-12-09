//! Filesystem helpers: tolerant reads, directory listing and walking, atomic writes, chmod/chown.
//!
//! Most functions swallow I/O errors and return an empty or default result, because audits treat "missing"
//! and "unreadable" alike. Walkers never follow symlinks. [`write_file`] clears immutable flags first (see
//! [`super::attrs`]).
use super::attrs::chattr;
use std::{fs, path::PathBuf};

/// Reads a file as UTF-8 text; returns an empty string if it is missing, unreadable or not valid UTF-8.
pub fn read(p: &str) -> String { fs::read_to_string(p).unwrap_or_default() }

/// Regular files (not dirs) directly inside `dir`, sorted. Missing dir gives empty.
///
/// Symlinks (even to directories) and special files are included since only real directories are excluded.
pub fn files_in(dir: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path())
        .filter(|p| fs::symlink_metadata(p).map(|m| !m.is_dir()).unwrap_or(false)).collect();
    v.sort();
    v
}

/// Every non-directory under `dir`, no symlink following.
///
/// Symlinks are returned as entries, never descended into. Unreadable directories are skipped silently.
/// The result is sorted. Crosses filesystem boundaries; see [`visit_xdev`] for the `-xdev` variant.
pub fn walk(dir: &str) -> Vec<PathBuf> {
    let mut out = vec![];
    let mut stack = vec![PathBuf::from(dir)];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            match fs::symlink_metadata(&p) {
                Ok(m) if m.is_dir() => stack.push(p),
                Ok(_) => out.push(p),
                _ => {}
            }
        }
    }
    out.sort();
    out
}

/// Atomic-ish write: temp file in same dir then rename. Clears immutable first.
///
/// Side effects: clears +i/+a on the target, its parent directory and the temp file (recorded by
/// [`super::attrs::cleared`]); removes whatever already sits at `<path>.mh.tmp`, creates it fresh, sets its
/// permissions to `mode` and renames it over `path`. The new file is owned by the current user (the old owner
/// is not preserved).
///
/// The temp name is predictable, so an attacker can plant a symlink there (`/etc/fstab.mh.tmp -> /etc/shadow`).
/// Writing through it would overwrite and chmod the symlink's target, then rename the symlink over `path`. So
/// the old entry is unlinked (never followed) and the new one is opened with `O_CREAT | O_EXCL | O_NOFOLLOW`. If
/// something is re-planted between the two calls, the open fails instead of following it. The mode is set
/// through the open file descriptor, never by path.
///
/// # Errors
/// Any I/O error from create, write, chown, chmod or rename. The temp file is removed on failure, and `path` is
/// then unchanged. If `path` was a regular file, the new one keeps its owner and group.
pub fn write_file(path: &str, data: &str, mode: u32) -> std::io::Result<()> {
    use std::{io::Write, os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt}};
    chattr(path, false);
    if let Some(d) = std::path::Path::new(path).parent() { chattr(&d.to_string_lossy(), false); } // an immutable dir blocks create/rename
    let tmp = format!("{path}.mh.tmp");
    chattr(&tmp, false); // O_NOFOLLOW: a symlink's target is not touched
    match fs::remove_file(&tmp) { Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e), _ => {} }
    // the replacement keeps the owner of a regular file it replaces (a root-run rewrite must not take ownership)
    let owner = fs::symlink_metadata(path).ok().filter(|m| m.file_type().is_file()).map(|m| (m.uid(), m.gid()));
    let f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&tmp)?;
    let r = (|| {
        let mut f = f;
        f.write_all(data.as_bytes())?;
        // chown before chmod: chown clears setuid/setgid bits
        if let Some((u, g)) = owner { std::os::unix::fs::fchown(&f, Some(u), Some(g))?; }
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if r.is_err() { let _ = fs::remove_file(&tmp); }
    r
}

/// `lchown(2)` on `path` (does not follow a final symlink). Pass [`NOID`] to leave uid or gid unchanged.
/// Errors are ignored.
pub fn lchown(path: &std::path::Path, uid: u32, gid: u32) {
    if let Ok(c) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) { unsafe { libc::lchown(c.as_ptr(), uid, gid); } }
}
/// Sets the permission bits of `path` to `mode` (follows symlinks). Errors are ignored.
pub fn chmod(path: impl AsRef<std::path::Path>, mode: u32) { let _ = fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)); }
/// "Leave unchanged" id for chown-style calls such as [`lchown`] (`(uid_t)-1`).
pub const NOID: u32 = u32::MAX; // "leave unchanged" for chown

/// Visit every entry under `root` without following symlinks or leaving the filesystem of `root` (find -xdev).
///
/// Calls `f` with each path and its `symlink_metadata`, starting with `root` itself, in unspecified order.
/// Entries on other devices (mount points included) are not visited. Returns silently if `root` cannot be
/// examined; unreadable subdirectories are skipped.
pub fn visit_xdev(root: &str, f: &mut dyn FnMut(&std::path::Path, &fs::Metadata)) {
    use std::os::unix::fs::MetadataExt;
    let Ok(rm) = fs::symlink_metadata(root) else { return };
    let dev = rm.dev();
    f(std::path::Path::new(root), &rm);
    let mut stack = vec![PathBuf::from(root)];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            let Ok(m) = fs::symlink_metadata(&p) else { continue };
            if m.dev() != dev { continue; }
            f(&p, &m);
            if m.is_dir() { stack.push(p); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    /// A fresh empty directory under the system temp dir, unique per test.
    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("paranoia-files-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn write_file_replaces_the_target_with_a_regular_file_of_the_given_mode() {
        let d = scratch("plain");
        let p = d.join("conf");
        fs::write(&p, "old\n").unwrap();
        write_file(p.to_str().unwrap(), "new\n", 0o640).unwrap();
        let m = fs::symlink_metadata(&p).unwrap();
        assert!(m.file_type().is_file());
        assert_eq!(m.permissions().mode() & 0o7777, 0o640);
        assert_eq!(fs::read_to_string(&p).unwrap(), "new\n");
        assert!(!d.join("conf.mh.tmp").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_failed_rename_leaves_no_temp_file_behind() {
        let d = scratch("rename-fails");
        let p = d.join("occupied");
        fs::create_dir(&p).unwrap();
        fs::write(p.join("inside"), "x").unwrap(); // rename onto a non-empty directory fails
        assert!(write_file(p.to_str().unwrap(), "data\n", 0o644).is_err());
        assert!(!d.join("occupied.mh.tmp").exists(), "temp file left behind");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_replaced_file_keeps_its_owner() {
        if unsafe { libc::geteuid() } != 0 { return; } // only root can give a file away
        let d = scratch("owner");
        let p = d.join("conf");
        fs::write(&p, "old\n").unwrap();
        std::os::unix::fs::chown(&p, Some(4321), Some(4322)).unwrap();
        write_file(p.to_str().unwrap(), "new\n", 0o644).unwrap();
        let m = fs::metadata(&p).unwrap();
        assert_eq!((m.uid(), m.gid()), (4321, 4322));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_symlink_planted_at_the_temp_path_is_not_followed() {
        let d = scratch("symlink");
        let (p, victim) = (d.join("fstab"), d.join("shadow"));
        fs::write(&victim, "root:secret\n").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&victim, d.join("fstab.mh.tmp")).unwrap();
        write_file(p.to_str().unwrap(), "proc /proc proc defaults 0 0\n", 0o644).unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "root:secret\n", "the symlink target was overwritten");
        assert_eq!(fs::metadata(&victim).unwrap().permissions().mode() & 0o7777, 0o600, "the symlink target was chmodded");
        assert!(fs::symlink_metadata(&p).unwrap().file_type().is_file(), "the target became a symlink");
        assert_eq!(fs::read_to_string(&p).unwrap(), "proc /proc proc defaults 0 0\n");
        let _ = fs::remove_dir_all(&d);
    }
}
