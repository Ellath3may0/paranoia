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
/// [`super::attrs::cleared`]); writes `<path>.mh.tmp`, sets its permissions to `mode`, renames over `path`.
/// The new file is owned by the current user (the old owner is not preserved).
///
/// # Errors
/// Any I/O error from write, chmod or rename. The temp file may be left behind on failure.
pub fn write_file(path: &str, data: &str, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    chattr(path, false);
    if let Some(d) = std::path::Path::new(path).parent() { chattr(&d.to_string_lossy(), false); } // an immutable dir blocks create/rename
    let tmp = format!("{path}.mh.tmp");
    chattr(&tmp, false);
    fs::write(&tmp, data)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)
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
