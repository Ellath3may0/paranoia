use super::attrs::chattr;
use std::{fs, path::PathBuf};

pub fn read(p: &str) -> String { fs::read_to_string(p).unwrap_or_default() }

/// Regular files (not dirs) directly inside `dir`, sorted. Missing dir gives empty.
pub fn files_in(dir: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path())
        .filter(|p| fs::symlink_metadata(p).map(|m| !m.is_dir()).unwrap_or(false)).collect();
    v.sort();
    v
}

/// Every non-directory under `dir`, no symlink following.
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

pub fn lchown(path: &std::path::Path, uid: u32, gid: u32) {
    if let Ok(c) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) { unsafe { libc::lchown(c.as_ptr(), uid, gid); } }
}
pub fn chmod(path: impl AsRef<std::path::Path>, mode: u32) { let _ = fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)); }
pub const NOID: u32 = u32::MAX; // "leave unchanged" for chown

/// Visit every entry under `root` without following symlinks or leaving the filesystem of `root` (find -xdev).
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
