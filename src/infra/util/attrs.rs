use std::fs;

// ---- ext2/3/4, xfs, btrfs inode attribute flags via ioctl (no chattr/lsattr binary needed) ----
const FS_IOC_GETFLAGS: u32 = 0x8008_6601;
const FS_IOC_SETFLAGS: u32 = 0x4008_6602;
pub const FS_IMMUTABLE_FL: u32 = 0x10;
pub const FS_APPEND_FL: u32 = 0x20;
static CLEARED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Everything that was immutable/append-only and got cleared (excluding files paranoia locks itself).
pub fn cleared() -> Vec<String> { CLEARED.lock().map(|g| g.clone()).unwrap_or_default() }

/// Files paranoia itself makes immutable on purpose, so clearing them is not news.
pub fn is_own_locked(p: &str) -> bool { p == "/etc/hosts" || p == "/etc/resolv.conf" || crate::config::BASELINE_COPIES.contains(&p) }

fn with_fd<T>(path: &str, f: impl FnOnce(i32) -> T) -> Option<T> {
    let c = std::ffi::CString::new(path).ok()?;
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 { return None; }
    let r = f(fd);
    unsafe { libc::close(fd); }
    Some(r)
}
/// Inode flags of a regular file or directory (not symlinks or special files). None if unsupported.
pub fn get_flags(path: &str) -> Option<u32> {
    with_fd(path, |fd| { let mut fl: libc::c_long = 0; (unsafe { libc::ioctl(fd, FS_IOC_GETFLAGS as _, &mut fl as *mut libc::c_long) } == 0).then_some(fl as u32) }).flatten()
}
pub fn set_flags(path: &str, fl: u32) -> bool {
    with_fd(path, |fd| { let mut v = fl as libc::c_long; unsafe { libc::ioctl(fd, FS_IOC_SETFLAGS as _, &mut v as *mut libc::c_long) == 0 } }).unwrap_or(false)
}

/// Clear +i and +a. Returns the old flags if something was cleared, and records it (unless it is one of our own locks).
pub fn clear_immutable(path: &str) -> Option<u32> {
    let f = get_flags(path)?;
    if f & (FS_IMMUTABLE_FL | FS_APPEND_FL) == 0 { return None; }
    if !set_flags(path, f & !(FS_IMMUTABLE_FL | FS_APPEND_FL)) { return None; }
    if !is_own_locked(path) {
        let tag = format!("{path} ({}{})", if f & FS_IMMUTABLE_FL != 0 { "+i" } else { "" }, if f & FS_APPEND_FL != 0 { "+a" } else { "" });
        if let Ok(mut g) = CLEARED.lock() { g.push(tag); }
    }
    Some(f)
}

/// Set (immutable=true) or clear the immutable bit. Clearing also drops +a and is recorded.
pub fn chattr(path: &str, immutable: bool) {
    if immutable {
        if let Some(f) = get_flags(path) { if f & FS_IMMUTABLE_FL == 0 { set_flags(path, f | FS_IMMUTABLE_FL); } }
    } else { clear_immutable(path); }
}

/// chattr -i -a on a path (symlinks resolved). Best effort.
pub fn unlock(path: &str) {
    let r = fs::canonicalize(path).map(|p| p.display().to_string()).unwrap_or_else(|_| path.to_string());
    if std::path::Path::new(&r).exists() { clear_immutable(&r); }
}
