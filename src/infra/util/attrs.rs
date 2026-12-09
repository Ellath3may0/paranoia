//! Inode attribute flags (`chattr +i` / `+a`) read and written via ioctl, with a global record of changes.
//!
//! Talks to the kernel directly (`FS_IOC_GETFLAGS`/`SETFLAGS`), so no `chattr`/`lsattr` binary is needed.
//! Files are opened with `O_NOFOLLOW | O_NONBLOCK`, so symlinks and FIFOs are never touched. Every flag that
//! [`clear_immutable`] removes is remembered in a process-wide list ([`cleared`]) for the final report,
//! except files paranoia locks itself ([`is_own_locked`]). The list is mutex-protected and safe across threads.
use std::fs;

// ---- ext2/3/4, xfs, btrfs inode attribute flags via ioctl (no chattr/lsattr binary needed) ----
/// ioctl request to read inode flags (`_IOR('f', 1, long)` on 64-bit).
const FS_IOC_GETFLAGS: u32 = 0x8008_6601;
/// ioctl request to write inode flags (`_IOW('f', 2, long)` on 64-bit).
const FS_IOC_SETFLAGS: u32 = 0x4008_6602;
/// Inode flag bit: immutable (`chattr +i`).
pub const FS_IMMUTABLE_FL: u32 = 0x10;
/// Inode flag bit: append-only (`chattr +a`).
pub const FS_APPEND_FL: u32 = 0x20;
/// Descriptions like `/path (+i+a)` of flags removed by [`clear_immutable`], in order of removal.
static CLEARED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Everything that was immutable/append-only and got cleared (excluding files paranoia locks itself).
pub fn cleared() -> Vec<String> { CLEARED.lock().map(|g| g.clone()).unwrap_or_default() }

/// Paths whose +i/+a [`clear_immutable`] could not clear, with the flags (`/x (+i)`), in order.
static CLEAR_FAILED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Every path whose immutable/append-only attribute could not be cleared, so writes to it will fail.
pub fn clear_failed() -> Vec<String> { CLEAR_FAILED.lock().map(|g| g.clone()).unwrap_or_default() }

/// What [`clear_immutable`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clear {
    /// Neither +i nor +a was set (or the flags could not be read: unsupported filesystem, unopenable path).
    Nothing,
    /// They were cleared; holds the old flags.
    Cleared(u32),
    /// They are set and clearing them failed (recorded in [`clear_failed`]).
    Failed,
}

/// Files paranoia itself makes immutable on purpose, so clearing them is not news.
pub fn is_own_locked(p: &str) -> bool { p == "/etc/hosts" || p == "/etc/resolv.conf" || crate::config::BASELINE_COPIES.contains(&p) }

/// Opens `path` read-only without following symlinks, runs `f` with the fd, then closes it.
///
/// `None` if the path contains a NUL byte or cannot be opened (missing, symlink, permission).
fn with_fd<T>(path: &str, f: impl FnOnce(i32) -> T) -> Option<T> {
    let c = std::ffi::CString::new(path).ok()?;
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 { return None; }
    let r = f(fd);
    unsafe { libc::close(fd); }
    Some(r)
}
/// Inode flags of a regular file or directory (not symlinks or special files). None if unsupported.
///
/// Also `None` when the path cannot be opened or the filesystem does not implement the ioctl.
pub fn get_flags(path: &str) -> Option<u32> {
    with_fd(path, |fd| { let mut fl: libc::c_long = 0; (unsafe { libc::ioctl(fd, FS_IOC_GETFLAGS as _, &mut fl as *mut libc::c_long) } == 0).then_some(fl as u32) }).flatten()
}
/// Overwrites the inode flags of `path` with `fl`. Returns true on success; false if it cannot be opened or
/// the ioctl fails (needs root / `CAP_LINUX_IMMUTABLE`).
pub fn set_flags(path: &str, fl: u32) -> bool {
    with_fd(path, |fd| { let mut v = fl as libc::c_long; unsafe { libc::ioctl(fd, FS_IOC_SETFLAGS as _, &mut v as *mut libc::c_long) == 0 } }).unwrap_or(false)
}

/// Clear +i and +a. A clear is recorded in [`cleared`] (unless it is one of our own locks), a failure in
/// [`clear_failed`].
pub fn clear_immutable(path: &str) -> Clear {
    let Some(f) = get_flags(path) else { return Clear::Nothing };
    if f & (FS_IMMUTABLE_FL | FS_APPEND_FL) == 0 { return Clear::Nothing; }
    let tag = format!("{path} ({}{})", if f & FS_IMMUTABLE_FL != 0 { "+i" } else { "" }, if f & FS_APPEND_FL != 0 { "+a" } else { "" });
    if !set_flags(path, f & !(FS_IMMUTABLE_FL | FS_APPEND_FL)) {
        if let Ok(mut g) = CLEAR_FAILED.lock() { g.push(tag); }
        return Clear::Failed;
    }
    if !is_own_locked(path) { if let Ok(mut g) = CLEARED.lock() { g.push(tag); } }
    Clear::Cleared(f)
}

/// Set (immutable=true) or clear the immutable bit. Clearing also drops +a and is recorded.
///
/// Best effort: failures are ignored. Setting does not touch +a and is not recorded.
pub fn chattr(path: &str, immutable: bool) {
    if immutable {
        if let Some(f) = get_flags(path) { if f & FS_IMMUTABLE_FL == 0 { set_flags(path, f | FS_IMMUTABLE_FL); } }
    } else { clear_immutable(path); }
}

/// chattr -i -a on a path (symlinks resolved). Best effort.
///
/// Unlike [`chattr`], a symlink is canonicalised first so the target is unlocked.
pub fn unlock(path: &str) {
    let r = fs::canonicalize(path).map(|p| p.display().to_string()).unwrap_or_else(|_| path.to_string());
    if std::path::Path::new(&r).exists() { clear_immutable(&r); }
}
