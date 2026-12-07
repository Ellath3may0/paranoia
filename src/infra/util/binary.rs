//! Neutralising a binary by removing all permission bits.
//!
//! Takes a [`crate::ctx::Ctx`] to consult the dpkg ownership index and to log, which is why this module is
//! the one upward reference from `infra`.
use crate::infra::cmd;
use std::fs;

/// Make a file unexecutable in a way a package upgrade cannot silently revert (weakness 14):
/// packaged files get a dpkg-statoverride, others a plain chmod.
///
/// Resolves symlinks first and locks the target. Does nothing if `path` cannot be canonicalised. Runs
/// `dpkg-statoverride` (remove, then add root:root 0000) for dpkg-owned files and logs a failure through
/// `Ctx::log`. Finally chmods the file to 000; that error is ignored.
pub fn lock_binary(c: &crate::ctx::Ctx, path: &str) {
    let Ok(r) = fs::canonicalize(path) else { return };
    let r = r.display().to_string();
    if c.is_owned(&r) {
        cmd::run("dpkg-statoverride", &["--remove", &r]);
        let o = cmd::run("dpkg-statoverride", &["--update", "--add", "root", "root", "0000", &r]);
        if !o.ok { c.log(&format!("statoverride {r}: {}", o.text)); }
    }
    let _ = fs::set_permissions(&r, std::os::unix::fs::PermissionsExt::from_mode(0o000));
}
