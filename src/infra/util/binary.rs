use crate::infra::cmd;
use std::fs;

/// Make a file unexecutable in a way a package upgrade cannot silently revert (weakness 14):
/// packaged files get a dpkg-statoverride, others a plain chmod.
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
