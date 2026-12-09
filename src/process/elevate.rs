//! Privilege elevation by re-executing the binary through `sudo` or `pkexec`.
//!
//! Used by [`crate::cli::session`] when the effective uid is not 0. Only fixed absolute paths
//! (`/usr/bin/sudo`, `/usr/bin/pkexec`) are used, and the child gets a cleared environment with only `TERM`
//! passed on, so the caller's `PATH`, `LD_*` and similar variables cannot reach the root process.
//!
//! This is the one place that uses `std::process::Command` directly instead of [`crate::infra::cmd`]. `exec`
//! replaces this process, so there is no child to time out or log. This module is in layer 0, which may not use
//! `infra`. The safeguards `infra::cmd` would give (fixed absolute paths, a cleared environment) are applied here
//! by hand.
use std::{env, os::unix::{fs::PermissionsExt, process::CommandExt}, process::exit};

/// Makes the binary executable, then re-executes it with the same `args` through sudo, falling back to pkexec.
///
/// The self-chmod (to 0755) covers a downloaded file that lacks `+x`; its failure is ignored. `exec` replaces
/// the process, so this never returns on success; if an exec fails, the error is printed and the next tool is
/// tried.
///
/// # Errors
/// If neither tool exists or both exec calls fail, prints a message and exits the process with status 1.
pub fn elevate(args: &[String]) -> ! {
    let exe = std::fs::read_link("/proc/self/exe").unwrap_or_default();
    let _ = std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755));
    for tool in ["/usr/bin/sudo", "/usr/bin/pkexec"] {
        if std::path::Path::new(tool).exists() {
            let mut c = std::process::Command::new(tool);
            c.env_clear().env("TERM", env::var("TERM").unwrap_or_else(|_| "xterm".into())).arg(&exe).args(args);
            eprintln!("{tool}: {}", c.exec());
        }
    }
    eprintln!("Need root and neither sudo nor pkexec worked.");
    exit(1)
}
