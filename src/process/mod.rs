//! Layer 0: process-level hardening done before any real work.
//!
//! Owns how the process protects itself and becomes root; used only by [`crate::cli::session`], in this
//! order: [`harden`], [`elevate::elevate`] (if not root), [`identity::invoking_user`], [`memfd::reexec`]
//! (if not already running from memory), then [`identity::under_package_manager`].
//!
//! ## Why each measure exists
//!
//! - **Ignored signals** (`SIGHUP`, `SIGPIPE`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`): the run must survive a
//!   dropped terminal (SSH loss or an attacker closing the session), a closed pipe, and job-control stops
//!   that would freeze a half-applied hardening run. Ignored dispositions are inherited across `exec`.
//! - **`umask 077`**: everything the tool creates (work dir, logs, baselines, reports) is private to root.
//! - **`PR_SET_DUMPABLE=0`**: other processes cannot `ptrace` us or read `/proc/self/mem`, and no core dump
//!   is written, keeping typed passwords out of reach.
//! - **sudo/pkexec elevation** ([`elevate`]): a downloaded binary starts unprivileged; it re-runs itself through
//!   absolute-path `sudo` or `pkexec` with a cleared environment so `PATH`, `LD_PRELOAD` and similar cannot
//!   influence the root process.
//! - **memfd re-exec** ([`memfd`]): the binary copies itself into an anonymous in-memory file and executes
//!   that copy, so later package reinstalls, disk tampering or deletion of the original cannot change the
//!   running code. It marks the new process with environment variables:
//!   - `MH_MEMFD=1`: "already in memory", prevents a re-exec loop.
//!   - `MH_USER=<name>`: the invoking user, carried across because the environment is rebuilt.
//! - **Running-under-dpkg detection** ([`identity::under_package_manager`]): if the tool is started from a
//!   maintainer script, dpkg already holds the package lock, so any apt call would wait on its own parent.
//!   The session then forces `--no-apt`.
pub mod elevate;
pub mod identity;
pub mod memfd;

/// Applies process-wide hardening: ignores job-control and hang-up signals, sets `umask 077`, and makes the
/// process non-dumpable.
///
/// Call once, first thing. Cannot fail (the libc return values are not checked).
pub fn harden() {
    unsafe {
        for s in [libc::SIGHUP, libc::SIGPIPE, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU] { libc::signal(s, libc::SIG_IGN); }
        libc::umask(0o077);
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0); // keep typed passwords out of ptrace/core dumps
    }
}
