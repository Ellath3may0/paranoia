pub mod elevate;
pub mod identity;
pub mod memfd;

pub fn harden() {
    unsafe {
        for s in [libc::SIGHUP, libc::SIGPIPE, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU] { libc::signal(s, libc::SIG_IGN); }
        libc::umask(0o077);
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0); // keep typed passwords out of ptrace/core dumps
    }
}
