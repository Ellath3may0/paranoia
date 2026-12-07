use std::{env, ffi::CString};

/// True once we are running from the in-memory copy (set by `reexec` in the new process's environment).
pub fn active() -> bool { env::var_os("MH_MEMFD").is_some() }

/// Copy ourselves into a memfd and exec from it: later package reinstalls or disk tampering cannot affect the running copy.
pub fn reexec(args: &[String], user: &str) {
    let Ok(bin) = std::fs::read("/proc/self/exe") else { return };
    unsafe {
        let name = CString::new("mh").unwrap();
        let fd = libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC);
        if fd < 0 { return; }
        let mut off = 0usize;
        while off < bin.len() {
            let n = libc::write(fd, bin[off..].as_ptr() as *const libc::c_void, bin.len() - off);
            if n <= 0 { libc::close(fd); return; }
            off += n as usize;
        }
        let a0 = CString::new("paranoia").unwrap();
        let cargs: Vec<CString> = args.iter().filter_map(|a| CString::new(a.as_str()).ok()).collect();
        let mut argv: Vec<*const libc::c_char> = vec![a0.as_ptr()];
        argv.extend(cargs.iter().map(|c| c.as_ptr()));
        argv.push(std::ptr::null());
        let envs: Vec<CString> = [
            "MH_MEMFD=1".to_string(), format!("MH_USER={user}"),
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
            "HOME=/root".into(), "LANG=C.UTF-8".into(),
            format!("TERM={}", env::var("TERM").unwrap_or_else(|_| "xterm".into())),
        ].iter().filter_map(|e| CString::new(e.as_str()).ok()).collect();
        let mut envp: Vec<*const libc::c_char> = envs.iter().map(|c| c.as_ptr()).collect();
        envp.push(std::ptr::null());
        libc::syscall(libc::SYS_execveat, fd, b"\0".as_ptr(), argv.as_ptr(), envp.as_ptr(), libc::AT_EMPTY_PATH);
        libc::close(fd); // only reached if exec failed; carry on from disk copy
    }
}
