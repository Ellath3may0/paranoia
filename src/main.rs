mod cmd; mod config; mod ctx; mod fresh; mod phases; mod pkg; mod preflight; mod prompt; mod runner; mod steps; mod ui; mod util; mod vlog; mod watch;

use std::{env, ffi::CString, os::unix::{fs::PermissionsExt, process::CommandExt}, process::exit};

fn usage() { println!("paranoia {}\nUsage: paranoia [--no-apt|--report-only] [--no-passwords] [--verbose] [--from=PHASE] [--list-phases] [--strict] [--baseline-sha256=HEX] [--passwords-fd=N] [--watch[=SECS]]\n  --no-apt        make no package changes, log what would be done\n  --no-passwords  skip the password prompts\n  --passwords-fd=N  read user password then root password (one per line) from fd N, no prompts\n  --baseline-sha256=HEX  require the stored baseline to match this offline-recorded fingerprint\n  --verbose, -v   show per-step warnings and failed-command output in the terminal (always saved to verbose.log)\n  --from=PHASE    resume at a phase (number or name), earlier phases are skipped\n  --list-phases   show the phases and exit\n  --strict        verify critical packages against freshly downloaded signed .debs\n  --watch[=SECS]  after the run, re-check every SECS (default 60) and print new findings", env!("CARGO_PKG_VERSION")); }

/// Invoking user from SUDO_USER, else the kernel loginuid (not env-spoofable).
fn invoking_user() -> String {
    if let Ok(u) = env::var("MH_USER") { return u; }
    if let Ok(u) = env::var("SUDO_USER") { if !u.is_empty() { return u; } }
    let uid = std::fs::read_to_string("/proc/self/loginuid").unwrap_or_default().trim().to_string();
    let pw = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    pw.lines().find_map(|l| { let f: Vec<&str> = l.split(':').collect(); (f.len() > 2 && f[2] == uid).then(|| f[0].to_string()) })
        .unwrap_or_default()
}

fn harden_process() {
    unsafe {
        for s in [libc::SIGHUP, libc::SIGPIPE, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU] { libc::signal(s, libc::SIG_IGN); }
        libc::umask(0o077);
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0); // keep typed passwords out of ptrace/core dumps
    }
}

/// Self-chmod (downloaded file has no +x), then re-exec through sudo or pkexec.
fn elevate(args: &[String]) -> ! {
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

/// True if dpkg or apt is one of our ancestors (we are inside a maintainer script).
fn under_package_manager() -> bool {
    let mut pid = std::process::id();
    while pid > 1 {
        let st = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let name = st.lines().find_map(|l| l.strip_prefix("Name:")).map(|s| s.trim().to_string()).unwrap_or_default();
        if pid != std::process::id() && ["dpkg", "apt", "apt-get", "aptitude"].contains(&name.as_str()) { return true; }
        pid = st.lines().find_map(|l| l.strip_prefix("PPid:")).and_then(|x| x.trim().parse().ok()).unwrap_or(0);
    }
    false
}

/// Copy ourselves into a memfd and exec from it: later package reinstalls or disk tampering cannot affect the running copy.
fn reexec_from_memfd(args: &[String], user: &str) {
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

fn main() {
    let mut args: Vec<String> = vec![];
    let mut it = env::args().skip(1);
    while let Some(a) = it.next() { // accept both `--from X` and `--from=X`
        if a == "--from" { if let Some(v) = it.next() { args.push(format!("--from={v}")); continue; } }
        args.push(a);
    }
    let (mut from, mut demo, mut verbose) = (1usize, false, false);
    let (mut no_pkg, mut no_pw, mut strict, mut watch, mut pwfd) = (false, false, false, 0u64, -1i32);
    let mut pin: Option<String> = None;
    for a in &args {
        match a.as_str() {
            "--no-apt" | "--report-only" => no_pkg = true,
            "--no-passwords" => no_pw = true,
            "--strict" => strict = true,
            "--version" | "-V" => { println!("paranoia {}", env!("CARGO_PKG_VERSION")); return; }
            "--list-phases" => { phases::print_list(); return; }
            "--demo-ui" => demo = true,
            "--verbose" | "-v" => verbose = true,
            w if w.starts_with("--from=") => match phases::parse(&w[7..]) {
                Some(n) => from = n,
                None => { eprintln!("Unknown phase '{}'. Try --list-phases.", &w[7..]); exit(1); }
            },
            w if w.starts_with("--baseline-sha256=") => pin = Some(w[18..].to_lowercase()),
            w if w.starts_with("--passwords-fd=") => pwfd = w[15..].parse().unwrap_or(-1),
            "--watch" => watch = 60,
            w if w.starts_with("--watch=") => watch = w[8..].parse().unwrap_or(60).max(10),
            "-h" | "--help" => { usage(); return; }
            o => { eprintln!("Unknown option: {o}"); exit(1); }
        }
    }
    if demo { demo_ui(from, verbose); return; }
    harden_process();
    if unsafe { libc::geteuid() } != 0 { elevate(&args); }
    let user = invoking_user();
    if env::var_os("MH_MEMFD").is_none() { reexec_from_memfd(&args, &user); }

    // dpkg holds the package lock while a maintainer script runs, so any apt call from here would wait on its own parent
    let under_dpkg = under_package_manager();
    if under_dpkg && !no_pkg {
        no_pkg = true;
        println!("NOTICE: running under dpkg/apt (package lock held by our parent): forcing --no-apt. Run 'sudo paranoia' again after the install finishes for the package steps.");
    }
    let ctx = match ctx::Ctx::new(no_pkg, pin, user) {
        Ok(c) => c,
        Err(e) => { eprintln!("cannot create work dir: {e}"); exit(1); }
    };
    vlog::init(&ctx.work.join("verbose.log"), verbose);
    if no_pkg { println!("NOTICE: --no-apt: NO package changes will be made. Repairs needing apt are only logged (REPORT-ONLY lines in the final report)."); }
    else { println!("NOTICE: apt-get runs in several steps (reinstalls, snap removal, targeted security upgrade). Steps may pause for the dpkg lock. Do not interrupt."); }
    println!("If this terminal drops the run continues (SIGHUP ignored). Reattach with: tail -f {}/main.log\n", ctx.work.display());
    let np = phases::PHASES.len();
    let banner = |n: usize| println!("\n== Phase {n}/{np} {} ==", phases::name(n));
    if from > 1 { println!("Resuming at phase {from}/{np} ({}): earlier phases are skipped.", phases::name(from)); }
    // always, and cheap: undo attacker-set locks, keep apt away from poisoned hooks and Ubuntu's own apt jobs
    steps::immutable::sweep(&ctx);
    steps::audit::apt_hooks(&ctx);
    cmd::run_t("systemctl", &["stop", "apt-daily.timer", "apt-daily-upgrade.timer", "apt-daily.service", "apt-daily-upgrade.service", "unattended-upgrades.service", "packagekit.service"], 60);
    let _ = std::fs::write("/etc/apt/apt.conf.d/99-no-retries", "Acquire::Retries \"0\";\n"); // CVE-2026-109518
    if from <= 1 {
        banner(1);
        let _ = steps::network::run(&ctx);
    }
    ctx.reindex();
    if from <= 2 {
        banner(2);
        if let Err(e) = steps::shell::run(&ctx) { ctx.warn(format!("shell reset failed: {e}")); }
    }
    if from <= 3 {
        banner(3);
        if !preflight::run(&ctx) { println!("Aborted before password entry."); exit(1); }
    }
    if from <= 4 && !no_pw {
        let (u, r) = if pwfd >= 0 { prompt::from_fd(pwfd) } else { (prompt::new_password(&ctx.user), prompt::new_password("root")) };
        if u.is_none() || r.is_none() { eprintln!("No tty for password prompts (use --passwords-fd=N or --no-passwords)."); exit(1); }
        *ctx.pw_user.lock().unwrap() = u;
        *ctx.pw_root.lock().unwrap() = r;
    }
    println!("\nparanoia: {} step(s) total, no_pkg={no_pkg}", steps::all(strict).len());
    runner::run_all(&ctx, &steps::all(strict), from.max(4));
    runner::report(&ctx);
    if watch > 0 { watch::run(&ctx, watch); }
}

/// Dev aid: run the real step graph with fake 1.5 s steps (some warn, fail or panic) to preview the display. Changes nothing.
fn demo_ui(from: usize, verbose: bool) {
    type F = fn(&ctx::Ctx) -> Result<(), String>;
    fn nap() { std::thread::sleep(std::time::Duration::from_millis(1500)); }
    fn ok(_: &ctx::Ctx) -> Result<(), String> { nap(); Ok(()) }
    fn warn(c: &ctx::Ctx) -> Result<(), String> { cmd::run("sh", &["-c", "for i in 1 2 3; do echo streaming line $i; sleep 1; done"]); c.warn("DEMO: something looked off"); Ok(()) }
    fn fail(_: &ctx::Ctx) -> Result<(), String> { let t = std::time::Instant::now(); let o = cmd::run_t("sh", &["-c", "sleep 30 & sleep 30"], 2); vlog::write("demo", &format!("timeout test: {}s, ok={}, {}", t.elapsed().as_secs(), o.ok, o.text.trim())); cmd::run("ls", &["/nonexistent-demo-path"]); Err("simulated failure: ls exited nonzero".into()) }
    fn boom(_: &ctx::Ctx) -> Result<(), String> { nap(); panic!("demo panic"); }
    let ctx = match ctx::Ctx::new(true, None, "demo".into()) { Ok(c) => c, Err(e) => { eprintln!("demo needs root for /run: {e}"); return; } };
    vlog::init(&ctx.work.join("verbose.log"), verbose);
    let fns: [F; 5] = [ok, warn, ok, fail, boom];
    let v: Vec<runner::Step> = steps::all(true).into_iter().enumerate().map(|(i, mut s)| { s.run = fns[i % 5]; s }).collect();
    runner::run_all(&ctx, &v, from.max(4));
    runner::report(&ctx);
}
