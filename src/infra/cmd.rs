//! Safe command execution: absolute paths from root-owned dirs, cleared env, optional timeout.
//!
//! This is the only place that spawns external programs. Programs are looked up by bare name in a fixed list
//! of system directories ([`find`]), never through the caller's `PATH`. The child gets a cleared environment
//! with a fixed `PATH`, `LANG`, `DEBIAN_FRONTEND=noninteractive` and `PARANOIA_SKIP=1`, no stdin (unless input
//! is given) and its own process group. Every command has a timeout (120 s when the caller passes 0); on
//! expiry the whole process group is sent SIGKILL. Output (stdout then stderr) is captured into one string.
//!
//! Failures never panic or return `Result`: they are reported through [`Out`] with synthetic exit codes
//! (127 not found, 126 spawn failed, 124 timeout, -1 killed by signal / wait error). Failed commands are
//! recorded through [`crate::infra::vlog::note_cmd_fail`]. Safe to call from many threads at once.
use crate::infra::vlog;
use std::{io::{Read, Write}, os::unix::process::CommandExt, path::Path, process::{Command, Stdio}, sync::{mpsc, Arc, Mutex}, thread, time::{Duration, Instant}};

/// Result of a finished command.
#[allow(dead_code)]
pub struct Out {
    /// True only if the process exited normally with status 0.
    pub ok: bool,
    /// Exit status, or a synthetic one: 127 not found, 126 spawn failed, 124 timed out and killed,
    /// -1 killed by a signal or wait error.
    pub code: i32,
    /// Captured stdout followed by stderr (not interleaved), lossily decoded as UTF-8. For the synthetic
    /// failures it holds the error message instead.
    pub text: String,
}

/// Directories searched, in order, for a program. All are root-owned system directories.
const DIRS: [&str; 6] = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];
/// The `PATH` handed to every child (the same directories as [`DIRS`]).
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Resolves a program name to its absolute path in the fixed system directories, or `None` if it is not an existing file there.
///
/// Does not check the execute bit. Ignores the process `PATH` on purpose.
pub fn find(name: &str) -> Option<String> {
    DIRS.iter().map(|d| format!("{d}/{name}")).find(|p| Path::new(p).is_file())
}
/// Runs `name` with `args` and the default 120 s timeout. See the module docs for the environment and codes.
pub fn run(name: &str, args: &[&str]) -> Out { exec(name, args, None, 0, None) }
/// Like [`run`] with an explicit timeout of `secs` seconds (0 means the default 120 s, not "no limit").
pub fn run_t(name: &str, args: &[&str], secs: u64) -> Out { exec(name, args, None, secs, None) }
/// Like [`run`], but writes `input` to the child's stdin.
///
/// The input is written from a helper thread and stdin is closed afterwards, so a child that never reads it
/// cannot stall the caller past the timeout.
pub fn run_in(name: &str, args: &[&str], input: &str) -> Out { exec(name, args, Some(input), 0, None) }

/// Like [`run_t`], but the child starts in directory `dir` (a bad `dir` yields code 126).
pub fn run_cwd(name: &str, args: &[&str], dir: &str, secs: u64) -> Out { exec(name, args, None, secs, Some(dir)) }

/// Cap for commands run without an explicit timeout, so no single command can stall a step forever.
const DEFAULT_SECS: u64 = 120;
/// Commands at least this slow get a `slow:` line in verbose.log, to show where a run spends its time.
const SLOW_SECS: u64 = 3;

/// Longest argument text shown in a `slow:` line.
const SLOW_ARGS_MAX: usize = 240;

/// The arguments of a command as shown in a `slow:` line.
///
/// For `apt-get` and `apt` the fixed option prefix (`-y` and `-o Key=Value` pairs, which are about 270
/// characters of [`crate::config::APT_OPTS`]) is dropped, so the verb and the package names are what is left to
/// read. Anything longer than [`SLOW_ARGS_MAX`] characters is cut with `...`.
fn describe_args(name: &str, args: &[&str]) -> String {
    let mut rest = args;
    if name == "apt-get" || name == "apt" {
        let mut i = 0;
        while i < rest.len() {
            match rest[i] { "-y" => i += 1, "-o" => i += 2, _ => break }
        }
        rest = &rest[i.min(rest.len())..];
    }
    let a = rest.join(" ");
    if a.chars().count() > SLOW_ARGS_MAX { format!("{}...", a.chars().take(SLOW_ARGS_MAX).collect::<String>()) } else { a }
}

/// Common entry for all `run*` functions: applies the default timeout, then logs slow and failed commands.
///
/// Side effects: appends a `slow:` line to verbose.log for commands taking at least [`SLOW_SECS`], and calls
/// [`vlog::note_cmd_fail`] when the command failed.
fn exec(name: &str, args: &[&str], input: Option<&str>, secs: u64, cwd: Option<&str>) -> Out {
    let secs = if secs == 0 { DEFAULT_SECS } else { secs };
    let t = Instant::now();
    let o = exec_inner(name, args, input, secs, cwd);
    let el = t.elapsed().as_secs();
    if el >= SLOW_SECS {
        let step = vlog::current_step().unwrap_or_else(|| "-".into());
        vlog::write(&format!("slow[{step}]"), &format!("{name} {} took {el}s (exit {})", describe_args(name, args), o.code));
    }
    if !o.ok { crate::infra::vlog::note_cmd_fail(name, args, o.code, &o.text); }
    o
}

/// Spawns a thread that drains `r` into `buf` until EOF or a read error.
///
/// When `step` is set, every completed line (split on `\n` or `\r`, truncated to 400 bytes) is published as
/// that step's live activity via [`vlog::set_activity`].
fn pump(mut r: impl Read + Send + 'static, buf: Arc<Mutex<Vec<u8>>>, step: Option<String>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (mut chunk, mut line) = ([0u8; 4096], Vec::new());
        loop {
            match r.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.lock().unwrap().extend_from_slice(&chunk[..n]);
                    let Some(s) = &step else { continue };
                    for &b in &chunk[..n] {
                        if b == b'\n' || b == b'\r' {
                            let t = String::from_utf8_lossy(&line).trim().to_string();
                            if !t.is_empty() { vlog::set_activity(s, &t); }
                            line.clear();
                        } else if line.len() < 400 { line.push(b); }
                    }
                }
            }
        }
    })
}

/// Spawns the command, enforces the timeout `secs` and collects its output.
///
/// On timeout the process group and the pid are SIGKILLed (`libc::kill`, the only unsafe code here). After
/// the child ends, reader threads get up to 2 s to finish, so a grandchild holding the pipes open cannot hang
/// the caller; output not yet read at that point is lost. Captures the calling thread's step name so the
/// readers can report activity for it.
fn exec_inner(name: &str, args: &[&str], input: Option<&str>, secs: u64, cwd: Option<&str>) -> Out {
    let Some(bin) = find(name) else {
        return Out { ok: false, code: 127, text: format!("{name}: not found") };
    };
    let mut c = Command::new(bin);
    if let Some(d) = cwd { c.current_dir(d); }
    c.args(args).env_clear()
        .env("PATH", PATH).env("LANG", "C.UTF-8")
        .env("PARANOIA_SKIP", "1") // a dpkg --configure -a must not re-run paranoia's own postinst
        .env("DEBIAN_FRONTEND", "noninteractive").env("NEEDRESTART_SUSPEND", "1")
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped()).stderr(Stdio::piped())
        .process_group(0); // own group, so a timeout can kill the command AND its children
    let mut ch = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => return Out { ok: false, code: 126, text: e.to_string() },
    };
    if let Some(i) = input {
        // written from a helper thread so a child that never reads stdin cannot block us before the timeout is armed;
        // the thread ends when the write finishes or the pipe breaks (child exit or kill), and dropping `s` closes stdin
        if let Some(mut s) = ch.stdin.take() {
            let data = i.as_bytes().to_vec();
            thread::spawn(move || { let _ = s.write_all(&data); });
        }
    }
    let pid = ch.id() as i32;
    let step = vlog::current_step();
    let (ob, eb) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
    let hs = [pump(ch.stdout.take().unwrap(), ob.clone(), step.clone()), pump(ch.stderr.take().unwrap(), eb.clone(), step.clone())];
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || { let _ = tx.send(ch.wait()); });
    let mut timed_out = false;
    let status = if secs > 0 {
        match rx.recv_timeout(Duration::from_secs(secs)) {
            Ok(r) => r,
            Err(_) => {
                timed_out = true;
                unsafe { libc::kill(-pid, libc::SIGKILL); libc::kill(pid, libc::SIGKILL); }
                rx.recv().unwrap_or_else(|_| Err(std::io::Error::other("timeout")))
            }
        }
    } else {
        rx.recv().unwrap_or_else(|_| Err(std::io::Error::other("channel closed")))
    };
    // a stray grandchild can keep the pipes open: give the readers 2 s, then use what we have
    let end = Instant::now() + Duration::from_secs(2);
    for h in &hs { while !h.is_finished() && Instant::now() < end { thread::sleep(Duration::from_millis(10)); } }
    if let Some(s) = &step { vlog::clear_activity(s); }
    let mut t = String::from_utf8_lossy(&ob.lock().unwrap()).into_owned();
    t.push_str(&String::from_utf8_lossy(&eb.lock().unwrap()));
    if timed_out { t.push_str(&format!("\n[paranoia] {name} timed out after {secs}s and was killed")); return Out { ok: false, code: 124, text: t }; }
    match status {
        Ok(s) => Out { ok: s.success(), code: s.code().unwrap_or(-1), text: t },
        Err(e) => Out { ok: false, code: -1, text: e.to_string() },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describe_args_drops_the_apt_option_prefix() {
        let a = ["-y", "-o", "DPkg::Lock::Timeout=300", "-o", "Acquire::Retries=0", "install", "--only-upgrade", "openssl", "curl"];
        assert_eq!(describe_args("apt-get", &a), "install --only-upgrade openssl curl");
        assert_eq!(describe_args("apt", &a), "install --only-upgrade openssl curl");
    }

    #[test]
    fn describe_args_keeps_apt_flags_that_are_not_the_prefix() {
        assert_eq!(describe_args("apt-get", &["-s", "--with-new-pkgs", "upgrade"]), "-s --with-new-pkgs upgrade");
        assert_eq!(describe_args("apt-get", &["-y", "-o"]), "");
        assert_eq!(describe_args("apt-get", &[]), "");
    }

    #[test]
    fn describe_args_leaves_other_commands_alone() {
        assert_eq!(describe_args("systemctl", &["list-timers", "--all"]), "list-timers --all");
        assert_eq!(describe_args("sh", &["-o", "x"]), "-o x");
    }

    #[test]
    fn describe_args_truncates_long_input() {
        let long = "x".repeat(500);
        let d = describe_args("echo", &[long.as_str()]);
        assert_eq!(d.chars().count(), SLOW_ARGS_MAX + 3);
        assert!(d.ends_with("..."));
    }

    #[test]
    fn input_reaches_the_child() {
        let o = exec("cat", &[], Some("hello"), 10, None);
        assert!(o.ok, "{}", o.text);
        assert_eq!(o.text, "hello");
    }

    #[test]
    fn a_child_that_never_reads_stdin_cannot_block_past_the_timeout() {
        // 4 MiB is far more than a pipe holds, so the write blocks until the child is killed
        let big = "x".repeat(4 << 20);
        let t = Instant::now();
        let o = exec("sleep", &["30"], Some(&big), 1, None);
        assert_eq!(o.code, 124, "{}", o.text);
        assert!(t.elapsed().as_secs() < 10, "took {:?}", t.elapsed());
    }

    #[test]
    fn a_missing_program_is_reported_not_run() {
        let o = exec("definitely-not-a-program", &[], None, 5, None);
        assert_eq!(o.code, 127);
    }

    #[test]
    fn a_slow_command_is_killed_with_its_children() {
        let t = Instant::now();
        let o = exec("sh", &["-c", "sleep 30 & sleep 30"], None, 1, None);
        assert_eq!(o.code, 124);
        assert!(t.elapsed().as_secs() < 10, "took {:?}", t.elapsed());
    }
}
