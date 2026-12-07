//! Safe command execution: absolute paths from root-owned dirs, cleared env, optional timeout.
use crate::infra::vlog;
use std::{io::{Read, Write}, os::unix::process::CommandExt, path::Path, process::{Command, Stdio}, sync::{mpsc, Arc, Mutex}, thread, time::{Duration, Instant}};

#[allow(dead_code)]
pub struct Out { pub ok: bool, pub code: i32, pub text: String }

const DIRS: [&str; 6] = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

pub fn find(name: &str) -> Option<String> {
    DIRS.iter().map(|d| format!("{d}/{name}")).find(|p| Path::new(p).is_file())
}
pub fn run(name: &str, args: &[&str]) -> Out { exec(name, args, None, 0, None) }
pub fn run_t(name: &str, args: &[&str], secs: u64) -> Out { exec(name, args, None, secs, None) }
pub fn run_in(name: &str, args: &[&str], input: &str) -> Out { exec(name, args, Some(input), 0, None) }

pub fn run_cwd(name: &str, args: &[&str], dir: &str, secs: u64) -> Out { exec(name, args, None, secs, Some(dir)) }

/// Cap for commands run without an explicit timeout, so no single command can stall a step forever.
const DEFAULT_SECS: u64 = 120;
/// Commands at least this slow get a `slow:` line in verbose.log, to show where a run spends its time.
const SLOW_SECS: u64 = 3;

fn exec(name: &str, args: &[&str], input: Option<&str>, secs: u64, cwd: Option<&str>) -> Out {
    let secs = if secs == 0 { DEFAULT_SECS } else { secs };
    let t = Instant::now();
    let o = exec_inner(name, args, input, secs, cwd);
    let el = t.elapsed().as_secs();
    if el >= SLOW_SECS {
        let a = args.join(" ");
        vlog::write("slow", &format!("{name} {} took {el}s (exit {})", if a.len() > 160 { format!("{}...", a.chars().take(160).collect::<String>()) } else { a }, o.code));
    }
    if !o.ok { crate::infra::vlog::note_cmd_fail(name, args, o.code, &o.text); }
    o
}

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
        if let Some(mut s) = ch.stdin.take() { let _ = s.write_all(i.as_bytes()); }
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
