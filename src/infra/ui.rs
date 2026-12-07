//! Live terminal display: a redrawn block under a scrolling log. Falls back to plain lines when stdout is not a tty.
use std::{io::Write, sync::Mutex};

struct Ui { height: usize, last: String, tty: bool, utf8: bool }
static UI: Mutex<Ui> = Mutex::new(Ui { height: 0, last: String::new(), tty: false, utf8: true });

pub fn init() {
    let mut u = UI.lock().unwrap_or_else(|e| e.into_inner());
    u.tty = unsafe { libc::isatty(1) } == 1;
    let loc = std::env::var("LC_ALL").or_else(|_| std::env::var("LANG")).unwrap_or_default().to_uppercase();
    u.utf8 = loc.contains("UTF");
}
pub fn tty() -> bool { UI.lock().map(|u| u.tty).unwrap_or(false) }

pub fn width() -> usize {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::ioctl(1, libc::TIOCGWINSZ as _, &mut ws) } == 0;
    if ok && ws.ws_col > 20 { ws.ws_col as usize } else { 80 }
}

/// Progress bar of `w` cells for fraction 0..=1.
pub fn bar(frac: f64, w: usize) -> String {
    let utf8 = UI.lock().map(|u| u.utf8).unwrap_or(true);
    let n = ((frac.clamp(0.0, 1.0) * w as f64).round() as usize).min(w);
    let (a, b) = if utf8 { ('█', '░') } else { ('#', '-') };
    format!("[{}{}]", a.to_string().repeat(n), b.to_string().repeat(w - n))
}

/// Cut to `w - 1` chars so a line never wraps (a wrapped line would break the redraw arithmetic).
pub fn fit(s: &str, w: usize) -> String { s.chars().take(w.saturating_sub(1)).collect() }

fn up(u: &Ui) { if u.height > 0 { print!("\x1b[{}A", u.height); } print!("\r\x1b[J"); }
fn paint(u: &mut Ui) { print!("{}", u.last); u.height = u.last.lines().count(); let _ = std::io::stdout().flush(); }

/// A permanent line printed above the live block.
pub fn line(s: &str) {
    let mut u = UI.lock().unwrap_or_else(|e| e.into_inner());
    if u.tty { up(&u); u.height = 0; }
    println!("{s}");
    if u.tty && !u.last.is_empty() { paint(&mut u); }
    let _ = std::io::stdout().flush();
}

/// Replace the live block (each line newline-terminated).
pub fn draw(block: &str) {
    let mut u = UI.lock().unwrap_or_else(|e| e.into_inner());
    if !u.tty { return; }
    up(&u);
    u.last = block.to_string();
    paint(&mut u);
}

pub fn clear() {
    let mut u = UI.lock().unwrap_or_else(|e| e.into_inner());
    if u.tty { up(&u); }
    u.height = 0; u.last.clear();
    let _ = std::io::stdout().flush();
}
