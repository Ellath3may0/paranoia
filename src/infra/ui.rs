//! Live terminal display: a redrawn block under a scrolling log. Falls back to plain lines when stdout is not a tty.
//!
//! All state lives in one global mutex, so [`fn@line`], [`draw`] and [`clear`] may be called from any
//! thread and never interleave. [`init`] must run once at startup to detect tty and UTF-8 support; before
//! that the UI behaves as "not a tty". Output goes to stdout only. Used by the engine's progress display and
//! by [`crate::infra::vlog`] for live `--verbose` lines.
use std::{io::Write, sync::Mutex};

/// Terminal state shared by all drawing functions.
struct Ui {
    /// Number of terminal lines the live block currently occupies (to move the cursor back over it).
    height: usize,
    /// Text of the live block as last drawn, repainted after each permanent line.
    last: String,
    /// stdout is a terminal, so cursor control sequences may be used.
    tty: bool,
    /// The locale advertises UTF-8, so block characters may be used in bars.
    utf8: bool,
}
/// The single global display state.
static UI: Mutex<Ui> = Mutex::new(Ui { height: 0, last: String::new(), tty: false, utf8: true });

/// Detects whether stdout is a tty (`isatty(1)`) and whether `LC_ALL`/`LANG` mention UTF.
pub fn init() {
    let mut u = UI.lock().unwrap_or_else(|e| e.into_inner());
    u.tty = unsafe { libc::isatty(1) } == 1;
    let loc = std::env::var("LC_ALL").or_else(|_| std::env::var("LANG")).unwrap_or_default().to_uppercase();
    u.utf8 = loc.contains("UTF");
}
/// True if stdout is a terminal (as detected by [`init`]); false before `init`.
pub fn tty() -> bool { UI.lock().map(|u| u.tty).unwrap_or(false) }

/// Terminal width in columns from `TIOCGWINSZ` on stdout; 80 if it cannot be read or is 20 or less.
pub fn width() -> usize {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::ioctl(1, libc::TIOCGWINSZ as _, &mut ws) } == 0;
    if ok && ws.ws_col > 20 { ws.ws_col as usize } else { 80 }
}

/// Progress bar of `w` cells for fraction 0..=1.
///
/// `frac` is clamped. Uses block characters on UTF-8 locales and `#`/`-` otherwise. The result is `w + 2`
/// characters wide (it includes the brackets).
pub fn bar(frac: f64, w: usize) -> String {
    let utf8 = UI.lock().map(|u| u.utf8).unwrap_or(true);
    let n = ((frac.clamp(0.0, 1.0) * w as f64).round() as usize).min(w);
    let (a, b) = if utf8 { ('█', '░') } else { ('#', '-') };
    format!("[{}{}]", a.to_string().repeat(n), b.to_string().repeat(w - n))
}

/// Cut to `w - 1` chars so a line never wraps (a wrapped line would break the redraw arithmetic).
///
/// Counts `char`s, not display columns, so wide characters or ANSI escapes in `s` can still overflow.
pub fn fit(s: &str, w: usize) -> String { s.chars().take(w.saturating_sub(1)).collect() }

/// Moves the cursor to the top of the live block and erases from there to the end of the screen.
fn up(u: &Ui) { if u.height > 0 { print!("\x1b[{}A", u.height); } print!("\r\x1b[J"); }
/// Prints the stored live block and records its height. Flushes stdout.
fn paint(u: &mut Ui) { print!("{}", u.last); u.height = u.last.lines().count(); let _ = std::io::stdout().flush(); }

/// A permanent line printed above the live block.
///
/// On a tty the live block is erased, the line printed, and the block repainted below it. Without a tty it
/// is a plain `println!`.
pub fn line(s: &str) {
    let mut u = UI.lock().unwrap_or_else(|e| e.into_inner());
    if u.tty { up(&u); u.height = 0; }
    println!("{s}");
    if u.tty && !u.last.is_empty() { paint(&mut u); }
    let _ = std::io::stdout().flush();
}

/// Replace the live block (each line newline-terminated).
///
/// No-op when stdout is not a tty. Lines should already be shortened with [`fit`].
pub fn draw(block: &str) {
    let mut u = UI.lock().unwrap_or_else(|e| e.into_inner());
    if !u.tty { return; }
    up(&u);
    u.last = block.to_string();
    paint(&mut u);
}

/// Erases the live block and forgets it, leaving the permanent lines in place.
pub fn clear() {
    let mut u = UI.lock().unwrap_or_else(|e| e.into_inner());
    if u.tty { up(&u); }
    u.height = 0; u.last.clear();
    let _ = std::io::stdout().flush();
}
