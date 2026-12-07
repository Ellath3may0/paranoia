//! Command-line parsing: flags to [`Options`], plus the `--help` text.
//!
//! Parsing is pure apart from printing for the informational flags. Unknown options are rejected. The
//! normalised argument list is kept in [`Options::raw`] because the process re-executes itself (sudo/pkexec
//! elevation, memfd re-exec) and must pass the same flags on. Used only by [`crate::cli`].
use crate::engine::phases;

/// Parsed command-line options for one run.
pub struct Options {
    /// Phase (1-based) to resume at (`--from`); 1 runs everything.
    pub from: usize,
    /// `--demo-ui`: preview the progress display with fake steps instead of hardening.
    pub demo: bool,
    /// `--verbose`/`-v`: show per-step warnings and failed-command output in the terminal.
    pub verbose: bool,
    /// `--no-apt`/`--report-only`: make no package changes. May also be forced on at startup under dpkg.
    pub no_pkg: bool,
    /// `--no-passwords`: skip the password prompts.
    pub no_pw: bool,
    /// `--strict`: include the `strict` package-verification step.
    pub strict: bool,
    /// `--watch[=SECS]` interval in seconds; 0 means no watch loop.
    pub watch: u64,
    /// `--passwords-fd=N`: file descriptor to read passwords from, or -1 for interactive prompts.
    pub pw_fd: i32,
    /// `--baseline-sha256=HEX` (lowercased): fingerprint the stored baseline must match.
    pub baseline_pin: Option<String>,
    /// Arguments normalised to `--from=X` form, passed on unchanged when re-executing.
    pub raw: Vec<String>,
}

/// Result of [`parse`].
pub enum Parsed {
    /// Proceed with a run using these options.
    Run(Options),
    /// An informational flag (`--help`, `--version`, `--list-phases`) was handled.
    Done,
}

/// Prints the `--help` text to stdout.
pub fn usage() {
    println!("paranoia {}\nUsage: paranoia [--no-apt|--report-only] [--no-passwords] [--verbose] [--from=PHASE] [--list-phases] [--strict] [--baseline-sha256=HEX] [--passwords-fd=N] [--watch[=SECS]]\n  --no-apt        make no package changes, log what would be done\n  --no-passwords  skip the password prompts\n  --passwords-fd=N  read user password then root password (one per line) from fd N, no prompts\n  --baseline-sha256=HEX  require the stored baseline to match this offline-recorded fingerprint\n  --verbose, -v   show per-step warnings and failed-command output in the terminal (always saved to verbose.log)\n  --from=PHASE    resume at a phase (number or name), earlier phases are skipped\n  --list-phases   show the phases and exit\n  --strict        verify critical packages against freshly downloaded signed .debs\n  --watch[=SECS]  after the run, re-check every SECS (default 60) and print new findings", env!("CARGO_PKG_VERSION"));
}

/// Parses `argv` (without the program name) into [`Parsed`].
///
/// Accepts both `--from X` and `--from=X`; the stored [`Options::raw`] always uses the `=` form.
/// `--watch=N` is clamped to at least 10 seconds, and a non-numeric value falls back to 60; a non-numeric
/// `--passwords-fd` silently becomes -1 (prompt interactively).
///
/// # Errors
/// Returns the message to print for an unknown option or an unknown `--from` phase.
pub fn parse(argv: impl Iterator<Item = String>) -> Result<Parsed, String> {
    let mut args: Vec<String> = vec![];
    let mut it = argv;
    while let Some(a) = it.next() { // accept both `--from X` and `--from=X`
        if a == "--from" { if let Some(v) = it.next() { args.push(format!("--from={v}")); continue; } }
        args.push(a);
    }
    let mut o = Options { from: 1, demo: false, verbose: false, no_pkg: false, no_pw: false, strict: false, watch: 0, pw_fd: -1, baseline_pin: None, raw: vec![] };
    for a in &args {
        match a.as_str() {
            "--no-apt" | "--report-only" => o.no_pkg = true,
            "--no-passwords" => o.no_pw = true,
            "--strict" => o.strict = true,
            "--version" | "-V" => { println!("paranoia {}", env!("CARGO_PKG_VERSION")); return Ok(Parsed::Done); }
            "--list-phases" => { phases::print_list(); return Ok(Parsed::Done); }
            "--demo-ui" => o.demo = true,
            "--verbose" | "-v" => o.verbose = true,
            w if w.starts_with("--from=") => match phases::parse(&w[7..]) {
                Some(n) => o.from = n,
                None => return Err(format!("Unknown phase '{}'. Try --list-phases.", &w[7..])),
            },
            w if w.starts_with("--baseline-sha256=") => o.baseline_pin = Some(w[18..].to_lowercase()),
            w if w.starts_with("--passwords-fd=") => o.pw_fd = w[15..].parse().unwrap_or(-1),
            "--watch" => o.watch = 60,
            w if w.starts_with("--watch=") => o.watch = w[8..].parse().unwrap_or(60).max(10),
            "-h" | "--help" => { usage(); return Ok(Parsed::Done); }
            other => return Err(format!("Unknown option: {other}")),
        }
    }
    o.raw = args;
    Ok(Parsed::Run(o))
}
