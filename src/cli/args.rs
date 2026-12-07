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
/// Returns the message to print for an unknown option, an unknown or missing `--from` phase, or an invalid
/// `--passwords-fd`, `--watch` or `--baseline-sha256` value.
pub fn parse(argv: impl Iterator<Item = String>) -> Result<Parsed, String> {
    let mut args: Vec<String> = vec![];
    let mut it = argv;
    while let Some(a) = it.next() { // accept both `--from X` and `--from=X`
        if a == "--from" {
            match it.next() {
                Some(v) => { args.push(format!("--from={v}")); continue; }
                None => return Err("--from needs a value (a phase number or name). Try --list-phases.".into()),
            }
        }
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
            w if w.starts_with("--baseline-sha256=") => {
                let h = w[18..].to_lowercase();
                if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) { return Err(format!("--baseline-sha256 expects 64 hex characters, got '{}'.", &w[18..])); }
                o.baseline_pin = Some(h);
            }
            w if w.starts_with("--passwords-fd=") => match w[15..].parse::<i32>() {
                Ok(n) if n >= 0 => o.pw_fd = n,
                _ => return Err(format!("--passwords-fd expects a file descriptor number, got '{}'.", &w[15..])),
            },
            "--watch" => o.watch = 60,
            w if w.starts_with("--watch=") => match w[8..].parse::<u64>() {
                Ok(n) => o.watch = n.max(10),
                Err(_) => return Err(format!("--watch expects a number of seconds, got '{}'.", &w[8..])),
            },
            "-h" | "--help" => { usage(); return Ok(Parsed::Done); }
            other => return Err(format!("Unknown option: {other}")),
        }
    }
    o.raw = args;
    Ok(Parsed::Run(o))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(a: &[&str]) -> Options {
        match parse(a.iter().map(|s| s.to_string())) { Ok(Parsed::Run(o)) => o, Ok(Parsed::Done) => panic!("{a:?} was treated as informational"), Err(e) => panic!("{a:?}: {e}") }
    }
    fn err(a: &[&str]) -> String {
        match parse(a.iter().map(|s| s.to_string())) { Err(e) => e, _ => panic!("{a:?} was accepted") }
    }

    #[test]
    fn defaults() {
        let o = opts(&[]);
        assert_eq!((o.from, o.demo, o.verbose, o.no_pkg, o.no_pw, o.strict, o.watch, o.pw_fd), (1, false, false, false, false, false, 0, -1));
        assert!(o.baseline_pin.is_none() && o.raw.is_empty());
    }

    #[test]
    fn flags() {
        let o = opts(&["--no-apt", "--no-passwords", "--strict", "-v", "--demo-ui"]);
        assert!(o.no_pkg && o.no_pw && o.strict && o.verbose && o.demo);
        assert!(opts(&["--report-only"]).no_pkg);
        assert!(opts(&["--verbose"]).verbose);
    }

    #[test]
    fn from_accepts_a_number_a_name_and_both_spellings() {
        assert_eq!(opts(&["--from=6"]).from, 6);
        assert_eq!(opts(&["--from", "packages"]).from, 6);
        assert_eq!(opts(&["--from=PACKAGES"]).from, 6);
    }

    #[test]
    fn from_is_normalised_for_the_re_exec() {
        assert_eq!(opts(&["--no-apt", "--from", "5", "-v"]).raw, ["--no-apt", "--from=5", "-v"]);
    }

    #[test]
    fn from_errors() {
        assert!(err(&["--from", "nope"]).contains("Unknown phase 'nope'"));
        assert!(err(&["--from=0"]).contains("Unknown phase"));
        assert!(err(&["--from=10"]).contains("Unknown phase"));
        assert!(err(&["--from"]).contains("needs a value"));
    }

    #[test]
    fn unknown_options_are_rejected() {
        assert_eq!(err(&["--frobnicate"]), "Unknown option: --frobnicate");
    }

    #[test]
    fn watch_defaults_to_60_and_is_clamped_to_10() {
        assert_eq!(opts(&["--watch"]).watch, 60);
        assert_eq!(opts(&["--watch=120"]).watch, 120);
        assert_eq!(opts(&["--watch=5"]).watch, 10);
        assert!(err(&["--watch=soon"]).contains("--watch expects"));
        assert!(err(&["--watch=-1"]).contains("--watch expects"));
    }

    #[test]
    fn passwords_fd_must_be_a_descriptor_number() {
        assert_eq!(opts(&["--passwords-fd=3"]).pw_fd, 3);
        assert!(err(&["--passwords-fd=x"]).contains("--passwords-fd expects"));
        assert!(err(&["--passwords-fd=-1"]).contains("--passwords-fd expects"));
    }

    #[test]
    fn baseline_pin_must_be_64_hex_characters_and_is_lowercased() {
        let h = "AB".repeat(32);
        assert_eq!(opts(&[&format!("--baseline-sha256={h}")]).baseline_pin.unwrap(), "ab".repeat(32));
        assert!(err(&["--baseline-sha256=abc"]).contains("64 hex"));
        assert!(err(&[&format!("--baseline-sha256={}", "g".repeat(64))]).contains("64 hex"));
    }
}
