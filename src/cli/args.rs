use crate::engine::phases;

pub struct Options {
    pub from: usize,
    pub demo: bool,
    pub verbose: bool,
    pub no_pkg: bool,
    pub no_pw: bool,
    pub strict: bool,
    pub watch: u64,
    pub pw_fd: i32,
    pub baseline_pin: Option<String>,
    /// Arguments normalised to `--from=X` form, passed on unchanged when re-executing.
    pub raw: Vec<String>,
}

pub enum Parsed {
    Run(Options),
    /// An informational flag (`--help`, `--version`, `--list-phases`) was handled.
    Done,
}

pub fn usage() {
    println!("paranoia {}\nUsage: paranoia [--no-apt|--report-only] [--no-passwords] [--verbose] [--from=PHASE] [--list-phases] [--strict] [--baseline-sha256=HEX] [--passwords-fd=N] [--watch[=SECS]]\n  --no-apt        make no package changes, log what would be done\n  --no-passwords  skip the password prompts\n  --passwords-fd=N  read user password then root password (one per line) from fd N, no prompts\n  --baseline-sha256=HEX  require the stored baseline to match this offline-recorded fingerprint\n  --verbose, -v   show per-step warnings and failed-command output in the terminal (always saved to verbose.log)\n  --from=PHASE    resume at a phase (number or name), earlier phases are skipped\n  --list-phases   show the phases and exit\n  --strict        verify critical packages against freshly downloaded signed .debs\n  --watch[=SECS]  after the run, re-check every SECS (default 60) and print new findings", env!("CARGO_PKG_VERSION"));
}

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
