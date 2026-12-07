//! Layer 5: command-line front end of the program.
//!
//! [`args`] turns `argv` into [`args::Options`], [`session`] performs the real hardening run (startup phases
//! 1 to 4, then the engine), and [`demo`] previews the progress display with fake steps. Only the binary
//! calls into this module, through [`main`].
pub mod args;
pub mod demo;
pub mod session;

/// Entry point called by the `paranoia` binary.
///
/// Parses arguments, then dispatches to [`demo::run`] for `--demo-ui` or [`session::run`] otherwise. A parse
/// error is printed to stderr and exits with status 1; informational flags (`--help`, `--version`,
/// `--list-phases`) return without running anything.
pub fn main() {
    match args::parse(std::env::args().skip(1)) {
        Ok(args::Parsed::Done) => {}
        Ok(args::Parsed::Run(o)) if o.demo => demo::run(o.from, o.verbose),
        Ok(args::Parsed::Run(o)) => session::run(o),
        Err(e) => { eprintln!("{e}"); std::process::exit(1); }
    }
}
