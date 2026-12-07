pub mod args;
pub mod demo;
pub mod session;

/// Entry point called by the `paranoia` binary.
pub fn main() {
    match args::parse(std::env::args().skip(1)) {
        Ok(args::Parsed::Done) => {}
        Ok(args::Parsed::Run(o)) if o.demo => demo::run(o.from, o.verbose),
        Ok(args::Parsed::Run(o)) => session::run(o),
        Err(e) => { eprintln!("{e}"); std::process::exit(1); }
    }
}
