//! Binary entry point: a thin wrapper around [`paranoia::cli::main`]; all logic lives in the library crate.
fn main() {
    paranoia::cli::main();
}
