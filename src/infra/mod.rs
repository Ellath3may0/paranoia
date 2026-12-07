//! Layer 1: safe command execution, logging, terminal UI, prompts and filesystem helpers.
//!
//! Owns everything that touches the outside world on behalf of the steps: [`cmd`] (the only place external
//! programs are spawned), [`vlog`] (verbose.log and the per-step log), [`ui`] (terminal output), [`prompt`]
//! (interactive questions) and [`util`] (small file, text and binary helpers).
//!
//! Used by [`crate::steps`], [`crate::system`], [`crate::engine`] and [`crate::cli`]. It must not depend on
//! those layers; the one deliberate exception is [`util::binary`], which takes a `&Ctx`.
pub mod cmd;
pub mod prompt;
pub mod ui;
pub mod util;
pub mod vlog;
