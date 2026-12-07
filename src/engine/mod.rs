//! Layer 4: the step graph, its phase table, the parallel runner and the `--watch` loop.
//!
//! The engine owns *when* and *in what order* the [`crate::steps`] run, not what they do.
//! [`registry`] declares the steps and their dependencies, [`phases`] groups them into the nine phases used for
//! `--from` resume and progress display, [`runner`] executes the graph and writes the final report, and
//! [`watch`] re-runs the cheap idempotent checks forever. It is used by [`crate::cli::session`].
pub mod phases;
pub mod registry;
pub mod runner;
pub mod watch;
