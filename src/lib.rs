//! # paranoia
//!
//! A Linux hardening, audit and cleanup tool for Ubuntu. It is a Rust port of `megascript.sh` that does not
//! trust `PATH`, audits persistence mechanisms, and ships as one static binary.
//!
//! This crate is the whole program: `src/main.rs` is a one-line call to [`cli::main`]. The library exists so
//! the code is documented, layered and testable. It is not a stable public API.
//!
//! See `README.md` for usage and `docs/architecture.md` for the long-form design notes.
//!
//! ## Layers
//!
//! Code is grouped into layers. A layer may use the layers listed *below* it, never the ones above.
//!
//! | Layer | Module | Role |
//! |---|---|---|
//! | 5 | [`cli`] | Argument parsing, the startup sequence (phases 1 to 4), the demo mode. |
//! | 4 | [`engine`] | Phase table, step registry, the parallel runner and report, the `--watch` loop. |
//! | 3 | [`steps`] | Every check and repair. Each step is a `fn(&Ctx) -> Result<(), String>`. |
//! | 2 | [`system`] | Knowledge of dpkg/apt and of the boot chain (grub, initramfs, baseline). |
//! | 1 | [`infra`] | Safe command execution, logging, terminal UI, prompts, filesystem helpers. |
//! | 0 | [`ctx`], [`config`], [`process`] | Shared run state, site constants, process-level setup. |
//!
//! `ctx` and `system::pkg` reference each other (the context caches the dpkg ownership index and
//! `prepare_apt` reports through the context), and `infra::util::binary` takes a `&Ctx`. These are the only
//! upward references and are deliberate.
//!
//! ## How a run flows
//!
//! 1. [`cli::args`] parses flags into [`cli::args::Options`].
//! 2. [`cli::session`] hardens the process, elevates through sudo or pkexec, and re-executes from a memfd
//!    (see [`process`]).
//! 3. Phases 1 to 3 run in order: network fix, shell profile reset, preflight checks that may abort the run.
//! 4. Passwords are prompted (phase 4), then [`engine::runner::run_all`] runs the step graph built by
//!    [`engine::registry::all`]. Steps start as soon as everything in their `after` list is done.
//! 5. [`engine::runner::report`] writes the final report. `--watch` then loops in [`engine::watch`].
//!
//! ## Design rules
//!
//! - **No trust in the environment.** Every external program is found in a fixed list of root-owned
//!   directories and run with a cleared environment ([`infra::cmd`]).
//! - **Nothing waits forever.** Every command has a timeout, and the whole process group is killed on expiry.
//! - **Report by default, fix only when safe.** Most audits only [`ctx::Ctx::warn`]. Repairs that need apt
//!   are skipped under `--no-apt` and logged as `REPORT-ONLY`.
//! - **Cheap before expensive.** Rebuilds of grub and the initramfs are skipped when content hashes prove
//!   they are unnecessary ([`system::boot`]).
//! - **Apt calls are serialised per call**, not per step, by a lock inside [`system::pkg`].
//!
//! ## Reading the docs
//!
//! Most items are private by design. Build everything with:
//!
//! ```text
//! cargo doc --no-deps --document-private-items --open
//! ```
#![warn(missing_docs)]
#![warn(rustdoc::broken_intra_doc_links)]

pub mod cli;
pub mod config;
pub mod ctx;
pub mod engine;
pub mod infra;
pub mod process;
pub mod steps;
pub mod system;
