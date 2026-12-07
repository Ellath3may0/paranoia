//! Final `systemctl daemon-reload`, registry step `daemon_reload`.
//!
//! Runs last (after permissions, mail_php, temp_files, memory_only, audit, persistence and mounts) so systemd
//! re-reads unit and mount files changed or masked by earlier steps. Needs no apt.
use crate::{infra::cmd, ctx::Ctx};
/// Runs `systemctl daemon-reload`; `Err` carries the command output if it fails.
pub fn run(_c: &Ctx) -> Result<(), String> {
    let o = cmd::run("systemctl", &["daemon-reload"]);
    if o.ok { Ok(()) } else { Err(o.text) }
}
