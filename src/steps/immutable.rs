//! Attackers use chattr +i/+a (and ro remounts, bind mounts over files) to make cleanup silently fail.
//! This runs first, before any step changes anything, and again on every --watch cycle.
//!
//! Not a registry step: [`sweep`] is called from [`crate::cli::session`] and from [`crate::engine::watch`].
//! Needs no apt. Touches file attributes under [`cf::IMMUTABLE_SWEEP`] (via
//! [`crate::infra::util::clear_immutable`]), `mount -o remount,rw`, `/proc/mounts`, and writes
//! `<work>/immutable_cleared.txt`. Results are reported as preflight [`Ctx::finding`]s.
use crate::{infra::cmd, config as cf, ctx::Ctx, infra::util};
use std::fs;

/// Clears immutable/append-only attributes, remounts known read-only mounts read-write and flags bind-mounts
/// over files.
///
/// Only attributes found now and not previously cleared by paranoia are reported (the first 20 inline, all
/// in `immutable_cleared.txt`). Mounts in [`cf::RW_MOUNTS`] that are `ro` are remounted `rw`, because a
/// read-only remount silently defeats every later write. A file bind-mounted over a path under the sweep
/// roots is reported only, since the real file underneath is hidden from all later checks.
pub fn sweep(c: &Ctx) {
    let (before, failed_before) = (util::cleared().len(), util::clear_failed().len());
    for root in cf::IMMUTABLE_SWEEP {
        util::visit_xdev(root, &mut |p, m| {
            if m.is_file() || m.is_dir() { util::clear_immutable(&p.to_string_lossy()); }
        });
    }
    let all = util::cleared();
    let new: Vec<&String> = all.iter().skip(before).collect();
    if !new.is_empty() {
        let _ = fs::write(c.work.join("immutable_cleared.txt"), new.iter().map(|s| format!("{s}\n")).collect::<String>());
        c.finding(format!("IMMUTABLE: cleared {} immutable/append-only attribute(s) not set by paranoia (used to block cleanup): {}{}  (full list: {}/immutable_cleared.txt)",
            new.len(), new.iter().take(20).map(|s| s.as_str()).collect::<Vec<_>>().join(", "), if new.len() > 20 { ", ..." } else { "" }, c.work.display()));
    }
    // a path that keeps failing is reported once, not on every --watch cycle
    let all_failed = util::clear_failed();
    let (earlier, now) = all_failed.split_at(failed_before.min(all_failed.len()));
    let mut failed: Vec<&String> = now.iter().filter(|f| !earlier.contains(f)).collect();
    failed.dedup();
    if !failed.is_empty() {
        c.finding(format!("IMMUTABLE: could not clear {} immutable/append-only attribute(s), so later cleanup there will fail: {}{}",
            failed.len(), failed.iter().take(20).map(|s| s.as_str()).collect::<Vec<_>>().join(", "), if failed.len() > 20 { ", ..." } else { "" }));
    }
    for l in util::read("/proc/mounts").lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 4 { continue; }
        let (src, mp, opts) = (f[0], f[1], f[3]);
        if cf::RW_MOUNTS.contains(&mp) && opts.split(',').any(|o| o == "ro") {
            if cmd::run("mount", &["-o", "remount,rw", mp]).ok { c.finding(format!("{mp} was mounted read-only, remounted read-write")); }
            else { c.finding(format!("{mp} is mounted read-only and could not be remounted, changes there will fail")); }
        }
        if cf::IMMUTABLE_SWEEP.iter().any(|r| mp.starts_with(r)) && fs::metadata(mp).is_ok_and(|m| m.is_file()) {
            c.finding(format!("a file is bind-mounted over {mp} (source {src}): the real file underneath is hidden"));
        }
    }
}
