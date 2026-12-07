//! Attackers use chattr +i/+a (and ro remounts, bind mounts over files) to make cleanup silently fail.
//! This runs first, before any step changes anything, and again on every --watch cycle.
use crate::{infra::cmd, config as cf, ctx::Ctx, infra::util};
use std::fs;

pub fn sweep(c: &Ctx) {
    let before = util::cleared().len();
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
    for l in util::read("/proc/mounts").lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 4 { continue; }
        let (src, mp, opts) = (f[0], f[1], f[3]);
        if cf::RW_MOUNTS.contains(&mp) && opts.split(',').any(|o| o == "ro") {
            if cmd::run("mount", &["-o", "remount,rw", mp]).ok { c.finding(format!("{mp} was mounted read-only, remounted read-write")); }
            else { c.finding(format!("{mp} is mounted read-only and could not be remounted, changes there will fail")); }
        }
        if cf::IMMUTABLE_SWEEP.iter().any(|r| mp.starts_with(r)) && fs::metadata(mp).map_or(false, |m| m.is_file()) {
            c.finding(format!("a file is bind-mounted over {mp} (source {src}): the real file underneath is hidden"));
        }
    }
}
