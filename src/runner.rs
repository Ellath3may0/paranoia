//! Dependency-aware parallel step runner with phases, live progress bars and a final report.
use crate::{ctx::Ctx, phases, ui, vlog};
use std::{collections::HashSet, sync::{Condvar, Mutex}, time::{Duration, Instant}};

pub struct Step {
    pub name: &'static str,
    pub after: &'static [&'static str],
    pub apt: bool,
    pub run: fn(&Ctx) -> Result<(), String>,
}

static APT_LOCK: Mutex<()> = Mutex::new(());
static RESULTS: Mutex<Vec<(&'static str, Option<String>)>> = Mutex::new(Vec::new());

struct Shared { done: HashSet<&'static str>, running: Vec<(&'static str, Instant)>, fin_est: f64, fin_secs: f64 }

/// (description, estimated seconds on a 2 vCPU / 4 GB VM), from the original step table.
pub fn meta(name: &str) -> (&'static str, u64) {
    match name {
        "passwords" => ("Change user and root passwords", 2),
        "kill_sessions" => ("Kill other sessions", 2),
        "remote_tools" => ("Disable unscored remote access tools", 1),
        "integrity" => ("Binary integrity check", 8),
        "sysctl" => ("Apply sysctl hardening", 1),
        "lpe" => ("Temporary kernel LPE mitigations", 2),
        "fish" => ("apt update and install fish", 45),
        "root_shell" => ("Set root shell to fish", 1),
        "snap" => ("Migrate scored snaps, remove snap", 90),
        "bootloader" => ("Check and fix bootloader", 5),
        "schedulers" => ("Archive jobs, remove cron/at/timers", 15),
        "upgrade" => ("Targeted security upgrade", 60),
        "purge" => ("Purge remote-access packages", 10),
        "strict" => ("Strict package verification", 60),
        "firewall" => ("Build nftables firewall", 4),
        "network_recheck" => ("Re-verify network state", 3),
        "permissions" => ("Fix permissions and ownership", 45),
        "mail_php" => ("Mail and PHP read-only checks", 2),
        "temp_files" => ("Remove temp files", 1),
        "memory_only" => ("Stop memory-only processes", 1),
        "audit" => ("ssh/sudo/accounts/authorized_keys audit", 10),
        "persistence" => ("Persistence sweep", 5),
        "mounts" => ("Mount hardening", 1),
        "daemon_reload" => ("Daemon reload", 3),
        _ => ("step", 5),
    }
}

/// Run every step whose phase is >= `from`. Steps in earlier phases count as already done.
pub fn run_all(ctx: &Ctx, steps: &[Step], from: usize) {
    ui::init();
    let to_run: Vec<&Step> = steps.iter().filter(|s| phases::of(s.name) >= from).collect();
    if to_run.is_empty() { return; }
    let shared = Mutex::new(Shared { done: steps.iter().filter(|s| phases::of(s.name) < from).map(|s| s.name).collect(), running: vec![], fin_est: 0.0, fin_secs: 0.0 });
    let cv = Condvar::new();
    let est = |n: &str| meta(n).1 as f64;
    let total_est: f64 = to_run.iter().map(|s| est(s.name)).sum();
    let nph = phases::PHASES.len();
    let t0 = Instant::now();
    std::thread::scope(|sc| {
        for st in to_run.iter().copied() {
            let (shared, cv, to_run) = (&shared, &cv, &to_run);
            sc.spawn(move || {
                let mut g = shared.lock().unwrap();
                while !st.after.iter().all(|d| g.done.contains(d)) { g = cv.wait(g).unwrap(); }
                drop(g);
                let (d, e) = meta(st.name);
                let _apt = st.apt.then(|| {
                    if !ctx.no_pkg { ui::line(&format!("  NOTICE: \"{d}\" may run apt-get and wait for the dpkg lock. Do not interrupt. Log: {}/main.log", ctx.work.display())); }
                    APT_LOCK.lock().unwrap_or_else(|e| e.into_inner())
                });
                let t = Instant::now();
                shared.lock().unwrap().running.push((st.name, t));
                vlog::begin(st.name);
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { if st.apt && !ctx.no_pkg { crate::pkg::prepare_apt(ctx); } (st.run)(ctx) })).unwrap_or_else(|_| Err(format!("panicked: {}", vlog::take_panic())));
                let sl = vlog::end();
                let secs = t.elapsed().as_secs_f64();
                let first = |m: &str| m.lines().next().unwrap_or("").to_string();
                let (tag, head) = match &r {
                    Err(m) => ("FAIL", format!("{d}: {}{}", first(m), if vlog::verbose() { "" } else { "  (details: verbose.log, or rerun with --verbose)" })),
                    Ok(()) if !sl.warns.is_empty() => ("WARN", format!("{d} ({}s): {} warning(s), listed in the final report", secs as u64, sl.warns.len())),
                    Ok(()) => (" ok ", format!("{d} ({}s)", secs as u64)),
                };
                let mut out = format!("[{tag}] {head}");
                if vlog::verbose() {
                    for w in &sl.warns { out.push_str(&format!("\n    ! {w}")); }
                    if let Err(m) = &r {
                        if m.lines().count() > 1 { out.push_str(&format!("\n{}", vlog::indent("    | ", m, 12))); }
                        for f in sl.fails.iter().rev().take(3).collect::<Vec<_>>().into_iter().rev() { out.push_str(&format!("\n{}", vlog::indent("    > ", f, 12))); }
                    }
                }
                ui::line(&out);
                // always to verbose.log, in full
                let mut full = format!("step {}: {tag}{}", st.name, r.as_ref().err().map(|m| format!(" ({m})")).unwrap_or_default());
                for w in &sl.warns { full.push_str(&format!("\n  warn: {w}")); }
                for f in &sl.fails { full.push_str(&format!("\n  failed cmd: {}", f.replace('\n', "\n    "))); }
                vlog::write("step", &full);
                if let Err(m) = &r { ctx.warnings.lock().unwrap().push(format!("step {} failed: {}", st.name, first(m))); }
                RESULTS.lock().unwrap().push((st.name, r.err().map(|m| first(&m))));
                let mut g = shared.lock().unwrap();
                g.running.retain(|x| x.0 != st.name);
                g.done.insert(st.name);
                g.fin_est += e as f64;
                g.fin_secs += secs;
                let p = phases::of(st.name);
                if to_run.iter().filter(|s| phases::of(s.name) == p).all(|s| g.done.contains(s.name)) {
                    ui::line(&format!("== Phase {p}/{nph} {} complete ==", phases::name(p)));
                }
                drop(g);
                cv.notify_all();
            });
        }
        let mut last_plain = Instant::now();
        loop {
            let (done, running, fin_est, fin_secs) = { let g = shared.lock().unwrap(); (g.done.clone(), g.running.clone(), g.fin_est, g.fin_secs) };
            let done_n = to_run.iter().filter(|s| done.contains(s.name)).count();
            if done_n >= to_run.len() { break; }
            // estimates are rescaled by how fast the finished steps really ran (clamped), capped at 95% until done
            let ratio = if fin_est > 0.0 { (fin_secs / fin_est).clamp(0.25, 4.0) } else { 1.0 };
            let prog = |n: &str| -> f64 {
                if done.contains(n) { 1.0 }
                else if let Some(r) = running.iter().find(|r| r.0 == n) { (r.1.elapsed().as_secs_f64() / (est(n) * ratio).max(1.0)).min(0.95) }
                else { 0.0 }
            };
            let earned: f64 = to_run.iter().map(|s| est(s.name) * prog(s.name)).sum();
            let overall = earned / total_est;
            let eta = ((total_est - earned) * ratio) as u64;
            let cur = to_run.iter().filter(|s| !done.contains(s.name)).map(|s| phases::of(s.name)).min().unwrap_or(nph);
            let in_cur: Vec<&&Step> = to_run.iter().filter(|s| phases::of(s.name) == cur).collect();
            let cur_total: f64 = in_cur.iter().map(|s| est(s.name)).sum();
            let cur_earned: f64 = in_cur.iter().map(|s| est(s.name) * prog(s.name)).sum();
            let cur_done = in_cur.iter().filter(|s| done.contains(s.name)).count();
            let el = t0.elapsed().as_secs();
            if ui::tty() {
                let w = ui::width();
                let mut b = format!("Phase {cur}/{nph} {:<10} {} ~{:>3.0}%  {cur_done}/{} tasks\n", phases::name(cur),
                    ui::bar(cur_earned / cur_total.max(1.0), 14), cur_earned / cur_total.max(1.0) * 100.0, in_cur.len());
                for (n, t) in &running {
                    b.push_str(&format!(" [{}] {:<30.30} {} ~{:>3.0}% {:>4}s\n", phases::of(n), meta(n).0, ui::bar(prog(n), 20), prog(n) * 100.0, t.elapsed().as_secs()));
                    if let Some((txt, idle)) = vlog::activity(n) {
                        b.push_str(&format!("       > {txt}{}\n", if idle >= 10 { format!("  (no output for {idle}s)") } else { String::new() }));
                    }
                }
                b.push_str(&format!("Overall {} ~{:>3.0}%  ETA ~{eta}s  elapsed {el}s\n", ui::bar(overall, 30), overall * 100.0));
                ui::draw(&b.lines().map(|l| format!("{}\n", ui::fit(l, w))).collect::<String>());
            } else if last_plain.elapsed() > Duration::from_secs(15) {
                last_plain = Instant::now();
                let run = running.iter().map(|r| r.0).collect::<Vec<_>>().join(",");
                ui::line(&format!("[{done_n}/{}] phase {cur}/{nph} {} running: {run} | overall ~{:.0}% ETA ~{eta}s", to_run.len(), phases::name(cur), overall * 100.0));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    });
    ui::clear();
    println!("Total time: {}s", t0.elapsed().as_secs());
}

fn step_line(name: &str, what: &str) -> String {
    match RESULTS.lock().unwrap().iter().find(|r| r.0 == name) {
        Some((_, None)) => format!("{what}: finished OK"),
        Some((_, Some(e))) => format!("{what}: FAILED ({e})"),
        None => format!("{what}: did not run"),
    }
}

pub fn report(ctx: &Ctx) {
    let mut out = String::new();
    let w = ctx.warnings.lock().unwrap();
    if !w.is_empty() { out.push_str("--- Attention ---\n"); for l in w.iter() { out.push_str(l); out.push('\n'); } }
    out.push_str("--- targeted security upgrade ---\n");
    if ctx.no_pkg { out.push_str("Skipped (--no-apt): no package changes were made. See the REPORT-ONLY lines above.\n"); }
    else { out.push_str(&step_line("upgrade", "upgrade")); out.push('\n'); out.push_str(&step_line("purge", "purge")); out.push('\n'); }
    if let Ok(t) = std::fs::read_to_string(ctx.work.join("skipped_security_upgrades")) {
        if !t.trim().is_empty() { out.push_str(&format!("Security updates NOT applied (not on the threat list), apply manually if needed:\n{}\n", t.split_whitespace().collect::<Vec<_>>().join(" "))); }
    }
    out.push_str(&format!("Logs: {0}/main.log, {0}/verbose.log (per-step detail), report: {0}/final_report.txt (tmpfs, gone on reboot)\n", ctx.work.display()));
    print!("{out}");
    let _ = std::fs::write(ctx.work.join("final_report.txt"), &out); // in case the terminal is gone by now
}
