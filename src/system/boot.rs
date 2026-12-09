//! "Is the expensive work needed?" Verdicts rest on content hashes and a baseline taken right after our own
//! last rebuild. File mtimes are never trusted: obvious time-stomping signs force the slow path (and a warning).
//!
//! # Model
//!
//! Rebuilding grub and the initramfs is slow, but skipping it blindly would let a tampered initrd or
//! `grub.cfg` survive. So [`boot_rebuild`] only rebuilds when a check says it is needed:
//!
//! - **initramfs** ([`boot_rebuild`] calls the private `initramfs`): rebuild if there is no initrd, no
//!   baseline, the sha256 over [`crate::config::INITRAMFS_INPUTS`] differs from the stored
//!   `initrd-inputs`, an initrd's sha256 differs from its stored `initrd:<path>` entry (that also warns:
//!   package triggers or tampering), or an initrd shows [`stomp_signs`]. Before overwriting, the current
//!   initrd is unpacked and compared with the system files it was built from (`inspect_initrd`). After a
//!   successful `update-initramfs -u -k all` the new hashes are stored and the baseline saved. On failure
//!   the baseline is left alone.
//! - **grub** (private `grub`): a fresh `grub-mkconfig` is generated into the work directory and its
//!   sha256 compared with `/boot/grub/grub.cfg`. Equal and no stomp signs means skip. Otherwise the fresh
//!   file is installed atomically (or `update-grub` is run as the fallback).
//! - **During the security upgrade** ([`hold_initramfs_trigger`], [`finish_held_upgrade`],
//!   [`adopt_upgrade_initrds`]): when a new kernel is installed, the initramfs-tools trigger is held so dpkg
//!   builds each initrd once; afterwards dpkg's own log decides whether the newest one still needs a rebuild,
//!   and initrds built during the upgrade are recorded in the baseline.
//! - Mtimes are never used as evidence of *no* change. They are only used by [`stomp_signs`] as evidence of
//!   forgery, and then only to force the slow path.
//!
//! # Baseline ([`State`])
//!
//! A tab-separated `key<TAB>sha256` file (`initrd-inputs`, `initrd:<path>`). It is stored as
//! [`crate::config::BASELINE_COPIES`], five copies in different places, written with mode 0600 and the
//! immutable bit (best effort). On load:
//!
//! - Each existing copy is hashed. Missing copies produce a warning.
//! - If `--baseline-sha256` was given ([`crate::ctx::Ctx::baseline_pin`]), only a copy whose hash equals the
//!   pin is accepted. No match means no baseline (a full rebuild) and a "tampered or replaced" warning.
//! - Otherwise the most common hash wins if it has a strict majority of the copies that exist (or if all
//!   existing copies agree). Disagreement warns "possible tampering"; a tie or no majority discards the
//!   baseline. With a single copy a warning says it cannot be cross-checked.
//! - Any failure to establish trust leads to an empty baseline, which is the safe direction: more
//!   rebuilding, never less.
//!
//! [`State::save`] records the sha256 fingerprint of what it wrote. The baseline can be written more than once
//! in a run (by the bootloader step and again after a kernel upgrade), so the final report prints only the last
//! fingerprint ([`last_fingerprint`]); the operator should record that one off the machine and pass it next time
//! as `--baseline-sha256`.
//!
//! # Limits of trust
//!
//! The baseline is **trust on first use**: the first run records whatever the initrd and inputs are, so an
//! attacker present before that run is baked in. That is why [`audit_boot_inputs`] reviews unpackaged
//! hook and grub script files first. Without a pin, an attacker who can rewrite a majority of the copies
//! (all are root-writable, and the immutable bit can be cleared by root) can forge the baseline; only the
//! offline pin defeats that. Stomp signs catch forged timestamps on files we generated; they cannot prove
//! a file is clean.
use crate::{infra::cmd, config as cf, ctx::Ctx, system::pkg, infra::util};
use std::{collections::BTreeMap, fs, os::unix::fs::MetadataExt, sync::Mutex, time::{SystemTime, UNIX_EPOCH}};

/// `key<TAB>hash` baseline written after a successful rebuild, kept in several places. On load the copies are
/// cross-checked (and matched to --baseline-sha256 if given); disagreement means no baseline, so we rebuild.
pub struct State(BTreeMap<String, String>);
impl State {
    /// Parse tab-separated `key`/`value` lines; lines without a tab are ignored.
    fn parse(t: &str) -> BTreeMap<String, String> { t.lines().filter_map(|l| l.split_once('\t').map(|(k, v)| (k.to_string(), v.to_string()))).collect() }

    /// Load the baseline from [`cf::BASELINE_COPIES`], applying the pin or majority-vote rules in the module docs.
    ///
    /// Returns an empty state when no copy exists, the pin matches none, or there is no majority. Emits
    /// `BASELINE:` warnings through [`Ctx::warn`] for missing, disagreeing or lone copies.
    pub fn load(c: &Ctx) -> Self {
        let found: Vec<(&str, String, String)> = cf::BASELINE_COPIES.iter()
            .filter_map(|p| { let t = fs::read_to_string(p).ok()?; Some((*p, pkg::sha256_bytes(t.as_bytes()), t)) }).collect();
        if found.is_empty() { return Self(BTreeMap::new()); }
        let missing: Vec<&str> = cf::BASELINE_COPIES.iter().copied().filter(|p| !found.iter().any(|f| f.0 == *p)).collect();
        if !missing.is_empty() { c.warn(format!("BASELINE: {} of {} copies missing (deleted, or first run after install): {}", missing.len(), cf::BASELINE_COPIES.len(), missing.join(" "))); }
        let copies: Vec<(&str, &str)> = found.iter().map(|f| (f.0, f.1.as_str())).collect();
        let (chosen, warns) = choose_copy(&copies, c.baseline_pin.as_deref());
        for w in warns { c.warn(w); }
        match chosen { Some(i) => Self(Self::parse(&found[i].2)), None => Self(BTreeMap::new()) }
    }
    /// Stored hash for `k` (`initrd-inputs` or `initrd:<path>`), if any.
    pub fn get(&self, k: &str) -> Option<&String> { self.0.get(k) }
    /// Set or replace the hash for `k` in memory only; call [`State::save`] to persist.
    pub fn set(&mut self, k: String, v: String) { self.0.insert(k, v); }

    /// Write every copy (immutable bit set, best effort) and report the fingerprint for offline recording.
    ///
    /// Creates missing parent directories (mode 0700) and writes each file with mode 0600. Failed copies are
    /// only counted in the warning (`wrote N/M`), never an error. The fingerprint is emitted as a warning so
    /// it lands in the final report.
    pub fn save(&self, c: &Ctx) {
        let t: String = self.0.iter().map(|(k, v)| format!("{k}\t{v}\n")).collect();
        let mut ok = 0;
        for p in cf::BASELINE_COPIES {
            if let Some(d) = std::path::Path::new(p).parent() { if !d.exists() { let _ = fs::create_dir_all(d); util::chmod(d, 0o700); } }
            if util::write_file(p, &t, 0o600).is_ok() { util::chattr(p, true); ok += 1; }
        }
        let fp = pkg::sha256_bytes(t.as_bytes());
        record_fingerprint(&fp);
        c.warn(format!("BASELINE: wrote {ok}/{} copies (fingerprint {fp}). The baseline can be written more than once in a run; the final report repeats the last fingerprint, which is the one to record off this machine.", cf::BASELINE_COPIES.len()));
    }
}

/// Which of the baseline copies found, given as (path, sha256 of the content) and at least one, to trust, and
/// the `BASELINE:` warnings to emit.
///
/// With a `pin`, the first copy whose hash equals it, or none. Without one, the copy with the hash held by
/// a strict majority of the copies (or by all of them), or none when no hash has a majority.
fn choose_copy(found: &[(&str, &str)], pin: Option<&str>) -> (Option<usize>, Vec<String>) {
    let mut warns = vec![];
    let chosen = if let Some(pin) = pin {
        let m = found.iter().position(|f| f.1 == pin);
        if m.is_none() { warns.push("BASELINE: NO stored copy matches the pinned --baseline-sha256, treating the baseline as tampered or replaced".to_string()); }
        m
    } else {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for f in found { *counts.entry(f.1).or_default() += 1; }
        let (top, n) = counts.iter().max_by_key(|x| *x.1).map_or(("", 0), |(h, n)| (*h, *n));
        if counts.len() > 1 { warns.push(format!("BASELINE: copies DISAGREE (possible tampering): {}", found.iter().map(|f| format!("{}={}", f.0, f.1.get(..12).unwrap_or(f.1))).collect::<Vec<_>>().join(" "))); }
        if n * 2 > found.len() { found.iter().position(|f| f.1 == top) }
        else { warns.push("BASELINE: no majority among copies, ignoring them".into()); None }
    };
    if found.len() == 1 && pin.is_none() { warns.push("BASELINE: only one copy exists, it cannot be cross-checked".into()); }
    (chosen, warns)
}

/// Fingerprint of the baseline as last written by [`State::save`] in this process.
static LAST_FINGERPRINT: Mutex<Option<String>> = Mutex::new(None);

/// Remembers `fp` as the current baseline fingerprint, replacing any earlier one.
fn record_fingerprint(fp: &str) { *LAST_FINGERPRINT.lock().unwrap_or_else(|e| e.into_inner()) = Some(fp.to_string()); }

/// The fingerprint of the baseline as it stands now: the one written last, or `None` if no baseline was written
/// in this run. The baseline is rewritten by the bootloader step and again after a kernel upgrade, so only this
/// final value is worth recording off the machine.
pub fn last_fingerprint() -> Option<String> { LAST_FINGERPRINT.lock().unwrap_or_else(|e| e.into_inner()).clone() }

/// The final-report section telling the operator which fingerprint to record and how to use it.
pub fn fingerprint_section(fp: &str) -> String {
    format!("--- baseline fingerprint (record it OFF this machine) ---\n{fp}\nCheck it next run with: --baseline-sha256={fp}\n")
}

/// sha256 of a file's content, or `None` if unreadable (see [`pkg::sha256_file`]).
fn hash_file(p: &str) -> Option<String> { pkg::sha256_file(p) }

/// One hash over (relative path, content hash) of every file under the given paths.
///
/// Directories are walked (symlinks are not followed as directories); a plain path is hashed as one file.
/// Lines are `<path>=<sha256>` (`-` if unreadable), sorted, so the result is independent of walk order.
/// Missing paths are skipped. Paths are the full path, not relative. File metadata is not part of the hash.
fn hash_tree(paths: &[&str]) -> String {
    let mut lines = vec![];
    for p in paths {
        let files = if fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()) { util::walk(p) } else { vec![std::path::PathBuf::from(p)] };
        for f in files {
            let s = f.to_string_lossy().into_owned();
            if fs::symlink_metadata(&s).is_err() { continue; }
            lines.push(format!("{s}={}", hash_file(&s).unwrap_or_else(|| "-".into())));
        }
    }
    lines.sort();
    pkg::sha256_bytes(lines.join("\n").as_bytes())
}

/// Signs that timestamps were forged. For files WE generate (initrd, grub.cfg), where mtime should be
/// close to ctime and birth time. ctime cannot be set from userland, so a gap exposes utimensat/touch -d.
///
/// Returns one message per sign: mtime or ctime more than 60 s in the future, mtime with zero nanoseconds,
/// ctime more than 120 s after mtime, or mtime more than 120 s before the birth time. An empty list means
/// no sign was found (not that the file is trustworthy), and also results when the file cannot be
/// `lstat`ed. Do not use on files we do not generate: ordinary copies and package installs trip these.
pub fn stomp_signs(path: &str) -> Vec<String> {
    let Ok(m) = fs::symlink_metadata(path) else { return vec![] };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let birth = m.created().ok().and_then(|b| b.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64);
    stamp_signs(Stamps { now, mtime: m.mtime(), mtime_nsec: m.mtime_nsec(), ctime: m.ctime(), birth })
}

/// A file's timestamps in whole seconds since the epoch, and the current time, for [`stamp_signs`].
#[derive(Clone, Copy)]
struct Stamps { now: i64, mtime: i64, mtime_nsec: i64, ctime: i64, birth: Option<i64> }

/// The checks of [`stomp_signs`] on given timestamps.
fn stamp_signs(t: Stamps) -> Vec<String> {
    let mut v = vec![];
    if t.mtime > t.now + 60 { v.push("mtime is in the future".to_string()); }
    if t.ctime > t.now + 60 { v.push("ctime is in the future".into()); }
    if t.mtime_nsec == 0 { v.push("mtime has zero nanoseconds (typical of touch -d)".into()); }
    if t.ctime - t.mtime > 120 { v.push(format!("ctime is {}s newer than mtime (metadata changed after the last write)", t.ctime - t.mtime)); }
    if t.birth.is_some_and(|b| t.mtime + 120 < b) { v.push("mtime predates the file's creation".into()); }
    v
}

/// Regular files named `/boot/initrd.img-*` (the `initrd.img` symlinks are excluded).
fn initrds() -> Vec<String> {
    util::files_in("/boot").into_iter()
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("initrd.img-")) && fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
        .map(|p| p.display().to_string()).collect()
}

/// Rebuild all initramfs images only if the baseline says it is needed, then refresh the baseline.
///
/// Runs `update-initramfs -u -k all` (900 s cap) and, before that, [`inspect_initrd`] on the initrd of the
/// running kernel. Reads and rewrites the baseline via [`State`]. Safe to run concurrently with `grub`: they
/// touch different files, but both may call [`Ctx::warn`].
fn initramfs(c: &Ctx) {
    let mut st = State::load(c);
    let imgs = initrds();
    let inputs = hash_tree(cf::INITRAMFS_INPUTS);
    let mut why: Vec<String> = vec![];
    if imgs.is_empty() { why.push("no initrd images found".into()); }
    match st.get("initrd-inputs") {
        None => why.push("no baseline from a previous run".into()),
        Some(h) if *h != inputs => why.push("initramfs inputs (hooks, modprobe.d, crypttab, ...) changed since the last rebuild".into()),
        _ => {}
    }
    for i in &imgs {
        let h = hash_file(i).unwrap_or_default();
        match st.get(&format!("initrd:{i}")) {
            Some(b) if *b != h => { c.warn(format!("BOOT: {i} changed since the last trusted rebuild (package triggers or tampering), rebuilding")); why.push(format!("{i} content changed")); }
            None => why.push(format!("{i} has no baseline")),
            _ => {}
        }
        let s = stomp_signs(i);
        if !s.is_empty() { c.warn(format!("BOOT: time-stomp signs on {i}: {}", s.join("; "))); why.push(format!("{i} timestamps look forged")); }
    }
    if why.is_empty() { c.log("initramfs matches the last trusted rebuild and its inputs are unchanged, update-initramfs skipped"); return; }
    c.log(&format!("update-initramfs needed: {}", why.join("; ")));
    // before overwriting it, inspect the initrd we are about to replace: this is the only chance to see tampering in it
    let cur = format!("/boot/initrd.img-{}", util::read("/proc/sys/kernel/osrelease").trim());
    if std::path::Path::new(&cur).exists() { inspect_initrd(c, &cur); }
    let o = cmd::run_t("update-initramfs", &["-u", "-k", "all"], 900);
    c.log(&o.text);
    if !o.ok { c.warn("update-initramfs failed (baseline not updated)"); return; }
    for i in initrds() { if let Some(h) = hash_file(&i) { st.set(format!("initrd:{i}"), h); } }
    st.set("initrd-inputs".into(), inputs);
    st.save(c);
}

/// Generate a fresh grub.cfg to a temp file and compare content. Differs (or timestamps forged) means regenerate.
///
/// Writes `grub.cfg.new` in the work directory (removed afterwards). Without `grub-mkconfig` it just runs
/// `update-grub`. Does not use or update the baseline: the fresh generation is the reference.
fn grub(c: &Ctx) {
    let cfg = "/boot/grub/grub.cfg";
    if cmd::find("grub-mkconfig").is_none() { c.log(&cmd::run_t("update-grub", &[], 300).text); return; }
    let tmp = c.work.join("grub.cfg.new");
    let t = tmp.to_string_lossy().into_owned();
    let g = cmd::run_t("grub-mkconfig", &["-o", &t], 180);
    let (cur, new) = (hash_file(cfg), hash_file(&t));
    let s = stomp_signs(cfg);
    if !s.is_empty() { c.warn(format!("BOOT: time-stomp signs on {cfg}: {}", s.join("; "))); }
    let same = g.ok && cur.is_some() && cur == new;
    if same && s.is_empty() { c.log("grub.cfg identical to a fresh generation, update-grub skipped"); let _ = fs::remove_file(&t); return; }
    if g.ok && cur.is_some() && cur != new { c.warn(format!("BOOT: {cfg} differs from a fresh grub-mkconfig (stale or tampered), regenerating")); }
    // update-grub is just `grub-mkconfig -o grub.cfg`: install the file we already generated instead of running it again
    if g.ok && new.is_some() && install_grub_cfg(&t, cfg) { c.log("grub.cfg replaced with the freshly generated one"); }
    else { c.log(&cmd::run_t("update-grub", &[], 300).text); }
    let _ = fs::remove_file(&t);
}

/// Copy `src` next to `dst` and rename over it (atomic), read-only like grub-mkconfig leaves it.
///
/// Clears the immutable bit on `dst` and its directory first (see `util::unlock`). Returns `false` and
/// removes the temporary `<dst>.new` if any step fails; `dst` is then unchanged.
fn install_grub_cfg(src: &str, dst: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    util::unlock(dst);
    if let Some(d) = std::path::Path::new(dst).parent() { util::unlock(&d.to_string_lossy()); }
    let n = format!("{dst}.new");
    let ok = fs::copy(src, &n).is_ok() && fs::set_permissions(&n, fs::Permissions::from_mode(0o444)).is_ok() && fs::rename(&n, dst).is_ok();
    if !ok { let _ = fs::remove_file(&n); }
    ok
}

/// Unpackaged files in initramfs hook and grub script dirs run as root during every rebuild. The baseline
/// is trust-on-first-use, so these get reviewed before the first rebuild.
///
/// Runs [`pkg::unpackaged`] on each of [`cf::BOOT_INPUT_DIRS`]; findings are
/// reported through the context.
pub fn audit_boot_inputs(c: &Ctx) { for d in cf::BOOT_INPUT_DIRS { pkg::unpackaged(c, d, "boot-input", &[]); } }

/// System files an initrd entry may legitimately have been copied from, or `None` for entries that are not
/// checked. `rel` is the path inside the unpacked initrd, without a leading `/`.
///
/// Binaries have five sources, because Ubuntu's initramfs is built from more than the same-named system file:
/// the file at the same path, the copy in `/usr/lib/initramfs-tools/bin`, the `busybox` binary (every busybox
/// applet such as `cat`, `ash` or `[` is a copy of it), and klibc (`dd`, `dmesg`, `fstype`, `ipconfig`,
/// `losetup`, ...) under `/usr/lib/klibc/bin`. Without the last two, an untouched Ubuntu 22.04 initrd had 105 of
/// its 111 binaries reported as tampered.
fn initrd_candidates(rel: &str) -> Option<Vec<String>> {
    let name = rel.rsplit('/').next().unwrap_or("");
    if rel == "init" || rel.starts_with("scripts/") {
        Some(["/usr/share/initramfs-tools", "/usr/lib/initramfs-tools", "/etc/initramfs-tools"].iter().map(|b| format!("{b}/{rel}")).collect())
    } else if INITRD_BIN_DIRS.iter().any(|p| rel.starts_with(p)) {
        Some(vec![format!("/{rel}"), format!("/usr/lib/initramfs-tools/bin/{name}"), "/usr/lib/initramfs-tools/bin/busybox".into(), format!("/usr/lib/klibc/bin/{name}"), format!("/usr/share/cryptsetup/initramfs/bin/{name}")])
    } else if rel.starts_with("usr/lib/") || rel.starts_with("lib/") {
        Some(vec![format!("/{rel}")])
    } else { None }
}

/// Directories inside an initrd whose files are executables (checked against [`initrd_candidates`]).
const INITRD_BIN_DIRS: [&str; 4] = ["usr/bin/", "usr/sbin/", "bin/", "sbin/"];

/// Unpack an existing initrd and compare its files with the system files they should have been copied from.
///
/// Uses `unmkinitramfs` into `initrd_x` in the work directory (removed afterwards); silently returns if the
/// tool is absent, and warns if unpacking fails. Checks init and scripts, binaries and libraries only;
/// `early`/`early2` (microcode), conf, etc, var, run, kernel modules and `ORDER` files are skipped.
/// A file counts as bad if no matching candidate has the same sha256, or if a binary has no system
/// counterpart. Differences can be innocent (an initrd built from older files). Warns with up to 12 names.
fn inspect_initrd(c: &Ctx, img: &str) {
    if cmd::find("unmkinitramfs").is_none() { return; }
    let dir = c.work.join("initrd_x");
    let _ = fs::remove_dir_all(&dir);
    if fs::create_dir_all(&dir).is_err() { return; }
    let d = dir.to_string_lossy().into_owned();
    if !cmd::run_t("unmkinitramfs", &[img, &d], 180).ok { c.warn(format!("BOOT: could not unpack {img} to inspect it (corrupt or tampered)")); let _ = fs::remove_dir_all(&dir); return; }
    let mut bad: Vec<String> = vec![];
    for f in util::walk(&d) {
        if !fs::symlink_metadata(&f).is_ok_and(|m| m.is_file()) { continue; }
        let rel = f.strip_prefix(&dir).unwrap().to_string_lossy().into_owned();
        let rel = match rel.split_once('/') { Some(("early" | "early2", _)) => continue, Some(("main", r)) => r.to_string(), _ => rel.clone() };
        if rel.ends_with("/ORDER") || ["conf/", "etc/", "var/", "run/"].iter().any(|p| rel.starts_with(p)) || rel.contains("lib/modules/") { continue; }
        let Some(cands) = initrd_candidates(&rel) else { continue };
        let h = hash_file(&f.to_string_lossy());
        let existing: Vec<&String> = cands.iter().filter(|p| fs::metadata(p).is_ok()).collect();
        if existing.is_empty() { if INITRD_BIN_DIRS.iter().any(|p| rel.starts_with(p)) { bad.push(format!("{rel} (only in initrd)")); } }
        else if !existing.iter().any(|p| hash_file(p) == h) { bad.push(format!("{rel} (differs)")); }
    }
    let _ = fs::remove_dir_all(&dir);
    if !bad.is_empty() {
        c.warn(format!("BOOT: existing {img} has {} file(s) that do not match the system (tampering, or built from older files): {}{}",
            bad.len(), bad.iter().take(12).cloned().collect::<Vec<_>>().join(", "), if bad.len() > 12 { ", ..." } else { "" }));
    }
}

/// Entry point: audit boot inputs, then rebuild grub.cfg and the initramfs only if needed.
///
/// The two rebuilds run concurrently (grub on a helper thread, initramfs on the caller's thread); the
/// helper's live-display log is merged back afterwards. See the module docs for the decision rules.
pub fn boot_rebuild(c: &Ctx) {
    // before the inputs are hashed: a hold left by an interrupted upgrade changes that hash and disables the trigger
    match release_initramfs_trigger() {
        Some(true) => c.warn(format!("BOOT: removed an update_initramfs=no hold that an interrupted run left in {TRIGGER_CONF}")),
        Some(false) => c.warn(format!("BOOT: {TRIGGER_CONF} still holds the initramfs-tools trigger from an interrupted run and it could not be removed; package upgrades will not refresh the initramfs")),
        None => {}
    }
    audit_boot_inputs(c);
    // grub.cfg and the initramfs are independent, so do them at the same time
    let step = crate::infra::vlog::current_step();
    let helper = std::thread::scope(|s| {
        let h = s.spawn(|| { if let Some(n) = &step { crate::infra::vlog::begin(n); } grub(c); crate::infra::vlog::end_helper() });
        initramfs(c);
        h.join().ok()
    });
    if let Some(l) = helper { crate::infra::vlog::merge(l); }
}

/// sha256 of every initrd in `/boot`, keyed by path: the "before" picture for [`adopt_upgrade_initrds`].
pub fn initrd_hashes() -> BTreeMap<String, String> { initrds().into_iter().filter_map(|i| hash_file(&i).map(|h| (i, h))).collect() }

/// After the security upgrade, record in the baseline the initrds that were built during it (by dpkg, or by
/// [`finish_held_upgrade`]) from the already audited system files, so the next run neither rebuilds every
/// image nor reports them as tampered.
///
/// `before` is [`initrd_hashes`] taken just before apt ran. An initrd with no baseline entry is added (a new
/// kernel). One whose content changed is updated only if it matched the baseline before the upgrade: a mismatch
/// that predates this step is left for the next bootloader step to report and rebuild. Skipped without a
/// baseline, and for images with time-stomp signs. `initrd-inputs` is never changed. Saves the baseline (all
/// copies) only if something changed.
pub fn adopt_upgrade_initrds(c: &Ctx, before: &BTreeMap<String, String>) {
    let mut st = State::load(c);
    if st.get("initrd-inputs").is_none() { return; }
    let (mut added, mut updated) = (0, 0);
    for i in initrds() {
        let key = format!("initrd:{i}");
        let Some(h) = hash_file(&i) else { continue };
        let base = st.get(&key);
        let new_image = base.is_none();
        let rebuilt_here = base.is_some() && before.get(&i) == base && base != Some(&h);
        if !new_image && !rebuilt_here { continue; }
        if !stomp_signs(&i).is_empty() { c.warn(format!("BOOT: {i} (built by the upgrade) has time-stomp signs, not added to the baseline")); continue; }
        st.set(key, h);
        if new_image { added += 1; } else { updated += 1; }
    }
    if added + updated > 0 {
        c.log(&format!("baseline: {added} initrd(s) added and {updated} updated after being built by the security upgrade"));
        st.save(c);
    }
}

/// The file whose `update_initramfs` setting the initramfs-tools trigger obeys. `update-initramfs` reads no
/// environment variable for it, so this file is the only switch.
const TRIGGER_CONF: &str = "/etc/initramfs-tools/update-initramfs.conf";

/// First line of what [`hold_initramfs_trigger`] appends to [`TRIGGER_CONF`]. Everything from the newline before
/// it to the end of the file is ours, so removing that restores the original bytes (the file is one of the
/// hashed [`cf::INITRAMFS_INPUTS`]).
const HOLD_MARK: &str = "# paranoia: initramfs-tools trigger held for the security upgrade, removed when it ends";

/// `t` with the hold appended (a later `update_initramfs=no` overrides the earlier setting when sourced).
fn with_hold(t: &str) -> String { format!("{t}\n{HOLD_MARK}\nupdate_initramfs=no\n") }

/// `t` without the hold, or `None` if it has none. Exact inverse of [`with_hold`].
fn without_hold(t: &str) -> Option<&str> { t.find(&format!("\n{HOLD_MARK}")).map(|i| &t[..i]) }

/// Permission bits of [`TRIGGER_CONF`], 0644 if it cannot be read.
fn trigger_conf_mode() -> u32 { fs::metadata(TRIGGER_CONF).map(|m| m.mode() & 0o7777).unwrap_or(0o644) }

/// While alive, the initramfs-tools trigger (`update-initramfs -u` after dpkg runs) does nothing. Dropping it
/// removes the hold, also when the step unwinds.
pub struct TriggerHold<'a>(&'a Ctx);
impl Drop for TriggerHold<'_> {
    fn drop(&mut self) {
        if release_initramfs_trigger() == Some(false) {
            self.0.warn(format!("BOOT: could not remove the update_initramfs=no hold from {TRIGGER_CONF}; delete the lines from \"{HOLD_MARK}\" on, or package upgrades will not refresh the initramfs"));
        }
    }
}

/// Holds the initramfs-tools trigger for the security upgrade, when a new kernel is being installed.
///
/// The kernel's own postinst.d hook builds its initrd with `update-initramfs -c`, not through the trigger.
/// When a package such as `udev` or `kmod` is in the same run, it activates the trigger as well, which then
/// rebuilds the highest kernel that already has an initrd: the new kernel a second time, or (when dpkg runs the
/// trigger first, as on Ubuntu 22.04 and 24.04) the running kernel's initrd, which also breaks its baseline
/// entry and costs a rebuild of every image on the next run. [`finish_held_upgrade`] does the one rebuild that
/// may still be needed. `None` (and a warning if writing failed) leaves the trigger alone.
pub fn hold_initramfs_trigger(c: &Ctx) -> Option<TriggerHold<'_>> {
    let t = fs::read_to_string(TRIGGER_CONF).ok()?;
    if without_hold(&t).is_some() { return Some(TriggerHold(c)); }
    match util::write_file(TRIGGER_CONF, &with_hold(&t), trigger_conf_mode()) {
        Ok(()) => Some(TriggerHold(c)),
        Err(e) => { c.warn(format!("could not hold the initramfs-tools trigger ({e}); the upgrade may build an initrd twice")); None }
    }
}

/// Removes a hold from `/etc/initramfs-tools/update-initramfs.conf`: `None` if there was none, `Some(true)` if it was removed.
pub fn release_initramfs_trigger() -> Option<bool> {
    let t = fs::read_to_string(TRIGGER_CONF).ok()?;
    let orig = without_hold(&t)?;
    Some(util::write_file(TRIGGER_CONF, orig, trigger_conf_mode()).is_ok())
}

/// True if installed package `p` asks for an initramfs rebuild when it changes: its trigger file or postinst
/// names `update-initramfs` (udev, kmod, cryptsetup-initramfs, microcode, linux-firmware, ...). initramfs-tools
/// itself is excluded, since its postinst is the trigger.
pub fn initramfs_activator(p: &str) -> bool {
    !p.starts_with("initramfs-tools")
        && ["triggers", "postinst"].iter().any(|e| pkg::info_path(p, e).is_some_and(|f| util::read(&f).contains("update-initramfs")))
}

/// The package a dpkg.log line says was installed, upgraded, configured or removed, or moved through an unpack
/// or configure state, without its `:arch`. `None` for other lines (`trigproc`, `conffile`, `startup`, ...).
fn changed_pkg(line: &str) -> Option<&str> {
    let f: Vec<&str> = line.split_whitespace().collect();
    let p = match f.get(2..)? {
        ["install" | "upgrade" | "configure" | "remove" | "purge", p, ..] => *p,
        ["status", "half-installed" | "unpacked" | "half-configured", p, ..] => *p,
        _ => return None,
    };
    Some(p.split(':').next().unwrap_or(p))
}

/// Whether the newest initrd may lack files from the dpkg run whose log lines are `log`: some package for which
/// `activator` holds changed, and either no kernel's postinst.d hook ran (`trigproc linux-image-*`, where the
/// initrd is built) or the change came after the last one.
fn initrd_may_be_stale(log: &str, activator: impl Fn(&str) -> bool) -> bool {
    let lines: Vec<&str> = log.lines().collect();
    let Some(last_change) = lines.iter().rposition(|l| changed_pkg(l).is_some_and(&activator)) else { return false };
    let kernel_hook = lines.iter().rposition(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.get(2) == Some(&"trigproc") && f.get(3).is_some_and(|p| p.starts_with("linux-image-"))
    });
    kernel_hook.is_none_or(|k| last_change > k)
}

/// After a security upgrade that ran with the trigger held: rebuild the newest initrd once, if this run's dpkg
/// log says it may be stale (see [`hold_initramfs_trigger`]). That is the one rebuild the trigger was for; the
/// hold only drops the redundant ones. `log` is what dpkg appended to its log during the run, `None` if that is
/// unknown (then it rebuilds). Call it after the hold is released.
pub fn finish_held_upgrade(c: &Ctx, log: Option<&str>) {
    if log.is_some_and(|l| !initrd_may_be_stale(l, initramfs_activator)) {
        c.log("initramfs-tools trigger was held: the newest initrd was built after every initramfs-related package changed, no rebuild needed");
        return;
    }
    c.log("initramfs-tools trigger was held: the newest initrd may predate an initramfs-related package of this upgrade, rebuilding it once");
    let o = cmd::run_t("update-initramfs", &["-u"], 900);
    c.log(&o.text);
    if !o.ok { c.warn("update-initramfs -u after the security upgrade failed: the newest initrd may lack this upgrade's files"); }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn the_baseline_copy_held_by_a_strict_majority_wins() {
        let (c, w) = choose_copy(&[("/1", B), ("/2", A), ("/3", A)], None);
        assert_eq!(c, Some(1));
        assert!(w.iter().any(|w| w.contains("DISAGREE") && w.contains("/1=bbbbbbbbbbbb ")), "{w:?}");
    }

    #[test]
    fn a_split_vote_trusts_no_baseline_copy() {
        let (c, w) = choose_copy(&[("/1", A), ("/2", B)], None);
        assert_eq!(c, None);
        assert!(w.iter().any(|w| w.contains("no majority")), "{w:?}");
        assert_eq!(choose_copy(&[("/1", A), ("/2", A), ("/3", B), ("/4", B)], None).0, None);
    }

    #[test]
    fn agreeing_baseline_copies_are_trusted_without_warnings() {
        assert_eq!(choose_copy(&[("/1", A), ("/2", A)], None), (Some(0), vec![]));
    }

    #[test]
    fn a_lone_baseline_copy_is_used_but_flagged() {
        let (c, w) = choose_copy(&[("/1", A)], None);
        assert_eq!(c, Some(0));
        assert!(w.iter().any(|w| w.contains("only one copy")), "{w:?}");
    }

    #[test]
    fn the_pin_overrides_the_vote() {
        assert_eq!(choose_copy(&[("/1", A), ("/2", A), ("/3", B)], Some(B)), (Some(2), vec![]));
        let (c, w) = choose_copy(&[("/1", A), ("/2", A)], Some(B));
        assert_eq!(c, None);
        assert!(w.iter().any(|w| w.contains("NO stored copy matches")), "{w:?}");
        assert_eq!(choose_copy(&[("/1", A)], Some(A)), (Some(0), vec![]), "a pinned lone copy is cross-checked by the pin");
    }

    const NOW: i64 = 1_800_000_000;
    fn stamps(mtime: i64, mtime_nsec: i64, ctime: i64, birth: Option<i64>) -> Stamps { Stamps { now: NOW, mtime, mtime_nsec, ctime, birth } }

    #[test]
    fn a_freshly_written_file_shows_no_stomp_signs() {
        assert!(stamp_signs(stamps(NOW - 5, 123_456_789, NOW - 5, Some(NOW - 6))).is_empty());
    }

    #[test]
    fn a_backdated_file_shows_every_stomp_sign() {
        let v = stamp_signs(stamps(NOW - 86_400, 0, NOW - 10, Some(NOW - 20)));
        assert_eq!(v.len(), 3, "{v:?}");
        assert!(v[0].contains("zero nanoseconds") && v[1].contains("86390s newer") && v[2].contains("predates"), "{v:?}");
    }

    #[test]
    fn future_timestamps_are_stomp_signs() {
        let v = stamp_signs(stamps(NOW + 3600, 1, NOW + 3600, None));
        assert!(v.iter().any(|s| s.contains("mtime is in the future")) && v.iter().any(|s| s.contains("ctime is in the future")), "{v:?}");
        assert!(stamp_signs(stamps(NOW + 30, 1, NOW + 30, None)).is_empty(), "within the 60 s clock-skew allowance");
    }

    #[test]
    fn the_last_recorded_fingerprint_wins() {
        record_fingerprint("aaa");
        record_fingerprint("bbb");
        assert_eq!(last_fingerprint().as_deref(), Some("bbb"));
    }

    #[test]
    fn the_report_section_names_the_flag_to_use_next_run() {
        let s = fingerprint_section("abc123");
        assert!(s.contains("abc123") && s.contains("--baseline-sha256=abc123") && s.contains("OFF this machine"), "{s}");
        assert!(s.starts_with("---") && s.ends_with('\n'));
    }

    #[test]
    fn binaries_may_come_from_busybox_and_klibc() {
        let c = initrd_candidates("usr/bin/cat").unwrap();
        assert_eq!(c[0], "/usr/bin/cat");
        assert!(c.contains(&"/usr/lib/initramfs-tools/bin/busybox".to_string()), "{c:?}");
        assert!(c.contains(&"/usr/lib/klibc/bin/cat".to_string()), "{c:?}");
        assert!(c.contains(&"/usr/lib/initramfs-tools/bin/cat".to_string()), "{c:?}");
    }

    #[test]
    fn cryptroot_unlock_comes_from_the_cryptsetup_initramfs_directory() {
        let c = initrd_candidates("usr/bin/cryptroot-unlock").unwrap();
        assert!(c.contains(&"/usr/share/cryptsetup/initramfs/bin/cryptroot-unlock".to_string()), "{c:?}");
    }

    #[test]
    fn every_executable_directory_gets_the_binary_candidates() {
        for rel in ["usr/bin/dd", "usr/sbin/x", "bin/sh", "sbin/modprobe"] {
            assert_eq!(initrd_candidates(rel).unwrap().len(), 5, "{rel}");
        }
    }

    #[test]
    fn init_and_scripts_come_from_the_initramfs_tools_trees() {
        let c = initrd_candidates("scripts/local-top/x").unwrap();
        assert_eq!(c, ["/usr/share/initramfs-tools/scripts/local-top/x", "/usr/lib/initramfs-tools/scripts/local-top/x", "/etc/initramfs-tools/scripts/local-top/x"]);
        assert_eq!(initrd_candidates("init").unwrap().len(), 3);
    }

    #[test]
    fn libraries_must_match_the_same_system_path() {
        assert_eq!(initrd_candidates("usr/lib/x86_64-linux-gnu/libc.so.6").unwrap(), ["/usr/lib/x86_64-linux-gnu/libc.so.6"]);
        assert_eq!(initrd_candidates("lib/klibc-abc.so").unwrap(), ["/lib/klibc-abc.so"]);
    }

    #[test]
    fn other_entries_are_not_checked() {
        for rel in ["conf/initramfs.conf", "kernel/x86/microcode/GenuineIntel.bin", "etc/fstab", "var/lib/x"] {
            assert!(initrd_candidates(rel).is_none(), "{rel}");
        }
    }

    #[test]
    fn removing_the_hold_restores_the_exact_original_bytes() {
        for orig in ["update_initramfs=yes\nbackup_initramfs=no\n", "update_initramfs=yes", "", "# only a comment\n\n"] {
            let held = with_hold(orig);
            assert!(held.ends_with("update_initramfs=no\n"), "{held:?}");
            assert_eq!(without_hold(&held), Some(orig));
        }
        assert_eq!(without_hold("update_initramfs=yes\n"), None);
    }

    /// dpkg.log of `apt-get install --reinstall udev linux-image-<new>` with the trigger held, Ubuntu 22.04.
    const HELD_22_04: &str = "\
2026-12-09 18:44:59 upgrade udev:amd64 249.11-0ubuntu3.23 249.11-0ubuntu3.23
2026-12-09 18:44:59 status triggers-pending initramfs-tools:all 0.140ubuntu13.5
2026-12-09 18:44:59 status half-configured udev:amd64 249.11-0ubuntu3.23
2026-12-09 18:44:59 status unpacked udev:amd64 249.11-0ubuntu3.23
2026-12-09 18:44:59 status half-installed udev:amd64 249.11-0ubuntu3.23
2026-12-09 18:44:59 status unpacked udev:amd64 249.11-0ubuntu3.23
2026-12-09 18:44:59 install linux-modules-5.15.0-208-generic:amd64 <none> 5.15.0-208.218
2026-12-09 18:44:59 status half-installed linux-modules-5.15.0-208-generic:amd64 5.15.0-208.218
2026-12-09 18:44:59 status unpacked linux-modules-5.15.0-208-generic:amd64 5.15.0-208.218
2026-12-09 18:44:59 install linux-image-5.15.0-208-generic:amd64 <none> 5.15.0-208.218
2026-12-09 18:44:59 status half-installed linux-image-5.15.0-208-generic:amd64 5.15.0-208.218
2026-12-09 18:45:00 status unpacked linux-image-5.15.0-208-generic:amd64 5.15.0-208.218
2026-12-09 18:45:00 configure udev:amd64 249.11-0ubuntu3.23 <none>
2026-12-09 18:45:00 status unpacked udev:amd64 249.11-0ubuntu3.23
2026-12-09 18:45:00 status half-configured udev:amd64 249.11-0ubuntu3.23
2026-12-09 18:45:00 status installed udev:amd64 249.11-0ubuntu3.23
2026-12-09 18:45:00 configure linux-image-5.15.0-208-generic:amd64 5.15.0-208.218 <none>
2026-12-09 18:45:00 status unpacked linux-image-5.15.0-208-generic:amd64 5.15.0-208.218
2026-12-09 18:45:00 status half-configured linux-image-5.15.0-208-generic:amd64 5.15.0-208.218
2026-12-09 18:45:01 status installed linux-image-5.15.0-208-generic:amd64 5.15.0-208.218
2026-12-09 18:45:01 status triggers-pending linux-image-5.15.0-208-generic:amd64 5.15.0-208.218
2026-12-09 18:45:01 trigproc initramfs-tools:all 0.140ubuntu13.5 <none>
2026-12-09 18:45:01 status half-configured initramfs-tools:all 0.140ubuntu13.5
2026-12-09 18:45:01 status installed initramfs-tools:all 0.140ubuntu13.5
2026-12-09 18:45:01 trigproc linux-image-5.15.0-208-generic:amd64 5.15.0-208.218 <none>
2026-12-09 18:45:01 status half-configured linux-image-5.15.0-208-generic:amd64 5.15.0-208.218
2026-12-09 18:45:03 status installed linux-image-5.15.0-208-generic:amd64 5.15.0-208.218
";

    /// The same run on Ubuntu 24.04 (dpkg configures the modules before udev there).
    const HELD_24_04: &str = "\
2026-12-09 18:45:43 upgrade udev:amd64 255.4-1ubuntu8.19 255.4-1ubuntu8.19
2026-12-09 18:45:43 status unpacked udev:amd64 255.4-1ubuntu8.19
2026-12-09 18:45:43 install linux-image-6.8.0-155-generic:amd64 <none> 6.8.0-155.155
2026-12-09 18:45:43 status unpacked linux-image-6.8.0-155-generic:amd64 6.8.0-155.155
2026-12-09 18:45:43 configure linux-modules-6.8.0-155-generic:amd64 6.8.0-155.155 <none>
2026-12-09 18:45:44 status installed linux-modules-6.8.0-155-generic:amd64 6.8.0-155.155
2026-12-09 18:45:44 configure udev:amd64 255.4-1ubuntu8.19 <none>
2026-12-09 18:45:44 status half-configured udev:amd64 255.4-1ubuntu8.19
2026-12-09 18:45:44 status installed udev:amd64 255.4-1ubuntu8.19
2026-12-09 18:45:44 configure linux-image-6.8.0-155-generic:amd64 6.8.0-155.155 <none>
2026-12-09 18:45:44 status installed linux-image-6.8.0-155-generic:amd64 6.8.0-155.155
2026-12-09 18:45:44 trigproc initramfs-tools:all 0.142ubuntu25.8 <none>
2026-12-09 18:45:44 status installed initramfs-tools:all 0.142ubuntu25.8
2026-12-09 18:45:44 trigproc linux-image-6.8.0-155-generic:amd64 6.8.0-155.155 <none>
2026-12-09 18:45:46 status installed linux-image-6.8.0-155-generic:amd64 6.8.0-155.155
";

    fn udev(p: &str) -> bool { p == "udev" }

    #[test]
    fn an_initrd_built_after_udev_was_configured_is_fresh() {
        assert!(!initrd_may_be_stale(HELD_22_04, udev));
        assert!(!initrd_may_be_stale(HELD_24_04, udev));
    }

    #[test]
    fn an_activator_changed_after_the_kernel_hook_makes_it_stale() {
        let late = format!("{HELD_22_04}2026-12-09 18:45:04 configure kmod:amd64 29-1ubuntu1 <none>\n");
        assert!(initrd_may_be_stale(&late, |p| p == "kmod"));
        let removed = format!("{HELD_24_04}2026-12-09 18:45:47 remove cryptsetup-initramfs:all 2:2.7.0 <none>\n");
        assert!(initrd_may_be_stale(&removed, |p| p == "cryptsetup-initramfs"));
    }

    #[test]
    fn an_activator_without_any_kernel_hook_makes_it_stale() {
        let no_kernel: String = HELD_22_04.lines().filter(|l| !l.contains("trigproc linux-image")).map(|l| format!("{l}\n")).collect();
        assert!(initrd_may_be_stale(&no_kernel, udev));
    }

    #[test]
    fn without_an_activator_nothing_is_stale() {
        assert!(!initrd_may_be_stale(HELD_22_04, |_| false));
        assert!(!initrd_may_be_stale("", udev));
    }

    #[test]
    fn only_file_changing_dpkg_events_name_a_package() {
        assert_eq!(changed_pkg("2026-12-09 18:45:00 configure udev:amd64 249.11 <none>"), Some("udev"));
        assert_eq!(changed_pkg("2026-12-09 18:45:00 status unpacked linux-image-5.15.0-208-generic:amd64 5.15.0-208.218"), Some("linux-image-5.15.0-208-generic"));
        for l in ["2026-12-09 18:45:01 trigproc initramfs-tools:all 0.140ubuntu13.5 <none>", "2026-12-09 18:45:01 status installed udev:amd64 249.11",
            "2026-12-09 18:45:01 status triggers-pending initramfs-tools:all 0.140", "2026-12-09 18:44:59 startup packages configure", "garbage"] {
            assert_eq!(changed_pkg(l), None, "{l}");
        }
    }
}
