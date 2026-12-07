//! Layer 3: every hardening check and repair, one module per theme.
//!
//! ## The step contract
//!
//! A step is a plain `fn(&`[`Ctx`]`) -> Result<(), String>` registered in [`crate::engine::registry::all`]
//! together with its `after` dependencies and an `apt` flag.
//!
//! - `Ok(())` means the step finished. That includes "found problems and reported them":
//!   findings are recorded with [`Ctx::warn`], which logs them and adds them to the final report.
//! - `Err(reason)` means the step itself could not do its job (for example the firewall failed to
//!   validate). The runner shows it as FAIL in the report.
//! - Steps run in parallel on worker threads as soon as their `after` list is done, so they must not
//!   assume any ordering beyond that list. Apt calls are serialised separately by a lock in
//!   [`crate::system::pkg`].
//!
//! ## Conventions
//!
//! - **Audits report, repairs are limited.** Most steps only [`Ctx::warn`]. Automatic fixes are
//!   restricted to changes that are safe and hard to abuse: locking empty-password accounts, renaming
//!   unpackaged apt hooks to `*.disabled`, masking remote-access units, loading the firewall, and so on.
//! - **`--no-apt`.** Steps that would call apt check `c.no_pkg`. When set they do not touch the package
//!   system and instead call [`Ctx::report_only`], which records `REPORT-ONLY (not done): ...` so the
//!   user sees what would have happened. Steps registered with `apt = true` are the ones that may do this.
//! - **Packaged versus unpackaged.** Audits use [`Ctx::is_owned`] (the dpkg ownership index) to tell files
//!   shipped by a package from files an attacker or admin dropped in.
//!
//! ## Modules
//!
//! | Module | Role |
//! |---|---|
//! | [`accounts`] | Sets the user/root passwords, kills other login sessions, installs fish, sets root's shell. |
//! | [`apt`] | Removes snapd, applies targeted security upgrades, purges unscored remote-access packages. |
//! | [`audit`] | Content audits of sshd, authorized_keys, sudoers, accounts, PAM, file capabilities, apt hooks. |
//! | [`firewall`] | Replaces all firewalls with one nftables ruleset; masks remote-access tools. |
//! | [`immutable`] | Clears `chattr +i/+a`, read-only remounts and bind-mounts that block cleanup. |
//! | [`misc`] | Kernel LPE module blocking, mail/PHP/Roundcube config audit, kills memory-only processes. |
//! | [`mounts`] | Mounts `/tmp`, `/var/tmp`, `/dev/shm` noexec,nosuid,nodev and `/proc` hidepid=2, live and in fstab. |
//! | [`network`] | Pins address, routes, DNS, hosts and netplan to the site constants, then audits network hooks (phase 1, re-check, `--watch`). |
//! | [`perms`] | Fixes permissions on sensitive files and verifies packaged binaries against dpkg checksums. |
//! | [`persist`] | Report-only sweep of unpackaged files in places that execute or load code (cron, systemd, ...). |
//! | [`preflight`] | Keylogger and rootkit checks that run before any password is typed. |
//! | [`reload`] | Final `systemctl daemon-reload` after other steps changed unit files. |
//! | [`sched`] | Bootloader integrity/kernel-parameter check, and archive-then-remove of scheduled jobs (cron, at, timers). |
//! | [`shell`] | Resets shell profiles and reinstalls shell packages; runs before preflight. |
//! | [`strict`] | `--strict` only: downloads each critical package and compares it with the files on disk. |
//! | [`sysctl`] | Writes `/etc/sysctl.d/99-paranoia.conf`, applies it and verifies the live values. |
//! | [`temp`] | Wipes `/tmp`, `/var/tmp`, `/dev/shm`, `/var/crash` and `/root/.cache`. |
//!
//! [`Ctx`]: crate::ctx::Ctx
//! [`Ctx::warn`]: crate::ctx::Ctx::warn
//! [`Ctx::report_only`]: crate::ctx::Ctx::report_only
//! [`Ctx::is_owned`]: crate::ctx::Ctx::is_owned
pub mod accounts;
pub mod apt;
pub mod audit;
pub mod firewall;
pub mod immutable;
pub mod misc;
pub mod mounts;
pub mod network;
pub mod perms;
pub mod persist;
pub mod preflight;
pub mod reload;
pub mod sched;
pub mod shell;
pub mod strict;
pub mod sysctl;
pub mod temp;
