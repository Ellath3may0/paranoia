# paranoia

A Linux hardening, audit and cleanup tool for Ubuntu, written in Rust. It is a port of `megascript.sh` that fixes the weaknesses of the original: it does not trust `PATH`, it audits persistence mechanisms the script never looked at, and it ships as a single static binary.

> [!WARNING]
> Paranoia changes networking, passwords, firewall rules, cron/timers, mounts and packages. Take a snapshot and run `sudo ./paranoia --no-apt --no-passwords` on a throwaway VM first. Do not first-run it on your only machine.

## Contents

- [Features](#features)
- [Install](#install)
- [Usage](#usage)
- [What it does](#what-it-does)
- [Configuration](#configuration)
- [Building](#building)
- [Project layout](#project-layout)
- [Behaviour to know about](#behaviour-to-know-about)
- [Improvements over megascript.sh](#improvements-over-megascriptsh)
- [Status and roadmap](#status-and-roadmap)

## Features

- Single static musl binary. Only dependencies are `libc` and `md-5`.
- Absolute-path execution with a cleared environment, so a poisoned `PATH` or `LD_PRELOAD` is irrelevant.
- Self-elevates (`sudo`, then `pkexec`) and re-executes from an in-memory file descriptor.
- Rootkit and keylogger pre-flight checks run before any password is typed.
- Parallel, dependency-aware step runner with a progress line, ETA and a saved final report.
- Audits ssh, sudo, `authorized_keys`, accounts, PAM, capabilities and persistence points.
- Optional `--strict` verification against freshly downloaded signed packages, and `--watch` re-checking.

## Install

| Method | Command | Needs `chmod`? |
|---|---|---|
| `.deb` | `sudo apt install ./paranoia_*.deb`, then `sudo paranoia` (postinst only prints a reminder, because dpkg holds the package lock during install) | No |
| Tarball | `tar xzf paranoia.tar.gz && sudo ./paranoia` | No |
| Installer script | `sudo sh packaging/install.sh [-- flags]` (runs the `paranoia` binary next to it, or `PARANOIA_BIN`) | No |
| Bare binary | `chmod +x paranoia && sudo ./paranoia` | Yes |

No OS runs a downloaded file by itself, and a bare download has no exec bit. The `.deb`, tarball and installer script all avoid the `chmod` step.

## Usage

```bash
sudo ./paranoia [--no-apt|--report-only] [--no-passwords] [--passwords-fd=N] [--verbose] [--from=PHASE] [--strict] [--watch[=SECS]]
```

| Flag | Effect |
|---|---|
| `--no-apt`, `--report-only` | Make no package changes. Repairs that need apt are logged as `REPORT-ONLY`. |
| `--no-passwords` | Skip the password prompts. |
| `--passwords-fd=N` | Read the user password, then the root password (one per line) from fd `N`. |
| `-v`, `--verbose` | Print per-step warnings, error details and the output of failed commands in the terminal. Always saved to `verbose.log` either way. |
| `--from=PHASE` | Resume at a phase (`--from=6` or `--from=packages`), skipping earlier ones. `--from PHASE` also works. |
| `-V`, `--version` | Print the version and exit. |
| `--list-phases` | Print the phases and exit. |
| `--demo-ui` | Preview the progress display with fake 1.5 s steps. Changes nothing, needs root for `/run`. |
| `--strict` | Verify critical packages against freshly downloaded signed `.deb` files. Needs network and apt lists. |
| `--baseline-sha256=HEX` | Require the stored boot baseline to match a fingerprint you recorded off-box (printed in the report after each rebuild). |
| `--watch[=SECS]` | After the run, re-check every `SECS` seconds (default 60) and print only new findings. |
| `-h`, `--help` | Show usage. |

Password prompts read from `/dev/tty`. With no tty, use `--passwords-fd` or `--no-passwords`.

Logs and the final report are written to a tmpfs work directory (`main.log`, `verbose.log`, `final_report.txt`) and disappear on reboot. If your terminal drops, the run continues; reattach with `tail -f <workdir>/main.log`.

## What it does

### Phases

The run is split into nine phases. `--from` skips everything before the chosen one, so an interrupted or partly failed run can resume without redoing earlier work.

| # | Name | Contents |
|---|---|---|
| 1 | `network` | Network fix |
| 2 | `shell` | Shell profile reset for every local account |
| 3 | `preflight` | Rootkit and keylogger checks, abort prompt |
| 4 | `accounts` | Password prompts and changes, kill other sessions |
| 5 | `lockdown` | Remote tools, sysctl, kernel LPE blocks, binary integrity |
| 6 | `packages` | fish, snap, bootloader, schedulers, security upgrade, purge, `--strict` |
| 7 | `firewall` | nftables, network re-check |
| 8 | `audit` | Permissions, mail/PHP, temp files, memory-only processes, audits, persistence, mounts |
| 9 | `finish` | Daemon reload |

Whatever the start phase, a cheap preamble always runs: clear immutable attributes, audit apt hooks, stop Ubuntu's apt timers. Passwords are prompted only when resuming at phase 4 or earlier. Resuming past phase 3 skips the pre-flight checks, so only do that on a machine you already checked.

### Display

On a terminal, the run shows a live block under the log: the current phase with its own bar, one bar per running task, and an overall bar with ETA. Finished tasks scroll above it as `[ ok ]` or `[FAIL]` lines, and each phase announces when it completes. Task bars are time estimates (marked `~`), rescaled by how fast finished steps actually ran and capped at 95% until the task ends, because the steps themselves do not report progress. Each finished task gets a status: `[ ok ]`, `[WARN]` (finished, but raised warnings) or `[FAIL]` (returned an error or panicked, with the reason). A `[FAIL]` line shows the short reason; with `--verbose` it also shows the step's warnings and the last failed commands with their output. Everything is written in full to `verbose.log` in the work dir whether or not `--verbose` is set: per-step warnings, every failed command with its output (expected probe failures included), and panic messages with their location.

When stdout is not a terminal (a pipe or log file), it prints plain lines and a status line every 15 seconds instead.

Startup order:

1. Clear attacker-set immutable/append-only attributes (`chattr +i/+a`), and fix read-only remounts. Report files bind-mounted over config.
2. Audit and disable unpackaged apt hooks (before any apt call).
3. Fix the network, stop Ubuntu's own apt timers, disable apt retries.
4. Reset shell profiles for every local account.
5. Pre-flight keylogger and rootkit checks, with an abort prompt on findings.
6. Prompt for the new user and root passwords.
7. Run the step graph below.

```mermaid
flowchart LR
  K[kill_sessions] --> R[remote_tools]
  K --> I[integrity]
  K --> S[sysctl]
  K --> L[lpe]
  I --> F[fish] --> RS[root_shell] --> SN[snap]
  I --> B[bootloader]
  B --> U[upgrade]
  SN --> SC[schedulers] --> U --> P[purge] --> FW[firewall]
  R --> FW
  S --> FW
  L --> FW
  FW --> N[network_recheck]
  N --> PM[permissions] --> A[audit]
  N --> M[mail_php]
  N --> T[temp_files]
  N --> MO[memory_only]
  T --> MT[mounts]
  MO --> MT
  N --> PE[persistence]
  A --> D[daemon_reload]
  M --> D
  MT --> D
  PE --> D
```

`strict` (with `--strict`) runs after `purge`, before `firewall`. Each `apt-get` call takes a shared lock, so `bootloader` (mostly grub and initramfs work) overlaps with the `fish`, `snap`, `schedulers` chain, and `upgrade` waits for both.

## Configuration

All site constants live in `src/config.rs`: the expected IP, gateway, DNS, AD server and names, allowed inbound TCP ports, package lists, kernel modules to block, and so on. Edit them and rebuild. A wrong value for your lab will break networking, so review them first.

## Building

Requires a Rust toolchain.

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release   # target/x86_64-unknown-linux-musl/release/paranoia
./build.sh              # binary, tarball, SHA256SUMS and .deb in dist/ (uses cargo-deb)
```

## Project layout

```text
paranoia/
  Cargo.toml, .cargo/config.toml   musl, static
  build.sh                         release build and packaging
  packaging/                       postinst, install.sh (runs a local binary)
  src/
    main.rs        args, signals, elevate, memfd re-exec, startup order
    config.rs      site constants
    cmd.rs         safe exec (absolute path, env_clear, timeout)
    ctx.rs         shared state, warnings, log, owned-path index
    pkg.rs         native dpkg status and md5sums verification, apt wrappers
    runner.rs      parallel scheduler, progress line, final report
    phases.rs      phase table and step-to-phase map (--from)
    ui.rs          live progress block and plain-line fallback
    vlog.rs        verbose.log, per-step warning and failure capture, panic hook
    prompt.rs      hidden tty password prompts
    preflight.rs   keylogger and rootkit checks
    util.rs        fs helpers (chattr, xdev walk, statoverride lock)
    watch.rs       --watch loop
    steps/         accounts, apt, audit, firewall, misc, mounts, network,
                   perms, persist, reload, sched, shell, strict, sysctl, temp
```

## Behaviour to know about

- **Expensive work is skipped when provably unnecessary.** `update-grub` runs only if a fresh `grub-mkconfig` differs from the installed `grub.cfg`. `update-initramfs` runs only if the initrd images or their inputs differ from the baseline stored after the last rebuild (`/var/lib/paranoia/state.tsv`; the first run always rebuilds). Decisions use content hashes, never mtimes alone, and signs of time-stomping (future timestamps, zero nanoseconds, ctime far newer than mtime, mtime older than birth time) force the slow path and a warning. `apt-get update` runs once per run. The baseline is stored as five copies (`/var/lib/paranoia`, `/var/backups/paranoia`, `/boot`, `/root/.paranoia`, `/usr/local/share/paranoia`, immutable bit set) that must agree; a missing or disagreeing copy is reported and the majority is used, with no majority meaning no baseline and a rebuild. Each rebuild prints a sha256 fingerprint to record off the machine; pass it back with `--baseline-sha256` to defeat an attacker who rewrites every copy. Before an initrd is replaced, the old one is unpacked and its files compared to the system files they were copied from, and unpackaged files in `/etc/initramfs-tools` and `/etc/grub.d` are flagged. Hashes are sha256. Limits: root can still rewrite all copies without a pinned fingerprint, the first baseline is trust-on-first-use, and the initrd comparison is a heuristic that can false-positive.
- **The security upgrade is targeted and quick.** Only threat-list packages are upgraded; kernel headers, `linux-modules-extra` and the `linux-generic` metapackage are listed in `skipped_security_upgrades` instead (they add thousands of files and extra initramfs triggers). The install uses `--force-unsafe-io`. If a new kernel image is installed, the initrd that dpkg builds for it is added to the stored baseline, so the next run does not rebuild everything.
- **Immutable files are handled everywhere.** A startup sweep of `/etc`, `/root`, `/home`, `/boot`, `/usr` and the dpkg/apt/spool/www trees clears `+i` and `+a` through the `FS_IOC_SETFLAGS` ioctl (no `chattr` binary needed) and lists what it cleared as a pre-flight finding. Every later write, and `--watch` each cycle, clears the file and its directory first. paranoia's own locks (`/etc/hosts`, `/etc/resolv.conf`, the baseline copies) are not reported. Read-only remounts of key mount points are fixed, and files bind-mounted over config paths are flagged.
- **Nothing waits forever.** Every external command runs in its own process group with a timeout (apt: 4 min for `update`, 30 min otherwise, 5 min on the dpkg lock), and a timeout kills the command and its children. Before each apt step paranoia stops Ubuntu's own apt jobs (`unattended-upgrades`, `packagekit`), waits up to 2 min for a foreign dpkg/apt, and runs `dpkg --configure -a` if a previous run was interrupted. apt uses IPv4 only and the static resolver gets `timeout:2 attempts:2`, so a blocked upstream fails fast instead of hanging on DNS. The live display shows each task's latest output line under its bar, with `(no output for Ns)` once it goes quiet, so a stall is visible.
- **Egress is not filtered.** The firewall drops inbound by default and allows the configured ports; the output policy is `accept`.
- **Schedulers are removed.** cron, at, anacron and all timers are archived under root's home and masked, except `logrotate`, `systemd-tmpfiles-clean` and `fstrim`.
- **`/tmp` becomes a `noexec` tmpfs on next boot**, and `/proc` gets `hidepid=2`. Test installers that run from `/tmp`.
- **Kernel LPE mitigations are temporary.** Module blocks live in `/run/modprobe.d` and clear on reboot.
- **`--watch` re-runs the network fix** each cycle, undoing manual network changes.
- **Audits mostly report.** Automatic fixes are limited to locking empty-password accounts and renaming unpackaged apt hooks to `*.disabled`.

## Improvements over megascript.sh

| Area | megascript.sh | paranoia |
|---|---|---|
| Trust | Calls tools via `PATH`, network fix before any check | Absolute paths, cleared env, static binary |
| Package verification | `dpkg --verify` only (trusts local md5sums) | Adds `--strict` against downloaded signed packages |
| apt | Hooks and keys unaudited, `grep ubuntu.com` matches `evilubuntu.com` | Hooks audited first, real host matching |
| Rootkit hints | Process heuristics only | Adds hidden-PID diff, `/sys/module` vs `/proc/modules`, taint flag |
| `authorized_keys` | Excluded and never inspected | Ownership fixed, every key listed, options flagged |
| ssh, sudo, accounts | `chmod` only | `sshd -T` checks, sudoers content, UID 0, empty hashes |
| Persistence | Partial | systemd drop-ins, `ld.so.conf.d`, udev, `rc.local`, python `.pth`, and more |
| Sessions | `who` (forgeable) and ttys | `/proc` scan incl. ttyless sshd, `ssh -N`, tmux |
| Memory-only procs | Deleted and memfd binaries | Also unpackaged binaries in `/tmp`, `/dev/shm`, `/home` |
| Profiles | root and `sysadmin` | Every local uid 0 or >= 1000 account |
| Binary lockdown | `chmod 000` (reverted by upgrades) | `dpkg-statoverride` |
| Timers | All masked | Keeps logrotate, tmpfiles-clean, fstrim |
| Mounts | None | `noexec,nosuid,nodev`, `hidepid=2` |
| Lifetime | One shot | Optional `--watch` |

## Status and roadmap

The code compiles. It has not yet been run end to end.

- [x] Port of every `megascript.sh` step
- [x] Audits, persistence sweep, mount hardening, `--strict`, `--watch`
- [x] Packaging (`.deb`, tarball, installer script, `--passwords-fd`)
- [ ] Test on Ubuntu 22.04 and 24.04 VMs with `--no-apt`, then a full run
- [ ] Persistent (non-temporary) kernel module blocking option
- [ ] Extra sysctl knobs (`kexec_load_disabled`, `perf_event_paranoid`, `io_uring_disabled`, userns limits) and a post-apply verify
- [ ] `--lock-etc` (`chattr +i /etc`), deliberately not automatic because it breaks apt and password changes
