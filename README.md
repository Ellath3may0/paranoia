# paranoia

[![CI](https://github.com/Ellath3may0/paranoia/actions/workflows/ci.yml/badge.svg)](https://github.com/Ellath3may0/paranoia/actions/workflows/ci.yml)

A Linux hardening, audit and cleanup tool for Ubuntu 22.04 (the only supported release), written in Rust. It is a port of `megascript.sh` that fixes the weaknesses of the original: it does not trust `PATH`, it audits persistence mechanisms the script never looked at, and it ships as a single static binary. See [docs/megascript-comparison.md](docs/megascript-comparison.md) for the full list of differences.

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
- [Documentation](#documentation)
- [Status](#status)
- [License](#license)

## Features

- Single static musl binary. Only dependencies are `libc`, `md-5` and `sha2`.
- Absolute-path execution with a cleared environment, so a poisoned `PATH` or `LD_PRELOAD` is irrelevant.
- Self-elevates (`sudo`, then `pkexec`) and re-executes from an in-memory file descriptor.
- Rootkit and keylogger pre-flight checks run before any password is typed.
- Integrity checks of critical packages from dpkg md5sums, with tampered ones reinstalled (a deleted md5sums file is itself flagged).
- Parallel, dependency-aware step runner with a progress line, ETA and a saved final report.
- Audits ssh, sudo, `authorized_keys`, accounts, PAM, capabilities and persistence points.
- Optional `--strict` verification against freshly downloaded signed packages, and `--watch` re-checking.

## Install

| Method | Command | Needs `chmod`? |
|---|---|---|
| `.deb` | `sudo apt install ./paranoia_*.deb`, then `sudo paranoia` (postinst only prints a reminder, because dpkg holds the package lock during install) | No |
| Tarball | `tar xzf paranoia.tar.gz && sudo ./paranoia` | No |
| Installer script | `sudo sh packaging/install.sh [-- flags]` (runs the `paranoia` binary next to it; for another binary use `sudo PARANOIA_BIN=/path/to/paranoia sh packaging/install.sh`, since sudo drops variables exported beforehand) | No |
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
| `--baseline-sha256=HEX` | Require the stored boot baseline to match a fingerprint you recorded off-box (printed at the end of the final report, as the last one written in the run). |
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

1. Warn if the system is not Ubuntu 22.04 (the run carries on).
2. Clear attacker-set immutable/append-only attributes (`chattr +i/+a`), and fix read-only remounts. Report files bind-mounted over config, and attributes that could not be cleared.
3. Audit and disable unpackaged apt hooks (before any apt call), stop Ubuntu's own apt timers, disable apt retries.
4. Fix the network.
5. Reset shell profiles for every local account.
6. Pre-flight keylogger and rootkit checks, with an abort prompt on findings.
7. Prompt for the new user and root passwords (only root's if no invoking user can be found).
8. Run the step graph below.

The step graph (what runs in parallel and what waits for what) is drawn in [docs/architecture.md](docs/architecture.md#the-step-model). With `--strict`, a `strict` step runs after `purge` and before `firewall`. Each `apt-get` call takes a shared lock, so `bootloader` (mostly grub and initramfs work) overlaps the `fish`, `snap`, `schedulers` chain, and `upgrade` waits for both.

## Configuration

All site constants live in `src/config.rs`: the expected IP, gateway, DNS, AD server and names, allowed inbound TCP ports, package lists, kernel modules to block, and so on. Edit them and rebuild. A wrong value for your lab will break networking, so review them first.

## Building

Requires a Rust toolchain.

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release   # target/x86_64-unknown-linux-musl/release/paranoia
./build.sh              # binary, tarball, SHA256SUMS and .deb in dist/ (uses cargo-deb)
```

Releases on GitHub are built the same way, automatically, whenever the version in `Cargo.toml` changes on `main` (see [CONTRIBUTING.md](CONTRIBUTING.md#releases)).

## Project layout

One crate, split into a library and a thin binary. Modules are grouped into layers; a layer only uses the ones below it. See [docs/architecture.md](docs/architecture.md) for the reasoning.

```text
paranoia/
  Cargo.toml, .cargo/config.toml   musl, static
  build.sh                         release build and packaging
  ci-docker.sh                     runs the CI checks in Docker containers
  ci/smoke-run.sh                  full --no-apt --no-passwords run in a throwaway Ubuntu 22.04 container
  ci/release-info.sh               decides whether a push releases, writes the release notes
  .github/workflows/               ci.yml (every check), release.yml (a release per version bump)
  packaging/                       postinst (prints a reminder), install.sh (runs a local binary)
  docs/                            architecture.md, megascript-comparison.md
  ROADMAP.md, CONTRIBUTING.md, CHANGELOG.md
  src/
    main.rs        one line: paranoia::cli::main()
    lib.rs         crate docs and the layer table
    cli/           args, session (startup order), demo (--demo-ui)
    process/       harden, elevate (sudo/pkexec), memfd re-exec, identity
    engine/        phases, registry (step graph), runner (parallel scheduler, report), watch
    steps/         accounts, apt, audit, firewall, immutable, misc, mounts, network,
                   perms, persist, preflight, reload, sched, shell, strict, sysctl, temp
    system/        pkg (dpkg/apt, apt lock), boot (grub, initramfs, baseline)
    infra/         cmd (safe exec), vlog (verbose.log), ui, prompt, util/ (files, attrs, units, passwd, text, binary)
    ctx.rs         shared run state, warnings, main log, owned-path index
    config.rs      site constants
```

## Behaviour to know about

- **Expensive work is skipped when provably unnecessary.** `update-grub` runs only if a fresh `grub-mkconfig` differs from the installed `grub.cfg`. `update-initramfs` runs only if the initrd images or their inputs differ from the baseline stored after the last rebuild (`/var/lib/paranoia/state.tsv`; the first run always rebuilds). Decisions use content hashes, never mtimes alone, and signs of time-stomping (future timestamps, zero nanoseconds, ctime far newer than mtime, mtime older than birth time) force the slow path and a warning. `apt-get update` runs once per run. The baseline is stored as five copies (`/var/lib/paranoia`, `/var/backups/paranoia`, `/boot`, `/root/.paranoia`, `/usr/local/share/paranoia`, immutable bit set) that must agree; a missing or disagreeing copy is reported and the majority is used, with no majority meaning no baseline and a rebuild. Each rebuild prints a sha256 fingerprint to record off the machine; pass it back with `--baseline-sha256` to defeat an attacker who rewrites every copy. Before an initrd is replaced, the old one is unpacked and its files compared to the system files they were copied from, and unpackaged files in `/etc/initramfs-tools` and `/etc/grub.d` are flagged. Hashes are sha256. Limits: root can still rewrite all copies without a pinned fingerprint, the first baseline is trust-on-first-use, and the initrd comparison is a heuristic that can false-positive.
- **The security upgrade is targeted and quick.** Only threat-list packages are upgraded, and other pending security updates are listed in `skipped_security_upgrades`. A new kernel arrives together with its headers and `linux-modules-extra`, because the kernel metapackages pull them in. The install uses `--force-unsafe-io`. When a new kernel is installed, the initramfs-tools trigger is held for the apt call, so a `udev` or `kmod` update in the same run does not build a second initrd (it is released afterwards, and by the next `bootloader` step if a run was interrupted). The initrds built during the upgrade (new kernels, and images rebuilt in place that matched the baseline before) are added to the stored baseline, so the next run does not rebuild everything.
- **Immutable files are handled everywhere.** A startup sweep of `/etc`, `/root`, `/home`, `/boot`, `/usr` and the dpkg/apt/spool/www trees clears `+i` and `+a` through the `FS_IOC_SETFLAGS` ioctl (no `chattr` binary needed) and lists what it cleared as a pre-flight finding. Every later write, and `--watch` each cycle, clears the file and its directory first. paranoia's own locks (`/etc/hosts`, `/etc/resolv.conf`, the baseline copies) are not reported. An attribute that cannot be cleared (for example without `CAP_LINUX_IMMUTABLE`) is reported once, since later writes to that path will fail. Read-only remounts of key mount points are fixed, and files bind-mounted over config paths are flagged.
- **Nothing waits forever.** Every external command runs in its own process group with a timeout (apt: 4 min for `update`, 30 min otherwise, 5 min on the dpkg lock), and a timeout kills the command and its children. Before each apt step paranoia stops Ubuntu's own apt jobs (`unattended-upgrades`, `packagekit`), waits up to 2 min for a foreign dpkg/apt, and runs `dpkg --configure -a` if a previous run was interrupted. apt uses IPv4 only and the static resolver gets `timeout:2 attempts:2`, so a blocked upstream fails fast instead of hanging on DNS. The live display shows each task's latest output line under its bar, with `(no output for Ns)` once it goes quiet, so a stall is visible.
- **The pre-flight checks can stop the run.** Any finding (an `ld.so.preload` entry, a foreign ptrace tracer, a tty sniffer, a tampered or unpackaged PAM module or auth package, a hidden module or process, an attacker-set immutable attribute, a bind mount over config) leads to an "Enter passwords anyway?" prompt, and anything but `y` aborts before a password is typed. A PAM module that is named but not installed stops the run only if its line requires it: on an `optional` line it is a warning, and a line starting with `-` is skipped, as PAM itself does. A module moved aside by a package's dpkg diversion counts as packaged; a local diversion of one is a finding.
- **Package verification does not trust a missing md5sums file.** A package that ships regular files but has no md5sums (or an empty one) is reported as tampered, and reinstalled by the steps that reinstall tampered critical packages (the critical, authentication and boot package lists, and `bash`). Metapackages and conffile-only packages are not affected.
- **Egress is not filtered.** The firewall drops inbound by default and allows the configured ports; the output policy is `accept`.
- **Schedulers are removed.** cron, at, anacron and all timers are archived under root's home and masked, except `logrotate`, `systemd-tmpfiles-clean` and `fstrim`.
- **`/tmp` becomes a `noexec` tmpfs on next boot**, and `/proc` gets `hidepid=2`. Test installers that run from `/tmp`.
- **Kernel LPE mitigations are temporary.** Module blocks live in `/run/modprobe.d` and clear on reboot.
- **`--watch` re-runs the network fix** each cycle, undoing manual network changes.
- **Audits mostly report.** Automatic fixes are limited to locking empty-password accounts and renaming unpackaged apt hooks to `*.disabled`.

## Documentation

| Document | What it covers |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Layers, life of a run, step model and graph, concurrency, safe command execution, logging, the baseline, the dpkg lock. |
| API docs | `cargo doc --no-deps --document-private-items --open`. Module headers describe every step: what it touches and why. |
| [docs/megascript-comparison.md](docs/megascript-comparison.md) | What changed compared with the original shell script. |
| [ROADMAP.md](ROADMAP.md) | Status, planned work, and decisions already made. |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each version. |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Dev setup, branch and commit conventions, how to add a step. |

## Status

Ubuntu 22.04 only, on either kernel line (5.15, or the 6.8 HWE kernel). The tool has been run end to end on an Ubuntu 22.04 VM. CI runs the unit tests and runs the release build (`--no-apt --no-passwords`) in an Ubuntu 22.04 container on every push; that run checks that every phase completes cleanly, not what each step changed, since a container has no systemd or kernel modules. Plans and past decisions are in [ROADMAP.md](ROADMAP.md).

## License

MIT. See [LICENSE](LICENSE).
