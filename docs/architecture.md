# Architecture

This document explains how paranoia is put together and why. For usage, see the [README](../README.md). For
item-level detail, build the API docs (`cargo doc --no-deps --document-private-items --open`). The crate-level
page there mirrors the layer table below.

## Contents

- [Goals and non-goals](#goals-and-non-goals)
- [Layers](#layers)
- [Life of a run](#life-of-a-run)
- [The step model](#the-step-model)
- [Concurrency](#concurrency)
- [Running external commands safely](#running-external-commands-safely)
- [Logging and output](#logging-and-output)
- [Skipping expensive work: the baseline](#skipping-expensive-work-the-baseline)
- [Packaging and the dpkg lock](#packaging-and-the-dpkg-lock)
- [Error handling conventions](#error-handling-conventions)
- [Known limits](#known-limits)

## Goals and non-goals

paranoia is meant to be run by an administrator on a machine that may already be compromised. That drives most of
the design:

- **Do not trust the environment.** `PATH`, `LD_PRELOAD`, shell profiles, and the on-disk copy of the binary can
  all be attacker-controlled.
- **Be hang-proof.** A hardening run on a broken machine must always finish, or say precisely where it stopped.
- **Prefer reporting over repairing.** Automatic fixes are limited to a short list. Everything else is a warning
  for a human to review.
- **Be fast enough to rerun.** Expensive work is skipped when provably unnecessary.

Non-goals: it is not a configuration-management tool, it does not manage anything after the run (except
`--watch`), and it supports Ubuntu 22.04 only (on any other release it warns at startup and carries on).

## Layers

All code lives in one crate (`paranoia`) with a thin binary. Modules are grouped into layers. A layer may use the
layers below it and never those above it.

```mermaid
flowchart TB
  CLI["cli: args, session, demo"] --> ENG["engine: phases, registry, runner, watch"]
  CLI --> STEPS
  CLI --> PROC["process: harden, elevate, memfd, identity"]
  ENG --> STEPS["steps: checks and repairs"]
  STEPS --> SYS["system: pkg (dpkg/apt), boot (grub, initramfs, baseline)"]
  STEPS --> INFRA["infra: cmd, vlog, ui, prompt, util"]
  SYS --> INFRA
  STEPS --> BASE["ctx, config"]
  SYS --> BASE
  INFRA --> BASE
```

| Module | Responsibility |
|---|---|
| `main.rs` | One line: calls `paranoia::cli::main()`. |
| `cli` | Parses flags into `Options`, runs the startup sequence for phases 1 to 4, offers the `--demo-ui` preview. |
| `process` | Process-level setup: ignored signals, umask, non-dumpable, sudo/pkexec elevation, memfd re-exec, finding the invoking user, detecting that dpkg is our parent. |
| `engine` | `phases` (the nine-phase table and step-to-phase map), `registry` (the step graph), `runner` (parallel scheduler, progress display, final report), `watch` (`--watch` loop). |
| `steps` | One module per concern. Each step is a plain function `fn(&Ctx) -> Result<(), String>`. Also `preflight` and `immutable`, which run outside the graph. |
| `system` | Knowledge of the machine: `pkg` (dpkg status, md5sums verification, ownership index from the dpkg file lists and package diversions, apt wrappers and the apt lock) and `boot` (grub, initramfs, baseline store, the initramfs trigger hold). |
| `infra` | Mechanisms with no policy: `cmd` (safe exec), `vlog` (verbose log), `ui` (terminal block), `prompt` (hidden passwords), `util` (fs, attributes, units, passwd, text helpers). |
| `ctx` | `Ctx`: shared state for one run (flags, work dir, main log, warnings, the dpkg ownership index). |
| `config` | Every site constant: addresses, ports, package lists, paths. |

`ctx` and `system::pkg` refer to each other, and `infra::util::binary` takes a `&Ctx`. These are the only upward
references, and they are deliberate (the context owns the ownership index that `pkg` builds).

## Life of a run

```mermaid
sequenceDiagram
  participant U as user
  participant M as main / cli
  participant P as process
  participant S as session
  participant R as runner
  U->>M: sudo ./paranoia [flags]
  M->>M: parse args
  M->>P: harden (signals, umask, no core dumps)
  P->>P: elevate via sudo/pkexec if not root
  P->>P: re-exec from a memfd copy
  M->>S: session::run
  S->>S: release check, sweep immutable flags, audit apt hooks, stop apt timers
  S->>S: phase 1 network, phase 2 shell profiles
  S->>S: phase 3 preflight (may abort)
  S->>U: phase 4 password prompts
  S->>R: run_all(steps, from)
  R->>R: schedule the step graph in parallel
  R->>U: final report, work dir logs
  S->>S: optional --watch loop
```

Phases 1 to 3 run directly from `cli::session`. Everything from phase 4 on runs through the runner. `--from=PHASE`
skips earlier phases. A small preamble always runs regardless of the starting phase.

## The step model

```rust
pub struct Step {
    pub name: &'static str,                 // unique id, also used for logs and phase lookup
    pub after: &'static [&'static str],     // steps that must be finished first
    pub apt: bool,                          // may call apt (shows a notice, runs prepare_apt first)
    pub run: fn(&Ctx) -> Result<(), String>,
}
```

- `Ok(())` with no warnings is shown as `[ ok ]`. `Ok(())` with warnings is `[WARN]`. `Err` is `[FAIL]`, and a panic
  is caught and reported as `[FAIL]` too.
- Steps never print directly. They use `Ctx::log`, `Ctx::warn`, `Ctx::report_only` and `Ctx::finding`.
- The graph is declared in one place, `engine::registry::all`. Nothing else knows about ordering.

The current graph (with `--strict`, a `strict` step is added after `purge`, and `firewall` also waits for it):

```mermaid
flowchart LR
  K[kill_sessions] --> R[remote_tools]
  K --> I[integrity]
  K --> S[sysctl]
  K --> L[lpe]
  I --> F[fish] --> RS[root_shell] --> SN[snap] --> SC[schedulers]
  I --> B[bootloader]
  SC --> U[upgrade]
  B --> U
  U --> P[purge] --> FW[firewall]
  R --> FW
  S --> FW
  L --> FW
  PW[passwords] --> FW
  FW --> N[network_recheck]
  N --> PM[permissions] --> A[audit]
  N --> M[mail_php]
  N --> T[temp_files]
  MO --> T
  N --> MO[memory_only]
  T --> MT[mounts]
  MO --> MT
  N --> PE[persistence]
  A --> D[daemon_reload]
  M --> D
  MT --> D
  PE --> D
```

Why the ordering is what it is:

- **`firewall` waits for every package step.** It flushes the ruleset mid-run, which would break apt downloads.
- **`upgrade` waits for `bootloader`.** A kernel install rebuilds the initramfs and grub, and must not overlap
  our own rebuild.
- **`bootloader` is not an apt step.** It is mostly grub and initramfs work, so it overlaps the
  `fish`, `snap`, `schedulers` chain. Its rare reinstall path takes the apt lock itself.
- **`permissions` and `audit` stay late.** They chown/chmod the system and rely on the final package state.
  `audit` also needs the ownership fixes before it reads `authorized_keys`.

## Concurrency

- The runner spawns one thread per step. A step thread waits on a `Condvar` until every name in `after` is
  recorded as done, then runs.
- **Apt calls are serialised per call.** A mutex inside `system::pkg` is held for the duration of each
  `apt-get` invocation and for `prepare_apt`. It is not held for a whole step, so non-apt work overlaps.
- **Step context is thread-local.** `infra::vlog` keeps the current step name and its warnings in a
  thread-local. A step that spawns helper threads must call `vlog::begin(name)` in the helper, end it with
  `vlog::end_helper` (plain `vlog::end` would blank the step's live progress line while the step still runs),
  and merge the result back with `vlog::merge` (see `system::boot::boot_rebuild`).
- `Ctx` is shared by reference. Its mutable parts (warnings, findings, passwords, the log file, the ownership
  index) are behind locks.
- **Passwords never touch the environment or a command line.** They are held in `Ctx` and fed to `chpasswd`
  on stdin.

## Running external commands safely

All external programs go through `infra::cmd`:

1. The program is looked up by name in a fixed list of root-owned directories. `PATH` is never consulted.
2. The child gets a cleared environment with only a safe `PATH`, `LANG`, `DEBIAN_FRONTEND=noninteractive`,
   `NEEDRESTART_SUSPEND` and `PARANOIA_SKIP=1`.
3. It starts in its own process group, so a timeout can kill the command *and its children*.
4. Stdout and stderr are read by pump threads, and the last output line feeds the live "no output for Ns"
   display.
5. A command with no explicit timeout gets a 120 s default. Long jobs pass their own cap (`run_t`).
6. Commands that take 3 s or longer get a `slow[step]:` line in `verbose.log` with the step name, the command (for apt, the verb and packages
   rather than the fixed option prefix), its duration and exit code. Failed commands are recorded with
   their output.

## Logging and output

Everything lives in a tmpfs work directory, `/run/paranoia`, which disappears on reboot.

| File | Content |
|---|---|
| `main.log` | Narrative log: command output the steps chose to keep, every `WARN`. Safe to `tail -f`. |
| `verbose.log` | Per-step status, all warnings, every failed command with output, slow commands, panics. Always written. |
| `final_report.txt` | The same report printed at the end of the run. |

`--verbose` additionally prints warnings and failed-command output to the terminal. On a terminal the runner
draws a live block (phase bar, one bar per running step, overall ETA). With a pipe it prints plain lines and a
status line every 15 s.

## Skipping expensive work: the baseline

`system::boot` decides whether `update-grub` and `update-initramfs` are needed. It compares content hashes to a
baseline recorded after the last rebuild. Timestamps are never trusted. Obvious time-stomping (future times,
zero nanoseconds, ctime far ahead of mtime, mtime before birth time) forces the slow path and a warning.

The baseline is a small `key<TAB>hash` file stored as five copies in different places, each with the immutable
bit set. On load the copies are cross-checked, the majority wins, and no majority means no baseline. An
optional `--baseline-sha256` pin lets an administrator require that the stored baseline matches a fingerprint
recorded off the machine. After the security upgrade, `steps::apt::upgrade` records the initrds built during it
(new kernels, and images it rebuilt that matched the baseline before).

During that upgrade, a new kernel builds its own initrd through its postinst.d hook. A `udev` or `kmod` update in
the same run also activates the initramfs-tools trigger, which rebuilds the highest kernel that already has an
initrd: the new one again, or the running kernel's. So the trigger is held for the apt call (`update_initramfs=no`
appended to `update-initramfs.conf` and removed afterwards), and dpkg's log of the run decides whether the newest
initrd still needs the one rebuild. The `bootloader` step removes a hold that an interrupted run left behind.

Limits: root can rewrite all copies unless a fingerprint is pinned, the first baseline is trust-on-first-use,
and the "initrd contents match the system" comparison is a heuristic that can false-positive.

## Packaging and the dpkg lock

While a `.deb` maintainer script runs, dpkg holds the package lock. Any apt call from inside would wait for its
own parent forever. Therefore:

- The `.deb`'s `postinst` only prints a reminder. Run `sudo paranoia` after the install finishes.
- If paranoia finds `dpkg` or `apt` among its ancestors, it forces `--no-apt` and says so.
- `PARANOIA_SKIP=1` is set for every child, so `dpkg --configure -a` never re-runs paranoia's own postinst.

## Error handling conventions

- A step returns `Err(String)` only when it could not do its job. A finding is a *warning*, not an error.
- Probes are expected to fail (`systemctl cat unit`, `dpkg-statoverride --remove`). Failed commands are logged
  to `verbose.log` and shown only for steps that failed.
- Nothing may block forever. Add a timeout to any new command that can wait on a daemon, a lock, or the network.
- File writes that matter go through `infra::util::write_file`, which clears immutable flags first, does not
  follow symlinks, keeps the replaced file's owner, renames atomically and leaves no temp file behind on failure.

## Known limits

- It supports Ubuntu 22.04 only, with either kernel line (5.15, or the 6.8 HWE kernel). See the [roadmap](../ROADMAP.md).
- Unit tests cover the pure logic and the command runner (the step graph, argument parsing, dpkg and apt
  parsing, the baseline vote, the initramfs trigger hold, and more; see the [roadmap](../ROADMAP.md)). CI
  also runs the whole tool (`--no-apt --no-passwords`) in an Ubuntu 22.04 container, which shows every phase
  completes but not that the steps changed the right things: a container has no systemd, kernel modules or
  writable sysctls. Package, kernel, grub and firewall behaviour is verified by running on a VM snapshot.
- Egress is not filtered, and the kernel LPE mitigations are temporary until reboot.
