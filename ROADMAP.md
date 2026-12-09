# Roadmap

Status of the project and what is planned. For how the code is organised, see
[docs/architecture.md](docs/architecture.md).

## Status

The tool has been run end to end on an Ubuntu 22.04 VM (kernel 5.15).
There are 95 unit tests (step-graph validation, invoking-user selection, `/dev/shm` handling, command execution,
argument parsing, boot-parameter stripping, initrd comparison, sysctl file ordering, module block checks, `write_file`,
apt simulation and dpkg log parsing, the initramfs trigger hold). They cover the pure logic and the command runner only: nothing yet exercises the steps against a real system. Tests run on Linux, see
[CONTRIBUTING.md](CONTRIBUTING.md#tests).

Completed so far:

- [x] Port of every `megascript.sh` step
- [x] Audits, persistence sweep, mount hardening, `--strict`, `--watch`
- [x] Packaging (`.deb`, tarball, installer script, `--passwords-fd`)
- [x] Timeouts on every command, process-group kill, `slow:` timing lines in `verbose.log`
- [x] `postinst` no longer runs the tool (dpkg holds the package lock), plus a guard that forces `--no-apt` under dpkg
- [x] Shorter critical path: apt lock per call, `bootloader` overlaps the apt chain, batched `systemctl`, lighter security upgrade
- [x] Library and binary split, layered modules, rustdoc, architecture notes
- [x] First unit tests, including regression tests on the real step graph
- [x] The runner refuses an invalid step graph (unknown prerequisite, duplicate, cycle) instead of hanging
- [x] `firewall` waits for `strict`, and validates its config before clearing any rules
- [x] The invoking user must be a real account, and `/dev/shm` entries in use are no longer wiped
- [x] CI (clippy, rustdoc, tests, static musl build), `LICENSE`, `.gitattributes`, `CHANGELOG.md`, and a clean `clippy -D warnings`
- [x] The security upgrade builds each initrd once (the initramfs-tools trigger is held while a new kernel installs)
- [x] Robustness: child stdin is written off-thread, `resolv.conf` is replaced atomically, invalid option values are rejected, grub defaults are only rewritten when changed, the `persistence` index is rebuilt, a failed memfd re-exec is reported

## Next

Roughly in priority order.

### Verification

- [X] Full run on target system with the current build
- [x] Use the `slow:` lines from a full run to find what still dominates the `upgrade` step. On the 22.04 VM (2026-12-09) the apt call took 287 s: 87 s was the new kernel's own initrd build plus `update-grub`, 44 s passed between a `startup packages configure` line and the next unpack (dpkg logs nothing in between), 27 s unpacking `linux-modules-extra` and 16 s unpacking the headers. The download was 25 s. No initrd was built twice.
- [x] Re-run on the 22.04 VM and confirm `KERNEL-LPE: block check FAILED for: ksmbd` is gone (confirmed 2026-12-09: `ksmbd` is blocked with `alias ksmbd off` and the check passes). The cause was kmod 29 ignoring `install` for modules with softdeps (now handled with `alias ksmbd off`).

### Quality

- [x] Unit tests for the step graph, `pick_user`, the `/dev/shm` helpers, `cmd`, argument parsing, `strip_params`, the initrd candidate paths, the module block check, the sysctl file name, apt simulation parsing, the upgrade target list, `write_file`, the initramfs trigger hold and the dpkg log ordering check (95 tests)
- [x] A CI workflow (clippy and rustdoc with warnings denied, tests, musl release build). `cargo fmt --check` is deliberately not part of it, see [CONTRIBUTING.md](CONTRIBUTING.md#before-you-commit).
- [ ] More unit tests for the remaining pure logic: `host_of`, `is_fqdn`, baseline parsing and voting, `stomp_signs`
- [ ] A VM or container based smoke test of `--no-apt --no-passwords`

### Behaviour

- [ ] Persist the `/var/tmp` mount options across reboots. It is hardened live only today. A tmpfs would empty it, so this needs a bind plus remount entry that has been tested across a boot.
- [ ] Extra sysctl knobs (`kexec_load_disabled`, `perf_event_paranoid`, `io_uring_disabled`, userns limits) and a post-apply verify
- [ ] `--lock-etc` (`chattr +i /etc`), deliberately not automatic because it breaks apt and password changes

### Structure

- [ ] Move site constants out of `config.rs` into a loadable profile, so a lab can change addresses and package lists without rebuilding
- [ ] Revisit a Cargo workspace split only if the crate keeps growing. The layers in `src/lib.rs` are already the intended crate boundaries.

## Known issues

Found by reading the code while documenting it. None of these has been seen to cause a failed run. Verify before
fixing.

- `steps::audit`: `authorized_keys` filter `uid == 0 || (login_shell && uid >= 1000) || login_shell` reduces to `uid == 0 || login_shell`.
- `steps::apt::remove_snap`: returns `Err("scored snap kept")` before snapd is disabled, so the later cleanup is skipped. `nosnap.pref` is written even if `apt purge snapd` failed.
- `steps::misc::memory_only`: runs `dpkg -S` once per suspect process, and kills unpackaged processes running from the temp directories. This is intended but aggressive.
- `steps::preflight::pam_and_login`: reports legitimately diverted files in the PAM module directories as findings.
- `infra::vlog::end`: a helper thread that calls `begin` and `end` with the same step name clears the main thread's live activity line.
- `infra::util::files::write_file`: leaves `<path>.mh.tmp` behind if the write, chmod or rename fails, and the new file is owned by the current user rather than the old owner.
- `infra::util::attrs::clear_immutable`: returns `None` both when there was nothing to clear and when clearing failed.
- `infra::util::text`: `host_of` cuts bracketed IPv6 hosts at the first `:`. `is_fqdn` rejects uppercase letters.
- `system::pkg`: `verify` treats a package with no md5sums file as clean. `installed()` only matches the exact line `Status: install ok installed`. `tampered` returns every bad file per package although its old docs said "first few".
- `system::boot::stomp_signs`: the "zero nanoseconds" check also fires on filesystems that store whole-second timestamps. Its callers only use it on files paranoia generates.
- `ctx::Ctx`: `reindex` and `is_owned` unwrap their `RwLock` and would panic if it were poisoned.
- `config`: `PURGE_PACKAGES` and `REMOTE_UNITS` include services some labs need (`samba`, `openvpn`, `snmpd`, NFS). Review them per site.

## Decisions already made

Ideas that were considered and rejected, so they are not re-litigated without new information.

| Idea | Why not |
| ---- | ------- |
| Run `permissions` and `audit` during the apt chain | `permissions` chowns and chmods the system and strips suid bits using the final package state, and `audit` relies on its ownership fixes. The saving was at most about 10 s. |
| Rebuild grub and initramfs after the security upgrade | A rebuild after the upgrade regenerates every initrd (about two minutes) on the critical path. The new kernel's initrd is adopted into the baseline instead, and the initramfs-tools trigger is held during the upgrade so no initrd is built twice. |
| Parallelise package md5 verification further | `pkg::tampered` is already multithreaded. On a 2 vCPU VM the cost is one very large package, not a lack of threads. |
| Prefetch the security upgrade's packages with `--download-only` | On the test VM the download was 25 s of a 234 s upgrade (148 MB at 6 MB/s). The rest is unpacking, the new kernel's initramfs (about 79 s) and service restarts, so prefetching saves almost nothing. |
| Run the tool from the `.deb` `postinst` | dpkg holds the package lock for the whole script, so every apt step would wait on its own parent. |
| Make the kernel LPE module blocks persistent, and add an opt-in `--no-kernel-upgrade` | The blocks stay in `/run/modprobe.d` and the targeted kernel upgrade stays the permanent fix. A new kernel is the default boot entry, so after a reboot the blocks are redundant. Persisting them would need an initramfs-hash exception (`/etc/modprobe.d` is a hashed input) and a way to remove them once the kernel is patched. They also cannot cover `tun` (built in), GhostLock, `ksmbd` (check failing) or unknown bugs. Revisit only if the kernel step is measured to dominate a time-limited run. |
