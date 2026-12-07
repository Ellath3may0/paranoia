# Roadmap

Status of the project and what is planned. For how the code is organised, see
[docs/architecture.md](docs/architecture.md).

## Status

The tool has been run end to end on an Ubuntu 22.04 VM (kernel 5.15). Ubuntu 24.04 has not been tested.
There are 22 unit tests (step-graph validation, invoking-user selection, `/dev/shm` handling). They cover the
pure logic only: nothing yet exercises the steps against a real system. Tests run on Linux, see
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

## Next

Roughly in priority order.

### Verification

- [ ] Full run on Ubuntu 24.04, and a repeat of 22.04 with the current build
- [ ] Use the `slow:` lines from a full run to find what still dominates the `upgrade` step (download, unpack, or initramfs triggers)
- [ ] Investigate `KERNEL-LPE: block check FAILED for: ksmbd` seen on the 22.04 VM

### Quality

- [x] Unit tests for the step graph, `pick_user` and the `/dev/shm` helpers (22 tests)
- [ ] More unit tests for the remaining pure logic: argument parsing, `phases::parse`, `host_of`, `is_fqdn`, `strip_params`, baseline parsing and voting, `stomp_signs`
- [ ] A CI workflow: `cargo fmt --check`, `cargo clippy`, `cargo doc` with warnings denied, musl release build
- [ ] A VM or container based smoke test of `--no-apt --no-passwords`

### Behaviour

- [ ] Fix the `persistence` false positive for files owned by packages installed during the run (for example `/etc/fish/config.fish`): rebuild the ownership index at the start of the step
- [ ] Persistent (non-temporary) kernel module blocking option
- [ ] Extra sysctl knobs (`kexec_load_disabled`, `perf_event_paranoid`, `io_uring_disabled`, userns limits) and a post-apply verify
- [ ] `--lock-etc` (`chattr +i /etc`), deliberately not automatic because it breaks apt and password changes
- [ ] Optionally prefetch the security upgrade's packages with `--download-only` while earlier steps run

### Structure

- [ ] Move site constants out of `config.rs` into a loadable profile, so a lab can change addresses and package lists without rebuilding
- [ ] Revisit a Cargo workspace split only if the crate keeps growing. The layers in `src/lib.rs` are already the intended crate boundaries.

## Decisions already made

Ideas that were considered and rejected, so they are not re-litigated without new information.

| Idea | Why not |
|---|---|
| Run `permissions` and `audit` during the apt chain | `permissions` chowns and chmods the system and strips suid bits using the final package state, and `audit` relies on its ownership fixes. The saving was at most about 10 s. |
| Rebuild grub and initramfs after the security upgrade | A rebuild after the upgrade regenerates every initrd (about two minutes) on the critical path. The new kernel's initrd is adopted into the baseline instead. |
| Parallelise package md5 verification further | `pkg::tampered` is already multithreaded. On a 2 vCPU VM the cost is one very large package, not a lack of threads. |
| Run the tool from the `.deb` `postinst` | dpkg holds the package lock for the whole script, so every apt step would wait on its own parent. |
