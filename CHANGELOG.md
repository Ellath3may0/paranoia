# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (while the version is below 1.0, minor releases may change behaviour).

## [Unreleased]

## [0.6.0] - 2026-12-09

### Added

- A release workflow: when a push to `main` changes the version in `Cargo.toml`, it runs every CI job, builds with `./build.sh`, tags `vX.Y.Z` and publishes a GitHub release with the binary, tarball, `.deb` and `SHA256SUMS`, using the version's `CHANGELOG.md` section as the notes.
- CI runs the release build end to end (`--no-apt --no-passwords`) in a throwaway Ubuntu 22.04 container, and fails on a non-zero exit, a missing phase, report or log, or a panic (`ci/smoke-run.sh`, also run by `./ci-docker.sh`).
- Unit tests for baseline copy voting and the pin, and for the timestamp forgery checks.
- After the security upgrade, `verbose.log` lists the longest pauses of the dpkg run as `dpkg-slow[upgrade]` lines, read from `/var/log/dpkg.log` (which package, which phase). The upgrade was 211 s one run and 442 s another with the same packages, and the single `apt-get` call could not say why.
- When a module really is open, the `lpe` block check now also says whether it is loaded and which `modprobe.d` lines mention it (or that none do), so a failure explains itself.

### Changed

- Ubuntu 22.04 is the only supported release. Ubuntu 24.04 is dropped from the docs and CI, and paranoia now warns at startup (and in the final report, as `RELEASE:`) when it runs on anything else.
- Removed the list that was meant to skip kernel headers, `linux-modules-extra` and `linux-generic` in the security upgrade. It never took effect: upgrading `linux-image-generic` makes apt upgrade the pinned metapackages, which pulls the new headers and `modules-extra` in as dependencies (64 MB of the 148 MB download on the test VM). It also made the final report list those packages as "not applied" when they were. The 0.5.0 entry that claimed the skip is corrected.
- `slow:` lines are now `slow[step]:` and show the apt verb and packages instead of the fixed option prefix.
- `SCHED_SCORED` is now `SCORED_PACKAGES`, since both `purge` and `schedulers` use it.
- `SCORED_SNAP_REGEX` is now `SCORED_SNAP_NAMES` (the values were always plain substrings).
- Unit tests grew from 22 to 114.
- The security upgrade builds each initrd once. When it installs a new kernel, it holds the initramfs-tools trigger for the apt call (`update_initramfs=no` in `update-initramfs.conf`, removed afterwards byte for byte). Before, a `udev` or `kmod` update in the same run activated the trigger, which on Ubuntu 22.04 rebuilt the running kernel's initrd for nothing. That also broke its baseline entry, so the next run warned about it and rebuilt every initrd. If a package that feeds the initramfs changed after the new kernel's initrd was built, `/var/log/dpkg.log` shows it and the newest initrd is rebuilt once. A hold left by an interrupted run is removed by the next `bootloader` step.
- Initrds that the security upgrade rebuilt in place are now recorded in the boot baseline, like new kernels' initrds already were, if they matched the baseline before the upgrade.

### Fixed

- `build.sh` wrote `SHA256SUMS` before building the `.deb`, so the `.deb` had no checksum.
- A PAM module that was named in `/etc/pam.d` but not installed always stopped the run at the pre-flight "Enter passwords anyway?" prompt, even when its line is `optional` or starts with `-` (which PAM skips when the module is missing, as `runuser-l` does for `pam_systemd.so`). A missing PAM module now gates only when its line requires it: a missing `optional` module is a warning, and a line starting with `-` (which PAM skips when the module is missing) is ignored. An unpackaged module that is present still gates.
- With `--no-passwords` (or a run resumed after phase 4) the `passwords` step warned "no password set" for both accounts. It now stays quiet. With no invoking user (no sudo, no login session) only root is prompted for, instead of a user with an empty name.
- A PAM module moved aside by a package's dpkg diversion was reported as an unpackaged file in the PAM module directory. Such moved-aside files now count as package-owned, and a local diversion (`dpkg-divert --local`) of a PAM module is reported instead, since it replaces the packaged module.
- The `bootloader` step's live progress line went blank when its grub helper thread finished while `update-initramfs` was still running.
- An immutable or append-only attribute that could not be cleared was not reported, so later writes to that path failed without explanation. The `immutable` step now lists such paths as a finding.
- Package verification treated a missing or empty md5sums file as clean, so deleting it hid any tampering. Such a package is now reported (and reinstalled where the step reinstalls tampered packages) if it ships a regular file that is not a conffile. A stock Ubuntu 22.04 system has none.
- The apt source check took the host from anywhere in the URL: `http://evil.example/x@archive.ubuntu.com/` counted as an Ubuntu mirror. `host_of` now reads the host from the authority only, and unwraps bracketed IPv6 addresses.
- `Ctx::reindex` and `is_owned` recover a poisoned index lock instead of panicking.
- When `apt purge snapd` failed, the `snap` step still held snapd and pinned it to priority -10, which blocked security updates for a snapd that was still installed. Now it warns and leaves both off.
- `write_file` no longer leaves `<path>.mh.tmp` behind when a write, chmod or rename fails, and a rewritten file keeps its owner and group instead of becoming root's.
- Packages on hold (`hold ok installed`) or marked for removal were treated as not installed, so a held critical package skipped its md5sums check, and a held remote-access tool or `snapd` went unnoticed. Any package whose files are installed now counts.
- `packaging/install.sh` says how to pass `PARANOIA_BIN`: on the sudo command line (`sudo PARANOIA_BIN=/path/to/paranoia sh packaging/install.sh`). sudo resets the environment, so the documented way of exporting it first never worked. The script then reported "binary not found" and suggested setting the variable again.
- `write_file` no longer follows a symlink planted at its predictable temp path (`<path>.mh.tmp`). Before, a link such as `/etc/fstab.mh.tmp -> /etc/shadow` made the tool overwrite and chmod the link's target with the new content, then rename the link over the real file. The temp entry is now unlinked and recreated with `O_EXCL | O_NOFOLLOW`, and its mode is set through the open file.
- `/etc/shells`, the snapd and scheduler apt pins, `99-no-retries` and the `PROMPT_COMMAND` cleanup of `/etc/profile.d` now go through `write_file`. Before, these files were written in place: an immutable flag made the write fail silently, and a symlinked `profile.d` script was written through to its target. A failed write is now reported as a warning.
- `run_in` writes the child's stdin from a helper thread, so a child that never reads it can no longer block past the timeout.
- `persistence` rebuilds the ownership index first, so files from packages installed during the run are not flagged as unpackaged.
- `/etc/resolv.conf` is replaced atomically instead of being removed first.
- `/etc/default/grub` is only rewritten when a boot parameter was actually stripped.
- Archived timers are matched to their service by extension only.
- Only the kvm module that is loaded is unloaded when blocking nested virtualization.
- A failed write of the no-core limits file, and a failed memfd re-exec, are reported as warnings.
- Invalid `--from`, `--passwords-fd`, `--watch` and `--baseline-sha256` values are rejected with a message instead of silently becoming defaults.
- The sysctl settings file is `/etc/sysctl.d/zz-paranoia.conf`, so it is applied after Ubuntu's `99-protect-links.conf`. Before, `fs.protected_fifos` was overridden and reported on every run. The old `99-paranoia.conf` is removed.
- The initrd inspection accepts busybox and klibc binaries. An untouched Ubuntu 22.04 initrd had 105 of 111 binaries reported as "do not match the system", on every run.
- The kernel module block check accepts another tool's `install` rule for the same module instead of reporting "block check FAILED", and prints what `modprobe -n -v` said when a module really is open.
- The final report ends with one baseline fingerprint, the last one written, instead of the run printing a fingerprint to record each time the baseline was written.
- `purge` simulates both the package purge and `autoremove --purge` first and skips either one, with a warning, if it would also remove a scored/auth package. Other collateral removals (`ubuntu-minimal` goes with `telnet`) are reported. A failed simulation skips the run.
- The collateral checks of `purge` and `schedulers` read `Purg` lines as well as `Remv` lines. `apt-get -s purge` and `autoremove --purge` print `Purg`, so the guard that `schedulers` already had never saw anything and could never block. If apt's summary says packages would be removed but none are recognised, the run is now skipped with a warning instead of being treated as safe.
- `ksmbd` is now really blocked. kmod 29 (Ubuntu 22.04) ignores an `install` rule for a module that has `softdep` entries (`modprobe.d(5)`; kmod issue 446), and `ksmbd` has them, so `install ksmbd /bin/false` never stopped `modprobe ksmbd`. That was the one `block check FAILED` left on the VM, and it was true. Modules with softdeps now also get `alias <module> off`, which makes `modprobe` fail instead of loading them (checked against real kmod and the real `ksmbd.ko`), and the check recognises that as blocked.
- apt output no longer shows `Unit packagekit.service is masked` after every install. That error came from apt's PackageKit hook hitting the runtime mask paranoia sets on purpose; only that one line is dropped.

## [0.5.0] - 2026-12-07

### Added

- `docs/architecture.md`, `docs/megascript-comparison.md`, `ROADMAP.md`, `CONTRIBUTING.md`, and rustdoc on every module and item.
- Unit tests (22) for the step graph, invoking-user selection and `/dev/shm` handling.
- `slow:` lines in `verbose.log` for any command that takes 3 s or longer.
- A GitHub Actions workflow (clippy, rustdoc, unit tests, static musl release build), an MIT `LICENSE` file, and `.gitattributes`.

### Changed

- Restructured into a library plus a thin binary, with modules grouped into layers (`cli`, `engine`, `steps`, `system`, `infra`, `process`).
- Apt calls are serialised per call instead of per step, so `bootloader` overlaps the `fish`, `snap`, `schedulers` chain, and `upgrade` waits for both.
- The targeted security upgrade uses `--force-unsafe-io` and adds the new kernel's initrd to the stored baseline.
- When `grub.cfg` differs, the freshly generated file is installed instead of running `update-grub` again. Grub and initramfs work run concurrently.
- Timers and scheduler units are disabled and masked in batched `systemctl` calls.
- `packagekit` and `unattended-upgrades` are runtime-masked once instead of stopped before every apt step.
- `temp_files` runs after `memory_only`.
- The `.deb` `postinst` only prints a reminder to run `sudo paranoia`, because dpkg holds the package lock while it runs.

### Fixed

- `firewall` now waits for `strict` when `--strict` is used.
- `firewall` validates its config before clearing any rules, and applies it atomically, so a bad config no longer leaves the machine without a firewall.
- The runner refuses a step graph with unknown prerequisites, duplicates or cycles instead of hanging.
- The invoking user must be an account in `/etc/passwd`, and `MH_USER` is only honoured in the re-executed copy.
- `/dev/shm` entries that a process has open or mapped are no longer deleted.
- Running from inside dpkg or apt forces `--no-apt` instead of waiting on the package lock held by the parent.
- `kill_sessions` no longer kills a running dpkg or apt, which left dpkg half-configured.
- `prepare_apt` detects an interrupted dpkg through `dpkg --audit` and repairs it without re-running paranoia's own postinst.
- apt accepts a repository that changed its release label (`Acquire::AllowReleaseInfoChange`).
- Template timers such as `mdadm-last-resort@.timer` are skipped when masking timers.
- The memfd copy of the binary is close-on-exec, so child processes no longer inherit it.
- A hung snapd no longer costs repeated 15 s and 300 s timeouts.

## [0.4.0] - 2026-12-07

### Added

- Timeouts on every external command, with the whole process group killed on expiry (120 s default).
- `--version` / `-V`.

### Changed

- apt runs with IPv4 only and a short lock wait. The static resolver gets `timeout:2 attempts:2`.

## Earlier

Earlier changes (phased re-execution, the live progress display, `--verbose`, immutable-attribute handling) are in
the git history before `bdde354`.

[Unreleased]: https://github.com/Ellath3may0/paranoia/compare/v0.6.0...main
[0.6.0]: https://github.com/Ellath3may0/paranoia/compare/810912e...v0.6.0
[0.5.0]: https://github.com/Ellath3may0/paranoia/compare/bdde354...810912e
[0.4.0]: https://github.com/Ellath3may0/paranoia/commits/bdde354
