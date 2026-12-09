# Improvements over megascript.sh

What paranoia changes compared with the original shell script it ports. See the [README](../README.md) for usage.

| Area | megascript.sh | paranoia |
|---|---|---|
| Trust | Calls tools via `PATH`, network fix before any check | Absolute paths, cleared env, static binary |
| Package verification | `dpkg --verify` only (trusts local md5sums) | Flags packages whose md5sums were deleted, reinstalls tampered ones, adds `--strict` against downloaded signed packages |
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
| Immutable attributes | Not handled | Cleared before every write, failures reported |
| Lifetime | One shot | Optional `--watch` |
