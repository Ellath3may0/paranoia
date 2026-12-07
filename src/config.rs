//! Site constants. Edit here, rebuild.
//!
//! Layer 0: plain `const` data with no logic, read by [`crate::steps`], [`crate::system`] and [`crate::ctx`].
//! Nothing here is read from a file or the environment at run time, so changing a value means rebuilding
//! the binary.
//!
//! Each constant is tagged **site-specific** (tuned to one lab/competition network and must be reviewed
//! before use anywhere else) or **generic** (reasonable on any Ubuntu host, though still policy).
//! The network block (`WANT_*`, `AD_*`) and `LOCAL_ADMIN_ACCOUNTS` are the ones that will break a different
//! lab if left unchanged.

/// Scratch directory for this run (log file, temp grub.cfg, unpacked initrd), created mode 0700.
///
/// Used by [`crate::ctx::Ctx::new`], which deletes and recreates it on every start. It is on tmpfs so it
/// vanishes on reboot. Generic.
pub const WORK_DIR: &str = "/run/paranoia";
/// Static IPv4 address with prefix length the host must have.
///
/// Consumed by `steps::network` (the interface fix and the netplan file it writes). Site-specific.
pub const WANT_CIDR: &str = "172.20.240.15/24";
/// Network (CIDR) the host is expected to sit on.
///
/// Consumed by `steps::network` when checking and repairing the routes and addressing. Site-specific.
pub const WANT_NET: &str = "172.20.240.0/24";
/// Default gateway the host must use.
///
/// Consumed by `steps::network` (route check and the netplan `default` route). Site-specific.
pub const WANT_GW: &str = "172.20.240.254";
/// DNS resolver the host must use.
///
/// Consumed by `steps::network` (resolver setup and the netplan nameserver). Site-specific.
pub const WANT_DNS: &str = "9.9.9.9";
/// IP address of the Active Directory / domain controller host.
///
/// Consumed by `steps::network`, which pins the AD hostnames to this address in `/etc/hosts` and checks
/// the lookup afterwards. Site-specific.
pub const AD_IP: &str = "172.20.240.100";
/// Extra AD hostnames to pin in `/etc/hosts`, in addition to names discovered in krb5/sssd/dovecot configs.
///
/// Consumed by `steps::network`; if no name is found at all the pin is skipped with a warning that points
/// here. Site-specific.
pub const AD_EXTRA_NAMES: &[&str] = &["ccdc.net"];
/// Account names always treated as login-capable admins, regardless of UID.
///
/// Consumed by `steps::shell` (shell profile reset): an account is processed if it is root, has a regular
/// UID (1000 to 65533), or is listed here. Site-specific.
pub const LOCAL_ADMIN_ACCOUNTS: &[&str] = &["root", "sysadmin"];
/// Packages that are purged if installed: remote-access, file-sharing and tunnelling tools.
///
/// Consumed by `steps::apt` (only installed ones are passed to the purge; skipped under `--no-apt`).
/// Includes services a lab might need (`samba`, `openvpn`, `snmpd`), so review it. Mostly generic,
/// partly site-specific.
pub const PURGE_PACKAGES: &[&str] = &[
    "telnet", "telnetd", "inetutils-telnetd", "telnetd-ssl", "rsh-client", "rsh-server",
    "rsh-redone-client", "rsh-redone-server", "xinetd", "openbsd-inetd", "inetutils-inetd",
    "tftpd", "tftpd-hpa", "atftpd", "vsftpd", "proftpd-basic", "pure-ftpd", "netcat",
    "netcat-openbsd", "netcat-traditional", "ncat", "socat", "tmate", "autossh", "sshfs",
    "tightvncserver", "x11vnc", "tigervnc-standalone-server", "tigervnc-scraping-server",
    "vino", "xrdp", "cockpit", "webmin", "samba", "nfs-kernel-server", "snmpd", "openvpn",
    "teamviewer", "anydesk",
];
/// Inbound TCP ports the firewall leaves open (SSH, mail and web).
///
/// Consumed by `steps::firewall`, which renders it into the ruleset. Site-specific: it matches the scored
/// services of one lab (SMTP, POP3, IMAP, HTTP(S) and their TLS variants).
// Fixes weakness 13: script only opened 22,25,80,110,143.
pub const ALLOWED_TCP: &[u16] = &[22, 25, 80, 110, 143, 443, 465, 587, 993, 995];
/// Auth-related packages verified in preflight.
///
/// Consumed by `steps::preflight` (the PAM/auth integrity check; only installed ones are checked) and by
/// `steps::strict` (together with [`CRITICAL_PACKAGES`]). Generic, though it names `libpam-krb5` and
/// `libpam-sss` for an AD-joined host.
pub const AUTH_PACKAGES: &[&str] = &["libpam-modules", "libpam-modules-bin", "libpam-runtime", "libpam0g", "libpam-krb5", "libpam-sss", "sudo", "login", "passwd", "openssh-server"];
/// Directories that hold PAM modules (`pam_*.so`), for several architectures.
///
/// Consumed by `steps::preflight`, which keeps only the ones that exist. Generic.
pub const PAM_DIRS: &[&str] = &["/usr/lib/x86_64-linux-gnu/security", "/usr/lib/aarch64-linux-gnu/security", "/usr/lib/security", "/lib/security"];
/// Process names (`comm`) of terminal and keystroke recorders that count as suspicious.
///
/// Consumed by `steps::preflight`, which ignores our own ancestor processes. Generic.
pub const TTY_SNIFFERS: &[&str] = &["script", "ttyrec", "ttysnoop", "logkeys", "lkl", "keylogger"];
/// Default `apt-get` options: non-interactive, keep old conffiles, no retries, short network timeouts.
///
/// Consumed only by [`crate::system::pkg::apt`], which puts them before the caller's arguments. The 300 s
/// dpkg lock wait and the 30 s network timeouts are policy. Generic.
pub const APT_OPTS: &[&str] = &["-y", "-o", "DPkg::Lock::Timeout=300", "-o", "Dpkg::Options::=--force-confold",
    "-o", "Acquire::Retries=0", "-o", "Acquire::AllowReleaseInfoChange=true", "-o", "Acquire::ForceIPv4=true", "-o", "Acquire::http::Timeout=30", "-o", "Acquire::https::Timeout=30"];
/// systemd units for remote-access and file-sharing services that are stopped and disabled.
///
/// Consumed by `steps::firewall` (through `util::kill_unit`). Generic, but includes `smbd`, `nfs-server`
/// and `openvpn`, which a given lab may need.
pub const REMOTE_UNITS: &[&str] = &["telnet.socket", "telnetd", "xinetd", "inetd", "vsftpd", "proftpd", "pure-ftpd", "tftpd-hpa",
    "smbd", "nmbd", "nfs-server", "snmpd", "xrdp", "vncserver", "x11vnc", "cockpit.socket", "cockpit", "webmin", "openvpn",
    "teamviewerd", "anydesk", "tmate", "autossh"];
/// Binary names of remote-access and tunnelling tools that are located and locked (made unusable).
///
/// Consumed by `steps::firewall` (found with [`crate::infra::cmd::find`], then `util::lock_binary`).
/// Generic.
pub const REMOTE_BINS: &[&str] = &["nc", "ncat", "netcat", "socat", "telnet", "tmate", "rsh", "rlogin", "rcp", "x11vnc", "vncserver",
    "xrdp", "anydesk", "teamviewer"];
/// Substrings that mark a snap as a scored service; matching snaps are migrated to apt packages.
///
/// Consumed by `steps::apt` (snap removal step): a matching snap with an apt candidate is installed from
/// apt, otherwise snapd is kept. Matched with `contains`. Despite the name these are plain
/// substrings, not regular expressions. Site-specific (the scored service list of one lab).
pub const SCORED_SNAP_REGEX: &[&str] = &["postfix", "dovecot", "roundcube", "ssh", "krb5", "kerberos", "sssd", "php", "apache", "nginx", "mysql", "mariadb", "postgres"];
/// Packages worth a targeted security upgrade (prefix match). Other pending -security updates are only listed.
///
/// Consumed by `steps::apt` (`threat`), minus [`UPGRADE_SKIP_PREFIXES`]. Generic policy, though the web/mail
/// entries reflect one lab's services.
pub const THREAT_PREFIXES: &[&str] = &["linux-image", "linux-modules", "linux-headers", "linux-generic", "openssh", "openssl", "libssl", "sudo",
    "polkit", "pkexec", "libpolkit", "policykit", "libc6", "libc-bin", "systemd", "libsystemd", "udev", "libudev", "dbus", "libpam", "libnss",
    "libldap", "libsasl2", "libkrb5", "krb5", "libgssapi", "sssd", "postfix", "dovecot", "php", "libapache2-mod-php", "apache2", "nginx",
    "roundcube", "mariadb", "mysql", "libsqlite", "sqlite", "libcurl", "curl", "libxml2", "libexpat", "zlib1g", "libgnutls", "gnutls",
    "libgcrypt", "gnupg", "bash", "util-linux", "mount", "libmount", "login", "passwd", "libcap", "libseccomp", "git", "python3", "perl",
    "libperl", "vim", "tar", "cpio", "needrestart", "grub", "shim", "ca-certificates", "apt", "libapt"];
/// Matched by THREAT_PREFIXES but not worth upgrading here: thousands of files and extra initramfs/grub triggers,
/// and the fixes are in the kernel image and its modules. They are still listed in skipped_security_upgrades.
///
/// Consumed by `steps::apt` (`threat`). Generic.
pub const UPGRADE_SKIP_PREFIXES: &[&str] = &["linux-headers", "linux-modules-extra", "linux-generic"];
/// Package-name prefixes of boot-chain packages (bootloader, shim, kernel).
///
/// Consumed by `steps::sched` (`boot_pkgs`), which selects the installed boot packages it works on and
/// verifies with [`crate::system::pkg::tampered`]. Generic.
pub const BOOT_PREFIXES: &[&str] = &["grub", "shim", "linux-image", "linux-modules"];
/// Packages that provide job schedulers (cron, at and relatives); purged or pinned away by the scheduler step.
///
/// Consumed by `steps::sched`: installed ones are removed and the whole list is written into an apt pin
/// (`/etc/apt/preferences.d/noscheduler.pref`) so they cannot return. Generic policy.
pub const SCHED_PKGS: &[&str] = &["cron", "cron-daemon-common", "anacron", "at", "bcron", "bcron-run", "fcron", "dcron", "cronie", "incron", "systemd-cron", "cron-apt"];
/// Substrings of package names that must not be removed as collateral when scheduler packages are purged.
///
/// Consumed by `steps::sched`: if removing a scheduler package would also remove a package containing one of
/// these, the removal is blocked. Site-specific (scored services of one lab).
pub const SCHED_SCORED: &[&str] = &["postfix", "dovecot", "roundcube", "ssh", "krb5", "kerberos", "sssd", "php", "apache", "nginx", "mysql", "mariadb", "postgres", "libpam", "sudo", "ldap", "nftables", "fish"];
/// Files and directories of cron, at, anacron, incron and fcron that are archived and then deleted.
///
/// Consumed by `steps::sched` (archive first, then removal). Generic.
pub const SCHED_PATHS: &[&str] = &["/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/cron.yearly",
    "/etc/cron.allow", "/etc/cron.deny", "/etc/anacrontab", "/etc/at.allow", "/etc/at.deny", "/etc/incron.d", "/etc/incron.allow", "/etc/incron.deny",
    "/etc/incron.conf", "/etc/fcron", "/etc/fcrontab", "/etc/fcron.conf", "/etc/fcron.allow", "/etc/fcron.deny", "/var/spool/cron", "/var/spool/at",
    "/var/spool/anacron", "/var/spool/incron", "/var/spool/fcron"];
/// systemd units of the schedulers that are stopped and disabled.
///
/// Consumed by `steps::sched` (through `util::kill_units`). Generic.
pub const SCHED_UNITS: &[&str] = &["cron", "crond", "atd", "anacron", "anacron.timer", "fcron", "bcron", "incron", "incrond", "cronie"];
/// Scheduler binaries that are located and locked (made unusable) so they cannot be run by hand.
///
/// Consumed by `steps::sched` (found with [`crate::infra::cmd::find`], then `util::lock_binary`). Generic.
pub const SCHED_BINS: &[&str] = &["crontab", "at", "atq", "atrm", "batch", "atd", "cron", "crond", "anacron", "fcron", "fcrontab", "incrond", "incrontab"];
/// Weakness 14: these timers survive (masking ALL timers killed logrotate and friends).
///
/// Consumed by `steps::sched`, which disables every other systemd timer. Generic.
pub const KEEP_TIMERS: &[&str] = &["logrotate.timer", "systemd-tmpfiles-clean.timer", "fstrim.timer"];
/// Packages whose files are checked against dpkg's md5sums, as the ones an attacker most wants to replace.
///
/// Consumed by `steps::perms` (installed ones are verified) and `steps::strict` (together with
/// [`AUTH_PACKAGES`]). Mixed: the core system packages are generic, the postfix/dovecot/sssd/krb5 entries are
/// site-specific.
pub const CRITICAL_PACKAGES: &[&str] = &["openssh-server", "openssh-client", "openssh-sftp-server", "sudo", "login", "passwd", "util-linux", "coreutils",
    "bash", "libc6", "apt", "dpkg", "libpam-modules", "libpam-modules-bin", "libpam-runtime", "libpam0g", "libpam-krb5", "libpam-sss", "libnss-sss",
    "krb5-user", "libkrb5-3", "sssd", "sssd-common", "postfix", "postfix-ldap", "dovecot-core", "dovecot-imapd", "dovecot-pop3d", "dovecot-ldap", "systemd", "openssl",
    "grub-common", "grub2-common", "grub-pc", "grub-pc-bin", "grub-efi-amd64", "grub-efi-amd64-bin", "grub-efi-amd64-signed", "shim-signed",
    "initramfs-tools", "initramfs-tools-core", "linux-base", "kmod", "busybox-initramfs"];
/// "module", "what it mitigates". sctp_diag precedes sctp so it unloads first. Temporary (cleared on reboot).
///
/// Consumed by `steps::misc` (`lpe`), which writes `/run/modprobe.d/disable-kernel-lpe-modules.conf`
/// (`install <m> /bin/false` plus `blacklist`) and runs `modprobe -r` on loaded ones, as a stopgap against
/// local privilege escalation bugs. Modules built into the kernel are only reported. Site-specific: modules a given host needs (`tun`, `ksmbd`, `sctp`) would
/// break, so review before use elsewhere.
pub const LPE_MODULES: &[(&str, &str)] = &[
    ("algif_aead", "Copy Fail CVE-2026-31431"),
    ("esp4", "Dirty Frag CVE-2026-43284, Fragnesia CVE-2026-46300, DirtyClone CVE-2026-43503"),
    ("esp6", "Dirty Frag CVE-2026-43284, Fragnesia CVE-2026-46300, DirtyClone CVE-2026-43503"),
    ("rxrpc", "Dirty Frag CVE-2026-43500"),
    ("rds", "PinTheft CVE-2026-43494"),
    ("act_pedit", "pedit COW CVE-2026-46331"),
    ("ah6", "DirtyAH6 CVE-2026-80844"),
    ("tun", "TUNderflow CVE-2026-81000"),
    ("pppoe", "PPPoEject CVE-2026-68121"),
    ("ksmbd", "kernel SMB server RCE flaws, Oct 2026 (precaution)"),
    ("sctp_diag", "DiagSpill CVE-2026-74469"),
    ("sctp", "DiagSpill CVE-2026-74469"),
];
/// Paths a legitimate process never runs from.
///
/// Consumed by `steps::misc` (the running-process audit): an executable path starting with one of these
/// is suspect. Prefix match, hence the trailing slashes. Generic.
pub const SUSPECT_EXE_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/run/user/"];
/// Everything update-initramfs copies or reads. A content hash of these is the "inputs unchanged" test.
///
/// Consumed by [`crate::system::boot`] (`initramfs`, through `hash_tree`). Generic.
pub const INITRAMFS_INPUTS: &[&str] = &["/etc/initramfs-tools", "/usr/share/initramfs-tools", "/etc/modprobe.d", "/etc/modules", "/etc/modules-load.d",
    "/etc/crypttab", "/etc/fstab", "/etc/mdadm", "/etc/udev/rules.d"];
/// Baseline copies. All must agree (or match --baseline-sha256) for the baseline to be trusted.
///
/// Consumed by [`crate::system::boot::State`] (load and save) and by `infra::util::attrs` (`is_own_locked`,
/// so our own immutable bit is not reported as an attacker's). Keep the copies on different directories
/// and filesystems. Generic.
pub const BASELINE_COPIES: &[&str] = &["/var/lib/paranoia/state.tsv", "/var/backups/paranoia/state.tsv", "/boot/.paranoia-state.tsv",
    "/root/.paranoia/state.tsv", "/usr/local/share/paranoia/state.tsv"];
/// Unpackaged files here feed the boot chain (initramfs hooks, grub scripts).
///
/// Consumed by [`crate::system::boot::audit_boot_inputs`]. Generic.
pub const BOOT_INPUT_DIRS: &[&str] = &["/etc/initramfs-tools", "/usr/share/initramfs-tools", "/usr/lib/initramfs-tools", "/etc/grub.d"];
/// Trees swept for attacker-set +i/+a at startup (and every --watch cycle). Each root is walked within its own filesystem.
///
/// Consumed by `steps::immutable`. Also used to decide which single-file mounts are worth flagging. Generic.
pub const IMMUTABLE_SWEEP: &[&str] = &["/etc", "/root", "/home", "/boot", "/usr", "/opt", "/srv", "/var/lib/dpkg", "/var/lib/apt", "/var/spool", "/var/www", "/var/backups"];
/// Mount points that must be writable; one mounted read-only is reported.
///
/// Consumed by `steps::immutable`. Generic.
pub const RW_MOUNTS: &[&str] = &["/", "/boot", "/usr", "/etc", "/var", "/home", "/root", "/opt"];
