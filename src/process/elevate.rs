use std::{env, os::unix::{fs::PermissionsExt, process::CommandExt}, process::exit};

/// Self-chmod (downloaded file has no +x), then re-exec through sudo or pkexec.
pub fn elevate(args: &[String]) -> ! {
    let exe = std::fs::read_link("/proc/self/exe").unwrap_or_default();
    let _ = std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755));
    for tool in ["/usr/bin/sudo", "/usr/bin/pkexec"] {
        if std::path::Path::new(tool).exists() {
            let mut c = std::process::Command::new(tool);
            c.env_clear().env("TERM", env::var("TERM").unwrap_or_else(|_| "xterm".into())).arg(&exe).args(args);
            eprintln!("{tool}: {}", c.exec());
        }
    }
    eprintln!("Need root and neither sudo nor pkexec worked.");
    exit(1)
}
