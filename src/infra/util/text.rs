//! Pure string helpers for host names and URLs. No I/O, no global state.

/// Host part of "scheme://user@host:port/path" or "host:port".
///
/// Lowercased. Does not handle bracketed IPv6 literals (they are cut at the first `:`).
pub fn host_of(u: &str) -> String {
    let u = u.split_once("://").map_or(u, |x| x.1);
    let u = u.rsplit_once('@').map_or(u, |x| x.1);
    u.split([':', '/']).next().unwrap_or("").to_lowercase()
}

/// True for a plausible lowercase DNS name: at least two non-empty labels of `a-z0-9-`, no label starting
/// or ending with `-`, and not purely digits and dots (so IPv4 addresses are rejected).
///
/// Uppercase letters make it return false; lowercase the input first (as [`host_of`] does).
pub fn is_fqdn(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() >= 2 && !s.chars().all(|c| c.is_ascii_digit() || c == '.')
        && parts.iter().all(|p| !p.is_empty() && !p.starts_with('-') && !p.ends_with('-')
            && p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
}
