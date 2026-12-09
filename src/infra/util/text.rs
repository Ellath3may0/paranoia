//! Pure string helpers for host names and URLs. No I/O, no global state.

/// Host part of "scheme://user@host:port/path" or "host:port", lowercased.
///
/// The authority ends at the first `/`, `?` or `#`, so an `@` in the path cannot change the host
/// (`http://evil.example/x@archive.ubuntu.com/` is `evil.example`). A bracketed IPv6 literal is returned
/// without its brackets.
pub fn host_of(u: &str) -> String {
    let u = u.split_once("://").map_or(u, |x| x.1);
    let authority = u.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |x| x.1);
    let host = match host_port.strip_prefix('[') {
        Some(r) => r.split(']').next().unwrap_or(""),
        None => host_port.split(':').next().unwrap_or(""),
    };
    host.to_lowercase()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_of_takes_the_host_from_the_authority_only() {
        assert_eq!(host_of("http://archive.ubuntu.com/ubuntu"), "archive.ubuntu.com");
        assert_eq!(host_of("https://user:pw@Mirror.Example.org:8443/x"), "mirror.example.org");
        assert_eq!(host_of("kdc.example.edu:88"), "kdc.example.edu");
        assert_eq!(host_of("http://evil.example/x@archive.ubuntu.com/"), "evil.example");
        assert_eq!(host_of("http://evil.example?x=@security.ubuntu.com"), "evil.example");
    }

    #[test]
    fn host_of_unwraps_bracketed_ipv6() {
        assert_eq!(host_of("http://[2001:DB8::1]:8080/ubuntu"), "2001:db8::1");
        assert_eq!(host_of("[::1]:88"), "::1");
    }

    #[test]
    fn is_fqdn_accepts_names_and_rejects_addresses() {
        assert!(is_fqdn("kerberos.mit.edu") && is_fqdn("a-b.example.org"));
        for s in ["localhost", "10.0.0.1", "-bad.example", "bad-.example", "a..b", "2001:db8::1", "Upper.Example"] { assert!(!is_fqdn(s), "{s}"); }
    }
}
