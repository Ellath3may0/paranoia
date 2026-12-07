/// Host part of "scheme://user@host:port/path" or "host:port".
pub fn host_of(u: &str) -> String {
    let u = u.split_once("://").map_or(u, |x| x.1);
    let u = u.rsplit_once('@').map_or(u, |x| x.1);
    u.split([':', '/']).next().unwrap_or("").to_lowercase()
}

pub fn is_fqdn(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() >= 2 && !s.chars().all(|c| c.is_ascii_digit() || c == '.')
        && parts.iter().all(|p| !p.is_empty() && !p.starts_with('-') && !p.ends_with('-')
            && p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
}
