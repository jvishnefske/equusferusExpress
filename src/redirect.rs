//! Where a sign-in may send the browser back to.

/// Only a path on this server: `/admin`, not `//evil`, `/\\evil` or
/// `/\t/evil` (browsers drop tabs and newlines, then see `//evil`). One
/// leading `/`, then only URL path and query characters.
pub fn safe_next(next: &str) -> String {
    let b = next.as_bytes();
    let ok = b.len() <= 512
        && b.first() == Some(&b'/')
        && !matches!(b.get(1), Some(b'/') | Some(b'\\'))
        && b.iter().all(|&c| c.is_ascii_alphanumeric() || b"/-._~%?=&+:@!$'()*,;".contains(&c))
        && !next.contains("://");
    if ok {
        next.to_string()
    } else {
        "/admin".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_stays_on_this_server() {
        assert_eq!(safe_next("/admin/keys"), "/admin/keys");
        assert_eq!(safe_next("/admin?tab=keys"), "/admin?tab=keys");
        for bad in [
            "//evil.example",
            "https://evil.example",
            "/\\evil",
            "evil",
            "/x?u=https://e",
            "/\t/evil.example",
            "/\n/evil.example",
            "/ /evil",
            "/\r//evil",
            "/a\u{0}b",
            "/é",
        ] {
            assert_eq!(safe_next(bad), "/admin", "{bad}");
        }
    }
}
