//! Small helpers with no dependencies of their own.

/// Decodes standard base64. Used to read an HTTP Basic credential far enough to learn
/// the account name and the password's length; the password itself is never kept.
pub fn decode_base64(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for b in bytes {
        let v = val(b)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Formats a byte count the way a person reads it.
pub fn human_bytes(n: u64) -> String {
    const UNITS: &[&str] = &["B", "kB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1000.0 && u < UNITS.len() - 1 {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else if v < 10.0 {
        format!("{v:.1} {}", UNITS[u])
    } else {
        format!("{v:.0} {}", UNITS[u])
    }
}

/// The registrable-looking part of a host name, so `a.cdn.example.com` and
/// `b.cdn.example.com` are recognised as the same organisation's.
///
/// This is deliberately a heuristic rather than a public-suffix list: it exists to group
/// internet addresses and to say "this address answers for google.com", and being wrong
/// about an unusual suffix changes only which group a host is shown in. The common
/// two-label suffixes are handled so `example.co.uk` does not become `co.uk`.
pub fn domain_of(name: &str) -> Option<String> {
    const TWO_LABEL: &[&str] = &[
        "co", "com", "net", "org", "ac", "gov", "edu", "or", "ne", "go", "in", "mil",
    ];
    let clean = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let parts: Vec<&str> = clean.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    // A trailing label of two letters is a country code; with a known second level in
    // front of it the registrable name is three labels long.
    let last = parts[parts.len() - 1];
    let second_last = parts[parts.len() - 2];
    let take = if parts.len() >= 3
        && last.len() == 2
        && last.chars().all(|c| c.is_ascii_alphabetic())
        && TWO_LABEL.contains(&second_last)
    {
        3
    } else {
        2
    };
    Some(parts[parts.len() - take..].join("."))
}

/// "1 connection attempt" rather than "1 connection attempts".
pub fn plural(n: u64, one: &str, many: &str) -> String {
    if n == 1 {
        format!("{n} {one}")
    } else {
        format!("{n} {many}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_a_basic_credential() {
        let decoded = decode_base64("ZGVtby11c2VyOmZpeHR1cmUtcGFzc3dvcmQ=").unwrap();
        assert_eq!(
            String::from_utf8(decoded).unwrap(),
            "demo-user:fixture-password"
        );
    }

    #[test]
    fn base64_handles_padding_and_rejects_junk() {
        assert_eq!(decode_base64("YQ==").unwrap(), b"a");
        assert_eq!(decode_base64("YWI=").unwrap(), b"ab");
        assert_eq!(decode_base64("YWJj").unwrap(), b"abc");
        assert_eq!(decode_base64("").unwrap(), Vec::<u8>::new());
        assert!(decode_base64("not base64!").is_none());
    }

    #[test]
    fn counts_agree_with_their_nouns() {
        assert_eq!(plural(1, "host", "hosts"), "1 host");
        assert_eq!(plural(0, "host", "hosts"), "0 hosts");
        assert_eq!(plural(3, "host", "hosts"), "3 hosts");
    }

    #[test]
    fn names_reduce_to_the_organisation_behind_them() {
        assert_eq!(domain_of("www.google.com").as_deref(), Some("google.com"));
        assert_eq!(
            domain_of("a.cdn.example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(domain_of("google.com").as_deref(), Some("google.com"));
        assert_eq!(domain_of("GOOGLE.COM.").as_deref(), Some("google.com"));
        // Two-label suffixes keep the registrable name.
        assert_eq!(
            domain_of("shop.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(domain_of("example.de").as_deref(), Some("example.de"));
        // Things that are not names at all.
        assert_eq!(domain_of("printer"), None);
        assert_eq!(domain_of("8.8.8.8"), None);
        assert_eq!(domain_of("2606:4700::1"), None);
        assert_eq!(domain_of(""), None);
    }

    #[test]
    fn byte_counts_read_naturally() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2_670), "2.7 kB");
        assert_eq!(human_bytes(45_000_000), "45 MB");
    }
}
