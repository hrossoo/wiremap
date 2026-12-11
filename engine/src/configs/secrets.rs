//! Keeping secrets out of configuration files once they are read.
//!
//! A device configuration is full of credentials: enable passwords, password hashes,
//! SNMP communities, RADIUS and TACACS keys, VPN pre-shared keys, wireless passphrases,
//! API tokens. Wiremap parses these files to learn the network's shape, and has no use
//! for any of those values. They are redacted as the file is read, so a secret never
//! reaches the model, the API, the interface, or anything written to disk.

use std::sync::OnceLock;

/// Keywords after which a value on the same line is a secret.
const SECRET_KEYWORDS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "pre-shared-key",
    "preshared-key",
    "pre-shared",
    "psk",
    "key-string",
    "key-hash",
    "md5",
    "wpa-psk",
    "passphrase",
    "community",
    "auth-key",
    "authentication-key",
    "encrypted-password",
    "crypto-key",
    "shared-secret",
    "radius-key",
    "tacacs-key",
    "snmp-community",
    "bind-password",
    "token",
    "apikey",
    "api-key",
    "private-key",
    "certificate-key",
    // Bare forms. The redactor keeps the keyword and drops only what follows, so a
    // broad list costs nothing but makes a leak much less likely.
    "key",
    "keys",
    "pass",
    "pwd",
    "hash",
    "pin",
    "credential",
    "credentials",
    "bearer",
    "ssh-rsa",
    "ssh-dss",
    "ssh-ed25519",
    "privkey",
    "authkey",
    "shared-key",
    "wpa-key",
];

/// Marker left in place of a redacted value.
pub const REDACTED: &str = "«redacted by Wiremap»";

fn keyword_set() -> &'static Vec<String> {
    static CELL: OnceLock<Vec<String>> = OnceLock::new();
    CELL.get_or_init(|| SECRET_KEYWORDS.iter().map(|s| s.to_string()).collect())
}

/// Whether a token names a secret.
pub fn is_secret_keyword(token: &str) -> bool {
    let t = token
        .trim()
        .trim_matches(|c: char| c == '"' || c == '\'' || c == ':' || c == '=')
        .to_ascii_lowercase();
    keyword_set().iter().any(|k| t == *k || t.ends_with(k))
}

/// Replaces secret values in one line, keeping its structure so the line is still
/// readable and its keywords can still be parsed.
///
/// This is deliberately eager. Over-redacting a configuration costs nothing — Wiremap
/// never needs a credential — while under-redacting puts one into the model.
pub fn redact(line: &str) -> String {
    // XML-style: <password>value</password>
    if let Some(out) = redact_xml(line) {
        return out;
    }
    redact_tokens(line)
}

fn redact_xml(line: &str) -> Option<String> {
    let open = line.find('<')?;
    let close = line[open..].find('>')? + open;
    let tag = &line[open + 1..close];
    if tag.starts_with('/') || !is_secret_keyword(tag) {
        return None;
    }
    let end_tag = format!("</{tag}>");
    let end = line.find(&end_tag)?;
    if end <= close {
        return None;
    }
    let value = &line[close + 1..end];
    if value.trim().is_empty() {
        return None;
    }
    Some(format!("{}{REDACTED}{}", &line[..close + 1], &line[end..]))
}

/// Walks a line token by token, redacting every secret it finds.
///
/// Two forms appear in configuration files and both must be handled on the same line:
/// `key=value`, which can occur several times (`user=bob password=… psk=…`), and a bare
/// keyword followed by its value (`enable secret 5 <hash>`). An earlier version looked
/// only at the first `=` on the line, so a password in any position but the first
/// survived into the parsed model.
fn redact_tokens(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    // Set once a bare keyword is seen: everything after it on the line is the value.
    let mut dropping = false;
    let mut wrote_marker = false;

    while !rest.is_empty() {
        let ws = rest.len() - rest.trim_start().len();
        if ws > 0 {
            out.push_str(&rest[..ws]);
            rest = &rest[ws..];
            continue;
        }
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let word = &rest[..end];

        if dropping {
            // Cisco writes "password 7 <hash>": the encoding digit says how the secret
            // is stored, which is worth keeping, while the secret itself is not.
            if !wrote_marker && word.len() <= 2 && word.chars().all(|c| c.is_ascii_digit()) {
                out.push_str(word);
            } else if !wrote_marker {
                out.push_str(REDACTED);
                wrote_marker = true;
            }
            // Everything after the marker is dropped. A secret may contain spaces, so
            // the rest of the line goes rather than only the next word.
        } else if let Some((key, value)) = word.split_once('=') {
            if is_secret_keyword(key) {
                out.push_str(key);
                out.push('=');
                out.push_str(REDACTED);
                // An opening quote that this token does not close means the value runs
                // on into the following words, so they go too.
                let opens = value.starts_with('"') || value.starts_with('\'');
                let closes = value.len() > 1 && value.ends_with(value.chars().next().unwrap());
                if opens && !closes {
                    dropping = true;
                    wrote_marker = true;
                }
            } else {
                out.push_str(word);
            }
        } else if is_secret_keyword(word) {
            out.push_str(word);
            dropping = true;
        } else {
            out.push_str(word);
        }
        rest = &rest[end..];
    }

    if wrote_marker {
        return out.trim_end().to_string();
    }
    out
}

/// Redacts a whole file.
pub fn redact_text(text: &str) -> String {
    text.lines().map(redact).collect::<Vec<_>>().join("\n")
}

/// A value kept only as evidence that something exists, never as the thing itself.
pub fn mask_value(s: &str) -> String {
    "•".repeat(s.chars().count().clamp(1, 24))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every credential below is invented for this test.
    #[test]
    fn cisco_style_secrets_are_removed_but_the_line_still_parses() {
        assert_eq!(
            redact(" enable secret 5 $1$abcd$EXAMPLEHASHVALUE"),
            " enable secret 5 «redacted by Wiremap»"
        );
        assert_eq!(
            redact(" username admin password 7 09461D4A1B5C"),
            " username admin password 7 «redacted by Wiremap»"
        );
        assert_eq!(
            redact(" snmp-server community fake-community-value RO"),
            " snmp-server community «redacted by Wiremap»"
        );
    }

    #[test]
    fn assignments_and_xml_values_are_removed() {
        assert_eq!(
            redact("  wpa-psk=example-wifi-passphrase"),
            "  wpa-psk=«redacted by Wiremap»"
        );
        assert_eq!(
            redact("    <password>example-admin-password</password>"),
            "    <password>«redacted by Wiremap»</password>"
        );
        // An empty element has nothing to hide and is left as it is.
        assert_eq!(redact("    <password></password>"), "    <password></password>");
    }

    #[test]
    fn every_pair_on_a_line_is_redacted_not_only_the_first() {
        // Reported by review: only the first `=` was examined, so a password in any
        // later position survived into the parsed model.
        assert_eq!(
            redact("user=bob password=example-not-real"),
            "user=bob password=«redacted by Wiremap»"
        );
        assert_eq!(redact("a=1 psk=example-not-real"), "a=1 psk=«redacted by Wiremap»");
        assert_eq!(
            redact("password=a secret=b"),
            "password=«redacted by Wiremap» secret=«redacted by Wiremap»"
        );
        // Inside a quoted description, which is where it reached the model.
        assert!(!redact(" description vpn user=bob password=example-not-real")
            .contains("example-not-real"));
        assert!(!redact(r#"add name=b comment="vpn user=bob password=example-not-real""#)
            .contains("example-not-real"));
    }

    #[test]
    fn a_quoted_secret_containing_spaces_does_not_run_on() {
        let out = redact(r#"set psk="example not real phrase" other=keep"#);
        assert!(!out.contains("example"), "{out}");
        assert!(!out.contains("phrase"), "{out}");
    }

    #[test]
    fn bare_keywords_the_review_found_missing_are_covered() {
        for line in [
            " description ap key example-not-real",
            " description pass example-not-real",
            " description pwd example-not-real",
            " description hash example-not-real",
            " description bearer example-not-real",
        ] {
            assert!(
                !redact(line).contains("example-not-real"),
                "{line} still leaks: {}",
                redact(line)
            );
        }
    }

    #[test]
    fn lines_without_secrets_are_untouched() {
        for line in [
            " interface GigabitEthernet0/1",
            "  ip address 192.168.1.1 255.255.255.0",
            " switchport trunk allowed vlan 10,20,30",
            "<interface>em0</interface>",
        ] {
            assert_eq!(redact(line), line, "{line} should be left alone");
        }
    }

    #[test]
    fn redaction_survives_a_whole_file() {
        let text = " hostname sw1\n username bob password 7 02050D480809\n interface Vlan10\n";
        let out = redact_text(text);
        assert!(out.contains("hostname sw1"));
        assert!(out.contains("interface Vlan10"));
        assert!(!out.contains("02050D480809"), "the hash must be gone:\n{out}");
    }

    #[test]
    fn a_keyword_that_is_part_of_a_longer_word_still_counts() {
        // "encrypted-password" and "bind-password" both end in a keyword.
        assert!(is_secret_keyword("encrypted-password"));
        assert!(is_secret_keyword("bind-password"));
        assert!(is_secret_keyword("PASSWORD"));
        assert!(!is_secret_keyword("interface"));
        assert!(!is_secret_keyword("description"));
    }

    #[test]
    fn masking_keeps_length_and_nothing_else() {
        let masked = mask_value("example-value");
        assert!(masked.chars().all(|c| c == '•'));
        assert_eq!(masked.chars().count(), "example-value".len());
    }
}
