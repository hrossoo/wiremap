//! Juniper Junos configuration files.
//!
//! Junos prints the same configuration two ways: nested blocks (`show configuration`)
//! and one flat line per setting (`show configuration | display set`). Reading both with
//! separate code would let the two drift apart, and a user can paste either. So the
//! curly form is flattened into the `set` form's paths, a statement being the block
//! names above it plus its own words, and one extractor reads those paths. The two forms
//! of one device therefore give the same result by construction, not by coincidence.

use super::secrets::{mask_value, redact, REDACTED};
use super::{
    network_of_cidr, ConfigInterface, ConfigParser, ConfigRoute, ConfigRule, ConfigUser,
    ConfigVlan, Confidence, DeviceConfig, Neighbour, SnmpCommunity,
};
use std::collections::HashMap;

pub struct Junos;

/// Top-level words that make a `set` line a Junos path rather than any other `set`.
const JUNOS_TOP: &[&str] = &[
    "interfaces",
    "routing-options",
    "system",
    "vlans",
    "firewall",
    "protocols",
    "snmp",
    "security",
    "policy-options",
    "routing-instances",
    "chassis",
    "forwarding-options",
    "class-of-service",
    "groups",
    "version",
];

/// Words after which the rest of a statement is a credential. Matched exactly rather
/// than by suffix, because a VLAN or user called "guest-secret" is a name, not a key.
const SECRET_ELEMENTS: &[&str] = &[
    "encrypted-password",
    "plain-text-password",
    "plain-text-password-value",
    "secret",
    "pre-shared-key",
    "authentication-key",
    "md5",
    "simple-password",
    "password",
    "ascii-text",
    "hexadecimal",
    "psk",
    "key",
    "master-password",
    "ssh-rsa",
    "ssh-dsa",
    "ssh-ecdsa",
    "ssh-ed25519",
];

/// Settings under a physical interface that Wiremap has no field for. Recognised so the
/// unparsed count reflects what is genuinely missed, not every ordinary option.
const PHYSICAL_IGNORED: &[&str] = &[
    "ether-options",
    "gigether-options",
    "aggregated-ether-options",
    "apply-groups",
    "vlan-tagging",
    "flexible-vlan-tagging",
    "encapsulation",
    "link-mode",
    "hold-time",
    "native-vlan-id",
    "mac",
    "no-gratuitous-arp-request",
];

/// Words that introduce a neighbour in an interface description.
const NEIGHBOUR_CUES: &[&str] = &["to", "towards", "toward", "from", "->", "=>"];

/// Words that follow a cue but are not a device.
const NOT_A_DEVICE: &[&str] = &[
    "the", "a", "an", "internet", "isp", "wan", "lan", "uplink", "downlink", "link", "port",
    "vlan", "interface", "trunk", "access", "ge", "xe", "et",
];

// ---------------------------------------------------------------- scanning

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word(String),
    Open,
    Close,
    Semi,
    Newline,
}

struct Scanned {
    toks: Vec<(Tok, usize)>,
    comments: Vec<String>,
}

/// Splits Junos text into words and punctuation. Comments are removed here (`/* */` and
/// `#`) and kept aside, because the version banner lives in one. `[` and `]` are dropped:
/// they only group a list, and the words inside are what matter.
fn scan(text: &str) -> Scanned {
    fn flush(
        word: &mut String,
        in_word: &mut bool,
        start: usize,
        toks: &mut Vec<(Tok, usize)>,
    ) {
        if *in_word {
            toks.push((Tok::Word(std::mem::take(word)), start));
            *in_word = false;
        }
    }

    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut toks = Vec::new();
    let mut comments = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut word_line = 1usize;
    let mut line = 1usize;
    let mut i = 0usize;

    while i < n {
        let c = chars[i];
        if c == '\n' {
            flush(&mut word, &mut in_word, word_line, &mut toks);
            toks.push((Tok::Newline, line));
            line += 1;
            i += 1;
        } else if c.is_whitespace() {
            flush(&mut word, &mut in_word, word_line, &mut toks);
            i += 1;
        } else if !in_word && c == '/' && chars.get(i + 1) == Some(&'*') {
            let start = i + 2;
            let mut j = start;
            while j < n && !(chars[j] == '*' && chars.get(j + 1) == Some(&'/')) {
                if chars[j] == '\n' {
                    line += 1;
                }
                j += 1;
            }
            comments.push(chars[start..j.min(n)].iter().collect());
            i = (j + 2).min(n);
        } else if !in_word && c == '#' {
            let start = i + 1;
            let mut j = start;
            while j < n && chars[j] != '\n' {
                j += 1;
            }
            comments.push(chars[start..j].iter().collect());
            i = j;
        } else if c == '"' {
            if !in_word {
                in_word = true;
                word_line = line;
            }
            i += 1;
            while i < n && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < n {
                    i += 1;
                }
                if chars[i] == '\n' {
                    line += 1;
                }
                word.push(chars[i]);
                i += 1;
            }
            i += 1;
        } else if matches!(c, '{' | '}' | ';' | '[' | ']') {
            flush(&mut word, &mut in_word, word_line, &mut toks);
            match c {
                '{' => toks.push((Tok::Open, line)),
                '}' => toks.push((Tok::Close, line)),
                ';' => toks.push((Tok::Semi, line)),
                _ => {}
            }
            i += 1;
        } else {
            if !in_word {
                in_word = true;
                word_line = line;
            }
            word.push(c);
            i += 1;
        }
    }
    flush(&mut word, &mut in_word, word_line, &mut toks);
    Scanned { toks, comments }
}

/// The words of each source line, for the `set` form.
fn word_lines(toks: &[(Tok, usize)]) -> Vec<(Vec<String>, usize)> {
    let mut out = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut at = 0usize;
    for (t, l) in toks {
        match t {
            Tok::Word(w) => {
                if cur.is_empty() {
                    at = *l;
                }
                cur.push(w.clone());
            }
            Tok::Newline => {
                if !cur.is_empty() {
                    out.push((std::mem::take(&mut cur), at));
                }
            }
            _ => {}
        }
    }
    if !cur.is_empty() {
        out.push((cur, at));
    }
    out
}

/// What the curly scan makes of the brace structure. Used by `detect`.
struct Shape {
    balanced: bool,
    top_block: bool,
    statements: usize,
}

fn curly_shape(toks: &[(Tok, usize)]) -> Shape {
    let mut depth = 0i64;
    let mut balanced = true;
    let mut top_block = false;
    let mut statements = 0usize;
    let mut words: Vec<&str> = Vec::new();
    for (t, _) in toks {
        match t {
            Tok::Word(w) => words.push(w),
            Tok::Open => {
                let ws: Vec<&str> = words
                    .iter()
                    .copied()
                    .filter(|w| !matches!(*w, "inactive:" | "protect:" | "replace:"))
                    .collect();
                if depth == 0 && (ws == ["interfaces"] || ws == ["system"]) {
                    top_block = true;
                }
                depth += 1;
                words.clear();
            }
            Tok::Close => {
                depth -= 1;
                if depth < 0 {
                    balanced = false;
                    depth = 0;
                }
                words.clear();
            }
            Tok::Semi => {
                if !words.is_empty() {
                    statements += 1;
                }
                words.clear();
            }
            Tok::Newline => {}
        }
    }
    Shape {
        balanced: balanced && depth == 0,
        top_block,
        statements,
    }
}

// ---------------------------------------------------------------- one internal form

/// One configuration statement as a path of words, wherever it came from.
#[derive(Debug, Clone)]
struct Stmt {
    path: Vec<String>,
    line: usize,
    /// Physical lines it spans, so coverage is counted in lines the user can see.
    span: usize,
    /// `inactive:` or `deactivate`: written in the file but switched off.
    inactive: bool,
}

/// Drops the leading words that annotate a statement without being part of its path.
fn strip_annotations(words: Vec<String>) -> (Vec<String>, bool) {
    let mut inactive = false;
    let mut out = Vec::with_capacity(words.len());
    let mut leading = true;
    for w in words {
        if leading && matches!(w.as_str(), "inactive:" | "protect:" | "replace:") {
            inactive |= w == "inactive:";
            continue;
        }
        leading = false;
        out.push(w);
    }
    (out, inactive)
}

/// Replaces the value after a credential keyword, so nothing downstream can copy it.
/// The keyword is kept: its name says what kind of secret the device holds.
fn scrub(path: &mut Vec<String>) {
    // Index 0 and 1 are a section and an object name; a secret keyword sitting there is
    // far more likely to be someone's VLAN called "secret".
    let hit = path
        .iter()
        .enumerate()
        .skip(2)
        .find(|(_, w)| SECRET_ELEMENTS.contains(&w.to_ascii_lowercase().as_str()))
        .map(|(i, _)| i);
    if let Some(i) = hit {
        if i + 1 < path.len() {
            path.truncate(i + 1);
            path.push(REDACTED.to_string());
        }
    }
}

struct Flattened {
    stmts: Vec<Stmt>,
    unparsed: usize,
}

fn flatten_curly(toks: &[(Tok, usize)]) -> Flattened {
    let mut stmts = Vec::new();
    let mut unparsed = 0usize;
    let mut stack: Vec<(Vec<String>, bool)> = Vec::new();
    // The ancestor path, kept as one running vector that is pushed and truncated with
    // the stack. Rebuilding it per statement made nesting quadratic in both time and
    // memory: 18 KB of input reached 170 MB, and 1 MB would not have completed.
    let mut prefix: Vec<String> = Vec::new();
    let mut inactive_depth = 0usize;
    // Blocks nested past this are skipped rather than followed, so a file of nothing
    // but opening braces cannot exhaust memory.
    let mut skipped_depth = 0usize;
    let mut words: Vec<String> = Vec::new();
    let mut first = 0usize;
    let mut last = 0usize;

    for (t, l) in toks {
        match t {
            Tok::Word(w) => {
                if words.is_empty() {
                    first = *l;
                }
                last = *l;
                words.push(w.clone());
            }
            Tok::Semi => {
                if !words.is_empty() {
                    let (own, own_inactive) = strip_annotations(std::mem::take(&mut words));
                    if skipped_depth > 0 || stmts.len() >= crate::configs::limits::MAX_ENTRIES {
                        unparsed += last.saturating_sub(first) + 1;
                    } else {
                        let mut path: Vec<String> = prefix.clone();
                        path.extend(own);
                        scrub(&mut path);
                        stmts.push(Stmt {
                            path,
                            line: first,
                            span: last.saturating_sub(first) + 1,
                            inactive: own_inactive || inactive_depth > 0,
                        });
                    }
                }
            }
            Tok::Open => {
                let (own, inactive) = strip_annotations(std::mem::take(&mut words));
                if stack.len() >= crate::configs::limits::MAX_DEPTH {
                    // Too deep to be a real configuration: the block is counted and
                    // skipped, and the file carries on from where it closes.
                    skipped_depth += 1;
                    stack.push((Vec::new(), inactive));
                    continue;
                }
                if inactive {
                    inactive_depth += 1;
                }
                prefix.extend(own.iter().cloned());
                stack.push((own, inactive));
            }
            Tok::Close => {
                if !words.is_empty() {
                    // A statement with no terminating semicolon.
                    unparsed += last.saturating_sub(first) + 1;
                    words.clear();
                }
                if let Some((own, inactive)) = stack.pop() {
                    if skipped_depth > 0 {
                        skipped_depth -= 1;
                    } else {
                        prefix.truncate(prefix.len().saturating_sub(own.len()));
                        if inactive {
                            inactive_depth = inactive_depth.saturating_sub(1);
                        }
                    }
                }
            }
            Tok::Newline => {}
        }
    }
    if !words.is_empty() {
        unparsed += last.saturating_sub(first) + 1;
    }
    Flattened { stmts, unparsed }
}

fn flatten_set(toks: &[(Tok, usize)]) -> Flattened {
    let mut stmts: Vec<Stmt> = Vec::new();
    let mut unparsed = 0usize;
    let mut deactivated: Vec<Vec<String>> = Vec::new();
    for (words, line) in word_lines(toks) {
        let mut it = words.into_iter();
        let Some(verb) = it.next() else { continue };
        let rest: Vec<String> = it.collect();
        match verb.as_str() {
            "set" if !rest.is_empty() => {
                let (mut path, inactive) = strip_annotations(rest);
                scrub(&mut path);
                stmts.push(Stmt {
                    path,
                    line,
                    span: 1,
                    inactive,
                });
            }
            "deactivate" if !rest.is_empty() => deactivated.push(rest),
            "activate" => deactivated.retain(|d| *d != rest),
            _ => unparsed += 1,
        }
    }
    for s in &mut stmts {
        if deactivated.iter().any(|d| s.path.starts_with(d)) {
            s.inactive = true;
        }
    }
    Flattened { stmts, unparsed }
}

/// Whether the file is the `set` form: most of its lines begin `set `.
fn is_set_form(toks: &[(Tok, usize)]) -> bool {
    let lines = word_lines(toks);
    if lines.is_empty() {
        return false;
    }
    let set = lines
        .iter()
        .filter(|(w, _)| matches!(w[0].as_str(), "set" | "deactivate" | "activate"))
        .count();
    set > 0 && set * 2 >= lines.len()
}

// ---------------------------------------------------------------- parser

impl ConfigParser for Junos {
    fn format(&self) -> &'static str {
        "junos"
    }

    fn label(&self) -> &'static str {
        "Juniper Junos"
    }

    fn detect(&self, text: &str) -> Confidence {
        let scanned = scan(text);
        // The `set` form: several lines, each a Junos path.
        let mut junos_set = 0usize;
        let mut key_path = false;
        for (w, _) in word_lines(&scanned.toks) {
            if w.len() >= 2 && w[0] == "set" && JUNOS_TOP.contains(&w[1].as_str()) {
                junos_set += 1;
                if w[1] == "interfaces"
                    || w[1] == "routing-options"
                    || (w[1] == "system" && w.get(2).map(String::as_str) == Some("host-name"))
                {
                    key_path = true;
                }
            }
        }
        if junos_set >= 2 && key_path {
            return Confidence::Strong;
        }
        let shape = curly_shape(&scanned.toks);
        if shape.top_block && shape.balanced && shape.statements > 0 {
            return Confidence::Strong;
        }
        Confidence::No
    }

    fn parse(&self, text: &str) -> anyhow::Result<DeviceConfig> {
        let scanned = scan(text);
        let flat = if is_set_form(&scanned.toks) {
            flatten_set(&scanned.toks)
        } else {
            flatten_curly(&scanned.toks)
        };

        let mut b = Builder::default();
        b.cfg.format = self.format().to_string();
        b.cfg.vendor = Some("Juniper".to_string());
        b.cfg.total_lines = text.lines().count();
        b.cfg.unparsed_lines = flat.unparsed;
        for s in &flat.stmts {
            let known = if s.inactive {
                // Switched off, so it changes nothing, but it is still understood.
                looks_known(&s.path)
            } else {
                b.apply(s)
            };
            if !known {
                b.cfg.unparsed_lines += s.span;
            }
        }
        if b.cfg.os_version.is_none() {
            // Comments are redacted before a version is taken out of them: a comment
            // may hold anything, including a credential.
            let safe: Vec<String> = scanned
                .comments
                .iter()
                .map(|c| crate::configs::secrets::redact(c))
                .collect();
            b.cfg.os_version = banner_version(&safe);
        }
        Ok(b.finish())
    }
}

/// Version from a comment such as `/* Junos 21.4R3 */`, for files with no `version` line.
fn banner_version(comments: &[String]) -> Option<String> {
    for c in comments {
        let words: Vec<&str> = c.split_whitespace().collect();
        for (i, w) in words.iter().enumerate() {
            let lw = w.trim_matches(|ch: char| !ch.is_alphanumeric()).to_ascii_lowercase();
            if lw == "junos" || lw == "version" {
                if let Some(v) = words.get(i + 1) {
                    let v = v.trim_matches(|ch: char| ch == ':' || ch == ',' || ch == ';');
                    if v.chars().next().map_or(false, |ch| ch.is_ascii_digit()) {
                        return Some(v.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Recognition for switched-off statements, which are not applied.
fn looks_known(p: &[String]) -> bool {
    let p: Vec<&str> = p.iter().map(String::as_str).collect();
    matches!(
        p.as_slice(),
        ["version", ..]
            | ["interfaces", ..]
            | ["vlans", ..]
            | ["firewall", ..]
            | ["snmp", "community", ..]
            | ["system", "host-name", ..]
            | ["system", "services", ..]
            | ["system", "login", "user", ..]
            | ["system", "root-authentication", ..]
            | ["routing-options", "static", "route", ..]
    )
}

fn parse_vlan(s: &str) -> Option<u16> {
    s.trim().parse::<u16>().ok().filter(|v| (1..=4094).contains(v))
}

fn ipv4_cidr(s: &str) -> bool {
    match s.split_once('/') {
        Some((a, p)) => {
            a.parse::<std::net::Ipv4Addr>().is_ok() && p.parse::<u8>().map_or(false, |p| p <= 32)
        }
        None => false,
    }
}

/// A device named by an interface description such as "uplink to core-sw1".
fn neighbour_from(desc: &str) -> Option<String> {
    let words: Vec<&str> = desc.split_whitespace().collect();
    for (i, w) in words.iter().enumerate() {
        let lw = w
            .trim_matches(|c: char| !c.is_alphanumeric() && c != '>' && c != '-')
            .to_ascii_lowercase();
        let mut candidate: Option<&str> = None;
        if NEIGHBOUR_CUES.contains(&lw.as_str()) {
            candidate = words
                .iter()
                .skip(i + 1)
                .find(|c| !matches!(c.to_ascii_lowercase().as_str(), "the" | "a" | "an"))
                .copied();
        } else if let Some(rest) = lw.strip_prefix("to-") {
            // "to-core-sw1" written as one word; recover the original casing.
            let at = w.to_ascii_lowercase().find(rest)?;
            candidate = w.get(at..);
        }
        let Some(raw) = candidate else { continue };
        // "core-sw1:ge-0/0/1" names the device and then its port.
        let name = raw
            .split(':')
            .next()
            .unwrap_or("")
            .trim_matches(|c: char| !c.is_alphanumeric() && c != '-' && c != '_' && c != '.');
        let lower = name.to_ascii_lowercase();
        let looks_like_device = name.chars().any(|c| c.is_alphabetic())
            && name.chars().any(|c| c.is_ascii_digit() || matches!(c, '-' | '_' | '.'));
        if name.len() >= 2 && looks_like_device && !NOT_A_DEVICE.contains(&lower.as_str()) {
            return Some(name.to_string());
        }
    }
    None
}

struct VlanDef {
    name: String,
    id: Option<u16>,
    l3: Option<String>,
    line: usize,
}

struct Term {
    filter: String,
    line: usize,
    from_seen: bool,
    protocol: Vec<String>,
    source: Vec<String>,
    destination: Vec<String>,
    ports: Vec<String>,
    action: Option<&'static str>,
}

#[derive(Default)]
struct Builder {
    cfg: DeviceConfig,
    ifaces: HashMap<String, usize>,
    vlan_defs: Vec<VlanDef>,
    vlan_ix: HashMap<String, usize>,
    /// `vlan members` as written, resolved once every VLAN name is known.
    members: Vec<(usize, Vec<String>)>,
    routes_by_dest: HashMap<String, Vec<usize>>,
    terms: Vec<Term>,
    term_ix: HashMap<(String, String), usize>,
    users: HashMap<String, usize>,
    communities: HashMap<String, usize>,
    /// A firewall filter is applied to the loopback on input, which is how Junos
    /// restricts who can reach the management plane.
    lo0_filter: bool,
}

impl Builder {
    fn iface(&mut self, name: &str, line: usize) -> usize {
        if let Some(&i) = self.ifaces.get(name) {
            return i;
        }
        self.cfg.interfaces.push(ConfigInterface {
            name: name.to_string(),
            enabled: true,
            line,
            ..ConfigInterface::default()
        });
        let i = self.cfg.interfaces.len() - 1;
        self.ifaces.insert(name.to_string(), i);
        i
    }

    fn vlan_def(&mut self, name: &str, line: usize) -> usize {
        if let Some(&i) = self.vlan_ix.get(name) {
            return i;
        }
        self.vlan_defs.push(VlanDef {
            name: name.to_string(),
            id: None,
            l3: None,
            line,
        });
        let i = self.vlan_defs.len() - 1;
        self.vlan_ix.insert(name.to_string(), i);
        i
    }

    /// Applies one live statement. False means the statement was not understood.
    fn apply(&mut self, s: &Stmt) -> bool {
        let p: Vec<&str> = s.path.iter().map(String::as_str).collect();
        let line = s.line;
        match p.as_slice() {
            ["version", v, ..] => {
                self.cfg.os_version = Some((*v).to_string());
                true
            }
            ["system", "host-name", h, ..] => {
                self.cfg.hostname = Some((*h).to_string());
                true
            }
            // A credential block; nothing in it is kept.
            ["system", "root-authentication", ..] => true,
            ["system", "services", rest @ ..] => self.service(rest),
            ["system", "login", "user", name, rest @ ..] => self.user(name, rest, line),
            ["snmp", "community", name, rest @ ..] => self.community(name, rest, line),
            ["interfaces", name, rest @ ..] => self.interface(name, rest, line),
            ["vlans", name, rest @ ..] => self.vlan(name, rest, line),
            ["routing-options", "static", "route", dest, rest @ ..] => {
                self.route(dest, rest, line)
            }
            ["firewall", "family", _, "filter", name, "term", t, rest @ ..]
            | ["firewall", "filter", name, "term", t, rest @ ..] => {
                self.term(name, t, rest, line)
            }
            _ => false,
        }
    }

    fn service(&mut self, rest: &[&str]) -> bool {
        let m = &mut self.cfg.management;
        match rest {
            ["ssh", ..] => m.ssh_enabled = true,
            ["telnet", ..] => m.telnet_enabled = true,
            ["web-management", "http", ..] => m.http_enabled = true,
            ["web-management", "https", ..] => m.https_enabled = true,
            ["web-management", ..] => {}
            _ => return false,
        }
        true
    }

    fn user(&mut self, name: &str, rest: &[&str], line: usize) -> bool {
        let ix = match self.users.get(name) {
            Some(&i) => i,
            None => {
                self.cfg.management.users.push(ConfigUser {
                    name: name.to_string(),
                    privilege: None,
                    secret_kind: None,
                    line,
                });
                let i = self.cfg.management.users.len() - 1;
                self.users.insert(name.to_string(), i);
                i
            }
        };
        let u = &mut self.cfg.management.users[ix];
        match rest {
            [] | ["uid", ..] | ["full-name", ..] => true,
            ["class", c, ..] => {
                u.privilege = Some((*c).to_string());
                true
            }
            // Only the name of the element is kept: it says how the secret is stored.
            ["authentication", kind, ..] => {
                let kind = (*kind).to_string();
                u.secret_kind = Some(match u.secret_kind.take() {
                    Some(prev) if prev != kind => format!("{prev}, {kind}"),
                    _ => kind,
                });
                true
            }
            _ => false,
        }
    }

    fn community(&mut self, name: &str, rest: &[&str], line: usize) -> bool {
        let ix = match self.communities.get(name) {
            Some(&i) => i,
            None => {
                self.cfg.management.snmp_communities.push(SnmpCommunity {
                    // The community string is a credential; only a mask is kept.
                    masked: mask_value(name),
                    is_default: super::is_default_community(name),
                    access: None,
                    line,
                });
                let i = self.cfg.management.snmp_communities.len() - 1;
                self.communities.insert(name.to_string(), i);
                i
            }
        };
        let c = &mut self.cfg.management.snmp_communities[ix];
        match rest {
            [] | ["clients", ..] | ["view", ..] | ["routing-instance", ..] => true,
            ["authorization", a, ..] => {
                c.access = match *a {
                    "read-only" => Some("ro".to_string()),
                    "read-write" => Some("rw".to_string()),
                    _ => c.access.take(),
                };
                true
            }
            _ => false,
        }
    }

    fn describe(&mut self, ix: usize, desc: &str, line: usize) {
        let text = redact(desc);
        let name = self.cfg.interfaces[ix].name.clone();
        if let Some(n) = neighbour_from(&text) {
            let known = self
                .cfg
                .neighbours
                .iter()
                .any(|x| x.local_interface == name && x.name == n);
            if !known {
                self.cfg.neighbours.push(Neighbour {
                    local_interface: name,
                    name: n,
                    evidence: "interface description".to_string(),
                    line,
                });
            }
        }
        self.cfg.interfaces[ix].description = Some(text);
    }

    fn interface(&mut self, name: &str, rest: &[&str], line: usize) -> bool {
        let ix = self.iface(name, line);
        match rest {
            [] => true,
            ["description", d @ ..] => {
                self.describe(ix, &d.join(" "), line);
                true
            }
            ["disable"] => {
                self.cfg.interfaces[ix].enabled = false;
                true
            }
            ["enable"] => true,
            ["mtu", v, ..] => {
                if let Ok(m) = v.parse() {
                    self.cfg.interfaces[ix].mtu = Some(m);
                }
                true
            }
            ["speed", v, ..] => {
                self.cfg.interfaces[ix].speed = Some((*v).to_string());
                true
            }
            ["unit", u, unit_rest @ ..] => {
                let uname = format!("{name}.{u}");
                let uix = self.iface(&uname, line);
                self.unit(uix, unit_rest, line)
            }
            [k, ..] => PHYSICAL_IGNORED.contains(k),
        }
    }

    fn unit(&mut self, ix: usize, rest: &[&str], line: usize) -> bool {
        match rest {
            [] => true,
            ["description", d @ ..] => {
                self.describe(ix, &d.join(" "), line);
                true
            }
            ["disable"] => {
                self.cfg.interfaces[ix].enabled = false;
                true
            }
            ["vlan-id", v, ..] => {
                if let Some(id) = parse_vlan(v) {
                    self.cfg.interfaces[ix].access_vlan = Some(id);
                }
                true
            }
            ["family", "inet", "address", a, ..] => {
                if ipv4_cidr(a) {
                    let i = &mut self.cfg.interfaces[ix];
                    i.addresses.push((*a).to_string());
                    i.mode.get_or_insert_with(|| "routed".to_string());
                }
                true
            }
            ["family", "inet", "mtu", v, ..] => {
                if let Ok(m) = v.parse() {
                    self.cfg.interfaces[ix].mtu = Some(m);
                }
                true
            }
            ["family", "inet", "filter", dir, f, ..] => {
                let is_lo0 = self.cfg.interfaces[ix].name.starts_with("lo0");
                let i = &mut self.cfg.interfaces[ix];
                match *dir {
                    "input" => {
                        i.acl_in = Some((*f).to_string());
                        if is_lo0 {
                            self.lo0_filter = true;
                        }
                    }
                    "output" => i.acl_out = Some((*f).to_string()),
                    _ => {}
                }
                true
            }
            ["family", "ethernet-switching", sw @ ..] => self.switching(ix, sw),
            // inet6, iso, mpls and bare `family inet` have no field here.
            ["family", ..] => true,
            _ => false,
        }
    }

    fn switching(&mut self, ix: usize, rest: &[&str]) -> bool {
        match rest {
            [] => true,
            ["interface-mode" | "port-mode", m, ..] => {
                self.cfg.interfaces[ix].mode = Some((*m).to_string());
                true
            }
            ["vlan", "members", m @ ..] => {
                self.members
                    .push((ix, m.iter().map(|s| (*s).to_string()).collect()));
                true
            }
            ["native-vlan-id", v, ..] => {
                if let Some(id) = parse_vlan(v) {
                    self.cfg.interfaces[ix].native_vlan = Some(id);
                }
                true
            }
            _ => false,
        }
    }

    fn vlan(&mut self, name: &str, rest: &[&str], line: usize) -> bool {
        let ix = self.vlan_def(name, line);
        match rest {
            [] | ["description", ..] => true,
            ["vlan-id", v, ..] => {
                self.vlan_defs[ix].id = parse_vlan(v);
                true
            }
            ["l3-interface", i, ..] => {
                self.vlan_defs[ix].l3 = Some((*i).to_string());
                true
            }
            _ => false,
        }
    }

    fn route(&mut self, dest: &str, rest: &[&str], line: usize) -> bool {
        let known = self.routes_by_dest.contains_key(dest);
        if !known {
            self.cfg.routes.push(ConfigRoute {
                destination: dest.to_string(),
                line,
                ..ConfigRoute::default()
            });
            self.routes_by_dest
                .insert(dest.to_string(), vec![self.cfg.routes.len() - 1]);
        }
        let ixs = self.routes_by_dest.get(dest).cloned().unwrap_or_default();
        match rest {
            ["next-hop" | "qualified-next-hop", hops @ ..] => {
                for hop in hops {
                    let is_ip = hop.parse::<std::net::IpAddr>().is_ok();
                    let free = ixs.iter().copied().find(|&r| {
                        self.cfg.routes[r].next_hop.is_none()
                            && self.cfg.routes[r].interface.is_none()
                    });
                    let target = match free {
                        Some(r) => r,
                        None => {
                            // A second next hop is a second path to the same place.
                            let mut r = self.cfg.routes[ixs[0]].clone();
                            r.next_hop = None;
                            r.interface = None;
                            r.line = line;
                            self.cfg.routes.push(r);
                            let n = self.cfg.routes.len() - 1;
                            if let Some(v) = self.routes_by_dest.get_mut(dest) {
                                v.push(n);
                            }
                            n
                        }
                    };
                    if is_ip {
                        self.cfg.routes[target].next_hop = Some((*hop).to_string());
                    } else {
                        self.cfg.routes[target].interface = Some((*hop).to_string());
                    }
                }
                true
            }
            ["preference" | "metric", n, ..] => {
                if let Ok(n) = n.parse::<u32>() {
                    for &r in &ixs {
                        if self.cfg.routes[r].metric.is_none() || rest[0] == "preference" {
                            self.cfg.routes[r].metric = Some(n);
                        }
                    }
                }
                true
            }
            [] | ["discard" | "reject" | "receive" | "retain" | "no-retain"]
            | ["no-readvertise" | "readvertise" | "install" | "no-install" | "resolve"
            | "no-resolve", ..]
            | ["tag" | "community" | "as-path", ..] => true,
            _ => false,
        }
    }

    fn term(&mut self, filter: &str, term: &str, rest: &[&str], line: usize) -> bool {
        let key = (filter.to_string(), term.to_string());
        let ix = match self.term_ix.get(&key) {
            Some(&i) => i,
            None => {
                self.terms.push(Term {
                    filter: filter.to_string(),
                    line,
                    from_seen: false,
                    protocol: Vec::new(),
                    source: Vec::new(),
                    destination: Vec::new(),
                    ports: Vec::new(),
                    action: None,
                });
                let i = self.terms.len() - 1;
                self.term_ix.insert(key, i);
                i
            }
        };
        let t = &mut self.terms[ix];
        match rest {
            ["from"] => {
                t.from_seen = true;
                true
            }
            ["from", k, vals @ ..] => {
                // Whatever it matches on, a `from` condition narrows the term; the ones
                // Wiremap has a field for are also kept.
                t.from_seen = true;
                let first = vals.first().map(|v| (*v).to_string());
                match *k {
                    "protocol" | "next-header" => t.protocol.extend(first),
                    "source-address" | "source-prefix-list" => t.source.extend(first),
                    "destination-address" | "destination-prefix-list" => {
                        t.destination.extend(first)
                    }
                    "destination-port" | "port" => {
                        t.ports.extend(vals.iter().map(|v| (*v).to_string()))
                    }
                    _ => {}
                }
                true
            }
            ["then"] => true,
            ["then", a, ..] => {
                // The first terminating action wins; counters and logging fall through.
                if t.action.is_none() {
                    t.action = match *a {
                        "accept" => Some("permit"),
                        "discard" | "reject" => Some("deny"),
                        _ => None,
                    };
                }
                true
            }
            _ => false,
        }
    }

    fn finish(mut self) -> DeviceConfig {
        // VLANs, with the subnets of the routed interface that serves each.
        let defs = std::mem::take(&mut self.vlan_defs);
        let mut ids: HashMap<String, u16> = HashMap::new();
        for d in &defs {
            let Some(id) = d.id else { continue };
            ids.insert(d.name.clone(), id);
            let subnets: Vec<String> = d
                .l3
                .as_deref()
                .and_then(|n| self.ifaces.get(n))
                .map(|&ix| {
                    let mut v: Vec<String> = Vec::new();
                    for a in &self.cfg.interfaces[ix].addresses {
                        if let Some(n) = network_of_cidr(a) {
                            if !v.contains(&n) {
                                v.push(n);
                            }
                        }
                    }
                    v
                })
                .unwrap_or_default();
            self.cfg.vlans.push(ConfigVlan {
                id,
                name: Some(d.name.clone()),
                subnets,
                line: d.line,
            });
        }

        // `vlan members` can name a VLAN, give an id, a range, or say `all`.
        let members = std::mem::take(&mut self.members);
        for (ix, tokens) in members {
            // A set with a cap: `members [ 1-4094 1-4094 … ]` repeated used to push
            // every id again for every token, reaching 842 MB on a 700 KB file.
            let mut set: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();
            let mut all = false;
            for t in tokens.iter().take(crate::configs::limits::MAX_LIST_PARTS) {
                if set.len() >= crate::configs::limits::MAX_VLANS {
                    break;
                }
                if t == "all" {
                    all = true;
                } else if let Some(&id) = ids.get(t.as_str()) {
                    set.insert(id);
                } else if let Some((a, b)) = t.split_once('-') {
                    if let (Some(a), Some(b)) = (parse_vlan(a), parse_vlan(b)) {
                        set.extend(a..=b);
                    }
                } else if let Some(id) = parse_vlan(t) {
                    set.insert(id);
                }
            }
            let resolved: Vec<u16> = set.into_iter().collect();
            let i = &mut self.cfg.interfaces[ix];
            // Junos switching ports are access ports unless told otherwise.
            let mode = i.mode.get_or_insert_with(|| "access".to_string()).clone();
            if mode == "trunk" {
                i.trunk_all |= all;
                // Both sides are sorted and unique, so this merge avoids the O(n) scan
                // per id that the previous `contains` check did.
                let mut merged: std::collections::BTreeSet<u16> =
                    i.trunk_vlans.iter().copied().collect();
                merged.extend(resolved);
                i.trunk_vlans = merged.into_iter().collect();
            } else if let Some(&id) = resolved.first() {
                i.access_vlan = Some(id);
            }
        }

        // Firewall terms, in the order they appear within each filter.
        let mut counts: HashMap<String, usize> = HashMap::new();
        let terms = std::mem::take(&mut self.terms);
        for t in terms {
            // A term with no terminating action falls through to the next one.
            let counter = counts.entry(t.filter.clone()).or_insert(0);
            let index = *counter;
            *counter += 1;
            let Some(action) = t.action else { continue };
            let join = |v: &Vec<String>| (!v.is_empty()).then(|| v.join(","));
            self.cfg.rules.push(ConfigRule {
                list: t.filter,
                index,
                action: action.to_string(),
                protocol: join(&t.protocol),
                source: join(&t.source),
                destination: join(&t.destination),
                ports: join(&t.ports),
                any_any: action == "permit" && !t.from_seen,
                line: t.line,
            });
        }

        // Management is unrestricted when something is listening and no input filter is
        // applied to the loopback, which is where Junos protects the routing engine.
        let m = &mut self.cfg.management;
        let listening = m.ssh_enabled || m.telnet_enabled || m.http_enabled || m.https_enabled;
        m.management_unrestricted = listening && !self.lo0_filter;
        self.cfg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CURLY: &str = r#"/* Junos 21.4R3-S2.4 */
## Last commit: 2024-03-01 10:00:00 UTC by admin
version 21.4R3-S2.4;
system {
    host-name core-sw1;
    root-authentication {
        encrypted-password "$6$example-not-a-real-password";
    }
    login {
        user alice {
            class super-user;
            authentication {
                encrypted-password "$6$example-not-a-real-password";
            }
        }
    }
    services {
        ssh;
        telnet;
        web-management {
            https {
                system-generated-certificate;
            }
        }
    }
}
snmp {
    community example-secret-community {
        authorization read-only;
    }
}
interfaces {
    ge-0/0/0 {
        description "uplink to edge-rtr1";
        unit 0 {
            family inet {
                address 192.168.1.1/24;
            }
        }
    }
    ge-0/0/1 {
        disable;
        mtu 9000;
        unit 0 {
            description "staff access";
            family ethernet-switching {
                interface-mode access;
                vlan {
                    members v10;
                }
            }
        }
    }
    ge-0/0/2 {
        unit 0 {
            family ethernet-switching {
                interface-mode trunk;
                vlan {
                    members [ v10 v20 ];
                }
            }
        }
    }
    irb {
        unit 10 {
            family inet {
                address 10.10.10.1/24;
            }
        }
    }
}
vlans {
    v10 {
        vlan-id 10;
        l3-interface irb.10;
    }
    v20 {
        vlan-id 20;
    }
}
routing-options {
    static {
        route 0.0.0.0/0 next-hop 192.168.1.254;
    }
}
firewall {
    family inet {
        filter EDGE-IN {
            term allow-web {
                from {
                    protocol tcp;
                    destination-port [ 80 443 ];
                }
                then accept;
            }
            term block {
                then discard;
            }
            term all {
                then accept;
            }
        }
    }
}
"#;

    const SET: &str = r#"set version 21.4R3-S2.4
set system host-name core-sw1
set system root-authentication encrypted-password "$6$example-not-a-real-password"
set system login user alice class super-user
set system login user alice authentication encrypted-password "$6$example-not-a-real-password"
set system services ssh
set system services telnet
set system services web-management https system-generated-certificate
set snmp community example-secret-community authorization read-only
set interfaces ge-0/0/0 description "uplink to edge-rtr1"
set interfaces ge-0/0/0 unit 0 family inet address 192.168.1.1/24
set interfaces ge-0/0/1 disable
set interfaces ge-0/0/1 mtu 9000
set interfaces ge-0/0/1 unit 0 description "staff access"
set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access
set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members v10
set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members [ v10 v20 ]
set interfaces irb unit 10 family inet address 10.10.10.1/24
set vlans v10 vlan-id 10
set vlans v10 l3-interface irb.10
set vlans v20 vlan-id 20
set routing-options static route 0.0.0.0/0 next-hop 192.168.1.254
set firewall family inet filter EDGE-IN term allow-web from protocol tcp
set firewall family inet filter EDGE-IN term allow-web from destination-port [ 80 443 ]
set firewall family inet filter EDGE-IN term allow-web then accept
set firewall family inet filter EDGE-IN term block then discard
set firewall family inet filter EDGE-IN term all then accept
"#;

    const CISCO: &str = "hostname sw1\n!\ninterface GigabitEthernet0/1\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n!\nroute-map RM permit 10\n set ip next-hop 10.0.0.1\n!\nline vty 0 4\n login\n";

    const ROUTEROS: &str = "# 2024-03-01 by RouterOS 7.11.2\n/interface bridge\nadd name=bridge1\n/ip address\nadd address=192.168.1.1/24 interface=bridge1\n/system identity\nset name=r1\n";

    fn parse(t: &str) -> DeviceConfig {
        Junos.parse(t).expect("parse never fails")
    }

    fn iface<'a>(c: &'a DeviceConfig, n: &str) -> &'a ConfigInterface {
        c.interfaces
            .iter()
            .find(|i| i.name == n)
            .unwrap_or_else(|| panic!("no interface {n}"))
    }

    /// Line numbers differ between the two forms by nature; everything else must not.
    fn without_positions(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Object(m) => {
                m.remove("line");
                m.remove("total_lines");
                m.values_mut().for_each(without_positions);
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(without_positions),
            _ => {}
        }
    }

    fn normalised(c: &DeviceConfig) -> serde_json::Value {
        let mut v = serde_json::to_value(c).expect("serialises");
        without_positions(&mut v);
        v
    }

    #[test]
    fn identifies_itself() {
        assert_eq!(Junos.format(), "junos");
        assert_eq!(Junos.label(), "Juniper Junos");
    }

    #[test]
    fn detects_both_forms() {
        assert_eq!(Junos.detect(CURLY), Confidence::Strong);
        assert_eq!(Junos.detect(SET), Confidence::Strong);
    }

    #[test]
    fn rejects_text_that_is_not_junos() {
        assert_eq!(Junos.detect(""), Confidence::No);
        assert_eq!(Junos.detect("milk\neggs\nbread\n"), Confidence::No);
        // Braces alone are not enough, nor is an unbalanced block.
        assert_eq!(Junos.detect("interfaces {\n  ge-0/0/0 {\n    unit 0;\n"), Confidence::No);
        assert_eq!(Junos.detect("{ \"interfaces\": 1 }"), Confidence::No);
        // A single `set` line is not several.
        assert_eq!(Junos.detect("set system host-name x\n"), Confidence::No);
    }

    #[test]
    fn refuses_other_vendors_formats() {
        assert_eq!(Junos.detect(CISCO), Confidence::No);
        assert_eq!(Junos.detect(ROUTEROS), Confidence::No);
        let routeros_set = "/ip address\nset [ find default=yes ] comment=x\nadd address=10.0.0.1/24 interface=a\n/interface bridge\nset name=b\n";
        assert_eq!(Junos.detect(routeros_set), Confidence::No);
    }

    #[test]
    fn both_forms_produce_the_same_result() {
        let curly = parse(CURLY);
        let set = parse(SET);
        assert_eq!(curly.unparsed_lines, 0);
        assert_eq!(set.unparsed_lines, 0);
        assert_eq!(normalised(&curly), normalised(&set));
        // Not vacuous: the result has real content.
        assert_eq!(curly.interfaces.len(), 8);
        assert_eq!(curly.rules.len(), 3);
    }

    #[test]
    fn reads_identity_and_version() {
        let c = parse(CURLY);
        assert_eq!(c.format, "junos");
        assert_eq!(c.vendor.as_deref(), Some("Juniper"));
        assert_eq!(c.hostname.as_deref(), Some("core-sw1"));
        assert_eq!(c.os_version.as_deref(), Some("21.4R3-S2.4"));
    }

    #[test]
    fn version_comes_from_a_banner_when_there_is_no_version_line() {
        let t = "/* Junos 20.2R1 */\nsystem {\n    host-name x;\n}\ninterfaces {\n    ge-0/0/0 {\n        disable;\n    }\n}\n";
        assert_eq!(parse(t).os_version.as_deref(), Some("20.2R1"));
    }

    #[test]
    fn interfaces_and_units_are_separate_entries() {
        let c = parse(CURLY);
        let phys = iface(&c, "ge-0/0/0");
        assert_eq!(phys.description.as_deref(), Some("uplink to edge-rtr1"));
        let unit = iface(&c, "ge-0/0/0.0");
        assert_eq!(unit.addresses, vec!["192.168.1.1/24"]);
        assert_eq!(unit.mode.as_deref(), Some("routed"));
        let down = iface(&c, "ge-0/0/1");
        assert!(!down.enabled);
        assert_eq!(down.mtu, Some(9000));
        assert!(iface(&c, "ge-0/0/1.0").enabled);
        assert_eq!(
            iface(&c, "ge-0/0/1.0").description.as_deref(),
            Some("staff access")
        );
    }

    #[test]
    fn switching_modes_and_vlan_members_resolve_by_name() {
        let c = parse(CURLY);
        let access = iface(&c, "ge-0/0/1.0");
        assert_eq!(access.mode.as_deref(), Some("access"));
        assert_eq!(access.access_vlan, Some(10));
        let trunk = iface(&c, "ge-0/0/2.0");
        assert_eq!(trunk.mode.as_deref(), Some("trunk"));
        assert_eq!(trunk.trunk_vlans, vec![10, 20]);
        assert!(!trunk.trunk_all);
    }

    #[test]
    fn trunk_all_and_native_vlan() {
        let t = "set interfaces xe-0/0/1 unit 0 family ethernet-switching interface-mode trunk\nset interfaces xe-0/0/1 unit 0 family ethernet-switching vlan members all\nset interfaces xe-0/0/1 unit 0 family ethernet-switching native-vlan-id 5\nset interfaces xe-0/0/2 unit 0 family ethernet-switching vlan members 30-32\nset system host-name x\n";
        let c = parse(t);
        let tr = iface(&c, "xe-0/0/1.0");
        assert!(tr.trunk_all);
        assert_eq!(tr.native_vlan, Some(5));
        // No explicit mode: a switching port defaults to access.
        let acc = iface(&c, "xe-0/0/2.0");
        assert_eq!(acc.mode.as_deref(), Some("access"));
        assert_eq!(acc.access_vlan, Some(30));
    }

    #[test]
    fn vlans_carry_their_routed_subnet() {
        let c = parse(CURLY);
        assert_eq!(c.vlans.len(), 2);
        let v10 = c.vlans.iter().find(|v| v.id == 10).expect("vlan 10");
        assert_eq!(v10.name.as_deref(), Some("v10"));
        assert_eq!(v10.subnets, vec!["10.10.10.0/24"]);
        let v20 = c.vlans.iter().find(|v| v.id == 20).expect("vlan 20");
        assert!(v20.subnets.is_empty());
    }

    #[test]
    fn static_routes() {
        let c = parse(CURLY);
        assert_eq!(c.routes.len(), 1);
        assert_eq!(c.routes[0].destination, "0.0.0.0/0");
        assert_eq!(c.routes[0].next_hop.as_deref(), Some("192.168.1.254"));
        let t = "set routing-options static route 10.0.0.0/8 next-hop 1.1.1.1\nset routing-options static route 10.0.0.0/8 next-hop 2.2.2.2\nset routing-options static route 10.0.0.0/8 preference 50\nset routing-options static route 192.0.2.0/24 discard\nset routing-options static route 172.16.0.0/12 next-hop ge-0/0/3.0\n";
        let c = parse(t);
        let ten: Vec<_> = c.routes.iter().filter(|r| r.destination == "10.0.0.0/8").collect();
        assert_eq!(ten.len(), 2);
        assert!(ten.iter().all(|r| r.metric == Some(50)));
        assert_eq!(c.routes.iter().filter(|r| r.destination == "192.0.2.0/24").count(), 1);
        let iface_route = c
            .routes
            .iter()
            .find(|r| r.destination == "172.16.0.0/12")
            .expect("route");
        assert_eq!(iface_route.next_hop, None);
        assert_eq!(iface_route.interface.as_deref(), Some("ge-0/0/3.0"));
        assert_eq!(c.unparsed_lines, 0);
    }

    #[test]
    fn firewall_terms_become_ordered_rules() {
        let c = parse(CURLY);
        assert_eq!(c.rules.len(), 3);
        let r = &c.rules[0];
        assert_eq!(r.list, "EDGE-IN");
        assert_eq!(r.index, 0);
        assert_eq!(r.action, "permit");
        assert_eq!(r.protocol.as_deref(), Some("tcp"));
        assert_eq!(r.ports.as_deref(), Some("80,443"));
        assert!(!r.any_any);
        assert_eq!((c.rules[1].index, c.rules[1].action.as_str()), (1, "deny"));
        assert!(!c.rules[1].any_any);
    }

    #[test]
    fn an_accept_with_no_from_block_is_any_any() {
        let c = parse(CURLY);
        assert_eq!(c.rules[2].index, 2);
        assert!(c.rules[2].any_any);
        assert_eq!(c.rules.iter().filter(|r| r.any_any).count(), 1);
    }

    #[test]
    fn terms_without_a_terminating_action_still_count_in_the_order() {
        let t = "set firewall family inet filter F term count-only then count hits\nset firewall family inet filter F term allow from source-address 10.0.0.0/8\nset firewall family inet filter F term allow then accept\nset system host-name x\nset interfaces ge-0/0/0 disable\n";
        let c = parse(t);
        assert_eq!(c.rules.len(), 1);
        assert_eq!(c.rules[0].index, 1);
        assert_eq!(c.rules[0].source.as_deref(), Some("10.0.0.0/8"));
        assert!(!c.rules[0].any_any);
        let old = parse("set firewall filter G term t then reject\nset system host-name x\nset interfaces ge-0/0/0 disable\n");
        assert_eq!(old.rules[0].action, "deny");
        assert_eq!(old.rules[0].list, "G");
    }

    #[test]
    fn management_services_users_and_snmp() {
        let c = parse(CURLY);
        let m = &c.management;
        assert!(m.ssh_enabled);
        assert!(m.telnet_enabled);
        assert!(!m.http_enabled);
        assert!(m.https_enabled);
        assert!(m.management_unrestricted);
        assert_eq!(m.users.len(), 1);
        assert_eq!(m.users[0].name, "alice");
        assert_eq!(m.users[0].privilege.as_deref(), Some("super-user"));
        assert_eq!(m.users[0].secret_kind.as_deref(), Some("encrypted-password"));
        assert_eq!(m.snmp_communities.len(), 1);
        assert!(!m.snmp_communities[0].is_default);
        assert_eq!(m.snmp_communities[0].access.as_deref(), Some("ro"));
        assert!(m.snmp_communities[0].masked.chars().all(|ch| ch == '•'));
    }

    #[test]
    fn a_loopback_input_filter_counts_as_restricting_management() {
        let t = "set system services ssh\nset system host-name x\nset interfaces lo0 unit 0 family inet filter input PROTECT-RE\nset interfaces lo0 unit 0 family inet address 10.255.0.1/32\n";
        let c = parse(t);
        assert!(c.management.ssh_enabled);
        assert!(!c.management.management_unrestricted);
        assert_eq!(iface(&c, "lo0.0").acl_in.as_deref(), Some("PROTECT-RE"));
    }

    #[test]
    fn default_snmp_community_is_flagged() {
        let c = parse("set snmp community public authorization read-write\nset system host-name x\nset interfaces ge-0/0/0 disable\n");
        let s = &c.management.snmp_communities[0];
        assert!(s.is_default);
        assert_eq!(s.access.as_deref(), Some("rw"));
    }

    #[test]
    fn neighbours_come_from_descriptions() {
        let c = parse(CURLY);
        assert_eq!(c.neighbours.len(), 1);
        let n = &c.neighbours[0];
        assert_eq!(n.local_interface, "ge-0/0/0");
        assert_eq!(n.name, "edge-rtr1");
        assert_eq!(n.evidence, "interface description");
    }

    #[test]
    fn descriptions_that_name_no_device_make_no_neighbour() {
        assert_eq!(neighbour_from("staff access"), None);
        assert_eq!(neighbour_from("link to the internet"), None);
        assert_eq!(neighbour_from("uplink to ISP"), None);
        assert_eq!(neighbour_from("to guests"), None);
        assert_eq!(neighbour_from("uplink to the core-sw1 port 3").as_deref(), Some("core-sw1"));
        assert_eq!(neighbour_from("to core-sw1:ge-0/0/4").as_deref(), Some("core-sw1"));
        assert_eq!(neighbour_from("to-Dist-SW2").as_deref(), Some("Dist-SW2"));
    }

    #[test]
    fn inactive_statements_change_nothing_but_are_understood() {
        let curly = "system {\n    host-name x;\n    services {\n        inactive: telnet;\n        ssh;\n    }\n}\ninterfaces {\n    inactive: ge-0/0/9 {\n        unit 0 {\n            family inet {\n                address 10.9.9.1/24;\n            }\n        }\n    }\n    ge-0/0/1 {\n        disable;\n    }\n}\n";
        let c = parse(curly);
        assert!(!c.management.telnet_enabled);
        assert!(c.management.ssh_enabled);
        assert!(c.interfaces.iter().all(|i| !i.name.starts_with("ge-0/0/9")));
        assert_eq!(c.unparsed_lines, 0);
        let set = "set system host-name x\nset system services telnet\nset system services ssh\ndeactivate system services telnet\nset interfaces ge-0/0/1 disable\n";
        let s = parse(set);
        assert!(!s.management.telnet_enabled);
        assert!(s.management.ssh_enabled);
        assert_eq!(s.unparsed_lines, 0);
    }

    #[test]
    fn comments_in_both_styles_are_ignored() {
        let t = "# a hash comment\nsystem {\n    /* inline */ host-name x; # trailing\n}\ninterfaces {\n    ge-0/0/0 {\n        description \"a; b { c } # not a comment\";\n    }\n}\n";
        let c = parse(t);
        assert_eq!(c.hostname.as_deref(), Some("x"));
        assert_eq!(
            iface(&c, "ge-0/0/0").description.as_deref(),
            Some("a; b { c } # not a comment")
        );
        assert_eq!(c.unparsed_lines, 0);
    }

    #[test]
    fn unrecognised_statements_are_counted() {
        let t = "set system host-name x\nset system ntp server 10.0.0.1\nset protocols ospf area 0.0.0.0 interface ge-0/0/0.0\nset interfaces ge-0/0/0 disable\ndelete interfaces ge-0/0/5\n";
        let c = parse(t);
        assert_eq!(c.unparsed_lines, 3);
    }

    #[test]
    fn malformed_input_does_not_panic() {
        for t in [
            "",
            "set",
            "set interfaces",
            "set interfaces ge-0/0/0 unit",
            "set interfaces ge-0/0/0 unit 0 family inet address",
            "set vlans v vlan-id 99999\nset vlans v vlan-id abc\nset system host-name",
            "set routing-options static route",
            "set firewall family inet filter F term",
            "interfaces { ge-0/0/0 { unit 0 {",
            "}}}} ;;;; {{{{",
            "interfaces {\n ge-0/0/0 {\n  description \"never closed;\n",
            "system { host-name }",
            "/* never closed comment\nsystem { host-name x; }",
            "inactive: inactive: { ; }",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members [ - -- 1-- 0-0 99999-1 ]",
            "\u{0}\u{1}\u{2} ; { } [ ] \" \\ ünïcødé",
        ] {
            let _ = Junos.detect(t);
            let c = Junos.parse(t);
            assert!(c.is_ok(), "parse should not fail on {t:?}");
        }
    }

    #[test]
    fn no_secret_value_survives_into_the_result() {
        let extra = r#"system {
    radius-server 10.0.0.9 {
        secret "example-not-a-real-radius-secret";
    }
    login {
        user bob {
            class read-only;
            authentication {
                plain-text-password-value "example-not-a-real-password";
                ssh-rsa "ssh-rsa AAAAexample-not-a-real-key";
            }
        }
    }
}
security {
    ike {
        policy P {
            pre-shared-key ascii-text "example-not-a-real-psk";
        }
    }
}
"#;
        let set_extra = "set system radius-server 10.0.0.9 secret \"example-not-a-real-radius-secret\"\nset system login user bob class read-only\nset system login user bob authentication plain-text-password-value \"example-not-a-real-password\"\nset security ike policy P pre-shared-key ascii-text \"example-not-a-real-psk\"\n";
        for text in [format!("{CURLY}{extra}"), format!("{SET}{set_extra}")] {
            let c = parse(&text);
            let json = serde_json::to_string(&c).expect("serialises");
            for secret in [
                "example-not-a-real-password",
                "example-not-a-real-radius-secret",
                "example-not-a-real-key",
                "example-not-a-real-psk",
                "example-secret-community",
            ] {
                assert!(!json.contains(secret), "{secret} leaked into: {json}");
            }
            assert!(!json.contains("$6$"), "a password hash leaked into: {json}");
        }
    }
}
