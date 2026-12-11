//! MikroTik RouterOS `/export` files.
//!
//! An export is a script: a section line such as `/ip address`, then `add` and `set`
//! commands made of `key=value` pairs. Values holding spaces are quoted, and a trailing
//! backslash continues a command onto the next line. RouterOS leaves out every setting
//! that is still at its default, so what the file does not say is not always "off";
//! the parser therefore only reports what is written down.

use super::secrets::{is_secret_keyword, mask_value, redact, REDACTED};
use super::{
    is_default_community, network_of_cidr, to_cidr, ConfigInterface, ConfigParser, ConfigRoute,
    ConfigRule, ConfigUser, ConfigVlan, Confidence, DeviceConfig, DhcpPool, SnmpCommunity,
};
use std::collections::{BTreeMap, HashMap, HashSet};

pub struct RouterOs;

/// First word of a section line that marks a file as a RouterOS export.
const SECTION_WORDS: &[&str] = &["interface", "ip", "system", "routing", "user", "snmp"];

/// Words that start a command rather than continue a section path.
const VERBS: &[&str] = &[
    "add", "set", "remove", "enable", "disable", "print", "export", "unset", "move", "comment",
    "reset",
];

/// Services that RouterOS ships enabled. Only consulted for a service the file mentions,
/// because an export that names a service but not its `disabled=` setting is describing
/// the default for it.
const DEFAULT_ON: &[&str] = &["telnet", "ftp", "www", "ssh", "api", "winbox", "api-ssl"];

/// Keys on a firewall rule that describe what the rule does or says, not what traffic it
/// matches. Anything else narrows the match, so a rule carrying it is not "allow all".
const NON_MATCH_KEYS: &[&str] = &[
    "chain",
    "action",
    "comment",
    "disabled",
    "log",
    "log-prefix",
    "place-before",
    "passthrough",
];

impl ConfigParser for RouterOs {
    fn format(&self) -> &'static str {
        "routeros"
    }

    fn label(&self) -> &'static str {
        "MikroTik RouterOS"
    }

    fn detect(&self, text: &str) -> Confidence {
        let mut sections = 0usize;
        let mut has_command = false;
        for raw in text.lines() {
            let line = raw.trim();
            if line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix('/') {
                let first = rest
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .unwrap_or("");
                if SECTION_WORDS.contains(&first) {
                    sections += 1;
                }
            }
            if !has_command {
                let mut verb = false;
                let mut pair = false;
                for t in line.split_whitespace() {
                    if t == "add" || t == "set" {
                        verb = true;
                    } else if matches!(t.split_once('='), Some((k, _)) if !k.is_empty()) {
                        pair = true;
                    }
                }
                has_command = verb && pair;
            }
        }
        if sections >= 2 && has_command {
            Confidence::Strong
        } else {
            Confidence::No
        }
    }

    fn parse(&self, text: &str) -> anyhow::Result<DeviceConfig> {
        let mut st = State::default();
        st.cfg.format = self.format().to_string();
        st.cfg.vendor = Some("MikroTik".to_string());
        st.cfg.total_lines = text.lines().count();

        let mut section = String::new();
        for l in logical_lines(text) {
            let t = l.text.trim();
            if t.is_empty() {
                continue;
            }
            if t.starts_with('#') {
                // Comments sit next to credentials in exports, so they are redacted
                // before anything is taken out of them.
                st.banner(&crate::configs::secrets::redact(t));
                continue;
            }
            let toks = tokenise(t);
            if toks.is_empty() {
                continue;
            }
            let ok = if toks[0].starts_with('/') {
                let (path, rest) = split_path(&toks);
                if rest.is_empty() {
                    // A bare section line changes where later commands land.
                    section = path;
                    continue;
                }
                // `/ip address add ...` on one line runs in that section without
                // moving the current one.
                match parse_cmd(rest) {
                    Some(c) => st.command(&path, &c, l.line),
                    None => false,
                }
            } else if section.is_empty() {
                false
            } else {
                match parse_cmd(&toks) {
                    Some(c) => st.command(&section, &c, l.line),
                    None => false,
                }
            };
            if !ok {
                st.cfg.unparsed_lines += l.span;
            }
        }
        Ok(st.finish())
    }
}

// ---------------------------------------------------------------- reading the script

struct Logical {
    text: String,
    /// Line the command starts on.
    line: usize,
    /// Physical lines it occupies, so coverage is counted in lines the user can see.
    span: usize,
}

/// Joins `\` continuations, which RouterOS uses to wrap long commands.
fn logical_lines(text: &str) -> Vec<Logical> {
    let mut out = Vec::new();
    let mut pending: Option<Logical> = None;
    for (i, raw) in text.lines().enumerate() {
        let trimmed = raw.trim_end();
        let (body, mut continued) = match trimmed.strip_suffix('\\') {
            Some(b) => (b, true),
            None => (trimmed, false),
        };
        match pending.as_mut() {
            Some(p) => {
                p.text.push(' ');
                p.text.push_str(body.trim_start());
                p.span += 1;
            }
            None => {
                // A comment that happens to end in a backslash must not swallow the
                // command below it.
                if body.trim_start().starts_with('#') {
                    continued = false;
                }
                pending = Some(Logical {
                    text: body.to_string(),
                    line: i + 1,
                    span: 1,
                });
            }
        }
        if !continued {
            if let Some(p) = pending.take() {
                out.push(p);
            }
        }
    }
    if let Some(p) = pending.take() {
        out.push(p);
    }
    out
}

/// Splits on whitespace, honouring double quotes and backslash escapes inside them.
fn tokenise(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut started = false;
    let mut in_quote = false;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if in_quote {
            match c {
                '\\' => {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                }
                '"' => in_quote = false,
                _ => cur.push(c),
            }
        } else if c == '"' {
            in_quote = true;
            started = true;
        } else if c.is_whitespace() {
            if started {
                out.push(std::mem::take(&mut cur));
                started = false;
            }
        } else {
            cur.push(c);
            started = true;
        }
    }
    if started {
        out.push(cur);
    }
    out
}

/// Separates a `/ip firewall filter add ...` line into its path and its command.
fn split_path(toks: &[String]) -> (String, &[String]) {
    let mut words: Vec<String> = toks[0]
        .split('/')
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect();
    let mut i = 1;
    while i < toks.len() {
        let t = toks[i].as_str();
        if VERBS.contains(&t) || t.contains('=') || t == "[" {
            break;
        }
        words.push(t.to_string());
        i += 1;
    }
    (words.join(" "), &toks[i..])
}

#[derive(Default)]
struct Cmd {
    verb: String,
    /// Bare words, e.g. the `telnet` in `set telnet disabled=no`.
    positional: Vec<String>,
    /// Pairs inside `[ find ... ]`.
    selector: Vec<(String, String)>,
    kv: Vec<(String, String)>,
}

impl Cmd {
    fn get(&self, k: &str) -> Option<&str> {
        self.kv.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
    }
    fn sel(&self, k: &str) -> Option<&str> {
        self.selector
            .iter()
            .find(|(a, _)| a == k)
            .map(|(_, v)| v.as_str())
    }
    fn has(&self, k: &str) -> bool {
        self.kv.iter().any(|(a, _)| a == k)
    }
    fn yes(&self, k: &str) -> bool {
        matches!(self.get(k), Some("yes" | "true"))
    }
    fn is_write(&self) -> bool {
        self.verb == "add" || self.verb == "set"
    }
}

fn parse_cmd(tokens: &[String]) -> Option<Cmd> {
    let (verb, rest) = tokens.split_first()?;
    let mut c = Cmd {
        verb: verb.clone(),
        ..Cmd::default()
    };
    let mut in_selector = false;
    for t in rest {
        match t.as_str() {
            "[" | "[find" => {
                in_selector = true;
                continue;
            }
            "]" => {
                in_selector = false;
                continue;
            }
            "find" | "where" if in_selector => continue,
            _ => {}
        }
        match t.split_once('=') {
            Some((k, v)) if !k.is_empty() => {
                // Credentials are dropped as the command is read, so no later code can
                // copy one into the result by accident.
                let v = if is_secret_keyword(k) {
                    REDACTED.to_string()
                } else {
                    v.to_string()
                };
                if in_selector {
                    c.selector.push((k.to_string(), v));
                } else {
                    c.kv.push((k.to_string(), v));
                }
            }
            _ => {
                if !in_selector {
                    c.positional.push(t.clone());
                }
            }
        }
    }
    Some(c)
}

fn parse_vlan(s: &str) -> Option<u16> {
    s.trim().parse::<u16>().ok().filter(|v| (1..=4094).contains(v))
}

/// "10,20,30-32" into individual VLAN ids. Out-of-range values are skipped.
/// A VLAN list such as `10,20,100-200`.
///
/// Collected into a set and capped: `vlan-ids=1-4094,1-4094,…` repeated down a file
/// used to push every id again for every part, which turned a 700 KB file into 832 MB
/// and 44 seconds. There are only 4094 ids, so the result cannot legitimately be bigger.
fn parse_vlan_list(s: &str) -> Vec<u16> {
    use std::collections::BTreeSet;
    let mut out: BTreeSet<u16> = BTreeSet::new();
    for part in s.split(',').take(crate::configs::limits::MAX_LIST_PARTS) {
        if out.len() >= crate::configs::limits::MAX_VLANS {
            break;
        }
        let part = part.trim();
        if let Some((a, b)) = part.split_once('-') {
            if let (Some(a), Some(b)) = (parse_vlan(a), parse_vlan(b)) {
                out.extend(a..=b);
            }
        } else if let Some(v) = parse_vlan(part) {
            out.insert(v);
        }
    }
    out.into_iter().collect()
}

fn is_ipv4_cidr(s: &str) -> bool {
    match s.split_once('/') {
        Some((a, p)) => {
            a.parse::<std::net::Ipv4Addr>().is_ok() && p.parse::<u8>().map_or(false, |p| p <= 32)
        }
        None => false,
    }
}

// ---------------------------------------------------------------- building the model

struct Svc {
    enabled: bool,
    address: Option<String>,
}

struct DhcpServer {
    name: Option<String>,
    pool: Option<String>,
    interface: Option<String>,
}

struct Pool {
    name: String,
    ranges: String,
    line: usize,
}

#[derive(Default)]
struct State {
    cfg: DeviceConfig,
    by_name: HashMap<String, usize>,
    /// Factory name to current name, so `/ip address interface=wan` finds `ether1`.
    alias: HashMap<String, String>,
    vlan_ix: HashMap<u16, usize>,
    services: BTreeMap<String, Svc>,
    pools: Vec<Pool>,
    servers: Vec<DhcpServer>,
    networks: Vec<DhcpPool>,
    rule_counts: HashMap<String, usize>,
    user_ix: HashMap<String, usize>,
}

impl State {
    fn banner(&mut self, comment: &str) {
        let body = comment.trim_start_matches('#').trim();
        if self.cfg.os_version.is_none() {
            if let Some(pos) = body.find("RouterOS") {
                let version = body[pos + "RouterOS".len()..]
                    .split_whitespace()
                    .next()
                    .map(|v| v.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.'))
                    .unwrap_or("");
                let digits = version.trim_start_matches('v');
                if digits.chars().next().map_or(false, |c| c.is_ascii_digit()) {
                    self.cfg.os_version = Some(format!("RouterOS {digits}"));
                }
            }
        }
        if self.cfg.model.is_none() {
            let lower = body.to_ascii_lowercase();
            if lower.starts_with("model") {
                if let Some((_, m)) = body.split_once('=') {
                    let m = m.trim();
                    if !m.is_empty() {
                        self.cfg.model = Some(m.to_string());
                    }
                }
            }
        }
    }

    fn iface_mut(&mut self, name: &str, line: usize) -> &mut ConfigInterface {
        let ix = match self.by_name.get(name) {
            Some(&i) => i,
            None => {
                self.cfg.interfaces.push(ConfigInterface {
                    name: name.to_string(),
                    enabled: true,
                    line,
                    ..ConfigInterface::default()
                });
                let i = self.cfg.interfaces.len() - 1;
                self.by_name.insert(name.to_string(), i);
                i
            }
        };
        &mut self.cfg.interfaces[ix]
    }

    fn vlan(&mut self, id: u16, name: Option<&str>, line: usize) {
        match self.vlan_ix.get(&id) {
            Some(&ix) => {
                if self.cfg.vlans[ix].name.is_none() {
                    self.cfg.vlans[ix].name = name.map(str::to_string);
                }
            }
            None => {
                self.cfg.vlans.push(ConfigVlan {
                    id,
                    name: name.map(str::to_string),
                    subnets: Vec::new(),
                    line,
                });
                self.vlan_ix.insert(id, self.cfg.vlans.len() - 1);
            }
        }
    }

    /// Creates or updates the interface a command names, following a factory-name rename.
    /// Returns its current name.
    fn upsert_iface(&mut self, c: &Cmd, line: usize) -> Option<String> {
        let default_name = c.sel("default-name").map(str::to_string);
        let old = if c.verb == "set" {
            default_name
                .as_ref()
                .map(|d| self.alias.get(d).cloned().unwrap_or_else(|| d.clone()))
                .or_else(|| c.sel("name").map(str::to_string))
                .or_else(|| c.positional.first().cloned())
        } else {
            None
        };
        let new = c.get("name").map(str::to_string);
        let name = match (old, new) {
            (Some(o), Some(n)) if o != n => {
                if let Some(ix) = self.by_name.remove(&o) {
                    self.cfg.interfaces[ix].name = n.clone();
                    self.by_name.insert(n.clone(), ix);
                }
                if let Some(d) = default_name {
                    self.alias.insert(d, n.clone());
                }
                n
            }
            (Some(o), _) => o,
            (None, Some(n)) => n,
            (None, None) => return None,
        };
        let i = self.iface_mut(&name, line);
        if let Some(cm) = c.get("comment") {
            i.description = Some(redact(cm));
        }
        if c.has("disabled") {
            i.enabled = !c.yes("disabled");
        }
        if let Some(m) = c.get("mtu").and_then(|m| m.parse().ok()) {
            i.mtu = Some(m);
        }
        if let Some(m) = c.get("mac-address") {
            i.mac = Some(m.to_string());
        }
        Some(name)
    }

    /// Handles one command. Returns false when the line is not understood, so it is
    /// counted as unparsed.
    fn command(&mut self, section: &str, c: &Cmd, line: usize) -> bool {
        match section {
            "system identity" => {
                if c.verb != "set" {
                    return false;
                }
                if let Some(n) = c.get("name") {
                    self.cfg.hostname = Some(n.to_string());
                }
                true
            }
            "interface ethernet" | "interface bridge" | "interface wireguard" => {
                c.is_write() && self.upsert_iface(c, line).is_some()
            }
            "interface vlan" => {
                if !c.is_write() {
                    return false;
                }
                let Some(name) = self.upsert_iface(c, line) else {
                    return false;
                };
                if let Some(id) = c.get("vlan-id").and_then(parse_vlan) {
                    self.iface_mut(&name, line).access_vlan = Some(id);
                    self.vlan(id, Some(&name), line);
                }
                if let Some(parent) = c.get("interface") {
                    self.cfg
                        .extra
                        .insert(format!("{name}.parent"), parent.to_string());
                }
                true
            }
            "interface bridge vlan" => self.bridge_vlan(c, line),
            "interface bridge port" => {
                if !c.is_write() {
                    return false;
                }
                if let (Some(port), Some(pvid)) =
                    (c.get("interface"), c.get("pvid").and_then(parse_vlan))
                {
                    let i = self.iface_mut(port, line);
                    if i.access_vlan.is_none() {
                        i.access_vlan = Some(pvid);
                        i.mode.get_or_insert_with(|| "access".to_string());
                    }
                }
                true
            }
            "ip address" => {
                if c.verb != "add" {
                    return false;
                }
                let (Some(addr), Some(ifname)) = (c.get("address"), c.get("interface")) else {
                    return false;
                };
                let cidr = match (addr.contains('/'), c.get("netmask")) {
                    (true, _) => Some(addr.to_string()),
                    (false, Some(m)) => to_cidr(addr, m),
                    (false, None) => None,
                };
                let Some(cidr) = cidr.filter(|a| is_ipv4_cidr(a)) else {
                    return false;
                };
                if !c.yes("disabled") {
                    let i = self.iface_mut(ifname, line);
                    i.addresses.push(cidr);
                    i.mode.get_or_insert_with(|| "routed".to_string());
                }
                true
            }
            "ip route" => {
                if c.verb != "add" {
                    return false;
                }
                if c.yes("disabled") {
                    return true;
                }
                // RouterOS omits a default destination from the export.
                let destination = c.get("dst-address").unwrap_or("0.0.0.0/0").to_string();
                let mut next_hop = None;
                let mut interface = None;
                if let Some(gw) = c.get("gateway") {
                    let (head, tail) = match gw.split_once('%') {
                        Some((h, t)) => (h, Some(t)),
                        None => (gw, None),
                    };
                    if head.parse::<std::net::IpAddr>().is_ok() {
                        next_hop = Some(head.to_string());
                        interface = tail.map(str::to_string);
                    } else if !head.is_empty() {
                        interface = Some(head.to_string());
                    }
                }
                self.cfg.routes.push(ConfigRoute {
                    destination,
                    next_hop,
                    interface,
                    metric: c.get("distance").and_then(|d| d.parse().ok()),
                    line,
                });
                true
            }
            "ip pool" => {
                if c.verb != "add" {
                    return false;
                }
                if let (Some(name), Some(r)) = (c.get("name"), c.get("ranges")) {
                    self.pools.push(Pool {
                        name: name.to_string(),
                        ranges: r.to_string(),
                        line,
                    });
                }
                true
            }
            "ip dhcp-server" => {
                if c.verb == "add" {
                    self.servers.push(DhcpServer {
                        name: c.get("name").map(str::to_string),
                        pool: c.get("address-pool").map(str::to_string),
                        interface: c.get("interface").map(str::to_string),
                    });
                }
                c.is_write()
            }
            "ip dhcp-server network" => {
                if c.verb != "add" {
                    return false;
                }
                let Some(subnet) = c.get("address") else {
                    return false;
                };
                self.networks.push(DhcpPool {
                    name: None,
                    subnet: Some(subnet.to_string()),
                    range: None,
                    gateway: c.get("gateway").map(str::to_string),
                    dns: c
                        .get("dns-server")
                        .map(|d| {
                            d.split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect()
                        })
                        .unwrap_or_default(),
                    line,
                });
                true
            }
            "ip firewall filter" => self.firewall_filter(c, line),
            "ip service" => {
                if c.verb != "set" {
                    return false;
                }
                let name = c
                    .positional
                    .first()
                    .cloned()
                    .or_else(|| c.sel("name").map(str::to_string));
                let Some(name) = name else {
                    return false;
                };
                let default_on = DEFAULT_ON.contains(&name.as_str());
                let e = self.services.entry(name).or_insert(Svc {
                    enabled: default_on,
                    address: None,
                });
                if c.has("disabled") {
                    e.enabled = !c.yes("disabled");
                }
                if let Some(a) = c.get("address") {
                    e.address = (!a.trim().is_empty()).then(|| a.to_string());
                }
                true
            }
            "user" => self.user(c, line),
            "user group" => c.is_write(),
            "snmp community" => {
                if !c.is_write() {
                    return false;
                }
                if let Some(name) = c.get("name") {
                    let access = if c.yes("write-access") {
                        Some("rw".to_string())
                    } else if c.yes("read-access") {
                        Some("ro".to_string())
                    } else {
                        None
                    };
                    self.cfg.management.snmp_communities.push(SnmpCommunity {
                        // Only a mask is kept: the community string is a credential.
                        masked: mask_value(name),
                        is_default: is_default_community(name),
                        access,
                        line,
                    });
                }
                true
            }
            "snmp" => c.verb == "set",
            _ => false,
        }
    }

    fn bridge_vlan(&mut self, c: &Cmd, line: usize) -> bool {
        if !c.is_write() {
            return false;
        }
        if c.yes("disabled") {
            return true;
        }
        let ids = c.get("vlan-ids").map(parse_vlan_list).unwrap_or_default();
        let list = |k: &str| -> Vec<String> {
            c.get(k)
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        };
        let (tagged, untagged) = (list("tagged"), list("untagged"));
        let bridge = c.get("bridge").map(str::to_string);
        for id in &ids {
            self.vlan(*id, None, line);
            for t in &tagged {
                let i = self.iface_mut(t, line);
                if !i.trunk_vlans.contains(id) {
                    i.trunk_vlans.push(*id);
                }
                i.mode.get_or_insert_with(|| "trunk".to_string());
            }
            for u in &untagged {
                if bridge.as_deref() == Some(u.as_str()) {
                    continue;
                }
                let i = self.iface_mut(u, line);
                if i.access_vlan.is_none() {
                    i.access_vlan = Some(*id);
                    i.mode.get_or_insert_with(|| "access".to_string());
                }
            }
        }
        true
    }

    fn firewall_filter(&mut self, c: &Cmd, line: usize) -> bool {
        if c.verb != "add" {
            return false;
        }
        let Some(chain) = c.get("chain") else {
            return false;
        };
        if c.yes("disabled") {
            return true;
        }
        // RouterOS treats a rule with no action as accept.
        let action = match c.get("action").unwrap_or("accept") {
            "accept" => "permit",
            "drop" | "reject" | "tarpit" => "deny",
            // jump, log, passthrough and the like steer traffic but allow or block none.
            _ => return true,
        };
        let any_any = action == "permit"
            && c.kv
                .iter()
                .all(|(k, _)| NON_MATCH_KEYS.contains(&k.as_str()));
        let counter = self.rule_counts.entry(chain.to_string()).or_insert(0);
        let index = *counter;
        *counter += 1;
        let opt = |k: &str| c.get(k).map(str::to_string);
        self.cfg.rules.push(ConfigRule {
            list: chain.to_string(),
            index,
            action: action.to_string(),
            protocol: opt("protocol"),
            source: opt("src-address"),
            destination: opt("dst-address"),
            ports: opt("dst-port"),
            any_any,
            line,
        });
        true
    }

    fn user(&mut self, c: &Cmd, line: usize) -> bool {
        if !c.is_write() {
            return false;
        }
        let secret_kind = c.has("password").then(|| "password set".to_string());
        if c.verb == "add" {
            let Some(name) = c.get("name") else {
                return false;
            };
            self.cfg.management.users.push(ConfigUser {
                name: name.to_string(),
                privilege: c.get("group").map(str::to_string),
                secret_kind,
                line,
            });
            self.user_ix
                .insert(name.to_string(), self.cfg.management.users.len() - 1);
            return true;
        }
        // `set [ find name=admin ] password=...` changes an existing account.
        let target = c
            .sel("name")
            .map(str::to_string)
            .or_else(|| c.positional.first().cloned());
        let Some(ix) = target.and_then(|t| self.user_ix.get(&t).copied()) else {
            return false;
        };
        let u = &mut self.cfg.management.users[ix];
        if let Some(g) = c.get("group") {
            u.privilege = Some(g.to_string());
        }
        if secret_kind.is_some() {
            u.secret_kind = secret_kind;
        }
        true
    }

    fn finish(mut self) -> DeviceConfig {
        // Services.
        let mut unrestricted = false;
        for (name, svc) in &self.services {
            match name.as_str() {
                "telnet" => self.cfg.management.telnet_enabled = svc.enabled,
                "ssh" => self.cfg.management.ssh_enabled = svc.enabled,
                "www" => self.cfg.management.http_enabled = svc.enabled,
                "www-ssl" => self.cfg.management.https_enabled = svc.enabled,
                _ => {}
            }
            if svc.enabled && svc.address.is_none() {
                unrestricted = true;
            }
        }
        self.cfg.management.management_unrestricted = unrestricted;

        // VLAN interfaces carry the subnets of their VLAN.
        let mut subnets: Vec<(u16, String)> = Vec::new();
        for i in &self.cfg.interfaces {
            if let Some(id) = i.access_vlan {
                if self.cfg.extra.contains_key(&format!("{}.parent", i.name)) {
                    for a in &i.addresses {
                        if let Some(n) = network_of_cidr(a) {
                            subnets.push((id, n));
                        }
                    }
                }
            }
        }
        for (id, n) in subnets {
            if let Some(&ix) = self.vlan_ix.get(&id) {
                if !self.cfg.vlans[ix].subnets.contains(&n) {
                    self.cfg.vlans[ix].subnets.push(n);
                }
            }
        }

        // DHCP: a network entry has the gateway and DNS, a pool has the range, and the
        // server entry is what ties them together through the interface it serves.
        let mut used: HashSet<String> = HashSet::new();
        let mut networks = std::mem::take(&mut self.networks);
        for net in &mut networks {
            let Some(want) = net
                .subnet
                .as_deref()
                .map(|s| network_of_cidr(s).unwrap_or_else(|| s.to_string()))
            else {
                continue;
            };
            let server = self.servers.iter().find(|s| {
                s.interface
                    .as_deref()
                    .and_then(|n| self.by_name.get(n))
                    .map_or(false, |&ix| {
                        self.cfg.interfaces[ix]
                            .addresses
                            .iter()
                            .any(|a| network_of_cidr(a).as_deref() == Some(want.as_str()))
                    })
            });
            if let Some(s) = server {
                net.name = s.name.clone();
                if let Some(p) = s
                    .pool
                    .as_deref()
                    .and_then(|pn| self.pools.iter().find(|p| p.name == pn))
                {
                    net.range = Some(p.ranges.clone());
                    used.insert(p.name.clone());
                }
            }
        }
        self.cfg.dhcp_pools = networks;
        for p in &self.pools {
            if !used.contains(&p.name) {
                self.cfg.dhcp_pools.push(DhcpPool {
                    name: Some(p.name.clone()),
                    subnet: None,
                    range: Some(p.ranges.clone()),
                    gateway: None,
                    dns: Vec::new(),
                    line: p.line,
                });
            }
        }
        self.cfg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"# 2024-03-01 10:00:00 by RouterOS 7.11.2
# model = RB4011iGS+5HacQ2HnD
/interface bridge
add comment="LAN bridge" mtu=1500 name=bridge1
/interface ethernet
set [ find default-name=ether1 ] comment="to ISP" mac-address=AA:BB:CC:00:00:01 name=wan
set [ find default-name=ether2 ] disabled=yes
/interface vlan
add comment=Staff interface=bridge1 name=vlan10 vlan-id=10
/interface wireguard
add listen-port=13231 mtu=1420 name=wg0 private-key="example-not-a-real-wg-key"
/interface bridge vlan
add bridge=bridge1 tagged=bridge1,ether3 untagged=ether4 vlan-ids=20
/ip address
add address=192.168.1.1/24 interface=bridge1 network=192.168.1.0
add address=10.10.10.1/24 interface=vlan10 network=10.10.10.0
add address=203.0.113.2/30 interface=wan network=203.0.113.0
/ip pool
add name=pool1 ranges=192.168.1.100-192.168.1.200
/ip dhcp-server
add address-pool=pool1 interface=bridge1 name=dhcp1
/ip dhcp-server network
add address=192.168.1.0/24 dns-server=1.1.1.1,9.9.9.9 gateway=192.168.1.1
/ip route
add dst-address=0.0.0.0/0 gateway=203.0.113.1
add dst-address=10.20.0.0/16 distance=5 gateway=192.168.1.254
/ip firewall filter
add action=accept chain=input connection-state=established,related
add action=drop chain=input comment="drop wan input" in-interface=wan
add action=accept chain=forward dst-address=192.168.1.10 dst-port=443 protocol=tcp src-address=10.10.10.0/24
add action=accept chain=forward
/ip service
set telnet disabled=no
set ssh address=10.0.0.0/8
set www disabled=yes
set www-ssl disabled=no
/system identity
set name=edge-rtr
/user
add name=admin group=full password="example-not-a-real-password"
add name=viewer group=read
/snmp community
set [ find default=yes ] name=public
add name=example-secret-community write-access=no
"#;

    const CISCO: &str = "hostname sw1\n!\ninterface GigabitEthernet0/1\n ip address 192.168.1.1 255.255.255.0\n no shutdown\n!\nline vty 0 4\n login\n";

    const JUNOS_SET: &str = "set system host-name core-sw1\nset interfaces ge-0/0/0 unit 0 family inet address 192.168.1.1/24\nset routing-options static route 0.0.0.0/0 next-hop 192.168.1.254\n";

    const JUNOS_CURLY: &str = "system {\n    host-name core-sw1;\n}\ninterfaces {\n    ge-0/0/0 {\n        unit 0 {\n            family inet {\n                address 192.168.1.1/24;\n            }\n        }\n    }\n}\n";

    fn parse(t: &str) -> DeviceConfig {
        RouterOs.parse(t).expect("parse never fails")
    }

    fn iface<'a>(c: &'a DeviceConfig, n: &str) -> &'a ConfigInterface {
        c.interfaces
            .iter()
            .find(|i| i.name == n)
            .unwrap_or_else(|| panic!("no interface {n}"))
    }

    #[test]
    fn identifies_itself() {
        assert_eq!(RouterOs.format(), "routeros");
        assert_eq!(RouterOs.label(), "MikroTik RouterOS");
    }

    #[test]
    fn detects_a_routeros_export() {
        assert_eq!(RouterOs.detect(FIXTURE), Confidence::Strong);
    }

    #[test]
    fn detects_without_the_banner() {
        let t = "/interface bridge\nadd name=br0\n/ip address\nadd address=10.0.0.1/24 interface=br0\n";
        assert_eq!(RouterOs.detect(t), Confidence::Strong);
    }

    #[test]
    fn rejects_text_that_is_not_routeros() {
        assert_eq!(RouterOs.detect(""), Confidence::No);
        assert_eq!(RouterOs.detect("milk\neggs\nbread\n"), Confidence::No);
        // One section line and no command is not enough.
        assert_eq!(RouterOs.detect("/ip address\n"), Confidence::No);
        // Sections with no key=value command.
        assert_eq!(RouterOs.detect("/ip address\n/interface bridge\nprint\n"), Confidence::No);
    }

    #[test]
    fn refuses_other_vendors_formats() {
        assert_eq!(RouterOs.detect(CISCO), Confidence::No);
        assert_eq!(RouterOs.detect(JUNOS_SET), Confidence::No);
        assert_eq!(RouterOs.detect(JUNOS_CURLY), Confidence::No);
    }

    #[test]
    fn reads_the_banner_identity_and_model() {
        let c = parse(FIXTURE);
        assert_eq!(c.format, "routeros");
        assert_eq!(c.vendor.as_deref(), Some("MikroTik"));
        assert_eq!(c.os_version.as_deref(), Some("RouterOS 7.11.2"));
        assert_eq!(c.model.as_deref(), Some("RB4011iGS+5HacQ2HnD"));
        assert_eq!(c.hostname.as_deref(), Some("edge-rtr"));
    }

    #[test]
    fn interfaces_follow_a_rename_and_carry_their_settings() {
        let c = parse(FIXTURE);
        let wan = iface(&c, "wan");
        assert_eq!(wan.description.as_deref(), Some("to ISP"));
        assert_eq!(wan.mac.as_deref(), Some("AA:BB:CC:00:00:01"));
        assert!(wan.enabled);
        assert_eq!(wan.addresses, vec!["203.0.113.2/30"]);
        // The factory name is gone once the interface is renamed.
        assert!(c.interfaces.iter().all(|i| i.name != "ether1"));
        assert!(!iface(&c, "ether2").enabled);
        let br = iface(&c, "bridge1");
        assert_eq!(br.mtu, Some(1500));
        assert_eq!(br.description.as_deref(), Some("LAN bridge"));
        assert_eq!(br.addresses, vec!["192.168.1.1/24"]);
        assert!(c.interfaces.iter().any(|i| i.name == "wg0"));
        assert_eq!(iface(&c, "wg0").mtu, Some(1420));
    }

    #[test]
    fn vlan_interfaces_record_their_id_and_parent() {
        let c = parse(FIXTURE);
        let v = iface(&c, "vlan10");
        assert_eq!(v.access_vlan, Some(10));
        assert_eq!(v.addresses, vec!["10.10.10.1/24"]);
        assert_eq!(c.extra.get("vlan10.parent").map(String::as_str), Some("bridge1"));
        let vlan10 = c.vlans.iter().find(|v| v.id == 10).expect("vlan 10");
        assert_eq!(vlan10.name.as_deref(), Some("vlan10"));
        assert_eq!(vlan10.subnets, vec!["10.10.10.0/24"]);
    }

    #[test]
    fn bridge_vlan_table_sets_trunk_and_access_ports() {
        let c = parse(FIXTURE);
        assert!(c.vlans.iter().any(|v| v.id == 20));
        let trunk = iface(&c, "ether3");
        assert_eq!(trunk.mode.as_deref(), Some("trunk"));
        assert_eq!(trunk.trunk_vlans, vec![20]);
        let access = iface(&c, "ether4");
        assert_eq!(access.mode.as_deref(), Some("access"));
        assert_eq!(access.access_vlan, Some(20));
        // The bridge itself is tagged, never an untagged access port.
        assert!(iface(&c, "bridge1").trunk_vlans.contains(&20));
    }

    #[test]
    fn vlan_id_lists_expand_ranges() {
        assert_eq!(parse_vlan_list("10,20-22"), vec![10, 20, 21, 22]);
        assert!(parse_vlan_list("0,5000,x").is_empty());
    }

    #[test]
    fn routes_default_destination_and_distance() {
        let c = parse(FIXTURE);
        assert_eq!(c.routes.len(), 2);
        assert_eq!(c.routes[0].destination, "0.0.0.0/0");
        assert_eq!(c.routes[0].next_hop.as_deref(), Some("203.0.113.1"));
        assert_eq!(c.routes[1].destination, "10.20.0.0/16");
        assert_eq!(c.routes[1].metric, Some(5));
        let t = "/ip route\nadd gateway=10.0.0.1\nadd dst-address=172.16.0.0/12 gateway=ether5\n";
        let c = parse(&format!("/interface bridge\nadd name=b\n{t}set x=y\n"));
        assert_eq!(c.routes[0].destination, "0.0.0.0/0");
        assert_eq!(c.routes[1].interface.as_deref(), Some("ether5"));
        assert_eq!(c.routes[1].next_hop, None);
    }

    #[test]
    fn dhcp_network_pool_and_server_are_joined() {
        let c = parse(FIXTURE);
        assert_eq!(c.dhcp_pools.len(), 1);
        let p = &c.dhcp_pools[0];
        assert_eq!(p.name.as_deref(), Some("dhcp1"));
        assert_eq!(p.subnet.as_deref(), Some("192.168.1.0/24"));
        assert_eq!(p.gateway.as_deref(), Some("192.168.1.1"));
        assert_eq!(p.dns, vec!["1.1.1.1", "9.9.9.9"]);
        assert_eq!(p.range.as_deref(), Some("192.168.1.100-192.168.1.200"));
    }

    #[test]
    fn an_unattached_pool_is_kept_on_its_own() {
        let c = parse("/ip pool\nadd name=spare ranges=10.9.0.10-10.9.0.20\n/ip address\nadd address=10.9.0.1/24 interface=x\n");
        assert_eq!(c.dhcp_pools.len(), 1);
        assert_eq!(c.dhcp_pools[0].name.as_deref(), Some("spare"));
        assert_eq!(c.dhcp_pools[0].range.as_deref(), Some("10.9.0.10-10.9.0.20"));
    }

    #[test]
    fn firewall_rules_are_mapped_per_chain() {
        let c = parse(FIXTURE);
        assert_eq!(c.rules.len(), 4);
        let input: Vec<_> = c.rules.iter().filter(|r| r.list == "input").collect();
        assert_eq!(input.len(), 2);
        assert_eq!((input[0].index, input[0].action.as_str()), (0, "permit"));
        assert_eq!((input[1].index, input[1].action.as_str()), (1, "deny"));
        let fwd: Vec<_> = c.rules.iter().filter(|r| r.list == "forward").collect();
        assert_eq!(fwd[0].protocol.as_deref(), Some("tcp"));
        assert_eq!(fwd[0].source.as_deref(), Some("10.10.10.0/24"));
        assert_eq!(fwd[0].destination.as_deref(), Some("192.168.1.10"));
        assert_eq!(fwd[0].ports.as_deref(), Some("443"));
        assert!(!fwd[0].any_any);
    }

    #[test]
    fn only_an_unrestricted_accept_is_any_any() {
        let c = parse(FIXTURE);
        let any: Vec<_> = c.rules.iter().filter(|r| r.any_any).collect();
        assert_eq!(any.len(), 1);
        assert_eq!(any[0].list, "forward");
        assert_eq!(any[0].index, 1);
        // Established/related accepts and interface-scoped rules narrow the match.
        assert!(!c.rules[0].any_any);
        // A drop is never "allow everything".
        let d = parse("/ip firewall filter\nadd action=drop chain=forward\n/ip address\nadd address=10.0.0.1/24 interface=a\n");
        assert!(!d.rules[0].any_any);
        assert_eq!(d.rules[0].action, "deny");
    }

    #[test]
    fn disabled_and_non_terminal_rules_are_not_reported() {
        let c = parse("/ip firewall filter\nadd action=accept chain=forward disabled=yes\nadd action=jump chain=forward jump-target=x\nadd action=reject chain=forward\n/ip address\nadd address=10.0.0.1/24 interface=a\n");
        assert_eq!(c.rules.len(), 1);
        assert_eq!(c.rules[0].action, "deny");
        assert_eq!(c.unparsed_lines, 0);
    }

    #[test]
    fn management_services_and_restrictions() {
        let c = parse(FIXTURE);
        let m = &c.management;
        assert!(m.telnet_enabled);
        assert!(m.ssh_enabled);
        assert!(!m.http_enabled);
        assert!(m.https_enabled);
        // telnet and www-ssl are enabled with no address list.
        assert!(m.management_unrestricted);
    }

    #[test]
    fn restricted_services_are_not_unrestricted() {
        let c = parse("/ip service\nset telnet disabled=yes\nset ssh address=10.0.0.0/8\nset www disabled=yes\nset www-ssl disabled=yes\n/system identity\nset name=r\n");
        assert!(!c.management.telnet_enabled);
        assert!(c.management.ssh_enabled);
        assert!(!c.management.management_unrestricted);
    }

    #[test]
    fn users_keep_name_and_group_only() {
        let c = parse(FIXTURE);
        let users = &c.management.users;
        assert_eq!(users.len(), 2);
        assert_eq!(users[0].name, "admin");
        assert_eq!(users[0].privilege.as_deref(), Some("full"));
        assert!(users[0].secret_kind.is_some());
        assert_eq!(users[1].name, "viewer");
        assert!(users[1].secret_kind.is_none());
    }

    #[test]
    fn snmp_communities_are_masked_and_default_flagged() {
        let c = parse(FIXTURE);
        let s = &c.management.snmp_communities;
        assert_eq!(s.len(), 2);
        assert!(s[0].is_default);
        assert!(!s[1].is_default);
        assert!(s.iter().all(|x| x.masked.chars().all(|ch| ch == '•')));
    }

    #[test]
    fn continuation_lines_are_joined() {
        let t = "/ip firewall filter\nadd action=accept chain=forward \\\n    protocol=udp \\\n    dst-port=53 comment=\"allow dns\"\n/ip address\nadd address=10.0.0.1/24 interface=a\n";
        let c = parse(t);
        assert_eq!(c.rules.len(), 1);
        assert_eq!(c.rules[0].protocol.as_deref(), Some("udp"));
        assert_eq!(c.rules[0].ports.as_deref(), Some("53"));
        assert!(!c.rules[0].any_any);
        assert_eq!(c.unparsed_lines, 0);
    }

    #[test]
    fn quoted_values_keep_their_spaces() {
        let c = parse("/interface bridge\nadd comment=\"core uplink to sw 1\" name=br\n/ip address\nadd address=10.0.0.1/24 interface=br\n");
        assert_eq!(
            iface(&c, "br").description.as_deref(),
            Some("core uplink to sw 1")
        );
    }

    #[test]
    fn unrecognised_lines_are_counted_honestly() {
        let c = parse("/interface bridge\nadd name=b\n/system clock\nset time-zone-name=Europe/London\n:log info \"hello\"\n/ip address\nadd address=10.0.0.1/24 interface=b\n");
        assert_eq!(c.unparsed_lines, 2);
        // Comments and blank lines are not counted.
        let c = parse("# only a comment\n\n/interface bridge\nadd name=b\n/ip address\nadd address=10.0.0.1/24 interface=b\n");
        assert_eq!(c.unparsed_lines, 0);
    }

    #[test]
    fn malformed_input_does_not_panic() {
        for t in [
            "",
            "/",
            "//\n\n",
            "/ip address\nadd\nadd address=\nadd address=notanip interface=x\nadd address=300.1.1.1/99 interface=x",
            "/interface vlan\nadd name=\nadd vlan-id=99999 interface=\nadd vlan-id=abc name=v",
            "/interface ethernet\nset [ find\nset [ find default-name=\nset ]\n",
            "/interface bridge\nadd comment=\"never closed\n",
            "/ip route\nadd dst-address=\\\n",
            "/ip firewall filter\nadd chain= action=\nadd =accept\n",
            "/interface bridge vlan\nadd vlan-ids=1-99999999999 tagged=,,, untagged=,\n",
            "/user\nset [ find name=nobody ] password=x\nadd group=full\n",
            "\u{0}\u{1}\u{2} = = = \\ \" [ ] / \u{ffff} ünïcødé=ß",
        ] {
            let _ = RouterOs.detect(t);
            let c = RouterOs.parse(t);
            assert!(c.is_ok(), "parse should not fail on {t:?}");
        }
    }

    #[test]
    fn no_secret_value_survives_into_the_result() {
        let t = format!(
            "{FIXTURE}/interface wireless security-profiles\nadd name=p wpa2-pre-shared-key=example-not-a-real-wifi-key authentication-types=wpa2-psk\n/ip ipsec identity\nadd peer=x secret=example-not-a-real-ipsec-secret\n/user\nset [ find name=admin ] password=example-not-a-real-password2\n"
        );
        let c = parse(&t);
        let json = serde_json::to_string(&c).expect("serialises");
        for secret in [
            "example-not-a-real-password",
            "example-not-a-real-password2",
            "example-not-a-real-wg-key",
            "example-not-a-real-wifi-key",
            "example-not-a-real-ipsec-secret",
            "example-secret-community",
        ] {
            assert!(!json.contains(secret), "{secret} leaked into: {json}");
        }
    }
}
