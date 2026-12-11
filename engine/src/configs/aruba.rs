//! ArubaOS-Switch (formerly ProCurve) and AOS-CX running configurations.
//!
//! The two dialects look nothing alike inside a VLAN or port block, but share enough at
//! the top level (hostname, `ip route`, SNMP, ACL entries) to live in one parser. The
//! dialect is chosen once, from the whole text, and drives the few places they differ:
//!
//! * ArubaOS-Switch lists ports inside each `vlan` block (`untagged 1-12`, `tagged Trk1`),
//!   so a port's mode is worked out afterwards from the VLANs that name it.
//! * AOS-CX configures each `interface 1/1/1` directly (`vlan access 10`,
//!   `vlan trunk allowed 10,20`) and leaves ports shut down unless `no shutdown` is present.
//!
//! Every line is redacted before anything is stored. ArubaOS-Switch writes
//! `password manager user-name "admin" sha1 <hash>`, and the redactor drops the whole tail
//! including the account name, so the account is recorded by its role only.

use super::cisco::{
    banner_delimiter, neighbour_from_description, parse_ace, parse_vlan_list, svi_id,
};
use super::secrets::{mask_value, redact};
use super::{
    is_default_community, network_of_cidr, to_cidr, ConfigInterface, ConfigParser, ConfigRoute,
    ConfigRule, ConfigUser, ConfigVlan, Confidence, DeviceConfig, Neighbour, SnmpCommunity,
    WeakSecret,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;

pub struct Aruba;

/// Top-level commands understood as housekeeping with no field to hold them.
const KNOWN_TOP: &[&str] = &[
    "module", "trunk", "spanning-tree", "sntp", "timesync", "time", "logging", "aaa",
    "radius-server", "tacacs-server", "console", "loop-protect", "max-vlans", "qos", "igmp",
    "lldp", "cdp", "clock", "ntp", "ssh", "telnet", "end", "exit", "snmpv3", "fault-finder",
    "allow-unsupported-transceiver", "mac-age-time", "management-vlan", "jumbo", "gvrp",
    "dhcp-snooping", "arp-protect", "port-security", "ztp", "cli-session", "session",
    "power-over-ethernet", "mirror-port", "no", "ipv6", "router", "dhcp-relay", "aruba-central",
    "radius", "tacacs", "led", "profile", "device", "vsx", "lacp", "dns", "domain-name",
    "ip-recv-mode", "stack", "usb", "web-management", "banner",
];

/// Blocks whose children are understood but not extracted.
const KNOWN_BLOCK: &[&str] = &["vrf", "stacking", "aaa", "class", "policy", "qos", "vsx"];

const KNOWN_IP: &[&str] = &[
    "dns", "routing", "icmp", "source-route", "timep", "dhcp", "igmp", "multicast-routing",
    "proxy-arp", "rip", "ospf", "helper-address", "forward-protocol", "domain-name",
    "name-server", "local-proxy-arp", "directed-broadcast", "bootp-gateway", "client-tracker",
];

const KNOWN_VLAN: &[&str] = &[
    "voice", "jumbo", "vsx-sync", "shutdown", "forbid", "management-vlan", "qos", "monitor",
    "spanning-tree", "dhcp-snooping", "arp-protect", "service-policy", "description", "ipv6",
    "no", "vrrp", "igmp", "isolate", "protocol", "ip", "exit", "mtu",
];

const KNOWN_IFACE: &[&str] = &[
    "lacp", "lag", "spanning-tree", "qos", "loop-protect", "flow-control", "poe",
    "broadcast-limit", "unknown-vlans", "rate-limit", "power-over-ethernet", "vsx-sync",
    "mac-address", "dhcp-snooping", "arp-protect", "monitor", "trust", "link-keepalive", "lldp",
    "cdp", "port-security", "ospf", "ipv6", "mdix-mode", "dot1x", "aaa", "jumbo",
    "poe-lldp-detect", "speed-duplex", "bandwidth-min", "auto", "no", "exit", "routing",
    "vrf", "ip", "default", "qos-trust", "flow-control", "apply", "aggregation-key", "vlan",
    "persona", "rate", "mirror", "authentication", "port-access", "lldp-group",
];

#[derive(Clone)]
enum Ctx {
    None,
    Vlan(usize),
    Iface(Vec<usize>),
    Acl { name: String, standard: bool },
    Block,
    Banner(String),
}

/// What the VLAN blocks say about one port (ArubaOS-Switch).
#[derive(Default)]
struct PortVlans {
    untagged: Vec<u16>,
    tagged: Vec<u16>,
    line: usize,
}

struct Builder {
    /// (port, neighbour) pairs already recorded. A wide `interface <range>` header
    /// applies every child line to every port, so scanning the list each time made
    /// this quadratic: a 181 KB file took 95 seconds.
    seen_neighbours: std::collections::HashSet<(String, String)>,
    cfg: DeviceConfig,
    ctx: Ctx,
    cx: bool,
    iface_at: HashMap<String, usize>,
    vlan_at: HashMap<u16, usize>,
    acl_seen: HashMap<String, usize>,
    ports: BTreeMap<String, PortVlans>,
    cx_trunk: BTreeSet<usize>,
    cx_l2: BTreeSet<usize>,
    authorized_managers: bool,
}

impl ConfigParser for Aruba {
    fn format(&self) -> &'static str {
        "aruba"
    }

    fn label(&self) -> &'static str {
        "ArubaOS-Switch / AOS-CX"
    }

    fn detect(&self, text: &str) -> Confidence {
        // Only Aruba-specific syntax counts. `vlan 1`, `hostname` and `spanning-tree` are
        // shared with Cisco and would make a Cisco file look like an Aruba one.
        let lower = text.to_ascii_lowercase();
        let named = lower.contains("aruba") || lower.contains("aos-cx");
        let mut tagging = false;
        let mut oobm = false;
        let mut cx_iface = false;
        let mut cx_vlan = false;
        let mut header = false;
        for line in text.lines() {
            let l = line.trim();
            if (l.starts_with("tagged ") || l.starts_with("untagged "))
                && l.split_whitespace().nth(1).is_some_and(|p| p.chars().any(|c| c.is_ascii_digit()))
            {
                tagging = true;
            } else if l == "oobm" {
                oobm = true;
            } else if l.starts_with("interface 1/1/") || l.starts_with("interface lag ") || l == "interface mgmt" {
                cx_iface = true;
            } else if l.starts_with("vlan trunk allowed") || l.starts_with("vlan access ") {
                cx_vlan = true;
            } else if l.starts_with(';') && (l.contains("Configuration Editor") || l.contains("Created on release")) {
                header = true;
            }
        }
        let hits = [named, tagging, oobm, cx_iface, cx_vlan, header]
            .iter()
            .filter(|b| **b)
            .count();
        match hits {
            0 => Confidence::No,
            1 => Confidence::Weak,
            _ => Confidence::Strong,
        }
    }

    fn parse(&self, text: &str) -> anyhow::Result<DeviceConfig> {
        let lower = text.to_ascii_lowercase();
        let cx = lower.contains("arubaos-cx")
            || lower.contains("aos-cx")
            || text.lines().any(|l| {
                let l = l.trim();
                l.starts_with("interface 1/1/")
                    || l.starts_with("vlan trunk allowed")
                    || l.starts_with("vlan access ")
            });
        let mut b = Builder {
            seen_neighbours: std::collections::HashSet::new(),
            cfg: DeviceConfig {
                format: self.format().to_string(),
                vendor: Some("Aruba".to_string()),
                ..DeviceConfig::default()
            },
            ctx: Ctx::None,
            cx,
            iface_at: HashMap::new(),
            vlan_at: HashMap::new(),
            acl_seen: HashMap::new(),
            ports: BTreeMap::new(),
            cx_trunk: BTreeSet::new(),
            cx_l2: BTreeSet::new(),
            authorized_managers: false,
        };
        for (i, raw) in text.lines().enumerate() {
            b.feed(i + 1, raw.trim_end());
        }
        b.finish();
        b.cfg.total_lines = text.lines().count();
        Ok(b.cfg)
    }
}

impl Builder {
    fn unparsed(&mut self) {
        self.cfg.unparsed_lines += 1;
    }

    fn feed(&mut self, n: usize, raw: &str) {
        let banner_ends = match &self.ctx {
            Ctx::Banner(d) => Some(raw.contains(d.as_str())),
            _ => None,
        };
        if let Some(ends) = banner_ends {
            if ends {
                self.ctx = Ctx::None;
            }
            return;
        }
        let red = redact(raw);
        let trimmed = red.trim();
        if trimmed.is_empty() {
            return;
        }
        if trimmed.starts_with(';') || trimmed.starts_with('!') {
            self.header_comment(trimmed);
            self.ctx = Ctx::None;
            return;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if raw.starts_with(' ') || raw.starts_with('\t') {
            self.child(n, trimmed, &tokens);
        } else {
            self.ctx = Ctx::None;
            self.top(n, raw, trimmed, &tokens);
        }
    }

    /// The version and model live in the comment header, not in a command.
    fn header_comment(&mut self, c: &str) {
        if let Some(pos) = c.find("Created on release #") {
            let rel = &c[pos + "Created on release #".len()..];
            if let Some(v) = rel.split_whitespace().next() {
                self.cfg.os_version = Some(v.to_string());
            }
            if c.contains("Configuration Editor") {
                let model = c.trim_start_matches(';').split_whitespace().next();
                if let Some(m) = model.filter(|m| m.len() >= 4 && m.chars().all(|ch| ch.is_ascii_alphanumeric())) {
                    self.cfg.model = Some(m.to_string());
                }
            }
        } else if c.to_ascii_lowercase().starts_with("!version") {
            if let Some(v) = c.split_whitespace().last().filter(|_| c.split_whitespace().count() >= 3) {
                self.cfg.os_version = Some(v.to_string());
            }
        }
    }

    fn iface_index(&mut self, name: &str, line: usize, enabled: bool) -> usize {
        if let Some(i) = self.iface_at.get(name) {
            return *i;
        }
        self.cfg.interfaces.push(ConfigInterface {
            name: name.to_string(),
            enabled,
            line,
            ..ConfigInterface::default()
        });
        let i = self.cfg.interfaces.len() - 1;
        self.iface_at.insert(name.to_string(), i);
        i
    }

    fn vlan_index(&mut self, id: u16, line: usize) -> usize {
        if let Some(i) = self.vlan_at.get(&id) {
            return *i;
        }
        self.cfg.vlans.push(ConfigVlan { id, name: None, subnets: Vec::new(), line });
        let i = self.cfg.vlans.len() - 1;
        self.vlan_at.insert(id, i);
        i
    }

    // ------------------------------------------------------------------ top level

    fn top(&mut self, n: usize, raw: &str, trimmed: &str, t: &[&str]) {
        let first = t[0].to_ascii_lowercase();
        match first.as_str() {
            "hostname" => match t.get(1) {
                Some(h) => self.cfg.hostname = Some(unquote(h)),
                None => self.unparsed(),
            },
            "interface" => self.interface_header(n, t),
            "oobm" => {
                let i = self.iface_index("oobm", n, true);
                self.ctx = Ctx::Iface(vec![i]);
            }
            "vlan" => match t.get(1).and_then(|v| v.parse::<u16>().ok()) {
                Some(id) if (1..=4094).contains(&id) => {
                    let i = self.vlan_index(id, n);
                    self.ctx = Ctx::Vlan(i);
                }
                _ => self.unparsed(),
            },
            "ip" => self.top_ip(n, t),
            "access-list" => match t.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("ip") => match t.get(2) {
                    Some(name) => self.ctx = Ctx::Acl { name: unquote(name), standard: false },
                    None => self.unparsed(),
                },
                Some("ipv6") | Some("mac") => self.ctx = Ctx::Block,
                _ => self.unparsed(),
            },
            "snmp-server" => self.snmp(n, raw, t),
            "password" => self.switch_password(n, raw, t),
            "user" => self.cx_user(n, raw, t),
            "telnet-server" => self.cfg.management.telnet_enabled = true,
            "telnet" if t.get(1).map(|s| s.eq_ignore_ascii_case("server")) == Some(true) => {
                self.cfg.management.telnet_enabled = true;
            }
            "ssh" if t.get(1).map(|s| s.eq_ignore_ascii_case("server")) == Some(true) => {
                self.cfg.management.ssh_enabled = true;
            }
            "https-server" => self.cfg.management.https_enabled = true,
            "web-management" => match t.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("ssl") => self.cfg.management.https_enabled = true,
                Some("plaintext") => self.cfg.management.http_enabled = true,
                _ => {}
            },
            "banner" => {
                if let Some(d) = banner_delimiter(trimmed) {
                    self.ctx = Ctx::Banner(d);
                }
            }
            "no" => {}
            other => {
                if KNOWN_BLOCK.contains(&other) {
                    self.ctx = Ctx::Block;
                } else if !KNOWN_TOP.contains(&other) {
                    self.unparsed();
                }
            }
        }
    }

    fn interface_header(&mut self, n: usize, t: &[&str]) {
        if t.len() < 2 {
            self.unparsed();
            return;
        }
        if self.cx {
            let name = t[1..].join(" ");
            // Physical and LAG ports are down until `no shutdown`; SVIs and loopbacks are not.
            let lower = name.to_ascii_lowercase();
            let up = lower.starts_with("vlan") || lower.starts_with("loopback");
            let i = self.iface_index(&name, n, up);
            self.ctx = Ctx::Iface(vec![i]);
        } else {
            let ports = expand_ports(&t[1..].join(""));
            if ports.is_empty() {
                self.unparsed();
                return;
            }
            // Every child line of this block is applied to each port it names, so a
            // header listing hundreds of ports multiplies the whole block. Capping the
            // binding keeps a crafted range from turning a 250 KB file into 839 MB.
            let limit = crate::configs::limits::MAX_RANGE_PORTS;
            if ports.len() > limit {
                self.unparsed();
            }
            let idx = ports
                .iter()
                .take(limit)
                .map(|p| self.iface_index(p, n, true))
                .collect();
            self.ctx = Ctx::Iface(idx);
        }
    }

    fn top_ip(&mut self, n: usize, t: &[&str]) {
        let sub = t.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        match sub.as_str() {
            "route" => self.route(n, t),
            "default-gateway" => match t.get(2).and_then(|g| g.parse::<Ipv4Addr>().ok()) {
                Some(gw) => self.cfg.routes.push(ConfigRoute {
                    destination: "0.0.0.0/0".to_string(),
                    next_hop: Some(gw.to_string()),
                    line: n,
                    ..ConfigRoute::default()
                }),
                None => self.unparsed(),
            },
            "ssh" => self.cfg.management.ssh_enabled = true,
            "authorized-managers" => self.authorized_managers = true,
            "access-list" => {
                let kind = t.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                let standard = kind == "standard";
                match (kind.as_str(), t.get(3)) {
                    ("extended" | "standard", Some(name)) => {
                        self.ctx = Ctx::Acl { name: unquote(name), standard };
                    }
                    _ => self.unparsed(),
                }
            }
            other => {
                if !KNOWN_IP.contains(&other) {
                    self.unparsed();
                }
            }
        }
    }

    fn route(&mut self, n: usize, t: &[&str]) {
        let Some(dest) = t.get(2) else {
            self.unparsed();
            return;
        };
        let (cidr, mut i) = if dest.contains('/') {
            (Some((*dest).to_string()), 3)
        } else {
            (t.get(3).and_then(|m| to_cidr(dest, m)), 4)
        };
        let Some(destination) = cidr.and_then(|c| network_of_cidr(&c)) else {
            self.unparsed();
            return;
        };
        let mut route = ConfigRoute { destination, line: n, ..ConfigRoute::default() };
        match t.get(i) {
            Some(x) if x.parse::<Ipv4Addr>().is_ok() => {
                route.next_hop = Some((*x).to_string());
                i += 1;
            }
            Some(_) => {
                route.interface = Some(t[i..].join(" "));
                self.cfg.routes.push(route);
                return;
            }
            None => {
                self.unparsed();
                return;
            }
        }
        route.metric = match t.get(i) {
            Some(d) if d.eq_ignore_ascii_case("distance") => t.get(i + 1).and_then(|v| v.parse().ok()),
            Some(v) => v.parse().ok(),
            None => None,
        };
        self.cfg.routes.push(route);
    }

    fn snmp(&mut self, n: usize, raw: &str, t: &[&str]) {
        if t.get(1).map(|s| s.eq_ignore_ascii_case("community")) != Some(true) {
            return;
        }
        // The redacted line has lost the string and the access word, so both come from the
        // raw line. Only a masked length and derived facts are kept, never the string.
        let r: Vec<&str> = raw.split_whitespace().collect();
        let Some(community) = r.get(2).map(|c| c.trim_matches('"')) else {
            self.unparsed();
            return;
        };
        let mut access = None;
        for w in &r[3..] {
            match w.to_ascii_lowercase().as_str() {
                "operator" | "ro" | "read-only" => access = Some("ro".to_string()),
                "manager" | "rw" | "read-write" => access = Some("rw".to_string()),
                _ => {}
            }
        }
        self.cfg.management.snmp_communities.push(SnmpCommunity {
            masked: mask_value(community),
            is_default: is_default_community(community),
            access,
            line: n,
        });
    }

    /// ArubaOS-Switch: `password manager user-name "admin" sha1 <hash>`.
    fn switch_password(&mut self, n: usize, raw: &str, t: &[&str]) {
        if t.len() < 2 {
            self.unparsed();
            return;
        }
        // The redactor removed the role along with the hash. The role is a fixed word, so it
        // is matched against literals rather than copied from the raw line.
        let r: Vec<String> = raw.split_whitespace().map(|w| w.to_ascii_lowercase()).collect();
        let role = match r.get(1).map(String::as_str) {
            Some("manager") => "manager",
            Some("operator") => "operator",
            _ => return,
        };
        let kind = if r.iter().any(|w| w == "sha1") {
            Some("sha1".to_string())
        } else if r.iter().any(|w| w == "sha256") {
            Some("sha256".to_string())
        } else if r.iter().any(|w| w == "plaintext") {
            Some("plain text".to_string())
        } else {
            None
        };
        if kind.as_deref() == Some("plain text") {
            self.cfg.management.weak_password_storage.push(WeakSecret {
                what: format!("{role} password"),
                reason: "The password is stored in clear text in the configuration.".to_string(),
                line: n,
            });
        }
        self.cfg.management.users.push(ConfigUser {
            name: role.to_string(),
            privilege: Some(role.to_string()),
            secret_kind: kind,
            line: n,
        });
    }

    /// AOS-CX: `user admin group administrators password ciphertext <hash>`.
    fn cx_user(&mut self, n: usize, raw: &str, t: &[&str]) {
        let Some(name) = t.get(1) else {
            self.unparsed();
            return;
        };
        let privilege = t
            .iter()
            .position(|w| w.eq_ignore_ascii_case("group"))
            .and_then(|p| t.get(p + 1))
            .map(|s| (*s).to_string());
        // The encoding word follows `password` and is dropped by the redactor; it is read
        // from the raw line only to pick one of two fixed labels.
        let r: Vec<String> = raw.split_whitespace().map(|w| w.to_ascii_lowercase()).collect();
        let kind = r
            .iter()
            .position(|w| w == "password")
            .and_then(|p| r.get(p + 1))
            .map(|w| match w.as_str() {
                "plaintext" => "plain text".to_string(),
                "ciphertext" => "ciphertext (hashed)".to_string(),
                _ => "unknown".to_string(),
            });
        if kind.as_deref() == Some("plain text") {
            self.cfg.management.weak_password_storage.push(WeakSecret {
                what: format!("user {name} password"),
                reason: "The password is stored in clear text in the configuration.".to_string(),
                line: n,
            });
        }
        self.cfg.management.users.push(ConfigUser {
            name: (*name).to_string(),
            privilege,
            secret_kind: kind,
            line: n,
        });
    }

    // ------------------------------------------------------------------ block children

    fn child(&mut self, n: usize, trimmed: &str, t: &[&str]) {
        let first = t[0].to_ascii_lowercase();
        if first == "exit" {
            return;
        }
        match self.ctx.clone() {
            Ctx::Vlan(v) => self.vlan_line(v, n, t, &first),
            Ctx::Iface(idx) => self.iface_line(&idx, n, trimmed, t, &first),
            Ctx::Acl { name, standard } => {
                let (seq, rest) = match t[0].parse::<usize>() {
                    Ok(s) => (Some(s), &t[1..]),
                    Err(_) => (None, t),
                };
                match rest.first().map(|s| s.to_ascii_lowercase()).as_deref() {
                    Some("remark") => {}
                    Some(_) => self.add_rule(n, &name, seq, rest, standard),
                    None => self.unparsed(),
                }
            }
            Ctx::Block => {}
            Ctx::None | Ctx::Banner(_) => self.unparsed(),
        }
    }

    fn add_rule(&mut self, n: usize, list: &str, seq: Option<usize>, ace: &[&str], standard: bool) {
        let Some(ace) = parse_ace(ace, standard) else {
            self.unparsed();
            return;
        };
        let count = self.acl_seen.entry(list.to_string()).or_insert(0);
        *count += 1;
        let index = seq.unwrap_or(*count);
        self.cfg.rules.push(ConfigRule {
            list: list.to_string(),
            index,
            action: ace.action,
            protocol: ace.protocol,
            source: ace.source,
            destination: ace.destination,
            ports: ace.ports,
            any_any: ace.any_any,
            line: n,
        });
    }

    fn vlan_line(&mut self, v: usize, n: usize, t: &[&str], first: &str) {
        let id = self.cfg.vlans[v].id;
        match first {
            "name" => {
                if t.len() > 1 {
                    self.cfg.vlans[v].name = Some(unquote(&t[1..].join(" ")));
                }
            }
            "untagged" | "tagged" => {
                let list = t[1..].join("");
                for port in expand_ports(&list) {
                    let p = self.ports.entry(port).or_default();
                    if p.line == 0 {
                        p.line = n;
                    }
                    if first == "tagged" {
                        p.tagged.push(id);
                    } else {
                        p.untagged.push(id);
                    }
                }
            }
            "ip" => match t.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("address") => {
                    if let Some(cidr) = parse_address(&t[2..]) {
                        let i = self.iface_index(&format!("vlan {id}"), n, true);
                        self.cfg.interfaces[i].addresses.push(cidr);
                    }
                }
                Some("access-group") => {
                    if let (Some(name), Some(dir)) = (t.get(2), t.get(3)) {
                        let i = self.iface_index(&format!("vlan {id}"), n, true);
                        match dir.to_ascii_lowercase().as_str() {
                            "in" => self.cfg.interfaces[i].acl_in = Some(unquote(name)),
                            "out" => self.cfg.interfaces[i].acl_out = Some(unquote(name)),
                            _ => self.unparsed(),
                        }
                    } else {
                        self.unparsed();
                    }
                }
                _ => {}
            },
            other => {
                if !KNOWN_VLAN.contains(&other) {
                    self.unparsed();
                }
            }
        }
    }

    fn iface_line(&mut self, idx: &[usize], n: usize, trimmed: &str, t: &[&str], first: &str) {
        match first {
            // `name` is ArubaOS-Switch, `description` is AOS-CX.
            "name" | "description" => {
                let desc = unquote(trimmed[first.len()..].trim());
                if desc.is_empty() {
                    return;
                }
                for &i in idx {
                    self.cfg.interfaces[i].description = Some(desc.clone());
                    // Once the limit is reached the work stops entirely rather than
                    // carrying on and discarding: remembering what had been seen was
                    // itself growing to millions of pairs on a wide port range.
                    if self.cfg.neighbours.len() >= crate::configs::limits::MAX_ENTRIES {
                        continue;
                    }
                    if let Some(name) = neighbour_from_description(&desc) {
                        let local = self.cfg.interfaces[i].name.clone();
                        // The same port described twice is one neighbour, not two.
                        let fresh = self
                            .seen_neighbours
                            .insert((local.clone(), name.clone()));
                        if fresh {
                            self.cfg.neighbours.push(Neighbour {
                                local_interface: local,
                                name,
                                evidence: "interface description".to_string(),
                                line: n,
                            });
                        }
                    }
                }
            }
            "disable" | "shutdown" => {
                for &i in idx {
                    self.cfg.interfaces[i].enabled = false;
                }
            }
            "enable" => {
                for &i in idx {
                    self.cfg.interfaces[i].enabled = true;
                }
            }
            "no" => match t.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("shutdown") => {
                    for &i in idx {
                        self.cfg.interfaces[i].enabled = true;
                    }
                }
                Some("routing") => self.cx_l2.extend(idx.iter().copied()),
                _ => {}
            },
            "vlan" => self.cx_vlan(idx, t),
            "ip" => match t.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("address") | Some("static") => match parse_address(&t[2..]) {
                    Some(c) => {
                        for &i in idx {
                            self.cfg.interfaces[i].addresses.push(c.clone());
                        }
                    }
                    None => {
                        // `ip address dhcp` is valid and carries no address.
                        let dynamic = t.get(2).is_some_and(|a| a.to_ascii_lowercase().starts_with("dhcp"));
                        if !dynamic {
                            self.unparsed();
                        }
                    }
                },
                _ => {}
            },
            "apply" => {
                // apply access-list ip NAME in|out
                if let (Some("access-list"), Some("ip"), Some(name), Some(dir)) = (
                    t.get(1).map(|s| s.to_ascii_lowercase()).as_deref(),
                    t.get(2).map(|s| s.to_ascii_lowercase()).as_deref(),
                    t.get(3),
                    t.get(4),
                ) {
                    for &i in idx {
                        match dir.to_ascii_lowercase().as_str() {
                            "in" => self.cfg.interfaces[i].acl_in = Some(unquote(name)),
                            "out" => self.cfg.interfaces[i].acl_out = Some(unquote(name)),
                            _ => {}
                        }
                    }
                }
            }
            "mtu" => match t.get(1).and_then(|v| v.parse::<u32>().ok()) {
                Some(v) => {
                    for &i in idx {
                        self.cfg.interfaces[i].mtu = Some(v);
                    }
                }
                None => self.unparsed(),
            },
            "speed" => {
                if t.len() > 1 {
                    for &i in idx {
                        self.cfg.interfaces[i].speed = Some(t[1..].join(" "));
                    }
                }
            }
            other => {
                if !KNOWN_IFACE.contains(&other) {
                    self.unparsed();
                }
            }
        }
    }

    /// AOS-CX: `vlan access N`, `vlan trunk native N`, `vlan trunk allowed <list|all>`.
    fn cx_vlan(&mut self, idx: &[usize], t: &[&str]) {
        match t.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("access") => match t.get(2).and_then(|v| v.parse::<u16>().ok()) {
                Some(v) => {
                    for &i in idx {
                        self.cfg.interfaces[i].access_vlan = Some(v);
                    }
                }
                None => self.unparsed(),
            },
            Some("trunk") => {
                self.cx_trunk.extend(idx.iter().copied());
                match t.get(2).map(|s| s.to_ascii_lowercase()).as_deref() {
                    Some("native") => {
                        // `vlan trunk native 1 tag` carries the native VLAN as tagged.
                        if let Some(v) = t.get(3).and_then(|v| v.parse::<u16>().ok()) {
                            for &i in idx {
                                self.cfg.interfaces[i].native_vlan = Some(v);
                            }
                        }
                    }
                    Some("allowed") => match t.get(3).map(|s| s.to_ascii_lowercase()) {
                        Some(a) if a == "all" => {
                            for &i in idx {
                                self.cfg.interfaces[i].trunk_all = true;
                            }
                        }
                        Some(list) => {
                            let ids = parse_vlan_list(&list);
                            if ids.is_empty() {
                                self.unparsed();
                            }
                            for &i in idx {
                                let cur = &mut self.cfg.interfaces[i].trunk_vlans;
                                cur.extend(ids.iter().copied());
                                cur.sort_unstable();
                                cur.dedup();
                            }
                        }
                        None => self.unparsed(),
                    },
                    _ => {}
                }
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------------ wrap-up

    fn finish(&mut self) {
        // ArubaOS-Switch: a port's mode follows from how the VLAN blocks list it.
        let ports = std::mem::take(&mut self.ports);
        for (name, p) in ports {
            let i = self.iface_index(&name, p.line, true);
            let iface = &mut self.cfg.interfaces[i];
            let mut untagged = p.untagged.clone();
            untagged.sort_unstable();
            // VLAN 1 lists every port by default, so a real assignment beats it.
            let chosen = untagged.iter().copied().find(|v| *v != 1).or_else(|| untagged.first().copied());
            if !p.tagged.is_empty() {
                let mut tagged = p.tagged.clone();
                tagged.sort_unstable();
                tagged.dedup();
                iface.mode = Some("trunk".to_string());
                iface.trunk_vlans = tagged;
                iface.native_vlan = chosen;
            } else if let Some(v) = chosen {
                iface.mode = Some("access".to_string());
                iface.access_vlan = Some(v);
            }
        }

        for i in 0..self.cfg.interfaces.len() {
            let trunk = self.cx_trunk.contains(&i);
            let l2 = self.cx_l2.contains(&i);
            let iface = &mut self.cfg.interfaces[i];
            if iface.mode.is_none() {
                if trunk {
                    iface.mode = Some("trunk".to_string());
                } else if iface.access_vlan.is_some() || l2 {
                    iface.mode = Some("access".to_string());
                } else if !iface.addresses.is_empty() {
                    iface.mode = Some("routed".to_string());
                }
            }
        }

        let svis: Vec<(u16, Vec<String>, usize)> = self
            .cfg
            .interfaces
            .iter()
            .filter_map(|f| svi_id(&f.name).map(|id| (id, f.addresses.clone(), f.line)))
            .collect();
        for (id, addrs, line) in svis {
            let idx = self.vlan_index(id, line);
            for a in addrs {
                if let Some(net) = network_of_cidr(&a) {
                    if !self.cfg.vlans[idx].subnets.contains(&net) {
                        self.cfg.vlans[idx].subnets.push(net);
                    }
                }
            }
        }
        self.cfg.vlans.sort_by_key(|v| v.id);

        // Aruba has no vty access-class. Management is treated as unrestricted when a
        // protocol is on and nothing limits who may use it: no authorised-managers list on
        // ArubaOS-Switch, no ACL applied to the management interface on AOS-CX.
        let m = &self.cfg.management;
        let exposed = m.telnet_enabled || m.ssh_enabled || m.http_enabled || m.https_enabled;
        let restricted = self.authorized_managers
            || self.cfg.interfaces.iter().any(|f| {
                (f.name == "mgmt" || f.name == "oobm") && (f.acl_in.is_some() || f.acl_out.is_some())
            });
        self.cfg.management.management_unrestricted = exposed && !restricted;
    }
}

// ---------------------------------------------------------------------- helpers

fn unquote(s: &str) -> String {
    s.trim().trim_matches('"').to_string()
}

/// `10.0.0.1 255.255.255.0`, `10.0.0.1/24`, with an optional trailing `secondary`.
fn parse_address(t: &[&str]) -> Option<String> {
    let a = t.first()?;
    match a.split_once('/') {
        Some((addr, len)) => {
            addr.parse::<Ipv4Addr>().ok()?;
            to_cidr(addr, len)
        }
        None => {
            a.parse::<Ipv4Addr>().ok()?;
            to_cidr(a, t.get(1)?)
        }
    }
}

/// Expands `1-4,A1-A2,Trk1` into individual port names. Anything unreadable is skipped.
fn expand_ports(list: &str) -> Vec<String> {
    const MAX_PORTS: usize = 1024;
    fn split(s: &str) -> Option<(&str, u32)> {
        let at = s.find(|c: char| c.is_ascii_digit())?;
        let (prefix, digits) = s.split_at(at);
        Some((prefix, digits.parse().ok()?))
    }
    let mut out = Vec::new();
    for part in list.split(',') {
        let part = part.trim();
        if part.is_empty() || out.len() >= MAX_PORTS {
            continue;
        }
        match part.split_once('-') {
            Some((a, b)) => {
                let (Some((pa, na)), Some(split_b)) = (split(a), split(b).or_else(|| b.parse().ok().map(|v| ("", v)))) else {
                    continue;
                };
                let (pb, nb) = split_b;
                if (pb.is_empty() || pb == pa) && nb >= na && nb - na < 512 {
                    for v in na..=nb {
                        if out.len() < MAX_PORTS {
                            out.push(format!("{pa}{v}"));
                        }
                    }
                }
            }
            None => {
                if part.chars().any(|c| c.is_ascii_digit()) {
                    out.push(part.to_string());
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ArubaOS-Switch (ProCurve) style. Every credential is invented.
    const SWITCH: &str = "\
; J9773A Configuration Editor; Created on release #YA.16.10.0003
; Ver #0e:01.1f.f8
hostname \"aruba-sw-1\"
module 1 type J9773A
trunk 23-24 Trk1 LACP
snmp-server community \"public\" operator
snmp-server community \"fake-community-value\" manager unrestricted
ip default-gateway 10.0.1.254
ip route 172.16.0.0 255.255.0.0 10.0.1.1
ip ssh
telnet-server
web-management plaintext
password manager user-name \"admin\" sha1 0123456789abcdef0123456789abcdef01234567
password operator user-name \"viewer\" plaintext example-not-a-real-password
vlan 1
   name \"DEFAULT_VLAN\"
   untagged 1-8
   ip address dhcp-bootp
   exit
vlan 10
   name \"Users\"
   untagged 1-4
   tagged Trk1
   ip address 10.0.10.1 255.255.255.0
   ip access-group \"EDGE-IN\" in
   exit
vlan 20
   name \"Servers\"
   untagged 5-6
   tagged Trk1
   exit
interface 1
   name \"Uplink to core-sw1\"
   disable
   exit
ip access-list extended \"EDGE-IN\"
   10 permit tcp 10.0.10.0 0.0.0.255 host 10.0.20.5 eq 443
   20 deny udp any any eq 161
   30 permit ip any any
   exit
oobm
   ip address 192.168.100.5/24
   exit
";

    /// AOS-CX style.
    const CX: &str = "\
!Version ArubaOS-CX FL.10.08.0001
!export-password: default
hostname cx-core-1
user admin group administrators password ciphertext AQBapexamplenotarealhashvalue
user ops group operators password plaintext example-not-a-real-password
ntp server 10.0.0.9
ssh server vrf mgmt
https-server vrf mgmt
telnet server vrf mgmt
access-list ip EDGE-IN
    10 permit tcp 10.0.10.0/24 10.0.20.5/32 eq 443
    20 permit any any any
vlan 1
vlan 10
    name Users
vlan 20
    name Servers
interface mgmt
    no shutdown
    ip static 192.168.100.5/24
interface lag 1
    no shutdown
    no routing
    vlan trunk native 1
    vlan trunk allowed 10,20
interface 1/1/1
    no shutdown
    description Uplink to core-sw1
    no routing
    vlan trunk native 1
    vlan trunk allowed all
interface 1/1/2
    no shutdown
    no routing
    vlan access 10
interface 1/1/3
    description unused
interface vlan 10
    ip address 10.0.10.1/24
    apply access-list ip EDGE-IN in
ip route 0.0.0.0/0 10.0.0.1
";

    const CISCO: &str = "\
version 15.2
service timestamps debug datetime msec
hostname campus-sw1
spanning-tree mode rapid-pvst
interface GigabitEthernet1/0/1
 description uplink to aruba-ap-1
 switchport mode trunk
line vty 0 4
 transport input ssh
";

    fn sw() -> DeviceConfig {
        Aruba.parse(SWITCH).expect("fixture parses")
    }

    fn cx() -> DeviceConfig {
        Aruba.parse(CX).expect("fixture parses")
    }

    fn iface<'a>(c: &'a DeviceConfig, name: &str) -> &'a ConfigInterface {
        c.interfaces.iter().find(|i| i.name == name).expect("interface present")
    }

    #[test]
    fn detects_both_dialects_strongly() {
        assert_eq!(Aruba.detect(SWITCH), Confidence::Strong);
        assert_eq!(Aruba.detect(CX), Confidence::Strong);
    }

    #[test]
    fn detects_weakly_on_one_marker() {
        assert_eq!(Aruba.detect("vlan 1\n   untagged 1-24\n"), Confidence::Weak);
        assert_eq!(Aruba.detect("hostname x\n; ArubaOS thing\n"), Confidence::Weak);
    }

    #[test]
    fn rejects_unrelated_text() {
        assert_eq!(Aruba.detect("milk\neggs\n"), Confidence::No);
        assert_eq!(Aruba.detect(""), Confidence::No);
        assert_eq!(Aruba.detect("<?xml version=\"1.0\"?><config/>"), Confidence::No);
    }

    #[test]
    fn a_cisco_file_never_scores_strong_as_aruba() {
        // Even a Cisco description that mentions an Aruba device is only one marker.
        assert_ne!(Aruba.detect(CISCO), Confidence::Strong);
        assert_eq!(
            Aruba.detect("vlan 10\n name Users\ninterface Vlan10\n ip address 10.0.0.1 255.255.255.0\n"),
            Confidence::No
        );
    }

    #[test]
    fn the_cisco_parser_does_not_claim_an_aruba_file_strongly() {
        use super::super::cisco::CiscoIos;
        assert_ne!(CiscoIos.detect(SWITCH), Confidence::Strong);
        assert_ne!(CiscoIos.detect(CX), Confidence::Strong);
    }

    #[test]
    fn reads_switch_identity() {
        let c = sw();
        assert_eq!(c.hostname.as_deref(), Some("aruba-sw-1"));
        assert_eq!(c.vendor.as_deref(), Some("Aruba"));
        assert_eq!(c.os_version.as_deref(), Some("YA.16.10.0003"));
        assert_eq!(c.model.as_deref(), Some("J9773A"));
        assert_eq!(c.format, "aruba");
    }

    #[test]
    fn reads_cx_identity() {
        let c = cx();
        assert_eq!(c.hostname.as_deref(), Some("cx-core-1"));
        assert_eq!(c.os_version.as_deref(), Some("FL.10.08.0001"));
    }

    #[test]
    fn switch_ports_become_access_or_trunk_from_vlan_membership() {
        let c = sw();
        let p1 = iface(&c, "1");
        assert_eq!(p1.mode.as_deref(), Some("access"));
        assert_eq!(p1.access_vlan, Some(10), "a real assignment beats the default VLAN");
        assert!(!p1.enabled, "`disable` shuts the port");
        assert_eq!(iface(&c, "5").access_vlan, Some(20));
        let trk = iface(&c, "Trk1");
        assert_eq!(trk.mode.as_deref(), Some("trunk"));
        assert_eq!(trk.trunk_vlans, vec![10, 20]);
        assert!(!trk.trunk_all);
        assert_eq!(iface(&c, "7").access_vlan, Some(1));
    }

    #[test]
    fn switch_vlans_take_names_and_subnets() {
        let c = sw();
        let v10 = c.vlans.iter().find(|v| v.id == 10).expect("vlan 10");
        assert_eq!(v10.name.as_deref(), Some("Users"));
        assert_eq!(v10.subnets, vec!["10.0.10.0/24"]);
        let svi = iface(&c, "vlan 10");
        assert_eq!(svi.addresses, vec!["10.0.10.1/24"]);
        assert_eq!(svi.acl_in.as_deref(), Some("EDGE-IN"));
        assert_eq!(svi.mode.as_deref(), Some("routed"));
        let v1 = c.vlans.iter().find(|v| v.id == 1).expect("vlan 1");
        assert!(v1.subnets.is_empty(), "dhcp-bootp carries no address");
        assert_eq!(iface(&c, "oobm").addresses, vec!["192.168.100.5/24"]);
    }

    #[test]
    fn cx_interfaces_read_trunk_access_and_routed() {
        let c = cx();
        let lag = iface(&c, "lag 1");
        assert_eq!(lag.mode.as_deref(), Some("trunk"));
        assert_eq!(lag.trunk_vlans, vec![10, 20]);
        assert_eq!(lag.native_vlan, Some(1));
        assert!(lag.enabled);
        let up = iface(&c, "1/1/1");
        assert_eq!(up.mode.as_deref(), Some("trunk"));
        assert!(up.trunk_all);
        let acc = iface(&c, "1/1/2");
        assert_eq!(acc.mode.as_deref(), Some("access"));
        assert_eq!(acc.access_vlan, Some(10));
        assert!(!iface(&c, "1/1/3").enabled, "AOS-CX ports are down without `no shutdown`");
        let svi = iface(&c, "vlan 10");
        assert!(svi.enabled);
        assert_eq!(svi.addresses, vec!["10.0.10.1/24"]);
        assert_eq!(svi.acl_in.as_deref(), Some("EDGE-IN"));
        assert_eq!(iface(&c, "mgmt").addresses, vec!["192.168.100.5/24"]);
    }

    #[test]
    fn cx_vlans_take_names_and_svi_subnets() {
        let c = cx();
        let v10 = c.vlans.iter().find(|v| v.id == 10).expect("vlan 10");
        assert_eq!(v10.name.as_deref(), Some("Users"));
        assert_eq!(v10.subnets, vec!["10.0.10.0/24"]);
    }

    #[test]
    fn reads_routes_in_both_dialects() {
        let s = sw();
        assert_eq!(s.routes.len(), 2);
        assert!(s.routes.iter().any(|r| r.destination == "0.0.0.0/0" && r.next_hop.as_deref() == Some("10.0.1.254")));
        assert!(s.routes.iter().any(|r| r.destination == "172.16.0.0/16"));
        let c = cx();
        assert_eq!(c.routes[0].destination, "0.0.0.0/0");
        assert_eq!(c.routes[0].next_hop.as_deref(), Some("10.0.0.1"));
    }

    #[test]
    fn reads_neighbours_from_descriptions() {
        for c in [sw(), cx()] {
            assert_eq!(c.neighbours.len(), 1);
            assert_eq!(c.neighbours[0].name, "core-sw1");
            assert_eq!(c.neighbours[0].evidence, "interface description");
        }
    }

    #[test]
    fn reads_acl_rules_including_any_any() {
        let s = sw();
        let r: Vec<_> = s.rules.iter().filter(|r| r.list == "EDGE-IN").collect();
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].index, 10);
        assert_eq!(r[0].source.as_deref(), Some("10.0.10.0/24"));
        assert_eq!(r[0].destination.as_deref(), Some("10.0.20.5/32"));
        assert!(!r[0].any_any);
        assert!(r[2].any_any);
        assert_eq!(r[2].action, "permit");
        let c = cx();
        assert_eq!(c.rules.len(), 2);
        assert_eq!(c.rules[0].source.as_deref(), Some("10.0.10.0/24"));
        assert_eq!(c.rules[0].ports.as_deref(), Some("dst eq 443"));
        assert!(c.rules[1].any_any);
    }

    #[test]
    fn separates_default_and_custom_snmp_communities() {
        let s = &sw().management.snmp_communities;
        assert_eq!(s.len(), 2);
        assert!(s[0].is_default);
        assert_eq!(s[0].access.as_deref(), Some("ro"));
        assert!(!s[1].is_default);
        assert_eq!(s[1].access.as_deref(), Some("rw"));
        assert_eq!(s[1].masked.chars().count(), "fake-community-value".len());
    }

    #[test]
    fn reads_management_exposure() {
        let m = sw().management;
        assert!(m.telnet_enabled && m.ssh_enabled && m.http_enabled);
        assert!(m.management_unrestricted);
        let m = cx().management;
        assert!(m.telnet_enabled && m.ssh_enabled && m.https_enabled);
    }

    #[test]
    fn an_authorised_managers_list_counts_as_a_restriction() {
        let c = Aruba
            .parse("; J9773A Configuration Editor; Created on release #YA.16.10.0003\nip ssh\nip authorized-managers 10.0.0.0 255.255.255.0 access manager\n")
            .expect("parses");
        assert!(c.management.ssh_enabled);
        assert!(!c.management.management_unrestricted);
    }

    #[test]
    fn reads_accounts_without_their_secrets() {
        let s = sw().management;
        assert_eq!(s.users.len(), 2);
        assert_eq!(s.users[0].name, "manager");
        assert_eq!(s.users[0].secret_kind.as_deref(), Some("sha1"));
        assert_eq!(s.users[1].secret_kind.as_deref(), Some("plain text"));
        assert!(s.weak_password_storage.iter().any(|w| w.reason.contains("clear text")));
        let c = cx().management;
        let admin = c.users.iter().find(|u| u.name == "admin").expect("admin");
        assert_eq!(admin.privilege.as_deref(), Some("administrators"));
        assert_eq!(admin.secret_kind.as_deref(), Some("ciphertext (hashed)"));
        let ops = c.users.iter().find(|u| u.name == "ops").expect("ops");
        assert_eq!(ops.secret_kind.as_deref(), Some("plain text"));
        assert_eq!(c.weak_password_storage.len(), 1);
    }

    #[test]
    fn no_secret_value_survives_into_the_parsed_config() {
        for (label, c) in [("switch", sw()), ("cx", cx())] {
            let json = serde_json::to_string(&c).expect("serialises");
            for secret in [
                "example-not-a-real-password",
                "fake-community-value",
                "0123456789abcdef0123456789abcdef01234567",
                "AQBapexamplenotarealhashvalue",
            ] {
                assert!(!json.contains(secret), "{secret} leaked into the {label} config");
            }
        }
    }

    #[test]
    fn counts_unrecognised_lines_but_not_blanks_or_comments() {
        let c = Aruba
            .parse("; comment\n\nhostname \"x\"\nfrobnicate widgets\nvlan 5\n   gizmo on\n")
            .expect("parses");
        assert_eq!(c.unparsed_lines, 2);
    }

    #[test]
    fn the_fixtures_are_fully_understood() {
        assert_eq!(sw().unparsed_lines, 0);
        assert_eq!(cx().unparsed_lines, 0);
    }

    #[test]
    fn malformed_lines_are_skipped_not_fatal() {
        let junk = "hostname\nvlan\nvlan abc\nvlan 99999\ninterface\nip route\nip route 1.2.3.4\n\
                    ip route 999.1.1.1 255.0.0.0 1.1.1.1\nuser\nsnmp-server community\npassword\n\
                    access-list\naccess-list ip\nvlan 10\n   untagged ,,-,\n   tagged 5-2\n   ip address\n   \
                    ip address 1.1.1.1 255.0.255.0\ninterface 1/1/1\n    vlan access x\n    mtu big\n    ip address 300.1.1.1/24\n";
        let c = Aruba.parse(junk).expect("must not fail on junk");
        assert!(c.unparsed_lines > 0);
        assert!(c.routes.is_empty());
    }

    #[test]
    fn port_lists_expand_ranges_and_prefixes() {
        assert_eq!(expand_ports("1-3,5"), vec!["1", "2", "3", "5"]);
        assert_eq!(expand_ports("A1-A3,Trk1"), vec!["A1", "A2", "A3", "Trk1"]);
        assert!(expand_ports("5-2").is_empty());
        assert!(expand_ports("all").is_empty());
    }
}
