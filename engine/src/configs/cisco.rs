//! Cisco IOS, IOS-XE and NX-OS `show running-config` text.
//!
//! The format is line-oriented with indentation marking children of a block, so the
//! parser keeps one "current block" and reads each indented line against it. Every line is
//! passed through [`redact`] before anything is stored, so a credential never reaches the
//! parsed configuration. The one exception is SNMP communities: the redactor removes the
//! value, but its length and whether it is a documented default are the whole point of the
//! finding, so those two facts (never the string) are taken from the raw line.

use super::secrets::{mask_value, redact};
use super::{
    is_default_community, mask_to_prefix, network_of_cidr, to_cidr, ConfigInterface, ConfigParser,
    ConfigRoute, ConfigRule, ConfigUser, ConfigVlan, Confidence, DeviceConfig, DhcpPool,
    ManagementLine, Neighbour, SnmpCommunity, WeakSecret,
};
use std::collections::{BTreeSet, HashMap};
use std::net::Ipv4Addr;

pub struct CiscoIos;

/// Top-level commands that are understood as housekeeping with no field to hold them.
/// Counting them as parsed keeps `unparsed_lines` meaning "genuinely not understood".
const KNOWN_TOP: &[&str] = &[
    "service", "spanning-tree", "ntp", "logging", "clock", "aaa", "errdisable", "udld", "vtp",
    "lldp", "cdp", "ipv6", "boot", "memory", "license", "switch", "power", "system", "mls",
    "end", "exit", "cts", "tacacs-server", "radius-server", "mac", "mac-address-table",
    "platform", "hw-module", "fabric", "track", "building", "current", "using", "show",
    "enable", "no", "ethernet", "monitor", "vrf", "boot-start-marker", "boot-end-marker",
    "diagnostic", "network-clock", "port-channel", "snmp", "terminal", "role", "rmon",
    "ssh", "telnet", "cfs", "hardware", "install", "copp", "feature",
];

/// Top-level commands that open a block whose children are recognised but not extracted.
const KNOWN_BLOCK: &[&str] = &[
    "crypto", "archive", "control-plane", "redundancy", "call-home", "key", "tacacs", "radius",
    "license", "stack-power",
];

/// `ip ...` top-level commands that need no field.
const KNOWN_IP: &[&str] = &[
    "ssh", "domain", "domain-name", "domain-lookup", "name-server", "classless", "cef",
    "routing", "subnet-zero", "forward-protocol", "tftp", "multicast-routing", "igmp", "arp",
    "source-route", "sla", "bootp", "finger", "scp", "tcp", "icmp", "telnet", "radius",
    "device", "dhcp", "nbar", "flow-export", "flow-cache", "sticky-arp", "verify", "options",
    "pim", "prefix-list", "community-list", "as-path", "vrf", "msdp", "mroute", "route-cache",
];

/// Interface children that are understood and carry nothing the model has a field for.
const KNOWN_IFACE: &[&str] = &[
    "duplex", "spanning-tree", "channel-group", "load-interval", "storm-control", "mls", "cdp",
    "lldp", "power", "standby", "vrrp", "service-policy", "authentication", "dot1x", "mab",
    "srr-queue", "auto", "negotiation", "bandwidth", "delay", "carrier-delay", "ipv6",
    "encapsulation", "vrf", "logging", "snmp", "keepalive", "queue-set", "priority-queue",
    "udld", "macro", "tx-queue", "rate-limit", "flowcontrol", "media-type", "channel-protocol",
    "ntp", "bfd", "isis", "ospfv3", "hold-queue", "exit", "no", "end", "inherit", "vpc",
    "vlan", "private-vlan", "lacp", "lag", "fex", "beacon", "link", "medium", "cfs", "mac-address",
];

const KNOWN_IP_IFACE: &[&str] = &[
    "helper-address", "ospf", "pim", "flow", "proxy-arp", "redirects", "unreachables",
    "verify", "route-cache", "directed-broadcast", "igmp", "nat", "dhcp", "arp", "rip",
    "summary-address", "policy", "tcp", "mroute-cache", "access-group", "address", "port",
    "router", "authentication", "hold-time", "mtu", "unnumbered", "vrf", "split-horizon",
];

#[derive(Clone)]
enum Ctx {
    None,
    Interface(usize),
    Vlan(Vec<usize>),
    /// `Some` for a vty line that is recorded; `None` for console/aux, which are not.
    Vty(Option<usize>),
    Acl { name: String, standard: bool },
    Dhcp(usize),
    /// A block whose children are understood but not extracted.
    Block,
    Banner(String),
}

struct Builder {
    cfg: DeviceConfig,
    ctx: Ctx,
    vlan_at: HashMap<u16, usize>,
    acl_seen: HashMap<String, usize>,
    /// Trunks that said `allowed vlan none`, which must not be read as "carries everything".
    trunk_none: BTreeSet<usize>,
    enable_secret: bool,
    /// Line and whether it was already reported as type 7.
    enable_password: Option<(usize, bool)>,
}

impl ConfigParser for CiscoIos {
    fn format(&self) -> &'static str {
        "cisco-ios"
    }

    fn label(&self) -> &'static str {
        "Cisco IOS / IOS-XE / NX-OS"
    }

    fn detect(&self, text: &str) -> Confidence {
        let mut service = false;
        let mut version = false;
        let mut iface = false;
        let mut switchport = false;
        let mut vty = false;
        let mut stp = false;
        for line in text.lines() {
            let l = line.trim();
            if l.starts_with("version 1") || l.starts_with("version 2") {
                version = true;
            } else if l.starts_with("service timestamps") {
                service = true;
            } else if let Some(rest) = l.strip_prefix("interface ") {
                if ["GigabitEthernet", "FastEthernet", "TenGigabitEthernet", "Ethernet1/"]
                    .iter()
                    .any(|p| rest.starts_with(p))
                {
                    iface = true;
                }
            } else if l.starts_with("switchport mode") {
                switchport = true;
            } else if l.starts_with("line vty") {
                vty = true;
            } else if l.starts_with("spanning-tree mode") {
                stp = true;
            }
        }
        let hits = [service, version, iface, switchport, vty, stp]
            .iter()
            .filter(|b| **b)
            .count();
        match hits {
            0 => Confidence::No,
            1 | 2 => Confidence::Weak,
            _ => Confidence::Strong,
        }
    }

    fn parse(&self, text: &str) -> anyhow::Result<DeviceConfig> {
        let mut b = Builder {
            cfg: DeviceConfig {
                format: self.format().to_string(),
                vendor: Some("Cisco".to_string()),
                ..DeviceConfig::default()
            },
            ctx: Ctx::None,
            vlan_at: HashMap::new(),
            acl_seen: HashMap::new(),
            trunk_none: BTreeSet::new(),
            enable_secret: false,
            enable_password: None,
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
        // Banner text is free prose and may contain anything, so it is skipped unread.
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
        if trimmed.starts_with('!') {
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

    // ------------------------------------------------------------------ top level

    fn top(&mut self, n: usize, raw: &str, trimmed: &str, t: &[&str]) {
        let first = t[0].to_ascii_lowercase();
        match first.as_str() {
            "hostname" => match t.get(1) {
                Some(h) => self.cfg.hostname = Some(unquote(h)),
                None => self.unparsed(),
            },
            "version" => match t.get(1) {
                Some(v) => self.cfg.os_version = Some((*v).to_string()),
                None => self.unparsed(),
            },
            "interface" => {
                if t.len() < 2 {
                    self.unparsed();
                    return;
                }
                self.cfg.interfaces.push(ConfigInterface {
                    name: t[1..].join(" "),
                    enabled: true,
                    line: n,
                    ..ConfigInterface::default()
                });
                self.ctx = Ctx::Interface(self.cfg.interfaces.len() - 1);
            }
            "vlan" => self.vlan_header(n, t),
            "line" => self.line_header(n, t),
            "ip" => self.top_ip(n, t),
            "access-list" => self.numbered_acl(n, t),
            "snmp-server" => self.snmp(n, raw, t),
            "username" => self.username(n, t),
            "enable" => self.enable(n, t),
            "banner" => self.banner(trimmed),
            "feature" => {
                if t.get(1).map(|s| s.eq_ignore_ascii_case("telnet")) == Some(true) {
                    self.cfg.management.telnet_enabled = true;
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

    fn top_ip(&mut self, n: usize, t: &[&str]) {
        let sub = t.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        match sub.as_str() {
            "route" => self.route(n, t),
            "access-list" => {
                let kind = t.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                let (name, standard) = match kind.as_str() {
                    "extended" => (t.get(3), false),
                    "standard" => (t.get(3), true),
                    // NX-OS writes `ip access-list NAME` with no type word.
                    _ => (t.get(2), false),
                };
                match name {
                    Some(name) => {
                        self.ctx = Ctx::Acl { name: unquote(name), standard };
                    }
                    None => self.unparsed(),
                }
            }
            "http" => match t.get(2).map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("server") => self.cfg.management.http_enabled = true,
                Some("secure-server") => self.cfg.management.https_enabled = true,
                _ => {}
            },
            "default-gateway" => match t.get(2).and_then(|g| g.parse::<Ipv4Addr>().ok()) {
                Some(gw) => self.cfg.routes.push(ConfigRoute {
                    destination: "0.0.0.0/0".to_string(),
                    next_hop: Some(gw.to_string()),
                    line: n,
                    ..ConfigRoute::default()
                }),
                None => self.unparsed(),
            },
            "dhcp" => {
                if t.get(2).map(|s| s.eq_ignore_ascii_case("pool")) == Some(true) {
                    self.cfg.dhcp_pools.push(DhcpPool {
                        name: t.get(3).map(|s| unquote(s)),
                        line: n,
                        ..DhcpPool::default()
                    });
                    self.ctx = Ctx::Dhcp(self.cfg.dhcp_pools.len() - 1);
                }
            }
            other => {
                if !KNOWN_IP.contains(&other) {
                    self.unparsed();
                }
            }
        }
    }

    fn vlan_header(&mut self, n: usize, t: &[&str]) {
        let Some(arg) = t.get(1) else {
            self.unparsed();
            return;
        };
        if matches!(
            arg.to_ascii_lowercase().as_str(),
            "internal" | "dot1q" | "configuration" | "access-map" | "filter" | "group"
        ) {
            return;
        }
        let ids = parse_vlan_list(arg);
        if ids.is_empty() {
            self.unparsed();
            return;
        }
        let mut idx = Vec::new();
        for id in ids {
            idx.push(self.vlan_index(id, n));
        }
        self.ctx = Ctx::Vlan(idx);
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

    fn line_header(&mut self, n: usize, t: &[&str]) {
        let kind = t.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        if kind == "vty" {
            self.cfg.management.lines.push(ManagementLine {
                name: t[1..].join(" "),
                transports: Vec::new(),
                has_access_class: false,
                has_login: false,
                line: n,
            });
            self.ctx = Ctx::Vty(Some(self.cfg.management.lines.len() - 1));
        } else {
            // Console and aux lines are not network-reachable, so they are not reported.
            self.ctx = Ctx::Vty(None);
        }
    }

    fn banner(&mut self, trimmed: &str) {
        if let Some(delim) = banner_delimiter(trimmed) {
            self.ctx = Ctx::Banner(delim);
        }
    }

    fn route(&mut self, n: usize, t: &[&str]) {
        // ip route <dest> <mask|/len> <next-hop | interface [next-hop]> [distance]
        let Some(dest) = t.get(2) else {
            self.unparsed();
            return;
        };
        if dest.eq_ignore_ascii_case("vrf") {
            self.unparsed();
            return;
        }
        let (cidr, next) = if dest.contains('/') {
            (Some((*dest).to_string()), 3)
        } else {
            (t.get(3).and_then(|m| to_cidr(dest, m)), 4)
        };
        let Some(destination) = cidr.and_then(|c| network_of_cidr(&c)) else {
            self.unparsed();
            return;
        };
        let mut route = ConfigRoute { destination, line: n, ..ConfigRoute::default() };
        let mut i = next;
        match t.get(i) {
            Some(x) if x.parse::<Ipv4Addr>().is_ok() => {
                route.next_hop = Some((*x).to_string());
                i += 1;
            }
            Some(x) => {
                route.interface = Some((*x).to_string());
                i += 1;
                if let Some(h) = t.get(i).filter(|h| h.parse::<Ipv4Addr>().is_ok()) {
                    route.next_hop = Some((*h).to_string());
                    i += 1;
                }
            }
            None => {
                self.unparsed();
                return;
            }
        }
        // Cisco's trailing number is an administrative distance; it is the closest thing to
        // a metric that the shared model has.
        route.metric = t.get(i).and_then(|d| d.parse().ok());
        self.cfg.routes.push(route);
    }

    fn numbered_acl(&mut self, n: usize, t: &[&str]) {
        let (Some(list), Some(action)) = (t.get(1), t.get(2)) else {
            self.unparsed();
            return;
        };
        if action.eq_ignore_ascii_case("remark") {
            return;
        }
        let standard = list
            .parse::<u32>()
            .map(|v| (1..=99).contains(&v) || (1300..=1999).contains(&v))
            .unwrap_or(false);
        self.add_rule(n, list, None, &t[2..], standard);
    }

    fn add_rule(&mut self, n: usize, list: &str, seq: Option<usize>, ace_tokens: &[&str], standard: bool) {
        let Some(ace) = parse_ace(ace_tokens, standard) else {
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

    fn snmp(&mut self, n: usize, raw: &str, t: &[&str]) {
        if t.get(1).map(|s| s.eq_ignore_ascii_case("community")) != Some(true) {
            return;
        }
        // The redacted line has lost the string and the access word, so both come from the
        // raw line. Only a masked length and two derived facts are kept.
        let r: Vec<&str> = raw.split_whitespace().collect();
        let Some(community) = r.get(2).map(|c| c.trim_matches('"')) else {
            self.unparsed();
            return;
        };
        let mut access = None;
        for w in &r[3..] {
            match w.to_ascii_lowercase().as_str() {
                "ro" | "network-operator" => access = Some("ro".to_string()),
                "rw" | "network-admin" => access = Some("rw".to_string()),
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

    fn username(&mut self, n: usize, t: &[&str]) {
        let Some(name) = t.get(1) else {
            self.unparsed();
            return;
        };
        let privilege = t
            .iter()
            .position(|w| w.eq_ignore_ascii_case("privilege"))
            .and_then(|p| t.get(p + 1))
            .map(|s| (*s).to_string());
        let kind = secret_kind(t, &["password", "secret", "nopassword"]);
        match kind.as_deref() {
            Some("type 7") => self.cfg.management.weak_password_storage.push(WeakSecret {
                what: format!("username {name} password"),
                reason: TYPE7_REASON.to_string(),
                line: n,
            }),
            Some("plain text") => self.cfg.management.weak_password_storage.push(WeakSecret {
                what: format!("username {name} password"),
                reason: PLAIN_REASON.to_string(),
                line: n,
            }),
            _ => {}
        }
        self.cfg.management.users.push(ConfigUser {
            name: (*name).to_string(),
            privilege,
            secret_kind: kind,
            line: n,
        });
    }

    fn enable(&mut self, n: usize, t: &[&str]) {
        match t.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("secret") => self.enable_secret = true,
            Some("password") => {
                let kind = secret_kind(t, &["password"]);
                let type7 = kind.as_deref() == Some("type 7");
                if type7 {
                    self.cfg.management.weak_password_storage.push(WeakSecret {
                        what: "enable password".to_string(),
                        reason: TYPE7_REASON.to_string(),
                        line: n,
                    });
                }
                self.enable_password = Some((n, type7));
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------------ block children

    fn child(&mut self, n: usize, trimmed: &str, t: &[&str]) {
        match self.ctx.clone() {
            Ctx::Interface(i) => self.iface_line(i, n, trimmed, t),
            Ctx::Vlan(ids) => {
                let first = t[0].to_ascii_lowercase();
                match first.as_str() {
                    "name" => {
                        // A range such as `vlan 10,20` cannot share one name, so it is skipped.
                        if let (1, Some(name)) = (ids.len(), t.get(1)) {
                            self.cfg.vlans[ids[0]].name = Some(unquote(name));
                        }
                    }
                    "state" | "shutdown" | "no" | "remote-span" | "private-vlan" | "media"
                    | "mtu" | "exit" | "mode" | "ip" | "ipv6" => {}
                    _ => self.unparsed(),
                }
            }
            Ctx::Vty(Some(i)) => self.vty_line(i, n, t),
            Ctx::Vty(None) | Ctx::Block => {}
            Ctx::Acl { name, standard } => {
                let (seq, rest) = match t[0].parse::<usize>() {
                    Ok(s) => (Some(s), &t[1..]),
                    Err(_) => (None, t),
                };
                match rest.first().map(|s| s.to_ascii_lowercase()).as_deref() {
                    Some("remark") | Some("exit") => {}
                    Some(_) => self.add_rule(n, &name, seq, rest, standard),
                    None => self.unparsed(),
                }
            }
            Ctx::Dhcp(i) => {
                let first = t[0].to_ascii_lowercase();
                match first.as_str() {
                    "network" => {
                        let net = t
                            .get(1)
                            .zip(t.get(2))
                            .and_then(|(a, m)| to_cidr(a, m))
                            .and_then(|c| network_of_cidr(&c));
                        match net {
                            Some(c) => self.cfg.dhcp_pools[i].subnet = Some(c),
                            None => self.unparsed(),
                        }
                    }
                    "default-router" => {
                        self.cfg.dhcp_pools[i].gateway = t.get(1).map(|s| (*s).to_string());
                    }
                    "dns-server" => {
                        self.cfg.dhcp_pools[i].dns = t[1..].iter().map(|s| (*s).to_string()).collect();
                    }
                    "lease" | "domain-name" | "option" | "netbios-name-server"
                    | "netbios-node-type" | "client-identifier" | "hardware-address" | "host"
                    | "next-server" | "bootfile" | "import" | "exit" | "remark" => {}
                    _ => self.unparsed(),
                }
            }
            Ctx::None | Ctx::Banner(_) => self.unparsed(),
        }
    }

    fn vty_line(&mut self, i: usize, n: usize, t: &[&str]) {
        let first = t[0].to_ascii_lowercase();
        match first.as_str() {
            "transport" => {
                if t.get(1).map(|s| s.eq_ignore_ascii_case("input")) == Some(true) {
                    for w in &t[2..] {
                        let w = w.to_ascii_lowercase();
                        if w == "telnet" || w == "all" {
                            self.cfg.management.telnet_enabled = true;
                        }
                        if w == "ssh" || w == "all" {
                            self.cfg.management.ssh_enabled = true;
                        }
                        self.cfg.management.lines[i].transports.push(w);
                    }
                }
            }
            "access-class" => self.cfg.management.lines[i].has_access_class = true,
            "login" => self.cfg.management.lines[i].has_login = true,
            "no" => {
                if t.get(1).map(|s| s.eq_ignore_ascii_case("login")) == Some(true) {
                    self.cfg.management.lines[i].has_login = false;
                }
            }
            "password" => {
                // The line-level password has no account name, so the line stands in for one.
                let kind = secret_kind(t, &["password"]);
                let what = format!("line {} password", self.cfg.management.lines[i].name);
                match kind.as_deref() {
                    Some("type 7") => self.cfg.management.weak_password_storage.push(WeakSecret {
                        what,
                        reason: TYPE7_REASON.to_string(),
                        line: n,
                    }),
                    Some("plain text") => self.cfg.management.weak_password_storage.push(WeakSecret {
                        what,
                        reason: PLAIN_REASON.to_string(),
                        line: n,
                    }),
                    _ => {}
                }
            }
            "exec-timeout" | "logging" | "length" | "width" | "privilege" | "session-timeout"
            | "absolute-timeout" | "history" | "escape-character" | "terminal-type"
            | "flowcontrol" | "speed" | "stopbits" | "motd-banner" | "exec-banner"
            | "authorization" | "accounting" | "ipv6" | "rotary" | "exit" | "timeout" => {}
            _ => self.unparsed(),
        }
    }

    fn iface_line(&mut self, i: usize, n: usize, trimmed: &str, t: &[&str]) {
        let first = t[0].to_ascii_lowercase();
        match first.as_str() {
            "description" => {
                let desc = trimmed["description".len()..].trim();
                if desc.is_empty() {
                    return;
                }
                self.cfg.interfaces[i].description = Some(desc.to_string());
                if let Some(name) = neighbour_from_description(desc) {
                    let local = self.cfg.interfaces[i].name.clone();
                    self.cfg.neighbours.push(Neighbour {
                        local_interface: local,
                        name,
                        evidence: "interface description".to_string(),
                        line: n,
                    });
                }
            }
            "shutdown" => self.cfg.interfaces[i].enabled = false,
            "no" => match t.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("shutdown") => self.cfg.interfaces[i].enabled = true,
                Some("switchport") if t.len() == 2 => {
                    self.cfg.interfaces[i].mode = Some("routed".to_string());
                }
                _ => {}
            },
            "mtu" => match t.get(1).and_then(|v| v.parse::<u32>().ok()) {
                Some(v) => self.cfg.interfaces[i].mtu = Some(v),
                None => self.unparsed(),
            },
            "speed" => {
                if t.len() > 1 {
                    self.cfg.interfaces[i].speed = Some(t[1..].join(" "));
                }
            }
            "ip" => self.iface_ip(i, t),
            "switchport" => self.switchport(i, t),
            other => {
                if !KNOWN_IFACE.contains(&other) {
                    self.unparsed();
                }
            }
        }
        let _ = n;
    }

    fn iface_ip(&mut self, i: usize, t: &[&str]) {
        let sub = t.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        match sub.as_str() {
            "address" => {
                let Some(a) = t.get(2) else {
                    self.unparsed();
                    return;
                };
                if matches!(a.to_ascii_lowercase().as_str(), "dhcp" | "negotiated") {
                    return;
                }
                // IOS writes `A M`; NX-OS writes `A/len`.
                let cidr = match a.split_once('/') {
                    Some((addr, len)) => to_cidr(addr, len),
                    None => t.get(3).and_then(|m| to_cidr(a, m)),
                };
                match cidr {
                    Some(c) => self.cfg.interfaces[i].addresses.push(c),
                    None => self.unparsed(),
                }
            }
            "access-group" | "port" => {
                // NX-OS: `ip port access-group NAME in`.
                let at = if sub == "port" { 3 } else { 2 };
                if sub == "port" && t.get(2).map(|s| s.eq_ignore_ascii_case("access-group")) != Some(true) {
                    self.unparsed();
                    return;
                }
                let (Some(name), Some(dir)) = (t.get(at), t.get(at + 1)) else {
                    self.unparsed();
                    return;
                };
                match dir.to_ascii_lowercase().as_str() {
                    "in" => self.cfg.interfaces[i].acl_in = Some(unquote(name)),
                    "out" => self.cfg.interfaces[i].acl_out = Some(unquote(name)),
                    _ => self.unparsed(),
                }
            }
            other => {
                if !KNOWN_IP_IFACE.contains(&other) {
                    self.unparsed();
                }
            }
        }
    }

    fn switchport(&mut self, i: usize, t: &[&str]) {
        let sub = t.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        match sub.as_str() {
            "mode" => match t.get(2).map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("access") => self.cfg.interfaces[i].mode = Some("access".to_string()),
                Some("trunk") => self.cfg.interfaces[i].mode = Some("trunk".to_string()),
                // dynamic desirable/auto and private-vlan modes have no honest label here.
                _ => {}
            },
            "access" => {
                if t.get(2).map(|s| s.eq_ignore_ascii_case("vlan")) == Some(true) {
                    match t.get(3).and_then(|v| v.parse::<u16>().ok()) {
                        Some(v) => self.cfg.interfaces[i].access_vlan = Some(v),
                        None => self.unparsed(),
                    }
                }
            }
            "trunk" => match t.get(2).map(|s| s.to_ascii_lowercase()).as_deref() {
                Some("native") => match t.get(4).and_then(|v| v.parse::<u16>().ok()) {
                    Some(v) => self.cfg.interfaces[i].native_vlan = Some(v),
                    None => self.unparsed(),
                },
                Some("allowed") => self.trunk_allowed(i, t),
                _ => {}
            },
            _ => {}
        }
    }

    fn trunk_allowed(&mut self, i: usize, t: &[&str]) {
        // switchport trunk allowed vlan [add|remove|except|all|none] <list>
        let Some(word) = t.get(4) else {
            self.unparsed();
            return;
        };
        let iface = &mut self.cfg.interfaces[i];
        match word.to_ascii_lowercase().as_str() {
            "all" => {
                iface.trunk_all = true;
                iface.trunk_vlans.clear();
            }
            "none" => {
                iface.trunk_all = false;
                iface.trunk_vlans.clear();
                self.trunk_none.insert(i);
            }
            // `except` means everything bar a few; "all" is the nearer reading than a short list.
            "except" => iface.trunk_all = true,
            "add" => {
                let ids = t.get(5).map(|l| parse_vlan_list(l)).unwrap_or_default();
                merge_vlans(&mut iface.trunk_vlans, &ids);
                self.trunk_none.remove(&i);
            }
            "remove" => {
                let ids = t.get(5).map(|l| parse_vlan_list(l)).unwrap_or_default();
                iface.trunk_vlans.retain(|v| !ids.contains(v));
            }
            _ => {
                let ids = parse_vlan_list(word);
                if ids.is_empty() {
                    self.unparsed();
                    return;
                }
                iface.trunk_all = false;
                iface.trunk_vlans = ids;
                self.trunk_none.remove(&i);
            }
        }
    }

    // ------------------------------------------------------------------ wrap-up

    fn finish(&mut self) {
        for i in 0..self.cfg.interfaces.len() {
            let none = self.trunk_none.contains(&i);
            let iface = &mut self.cfg.interfaces[i];
            // A trunk with no allowed-list carries every VLAN, which matters for VLAN hopping.
            if iface.mode.as_deref() == Some("trunk") && iface.trunk_vlans.is_empty() && !none {
                iface.trunk_all = true;
            }
            if iface.mode.is_none() && !iface.addresses.is_empty() {
                iface.mode = Some("routed".to_string());
            }
        }

        // `interface Vlan<id>` supplies the subnets of the VLAN with the same id.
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

        if let Some((line, type7)) = self.enable_password {
            if !self.enable_secret && !type7 {
                self.cfg.management.weak_password_storage.push(WeakSecret {
                    what: "enable password".to_string(),
                    reason: "An `enable password` is stored without an `enable secret`, so the \
                             privileged-mode password is not hashed."
                        .to_string(),
                    line,
                });
            }
        }

        self.cfg.management.management_unrestricted = self
            .cfg
            .management
            .lines
            .iter()
            .any(|l| // Configurations written in uppercase were never judged, so an open
            // management line went unreported.
            l.name.to_ascii_lowercase().starts_with("vty") && !l.has_access_class);
    }
}

const TYPE7_REASON: &str = "Type 7 passwords are only obfuscated, not hashed, and can be \
                            reversed in seconds with freely available tools.";
const PLAIN_REASON: &str = "The password is stored in clear text in the configuration.";

// ---------------------------------------------------------------------- helpers

/// For `banner motd ^C ... ^C`: the delimiter when the banner runs over several lines,
/// `None` when it opens and closes on the same line. The delimiter is whatever follows
/// the banner type.
pub(crate) fn banner_delimiter(trimmed: &str) -> Option<String> {
    let mut parts = trimmed.splitn(3, char::is_whitespace);
    let _ = parts.next();
    let _ = parts.next();
    let after = parts.next()?.trim_start();
    let delim = if after.starts_with("^C") {
        "^C".to_string()
    } else {
        after.chars().next()?.to_string()
    };
    (after.matches(delim.as_str()).count() < 2).then_some(delim)
}

fn unquote(s: &str) -> String {
    s.trim_matches('"').to_string()
}

/// Reads how a password is stored from an already-redacted line. The redactor keeps the
/// one-digit encoding type and drops everything after it, so the type survives.
fn secret_kind(t: &[&str], keywords: &[&str]) -> Option<String> {
    let pos = t
        .iter()
        .position(|w| keywords.iter().any(|k| w.eq_ignore_ascii_case(k)))?;
    if t[pos].eq_ignore_ascii_case("nopassword") {
        return Some("none".to_string());
    }
    match t.get(pos + 1) {
        // Only the real encoding digits count; a longer token is the redaction marker.
        Some(d) if d.len() == 1 && "0456789".contains(*d) => Some(match *d {
            "0" => "plain text".to_string(),
            other => format!("type {other}"),
        }),
        _ => Some("plain text".to_string()),
    }
}

/// Parses `10,20,30-40` into sorted unique ids. Bad pieces are skipped, not fatal.
pub(crate) fn parse_vlan_list(s: &str) -> Vec<u16> {
    let mut out = BTreeSet::new();
    for part in s.split(',').take(crate::configs::limits::MAX_LIST_PARTS) {
        if out.len() >= crate::configs::limits::MAX_VLANS {
            break;
        }
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (lo, hi) = match part.split_once('-') {
            Some((a, b)) => (a.trim().parse::<u16>().ok(), b.trim().parse::<u16>().ok()),
            None => {
                let v = part.parse::<u16>().ok();
                (v, v)
            }
        };
        if let (Some(lo), Some(hi)) = (lo, hi) {
            if lo >= 1 && hi <= 4094 && lo <= hi {
                out.extend(lo..=hi);
            }
        }
    }
    out.into_iter().collect()
}

fn merge_vlans(into: &mut Vec<u16>, more: &[u16]) {
    let mut set: BTreeSet<u16> = into.iter().copied().collect();
    set.extend(more.iter().copied());
    *into = set.into_iter().collect();
}

/// `Vlan10` and `vlan 10` both name SVI 10.
pub(crate) fn svi_id(name: &str) -> Option<u16> {
    let lower = name.to_ascii_lowercase();
    let rest = lower.strip_prefix("vlan")?.trim();
    rest.parse().ok()
}

/// A device named in an interface description, e.g. "Uplink to core-sw1 Gi1/0/1".
pub(crate) fn neighbour_from_description(desc: &str) -> Option<String> {
    const STOP: &[&str] = &[
        "the", "a", "an", "vlan", "users", "user", "servers", "server", "wan", "isp", "internet",
        "access", "lan", "building", "floor", "room", "voice", "data", "management", "mgmt",
        "trunk", "port", "uplink", "downlink", "link", "all", "and", "of", "for", "redacted",
    ];
    const LINKISH: &[&str] = &[
        "uplink", "downlink", "trunk", "link", "connected", "connection", "connects", "cable",
        "lag", "etherchannel", "peer", "fibre", "fiber", "port-channel",
    ];
    let words: Vec<&str> = desc.split_whitespace().collect();
    for i in 0..words.len().saturating_sub(1) {
        let w = words[i].to_ascii_lowercase();
        let w = w.trim_end_matches(':');
        let is_trigger = matches!(w, "->" | "<->" | "towards" | "toward" | "peer" | "neighbour" | "neighbor" | "to");
        if !is_trigger {
            continue;
        }
        let cand_raw = words[i + 1];
        let cand = cand_raw
            .split(|c: char| c == ':' || c == '(' || c == ',' || c == ';')
            .next()
            .unwrap_or("")
            .trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if cand.len() < 2
            || !cand.chars().any(|c| c.is_ascii_alphabetic())
            || STOP.contains(&cand.to_ascii_lowercase().as_str())
        {
            continue;
        }
        if w == "to" {
            let after_link = i > 0 && LINKISH.contains(&words[i - 1].to_ascii_lowercase().trim_end_matches(':'));
            let device_like = cand.contains('-') || cand.contains('.') || cand.chars().any(|c| c.is_ascii_digit());
            if !(i == 0 || after_link || device_like) {
                continue;
            }
        }
        return Some(cand.to_string());
    }
    None
}

pub(crate) struct Ace {
    pub action: String,
    pub protocol: Option<String>,
    pub source: Option<String>,
    pub destination: Option<String>,
    pub ports: Option<String>,
    pub any_any: bool,
}

/// Parses `permit|deny [protocol] source [ports] [destination [ports]] ...`.
pub(crate) fn parse_ace(t: &[&str], standard: bool) -> Option<Ace> {
    let action = t.first()?.to_ascii_lowercase();
    if action != "permit" && action != "deny" {
        return None;
    }
    let mut i = 1;
    let mut protocol = None;
    if !standard {
        let p = t.get(i)?.to_ascii_lowercase();
        i += 1;
        protocol = Some(if p == "object-group" {
            let name = t.get(i)?;
            i += 1;
            format!("object-group {name}")
        } else {
            p
        });
    }
    let source = addr_spec(t, &mut i)?;
    let mut ports = Vec::new();
    let mut destination = None;
    if !standard {
        collect_ports(t, &mut i, "src", &mut ports);
        destination = Some(addr_spec(t, &mut i)?);
        collect_ports(t, &mut i, "dst", &mut ports);
    }
    // A standard ACL has no destination, so `permit any` is already "everything from
    // everywhere"; for extended ACLs both ends must be `any`.
    // A rule only "permits everything" if it permits. The terminating
    // `deny ip any any` of a normal access list is the opposite of wide open, and
    // flagging it produced a false finding on essentially every real configuration.
    let any_any = action == "permit"
        && source == "any"
        && destination.as_deref().map_or(true, |d| d == "any")
        && ports.is_empty();
    Some(Ace {
        action,
        protocol,
        source: Some(source),
        destination,
        ports: if ports.is_empty() { None } else { Some(ports.join("; ")) },
        any_any,
    })
}

fn addr_spec(t: &[&str], i: &mut usize) -> Option<String> {
    let tok = *t.get(*i)?;
    let lower = tok.to_ascii_lowercase();
    match lower.as_str() {
        "any" => {
            *i += 1;
            Some("any".to_string())
        }
        "host" => {
            let ip = *t.get(*i + 1)?;
            *i += 2;
            Some(format!("{ip}/32"))
        }
        "object-group" | "addrgroup" => {
            let name = *t.get(*i + 1)?;
            *i += 2;
            Some(format!("object-group {name}"))
        }
        _ => {
            let ip: Ipv4Addr = tok.split('/').next()?.parse().ok()?;
            if tok.contains('/') {
                *i += 1;
                return Some(tok.to_string());
            }
            // IOS follows a network with a wildcard mask (the inverse of a netmask).
            if let Some(w) = t.get(*i + 1).and_then(|w| w.parse::<Ipv4Addr>().ok()) {
                *i += 2;
                let inverse = Ipv4Addr::from(!u32::from(w));
                return Some(match mask_to_prefix(&inverse.to_string()) {
                    Some(p) => format!("{ip}/{p}"),
                    None => format!("{ip} {w}"),
                });
            }
            *i += 1;
            Some(format!("{ip}/32"))
        }
    }
}

fn collect_ports(t: &[&str], i: &mut usize, side: &str, out: &mut Vec<String>) {
    const NOT_A_PORT: &[&str] = &[
        "any", "host", "object-group", "addrgroup", "log", "log-input", "established", "ttl",
        "precedence", "dscp", "tos", "fragments", "time-range", "reflect", "eq", "neq", "gt",
        "lt", "range", "permit", "deny", "echo", "echo-reply",
    ];
    let Some(op) = t.get(*i).map(|s| s.to_ascii_lowercase()) else {
        return;
    };
    if !matches!(op.as_str(), "eq" | "neq" | "gt" | "lt" | "range") {
        return;
    }
    *i += 1;
    let mut args = Vec::new();
    let limit = match op.as_str() {
        "range" => 2,
        "eq" | "neq" => usize::MAX,
        _ => 1,
    };
    while let Some(tok) = t.get(*i) {
        let low = tok.to_ascii_lowercase();
        let numeric = tok.chars().all(|c| c.is_ascii_digit());
        let named = tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !NOT_A_PORT.contains(&low.as_str())
            && tok.parse::<Ipv4Addr>().is_err();
        if args.len() >= limit || !(numeric || named) {
            break;
        }
        args.push(*tok);
        *i += 1;
    }
    if !args.is_empty() {
        out.push(format!("{side} {op} {}", args.join(" ")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAMPUS: &str = "\
Building configuration...

Current configuration : 4096 bytes
!
version 15.2
service timestamps debug datetime msec
service password-encryption
!
hostname campus-sw1
!
enable password 7 09461D4A1B5C
!
username admin privilege 15 secret 5 $1$exam$notarealhashvalue
username legacy password 7 09461D4A1B5C
username helpdesk privilege 5 password example-not-a-real-password
!
vlan 10
 name Users
vlan 20
 name Servers
vlan 30
!
spanning-tree mode rapid-pvst
!
interface GigabitEthernet1/0/1
 description Uplink to core-sw1 Gi1/0/48
 switchport trunk allowed vlan 10,20,30-32
 switchport trunk native vlan 99
 switchport mode trunk
 mtu 9000
!
interface GigabitEthernet1/0/2
 description User port
 switchport access vlan 10
 switchport mode access
 spanning-tree portfast
!
interface GigabitEthernet1/0/3
 switchport mode trunk
!
interface GigabitEthernet1/0/4
 switchport mode trunk
 switchport trunk allowed vlan all
!
interface GigabitEthernet1/0/5
 switchport mode trunk
 switchport trunk allowed vlan 10
 switchport trunk allowed vlan add 20,25
 shutdown
!
interface Vlan10
 ip address 192.168.10.1 255.255.255.0
 ip access-group EDGE-IN in
 ip access-group EDGE-OUT out
!
interface Vlan20
 ip address 192.168.20.1 255.255.255.0
 no shutdown
!
interface GigabitEthernet0/0
 no switchport
 ip address 10.0.0.2 255.255.255.252
!
ip route 0.0.0.0 0.0.0.0 10.0.0.1
ip route 172.16.0.0 255.255.0.0 10.0.0.1 5
ip http server
ip http secure-server
!
ip access-list extended EDGE-IN
 permit tcp 192.168.10.0 0.0.0.255 host 192.168.20.5 eq 443
 deny   udp any any eq 161
 permit ip any any
access-list 10 permit 10.1.1.0 0.0.0.255
access-list 101 deny ip any any
!
snmp-server community public RO
snmp-server community fake-community-value RW
!
banner motd ^C
Authorised use only. password is example-not-a-real-password
^C
!
line con 0
 logging synchronous
line vty 0 4
 access-class 10 in
 login local
 transport input ssh
line vty 5 15
 password 7 09461D4A1B5C
 login
 transport input telnet ssh
!
end
";

    fn parsed() -> DeviceConfig {
        CiscoIos.parse(CAMPUS).expect("fixture parses")
    }

    fn iface<'a>(c: &'a DeviceConfig, name: &str) -> &'a ConfigInterface {
        c.interfaces.iter().find(|i| i.name == name).expect("interface present")
    }

    #[test]
    fn detects_a_cisco_file_strongly() {
        assert_eq!(CiscoIos.detect(CAMPUS), Confidence::Strong);
    }

    #[test]
    fn detects_weakly_on_a_single_hint() {
        assert_eq!(CiscoIos.detect("hostname x\nline vty 0 4\n"), Confidence::Weak);
        assert_eq!(
            CiscoIos.detect("service timestamps debug\nspanning-tree mode pvst\n"),
            Confidence::Weak
        );
    }

    #[test]
    fn rejects_unrelated_text() {
        assert_eq!(CiscoIos.detect("milk\neggs\nbread\n"), Confidence::No);
        assert_eq!(CiscoIos.detect("<?xml version=\"1.0\"?><opnsense/>"), Confidence::No);
        assert_eq!(CiscoIos.detect(""), Confidence::No);
    }

    #[test]
    fn does_not_confuse_an_aruba_file_for_cisco() {
        let aruba = "; J9773A Configuration Editor; Created on release #YA.16.10.0003\n\
                     hostname \"sw\"\nspanning-tree\nvlan 1\n   name \"DEFAULT_VLAN\"\n   untagged 1-24\n   exit\n\
                     interface 1/1/1\n   no shutdown\n   vlan access 10\n";
        assert_ne!(CiscoIos.detect(aruba), Confidence::Strong);
    }

    #[test]
    fn reads_identity() {
        let c = parsed();
        assert_eq!(c.hostname.as_deref(), Some("campus-sw1"));
        assert_eq!(c.vendor.as_deref(), Some("Cisco"));
        assert_eq!(c.os_version.as_deref(), Some("15.2"));
        assert_eq!(c.format, "cisco-ios");
    }

    #[test]
    fn reads_trunk_and_access_ports() {
        let c = parsed();
        let up = iface(&c, "GigabitEthernet1/0/1");
        assert_eq!(up.mode.as_deref(), Some("trunk"));
        assert_eq!(up.trunk_vlans, vec![10, 20, 30, 31, 32]);
        assert!(!up.trunk_all);
        assert_eq!(up.native_vlan, Some(99));
        assert_eq!(up.mtu, Some(9000));
        assert!(up.enabled);
        assert!(up.line > 1);

        let user = iface(&c, "GigabitEthernet1/0/2");
        assert_eq!(user.mode.as_deref(), Some("access"));
        assert_eq!(user.access_vlan, Some(10));
        assert!(user.trunk_vlans.is_empty() && !user.trunk_all);
    }

    #[test]
    fn a_trunk_with_no_allowed_list_carries_everything() {
        let c = parsed();
        assert!(iface(&c, "GigabitEthernet1/0/3").trunk_all);
        assert!(iface(&c, "GigabitEthernet1/0/4").trunk_all);
    }

    #[test]
    fn allowed_vlan_add_extends_the_list_and_shutdown_disables() {
        let c = parsed();
        let p = iface(&c, "GigabitEthernet1/0/5");
        assert_eq!(p.trunk_vlans, vec![10, 20, 25]);
        assert!(!p.enabled);
    }

    #[test]
    fn allowed_vlan_none_is_not_all() {
        let c = CiscoIos
            .parse("interface GigabitEthernet1/0/9\n switchport mode trunk\n switchport trunk allowed vlan none\n")
            .expect("parses");
        assert!(!c.interfaces[0].trunk_all);
        assert!(c.interfaces[0].trunk_vlans.is_empty());
    }

    #[test]
    fn reads_addresses_acl_bindings_and_routed_mode() {
        let c = parsed();
        let v10 = iface(&c, "Vlan10");
        assert_eq!(v10.addresses, vec!["192.168.10.1/24"]);
        assert_eq!(v10.acl_in.as_deref(), Some("EDGE-IN"));
        assert_eq!(v10.acl_out.as_deref(), Some("EDGE-OUT"));
        assert_eq!(v10.mode.as_deref(), Some("routed"));
        let wan = iface(&c, "GigabitEthernet0/0");
        assert_eq!(wan.mode.as_deref(), Some("routed"));
        assert_eq!(wan.addresses, vec!["10.0.0.2/30"]);
    }

    #[test]
    fn vlans_take_names_and_subnets() {
        let c = parsed();
        let v10 = c.vlans.iter().find(|v| v.id == 10).expect("vlan 10");
        assert_eq!(v10.name.as_deref(), Some("Users"));
        assert_eq!(v10.subnets, vec!["192.168.10.0/24"]);
        let v20 = c.vlans.iter().find(|v| v.id == 20).expect("vlan 20");
        assert_eq!(v20.subnets, vec!["192.168.20.0/24"]);
        let v30 = c.vlans.iter().find(|v| v.id == 30).expect("vlan 30");
        assert!(v30.subnets.is_empty() && v30.name.is_none());
    }

    #[test]
    fn reads_routes() {
        let c = parsed();
        assert_eq!(c.routes.len(), 2);
        assert_eq!(c.routes[0].destination, "0.0.0.0/0");
        assert_eq!(c.routes[0].next_hop.as_deref(), Some("10.0.0.1"));
        assert_eq!(c.routes[1].destination, "172.16.0.0/16");
        assert_eq!(c.routes[1].metric, Some(5));
    }

    #[test]
    fn reads_neighbours_from_descriptions_only_when_a_device_is_named() {
        let c = parsed();
        assert_eq!(c.neighbours.len(), 1);
        assert_eq!(c.neighbours[0].name, "core-sw1");
        assert_eq!(c.neighbours[0].local_interface, "GigabitEthernet1/0/1");
        assert_eq!(c.neighbours[0].evidence, "interface description");
        // "User port" and similar free text must not invent a device.
        assert_eq!(neighbour_from_description("User port"), None);
        assert_eq!(neighbour_from_description("Link to the users"), None);
        assert_eq!(neighbour_from_description("to fw-edge-1"), Some("fw-edge-1".to_string()));
    }

    #[test]
    fn reads_acl_rules_including_any_any() {
        let c = parsed();
        let edge: Vec<_> = c.rules.iter().filter(|r| r.list == "EDGE-IN").collect();
        assert_eq!(edge.len(), 3);
        assert_eq!(edge[0].action, "permit");
        assert_eq!(edge[0].protocol.as_deref(), Some("tcp"));
        assert_eq!(edge[0].source.as_deref(), Some("192.168.10.0/24"));
        assert_eq!(edge[0].destination.as_deref(), Some("192.168.20.5/32"));
        assert_eq!(edge[0].ports.as_deref(), Some("dst eq 443"));
        assert!(!edge[0].any_any);
        assert_eq!(edge[0].index, 1);
        // Both ends are `any` but a port is named, so this rule does not permit
        // everything. The restriction stays visible in `ports`.
        assert!(!edge[1].any_any, "a port-restricted rule is not wide open");
        assert_eq!(edge[1].ports.as_deref(), Some("dst eq 161"));
        // Permit, any source, any destination, no port: this one really is wide open.
        assert!(edge[2].any_any);
        assert_eq!(edge[2].action, "permit");

        // The terminating deny of a normal access list is the opposite of wide open.
        // Flagging it raised a false "this device permits everything" finding on
        // essentially every real configuration.
        let numbered: Vec<_> = c.rules.iter().filter(|r| r.list == "101").collect();
        assert_eq!(numbered.len(), 1);
        assert_eq!(numbered[0].action, "deny");
        assert!(
            !numbered[0].any_any,
            "a deny rule must never be reported as permitting everything"
        );
        let std10 = c.rules.iter().find(|r| r.list == "10").expect("standard list");
        assert_eq!(std10.source.as_deref(), Some("10.1.1.0/24"));
        assert!(std10.destination.is_none());
    }

    #[test]
    fn separates_default_and_custom_snmp_communities() {
        let c = parsed();
        let s = &c.management.snmp_communities;
        assert_eq!(s.len(), 2);
        assert!(s[0].is_default);
        assert_eq!(s[0].access.as_deref(), Some("ro"));
        assert_eq!(s[0].masked, "•".repeat(6));
        assert!(!s[1].is_default);
        assert_eq!(s[1].access.as_deref(), Some("rw"));
    }

    #[test]
    fn reads_management_exposure() {
        let m = &parsed().management;
        assert!(m.http_enabled && m.https_enabled);
        assert!(m.telnet_enabled && m.ssh_enabled);
        assert_eq!(m.lines.len(), 2);
        assert_eq!(m.lines[0].name, "vty 0 4");
        assert!(m.lines[0].has_access_class && m.lines[0].has_login);
        assert_eq!(m.lines[0].transports, vec!["ssh"]);
        assert!(!m.lines[1].has_access_class);
        assert_eq!(m.lines[1].transports, vec!["telnet", "ssh"]);
        assert!(m.management_unrestricted, "the second vty block has no access-class");
    }

    #[test]
    fn restricted_vty_lines_are_not_flagged() {
        let c = CiscoIos
            .parse("line vty 0 15\n access-class 10 in\n transport input ssh\n")
            .expect("parses");
        assert!(!c.management.management_unrestricted);
    }

    #[test]
    fn reads_users_and_how_their_passwords_are_stored() {
        let m = &parsed().management;
        let by = |n: &str| m.users.iter().find(|u| u.name == n).expect("user");
        assert_eq!(by("admin").privilege.as_deref(), Some("15"));
        assert_eq!(by("admin").secret_kind.as_deref(), Some("type 5"));
        assert_eq!(by("legacy").secret_kind.as_deref(), Some("type 7"));
        assert_eq!(by("helpdesk").secret_kind.as_deref(), Some("plain text"));
    }

    #[test]
    fn flags_reversible_and_unhashed_passwords() {
        let w = &parsed().management.weak_password_storage;
        assert!(w.iter().any(|s| s.what == "enable password" && s.reason.contains("reversed")));
        assert!(w.iter().any(|s| s.what == "username legacy password"));
        assert!(w.iter().any(|s| s.what == "username helpdesk password" && s.reason.contains("clear text")));
        assert!(w.iter().any(|s| s.what.starts_with("line vty 5 15")));
        assert!(!w.iter().any(|s| s.what == "username admin password"));
    }

    #[test]
    fn enable_password_without_a_secret_is_flagged_and_with_one_it_is_not() {
        let bare = CiscoIos.parse("hostname r\nenable password example-not-a-real-password\n").expect("parses");
        let w = &bare.management.weak_password_storage;
        assert_eq!(w.len(), 1);
        assert!(w[0].reason.contains("enable secret"));
        let both = CiscoIos
            .parse("hostname r\nenable password example-not-a-real-password\nenable secret 5 $1$x$fake\n")
            .expect("parses");
        assert!(both.management.weak_password_storage.is_empty());
    }

    #[test]
    fn no_secret_value_survives_into_the_parsed_config() {
        let json = serde_json::to_string(&parsed()).expect("serialises");
        for secret in [
            "example-not-a-real-password",
            "09461D4A1B5C",
            "notarealhashvalue",
            "fake-community-value",
        ] {
            assert!(!json.contains(secret), "{secret} leaked into the parsed config");
        }
    }

    #[test]
    fn a_secret_in_a_description_is_redacted() {
        let c = CiscoIos
            .parse("interface GigabitEthernet0/1\n description wifi password example-not-a-real-password\n")
            .expect("parses");
        let json = serde_json::to_string(&c).expect("serialises");
        assert!(!json.contains("example-not-a-real-password"));
    }

    #[test]
    fn counts_unrecognised_lines_but_not_blanks_or_comments() {
        let c = CiscoIos
            .parse("hostname r\n\n! a comment\nfrobnicate the widgets\ninterface GigabitEthernet0/1\n mystery-setting on\n")
            .expect("parses");
        assert_eq!(c.unparsed_lines, 2);
    }

    #[test]
    fn malformed_lines_are_skipped_not_fatal() {
        let junk = "interface\nvlan\nvlan abc\nip route\nip route 1.2.3.4\nip route 999.1.1.1 255.0.0.0 1.1.1.1\n\
                    access-list\naccess-list 1\nusername\nsnmp-server community\nline\nhostname\n\
                    interface GigabitEthernet0/1\n ip address\n ip address 1.1.1.1 255.0.255.0\n \
                    switchport trunk allowed vlan\n switchport access vlan x\n mtu big\n";
        let c = CiscoIos.parse(junk).expect("must not fail on junk");
        assert!(c.unparsed_lines > 0);
        assert!(c.routes.is_empty());
    }

    #[test]
    fn reads_nxos_style_addresses_and_features() {
        let c = CiscoIos
            .parse("feature telnet\ninterface Ethernet1/1\n  ip address 10.9.9.1/24\n  ip port access-group MGMT in\n")
            .expect("parses");
        assert!(c.management.telnet_enabled);
        assert_eq!(c.interfaces[0].addresses, vec!["10.9.9.1/24"]);
        assert_eq!(c.interfaces[0].acl_in.as_deref(), Some("MGMT"));
    }

    #[test]
    fn reads_dhcp_pools() {
        let c = CiscoIos
            .parse("ip dhcp pool USERS\n network 192.168.10.0 255.255.255.0\n default-router 192.168.10.1\n dns-server 1.1.1.1 9.9.9.9\n")
            .expect("parses");
        let p = &c.dhcp_pools[0];
        assert_eq!(p.name.as_deref(), Some("USERS"));
        assert_eq!(p.subnet.as_deref(), Some("192.168.10.0/24"));
        assert_eq!(p.gateway.as_deref(), Some("192.168.10.1"));
        assert_eq!(p.dns, vec!["1.1.1.1", "9.9.9.9"]);
        assert_eq!(c.unparsed_lines, 0);
    }
}
