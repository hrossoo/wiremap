//! OPNsense and pfSense `config.xml` backups.
//!
//! The two projects share a lineage and a file layout, so one parser serves both. The
//! crate carries no XML dependency, and a backup only needs element text, nesting and
//! repeated siblings, so a small tree reader lives here rather than a general parser.

use super::secrets::{mask_value, redact};
use super::*;

pub struct OpnSense;

// ---------------------------------------------------------------- XML reader

/// Nesting beyond this is treated as hostile or corrupt. The reader is iterative, but the
/// tree is dropped recursively, so an unbounded depth could overflow the stack on drop.
const MAX_DEPTH: usize = 128;

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct XmlNode {
    pub name: String,
    /// Character data directly inside this element, entities decoded, untrimmed.
    pub text: String,
    pub children: Vec<XmlNode>,
    /// 1-based line the element opened on, so a finding can point at it.
    pub line: usize,
    /// Elements refused because the document was too deep or too large. Set on the
    /// root only, and reported as unparsed so coverage stays honest.
    pub skipped: usize,
}

impl XmlNode {
    fn new(name: &str, line: usize) -> Self {
        XmlNode {
            skipped: 0,
            name: name.to_string(),
            line,
            ..Default::default()
        }
    }

    /// First direct child with this name.
    pub fn child(&self, name: &str) -> Option<&XmlNode> {
        self.children.iter().find(|c| c.name == name)
    }

    /// Every direct child with this name, in document order.
    pub fn kids<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a XmlNode> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// Whether a direct child exists. Flags such as `<enable/>` carry no text.
    pub fn has(&self, name: &str) -> bool {
        self.child(name).is_some()
    }

    /// Trimmed text of this element, or None when empty.
    pub fn value(&self) -> Option<String> {
        let t = self.text.trim();
        (!t.is_empty()).then(|| t.to_string())
    }

    /// Trimmed text of a direct child, or None when absent or empty.
    pub fn val(&self, name: &str) -> Option<String> {
        self.child(name).and_then(XmlNode::value)
    }
}

fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        // Entities are short; a missing semicolon nearby means a literal ampersand.
        let semi = tail.char_indices().take(12).find(|(_, c)| *c == ';');
        let Some((end, _)) = semi else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let body = &tail[1..end];
        let decoded = match body {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => body
                .strip_prefix("#x")
                .or_else(|| body.strip_prefix("#X"))
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| body.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &tail[end + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Index of the `>` that closes the tag at the start of `s`, ignoring any inside quotes.
fn tag_end(s: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"') | (None, '\'') => quote = Some(c),
            (None, '>') => return Some(i),
            _ => {}
        }
    }
    None
}

fn attach(stack: &mut [XmlNode], node: XmlNode) {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(node);
    }
}

/// Closes the nearest open element called `name`, and anything left open inside it. A
/// closing tag that matches nothing is ignored, so a stray one cannot unbalance the rest.
fn close(stack: &mut Vec<XmlNode>, name: &str) {
    let Some(at) = stack.iter().rposition(|n| n.name == name) else {
        return;
    };
    if at == 0 {
        return;
    }
    while stack.len() > at {
        if let Some(n) = stack.pop() {
            attach(stack, n);
        }
    }
}

/// Reads the first top-level element of an XML document into a tree.
///
/// Total by design: malformed input ends the walk and returns whatever was built so far,
/// because a truncated backup is still worth reading. Declarations, doctypes, comments and
/// processing instructions are skipped. Attributes are ignored; `config.xml` keeps its
/// data in elements.
pub(crate) fn parse_xml(src: &str) -> Option<XmlNode> {
    let b = src.as_bytes();
    let mut pos = 0usize;
    let mut line = 1usize;
    let mut counted = 0usize;
    // Elements kept, and elements refused because the document was too deep or too
    // large. The counts are reported so a partly-read file does not look complete.
    let mut nodes = 0usize;
    let mut skipped = 0usize;
    let mut depth_skipped = 0usize;
    // Index 0 is a nameless holder for the top level.
    let mut stack: Vec<XmlNode> = vec![XmlNode::new("", 0)];

    while pos < b.len() {
        let Some(rel) = src[pos..].find('<') else {
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&decode_entities(&src[pos..]));
            }
            break;
        };
        let lt = pos + rel;
        if lt > pos {
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&decode_entities(&src[pos..lt]));
            }
        }
        line += b[counted..lt].iter().filter(|&&c| c == b'\n').count();
        counted = lt;
        let rest = &src[lt..];

        if rest.starts_with("<!--") {
            match rest.find("-->") {
                Some(e) => pos = lt + e + 3,
                None => break,
            }
        } else if rest.starts_with("<![CDATA[") {
            match rest.find("]]>") {
                Some(e) => {
                    if let Some(top) = stack.last_mut() {
                        top.text.push_str(&rest[9..e]);
                    }
                    pos = lt + e + 3;
                }
                None => break,
            }
        } else if rest.starts_with("<?") {
            match rest.find("?>") {
                Some(e) => pos = lt + e + 2,
                None => break,
            }
        } else if rest.starts_with("<!") {
            match rest.find('>') {
                Some(e) => pos = lt + e + 1,
                None => break,
            }
        } else if rest.starts_with("</") {
            let Some(e) = rest.find('>') else { break };
            if depth_skipped > 0 {
                // This closes an element the reader refused to open, so it must not
                // pop a real one and unbalance everything above it.
                depth_skipped -= 1;
            } else {
                close(&mut stack, rest[2..e].trim());
            }
            pos = lt + e + 1;
        } else {
            let Some(end) = tag_end(rest) else { break };
            let inner = &rest[1..end];
            let self_closing = inner.ends_with('/');
            let inner = inner.trim_end_matches('/');
            let name = inner.split(char::is_whitespace).next().unwrap_or("");
            pos = lt + end + 1;
            if name.is_empty() {
                // A bare '<' in text, not a tag.
                continue;
            }
            // Beyond the depth cap the subtree is skipped rather than the whole walk
            // abandoned: breaking out meant a file with deep junk early on reported no
            // interfaces and no unparsed lines, which reads as "parsed cleanly, empty".
            if stack.len() > MAX_DEPTH || nodes >= crate::configs::limits::MAX_ENTRIES {
                skipped += 1;
                if !self_closing {
                    depth_skipped += 1;
                }
                continue;
            }
            nodes += 1;
            let node = XmlNode::new(name, line);
            if self_closing {
                attach(&mut stack, node);
            } else {
                stack.push(node);
            }
        }
    }

    // Anything still open belongs to a truncated file; fold it into its parents.
    while stack.len() > 1 {
        if let Some(n) = stack.pop() {
            attach(&mut stack, n);
        }
    }
    let mut holder = stack.pop()?;
    if holder.children.is_empty() {
        return None;
    }
    let mut root = holder.children.remove(0);
    // Reported on the element actually returned, so "parsed cleanly" is not claimed for
    // a file that was only partly read. Setting it on the discarded holder lost it.
    root.skipped = skipped;
    Some(root)
}

// ---------------------------------------------------------------- parser

/// Free text from a file may sit next to credentials, so it goes through the redactor.
fn clean(s: String) -> String {
    redact(&s)
}

fn is_enabled_flag(v: Option<String>) -> bool {
    match v {
        Some(v) => !matches!(v.to_ascii_lowercase().as_str(), "0" | "no" | "false" | "disabled"),
        None => false,
    }
}

impl ConfigParser for OpnSense {
    fn format(&self) -> &'static str {
        "opnsense"
    }

    fn label(&self) -> &'static str {
        "OPNsense / pfSense"
    }

    fn detect(&self, text: &str) -> Confidence {
        let trimmed = text.trim_start_matches('\u{feff}').trim_start();
        if !trimmed.starts_with('<') {
            return Confidence::No;
        }
        let lower = trimmed.to_ascii_lowercase();
        let rooted = ["<opnsense>", "<pfsense>", "<opnsense ", "<pfsense "]
            .iter()
            .any(|t| lower.contains(t));
        if rooted && lower.contains("<interfaces>") {
            Confidence::Strong
        } else if lower.contains("<system>") && lower.contains("<hostname>") {
            Confidence::Weak
        } else {
            Confidence::No
        }
    }

    fn parse(&self, text: &str) -> anyhow::Result<DeviceConfig> {
        let text = text.trim_start_matches('\u{feff}');
        let Some(root) = parse_xml(text) else {
            anyhow::bail!("This file could not be read as an XML configuration backup.");
        };
        if root.children.is_empty() {
            anyhow::bail!("The XML file has a root element but no configuration inside it.");
        }

        let mut cfg = DeviceConfig {
            format: self.format().to_string(),
            vendor: Some("OPNsense or pfSense".to_string()),
            os_version: root.val("version").map(|v| clean(v)),
            // Elements the reader refused for depth or size. Counting them keeps the
            // coverage figure honest instead of reporting a half-read file as clean.
            unparsed_lines: root.skipped,
            ..Default::default()
        };

        if let Some(system) = root.child("system") {
            let host = system.val("hostname");
            let domain = system.val("domain");
            // Redacted like every other value taken from the file: a hostname is not a
            // credential position, but nothing from the document should bypass it.
            cfg.hostname = match (host, &domain) {
                (Some(h), Some(d)) => Some(clean(format!("{h}.{d}"))),
                (Some(h), None) => Some(clean(h)),
                (None, _) => None,
            };
            if let Some(d) = domain {
                cfg.extra.insert("domain".into(), clean(d));
            }
            parse_system_management(system, &mut cfg);
        }
        parse_snmp(&root, &mut cfg);

        let vlans = collect_vlans(&root);
        parse_interfaces(&root, &vlans, &mut cfg);
        parse_vlans(&vlans, &mut cfg);
        parse_routes(&root, &mut cfg);
        parse_dhcp(&root, &mut cfg);
        parse_rules(&root, &mut cfg);
        Ok(cfg)
    }
}

struct VlanEntry {
    id: u16,
    name: Option<String>,
    parent: Option<String>,
    /// Name of the VLAN device, e.g. "em0.10", which interfaces refer to in `<if>`.
    device: String,
    line: usize,
}

fn collect_vlans(root: &XmlNode) -> Vec<VlanEntry> {
    let Some(vlans) = root.child("vlans") else {
        return Vec::new();
    };
    vlans
        .kids("vlan")
        .filter_map(|v| {
            let id: u16 = v.val("tag")?.parse().ok()?;
            let parent = v.val("if");
            // pfSense and OPNsense both name the device "<parent>.<tag>" when `vlanif` is absent.
            let device = v
                .val("vlanif")
                .or_else(|| parent.as_ref().map(|p| format!("{p}.{id}")))?;
            Some(VlanEntry {
                id,
                name: v.val("descr").map(clean),
                parent,
                device,
                line: v.line,
            })
        })
        .collect()
}

fn parse_interfaces(root: &XmlNode, vlans: &[VlanEntry], cfg: &mut DeviceConfig) {
    let Some(ifaces) = root.child("interfaces") else {
        return;
    };
    for node in &ifaces.children {
        let device = node.val("if");
        let mut addresses = Vec::new();
        if let (Some(ip), Some(mask)) = (node.val("ipaddr"), node.val("subnet")) {
            // "dhcp", "pppoe" and similar are methods, not addresses.
            if ip.parse::<std::net::Ipv4Addr>().is_ok() {
                if let Some(c) = to_cidr(&ip, &mask) {
                    addresses.push(c);
                }
            }
        }
        let access_vlan = device
            .as_ref()
            .and_then(|d| vlans.iter().find(|v| &v.device == d))
            .map(|v| v.id);
        let mode = if !addresses.is_empty() {
            Some("routed".to_string())
        } else if access_vlan.is_some() {
            Some("access".to_string())
        } else {
            None
        };
        cfg.interfaces.push(ConfigInterface {
            name: node.name.clone(),
            description: node.val("descr").map(clean),
            enabled: node.has("enable"),
            addresses,
            mode,
            access_vlan,
            mtu: node.val("mtu").and_then(|m| m.parse().ok()),
            mac: node.val("spoofmac"),
            line: node.line,
            ..Default::default()
        });
    }
}

fn parse_vlans(vlans: &[VlanEntry], cfg: &mut DeviceConfig) {
    for v in vlans {
        let subnets = cfg
            .interfaces
            .iter()
            .filter(|i| i.access_vlan == Some(v.id))
            .flat_map(|i| i.addresses.iter())
            .filter_map(|a| network_of_cidr(a))
            .collect();
        cfg.vlans.push(ConfigVlan {
            id: v.id,
            name: v.name.clone(),
            subnets,
            line: v.line,
        });
        if let Some(parent) = &v.parent {
            cfg.extra
                .insert(format!("vlan.{}.parent", v.id), clean(parent.clone()));
        }
    }
}

fn parse_routes(root: &XmlNode, cfg: &mut DeviceConfig) {
    let mut gateway_ips: BTreeMap<String, String> = BTreeMap::new();
    if let Some(gws) = root.child("gateways") {
        for g in gws.kids("gateway_item") {
            if g.has("disabled") {
                continue;
            }
            let next_hop = g
                .val("gateway")
                .filter(|a| a.parse::<std::net::IpAddr>().is_ok());
            if let (Some(name), Some(ip)) = (g.val("name"), &next_hop) {
                gateway_ips.insert(name, ip.clone());
            }
            // A gateway is only a route when it is the default; the others are just
            // next hops that static routes refer to.
            if g.has("defaultgw") {
                cfg.routes.push(ConfigRoute {
                    destination: "0.0.0.0/0".to_string(),
                    next_hop,
                    interface: g.val("interface"),
                    metric: g.val("weight").and_then(|w| w.parse().ok()),
                    line: g.line,
                });
            }
        }
    }
    if let Some(sr) = root.child("staticroutes") {
        for r in sr.kids("route") {
            if r.has("disabled") {
                continue;
            }
            let Some(network) = r.val("network") else {
                continue;
            };
            let gw = r.val("gateway");
            let next_hop = gw.as_ref().and_then(|g| gateway_ips.get(g).cloned());
            cfg.routes.push(ConfigRoute {
                destination: network,
                next_hop,
                interface: gw,
                metric: None,
                line: r.line,
            });
        }
    }
}

fn parse_dhcp(root: &XmlNode, cfg: &mut DeviceConfig) {
    let Some(dhcpd) = root.child("dhcpd") else {
        return;
    };
    for pool in &dhcpd.children {
        let range = pool.child("range").and_then(|r| {
            let from = r.val("from")?;
            let to = r.val("to")?;
            Some(format!("{from}\u{2013}{to}"))
        });
        let subnet = cfg
            .interfaces
            .iter()
            .find(|i| i.name == pool.name)
            .and_then(|i| i.addresses.first())
            .and_then(|a| network_of_cidr(a));
        let dns: Vec<String> = pool
            .kids("dnsserver")
            .filter_map(XmlNode::value)
            .collect();
        if range.is_none() && subnet.is_none() && dns.is_empty() {
            continue;
        }
        cfg.dhcp_pools.push(DhcpPool {
            name: Some(pool.name.clone()),
            subnet,
            range,
            gateway: pool.val("gateway"),
            dns,
            line: pool.line,
        });
    }
}

/// Describes one end of a rule. An absent element means "any" in pfSense's schema.
fn endpoint(node: Option<&XmlNode>) -> (String, Option<String>) {
    let Some(n) = node else {
        return ("any".to_string(), None);
    };
    let port = n.val("port");
    let mut who = if n.has("any") {
        "any".to_string()
    } else if let Some(v) = n.val("network").or_else(|| n.val("address")) {
        v
    } else {
        "any".to_string()
    };
    if n.has("not") {
        who = format!("!{who}");
    }
    (who, port)
}

fn parse_rules(root: &XmlNode, cfg: &mut DeviceConfig) {
    let Some(filter) = root.child("filter") else {
        return;
    };
    let mut index = 0usize;
    let mut disabled = 0usize;
    for r in filter.kids("rule") {
        // A disabled rule enforces nothing, so reporting it would raise a false alarm.
        if r.has("disabled") {
            disabled += 1;
            continue;
        }
        index += 1;
        let action = match r.val("type").as_deref() {
            Some("pass") => "permit",
            Some("block") | Some("reject") => "deny",
            _ => continue,
        };
        let protocol = r.val("protocol").filter(|p| !p.eq_ignore_ascii_case("any"));
        let (src, sport) = endpoint(r.child("source"));
        let (dst, dport) = endpoint(r.child("destination"));
        let ports = match (sport, dport) {
            (None, None) => None,
            (None, Some(d)) => Some(d),
            (Some(s), None) => Some(format!("src {s}")),
            (Some(s), Some(d)) => Some(format!("src {s} dst {d}")),
        };
        let any_any = action == "permit"
            && src == "any"
            && dst == "any"
            && protocol.is_none()
            && ports.is_none();
        cfg.rules.push(ConfigRule {
            list: "filter".to_string(),
            index,
            action: action.to_string(),
            protocol,
            source: Some(src),
            destination: Some(dst),
            ports,
            any_any,
            line: r.line,
        });
    }
    if disabled > 0 {
        cfg.extra
            .insert("disabled_rules".into(), disabled.to_string());
    }
}

fn parse_system_management(system: &XmlNode, cfg: &mut DeviceConfig) {
    if let Some(proto) = system.child("webgui").and_then(|w| w.val("protocol")) {
        match proto.to_ascii_lowercase().as_str() {
            "https" => cfg.management.https_enabled = true,
            "http" => cfg.management.http_enabled = true,
            _ => {}
        }
    }
    // OPNsense nests the switch under <ssh>; pfSense uses a bare <enablesshd/>.
    cfg.management.ssh_enabled = is_enabled_flag(system.child("ssh").and_then(|s| s.val("enabled")))
        || system.has("enablesshd");

    for u in system.kids("user") {
        let Some(name) = u.val("name") else { continue };
        // Only which element held the secret is recorded, never what it held.
        let secret_kind = if u.has("bcrypt-hash") {
            Some("bcrypt".to_string())
        } else if u.has("password") {
            Some("password hash".to_string())
        } else {
            None
        };
        cfg.management.users.push(ConfigUser {
            name: clean(name),
            privilege: u.val("groupname").or_else(|| u.val("scope")),
            secret_kind,
            line: u.line,
        });
    }

}

/// SNMP sits beside `<system>`, not inside it, so it is read whether or not `<system>` exists.
fn parse_snmp(root: &XmlNode, cfg: &mut DeviceConfig) {
    if let Some(snmpd) = root.child("snmpd") {
        for (tag, access) in [("rocommunity", "ro"), ("rwcommunity", "rw")] {
            for c in snmpd.kids(tag) {
                let Some(v) = c.value() else { continue };
                cfg.management.snmp_communities.push(SnmpCommunity {
                    masked: mask_value(&v),
                    is_default: is_default_community(&v),
                    access: Some(access.to_string()),
                    line: c.line,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"<?xml version="1.0"?>
<opnsense>
  <version>21.7</version>
  <system>
    <hostname>fw01</hostname>
    <domain>example.lan</domain>
    <webgui><protocol>https</protocol></webgui>
    <ssh><enabled>enabled</enabled></ssh>
    <user>
      <name>root</name>
      <groupname>admins</groupname>
      <password>example-not-a-real-password</password>
      <bcrypt-hash>$2y$10$example-not-a-real-hash</bcrypt-hash>
    </user>
    <user>
      <name>auditor</name>
      <password>example-not-a-real-password-two</password>
    </user>
  </system>
  <interfaces>
    <wan>
      <if>em0</if>
      <descr>Uplink &amp; ISP</descr>
      <enable/>
      <ipaddr>203.0.113.2</ipaddr>
      <subnet>30</subnet>
    </wan>
    <lan>
      <if>em1</if>
      <descr>Office</descr>
      <enable>1</enable>
      <ipaddr>192.168.10.1</ipaddr>
      <subnet>24</subnet>
    </lan>
    <opt1>
      <if>em1.20</if>
      <descr>Guests</descr>
      <enable/>
      <ipaddr>192.168.20.1</ipaddr>
      <subnet>255.255.255.0</subnet>
    </opt1>
    <opt2>
      <if>em2</if>
      <descr>Spare</descr>
      <ipaddr>dhcp</ipaddr>
    </opt2>
  </interfaces>
  <vlans>
    <vlan><if>em1</if><tag>20</tag><descr>Guest WiFi</descr><vlanif>em1.20</vlanif></vlan>
    <vlan><if>em1</if><tag>30</tag><descr>Cameras</descr></vlan>
  </vlans>
  <gateways>
    <gateway_item>
      <name>WAN_GW</name>
      <interface>wan</interface>
      <gateway>203.0.113.1</gateway>
      <defaultgw/>
    </gateway_item>
    <gateway_item>
      <name>LAB_GW</name>
      <interface>lan</interface>
      <gateway>192.168.10.254</gateway>
    </gateway_item>
  </gateways>
  <staticroutes>
    <route><network>10.50.0.0/16</network><gateway>LAB_GW</gateway></route>
  </staticroutes>
  <dhcpd>
    <lan>
      <enable/>
      <range><from>192.168.10.100</from><to>192.168.10.199</to></range>
      <gateway>192.168.10.1</gateway>
      <dnsserver>192.168.10.1</dnsserver>
      <dnsserver>9.9.9.9</dnsserver>
    </lan>
  </dhcpd>
  <snmpd>
    <rocommunity>example-community-not-real</rocommunity>
  </snmpd>
  <ipsec>
    <pre-shared-key>example-psk-not-real</pre-shared-key>
  </ipsec>
  <filter>
    <rule>
      <type>pass</type>
      <interface>lan</interface>
      <source><network>lan</network></source>
      <destination><any/></destination>
    </rule>
    <rule>
      <type>block</type>
      <protocol>tcp</protocol>
      <source><any/></source>
      <destination><network>lanip</network><port>23</port></destination>
    </rule>
    <rule>
      <type>pass</type>
      <interface>opt1</interface>
      <source><any/></source>
      <destination><any/></destination>
    </rule>
    <rule>
      <type>pass</type>
      <disabled/>
      <source><any/></source>
      <destination><any/></destination>
    </rule>
  </filter>
</opnsense>"#;

    fn parsed() -> DeviceConfig {
        OpnSense.parse(FIXTURE).expect("fixture should parse")
    }

    // ---- XML reader

    #[test]
    fn xml_reads_nesting_text_and_repeated_siblings() {
        let n = parse_xml("<a><b>one</b><b>two</b><c><d>deep</d></c></a>").unwrap();
        assert_eq!(n.name, "a");
        assert_eq!(n.kids("b").filter_map(XmlNode::value).collect::<Vec<_>>(), ["one", "two"]);
        assert_eq!(n.child("c").and_then(|c| c.val("d")).as_deref(), Some("deep"));
    }

    #[test]
    fn xml_self_closing_flags_and_attributes() {
        let n = parse_xml(r#"<a><enable/><b x="1 > 0" y='z'>t</b><c /></a>"#).unwrap();
        assert!(n.has("enable"));
        assert!(n.has("c"));
        assert_eq!(n.val("b").as_deref(), Some("t"));
        assert_eq!(n.val("enable"), None);
    }

    #[test]
    fn xml_decodes_entities_and_cdata_and_skips_comments() {
        let n = parse_xml(
            "<?xml version=\"1.0\"?><!DOCTYPE a><a><!-- <b>no</b> --><t>x &amp; y &lt;z&gt; &#65;&#x42;</t><u><![CDATA[<raw>]]></u></a>",
        )
        .unwrap();
        assert!(!n.has("b"));
        assert_eq!(n.val("t").as_deref(), Some("x & y <z> AB"));
        assert_eq!(n.val("u").as_deref(), Some("<raw>"));
    }

    #[test]
    fn xml_a_lone_ampersand_survives() {
        let n = parse_xml("<a>fish & chips</a>").unwrap();
        assert_eq!(n.value().as_deref(), Some("fish & chips"));
    }

    #[test]
    fn xml_tracks_line_numbers() {
        let n = parse_xml("<a>\n<b>1</b>\n\n<c>2</c>\n</a>").unwrap();
        assert_eq!(n.child("b").map(|b| b.line), Some(2));
        assert_eq!(n.child("c").map(|c| c.line), Some(4));
    }

    #[test]
    fn xml_truncated_and_garbled_input_never_panics() {
        assert!(parse_xml("").is_none());
        assert!(parse_xml("just text").is_none());
        assert!(parse_xml("<").is_none());
        let n = parse_xml("<a><b>kept</b><c>cut off").unwrap();
        assert_eq!(n.val("b").as_deref(), Some("kept"));
        assert_eq!(n.val("c").as_deref(), Some("cut off"));
        // Mismatched and stray closing tags are tolerated.
        let n = parse_xml("<a><b>x</c></b></z></a>").unwrap();
        assert_eq!(n.val("b").as_deref(), Some("x"));
        let _ = parse_xml("<a b=\"unterminated");
        let _ = parse_xml("<a><!-- never closed");
        let _ = parse_xml("<a><![CDATA[never closed");
        let _ = parse_xml("<a>\u{1F600}<b>\u{e9}</b></a>");
    }

    #[test]
    fn xml_absurd_nesting_is_bounded() {
        let deep = "<a>".repeat(10_000);
        assert!(parse_xml(&deep).is_some());
    }

    // ---- detection

    #[test]
    fn detects_opnsense_and_pfsense_strongly() {
        assert_eq!(OpnSense.detect(FIXTURE), Confidence::Strong);
        let pf = "<?xml version=\"1.0\"?><pfsense><interfaces><wan></wan></interfaces></pfsense>";
        assert_eq!(OpnSense.detect(pf), Confidence::Strong);
    }

    #[test]
    fn generic_xml_with_system_and_hostname_is_weak() {
        let x = "<config><system><hostname>x</hostname></system></config>";
        assert_eq!(OpnSense.detect(x), Confidence::Weak);
    }

    #[test]
    fn refuses_other_formats() {
        assert_eq!(OpnSense.detect(""), Confidence::No);
        assert_eq!(OpnSense.detect("hostname sw1\ninterface Vlan10\n"), Confidence::No);
        assert_eq!(OpnSense.detect("<html><body>hi</body></html>"), Confidence::No);
        // UniFi JSON must not be mistaken for this format, even with the same words in it.
        let unifi = r#"{"system":{"hostname":"<system><hostname>"},"interfaces":{"ethernet":{}},"firewall":{}}"#;
        assert_eq!(OpnSense.detect(unifi), Confidence::No);
    }

    // ---- content

    #[test]
    fn identity_comes_from_the_system_block() {
        let c = parsed();
        assert_eq!(c.hostname.as_deref(), Some("fw01.example.lan"));
        assert_eq!(c.vendor.as_deref(), Some("OPNsense or pfSense"));
        assert_eq!(c.os_version.as_deref(), Some("21.7"));
        assert_eq!(c.format, "opnsense");
    }

    #[test]
    fn interfaces_carry_addresses_and_state() {
        let c = parsed();
        let by = |n: &str| c.interfaces.iter().find(|i| i.name == n).unwrap();
        assert_eq!(c.interfaces.len(), 4);
        assert_eq!(by("wan").addresses, ["203.0.113.2/30"]);
        assert_eq!(by("wan").description.as_deref(), Some("Uplink & ISP"));
        assert!(by("wan").enabled);
        assert_eq!(by("lan").addresses, ["192.168.10.1/24"]);
        assert!(by("lan").enabled);
        assert_eq!(by("opt1").addresses, ["192.168.20.1/24"]);
        // DHCP is a method, not an address, and the interface is not enabled.
        assert!(by("opt2").addresses.is_empty());
        assert!(!by("opt2").enabled);
    }

    #[test]
    fn vlans_link_to_their_interfaces() {
        let c = parsed();
        let opt1 = c.interfaces.iter().find(|i| i.name == "opt1").unwrap();
        assert_eq!(opt1.access_vlan, Some(20));
        assert_eq!(c.vlans.len(), 2);
        let guest = c.vlans.iter().find(|v| v.id == 20).unwrap();
        assert_eq!(guest.name.as_deref(), Some("Guest WiFi"));
        assert_eq!(guest.subnets, ["192.168.20.0/24"]);
        let cams = c.vlans.iter().find(|v| v.id == 30).unwrap();
        assert!(cams.subnets.is_empty());
        assert_eq!(c.extra.get("vlan.20.parent").map(String::as_str), Some("em1"));
    }

    #[test]
    fn default_gateway_and_static_routes() {
        let c = parsed();
        let def = c.routes.iter().find(|r| r.destination == "0.0.0.0/0").unwrap();
        assert_eq!(def.next_hop.as_deref(), Some("203.0.113.1"));
        assert_eq!(def.interface.as_deref(), Some("wan"));
        let st = c.routes.iter().find(|r| r.destination == "10.50.0.0/16").unwrap();
        assert_eq!(st.next_hop.as_deref(), Some("192.168.10.254"));
        // The non-default gateway is a next hop, not a route of its own.
        assert_eq!(c.routes.len(), 2);
    }

    #[test]
    fn dhcp_pool_is_parsed() {
        let c = parsed();
        assert_eq!(c.dhcp_pools.len(), 1);
        let p = &c.dhcp_pools[0];
        assert_eq!(p.name.as_deref(), Some("lan"));
        assert_eq!(p.subnet.as_deref(), Some("192.168.10.0/24"));
        assert_eq!(p.range.as_deref(), Some("192.168.10.100\u{2013}192.168.10.199"));
        assert_eq!(p.gateway.as_deref(), Some("192.168.10.1"));
        assert_eq!(p.dns, ["192.168.10.1", "9.9.9.9"]);
    }

    #[test]
    fn firewall_rules_including_any_any() {
        let c = parsed();
        // The disabled rule is skipped, so three remain.
        assert_eq!(c.rules.len(), 3);
        let r1 = &c.rules[0];
        assert_eq!(r1.action, "permit");
        assert_eq!(r1.source.as_deref(), Some("lan"));
        assert_eq!(r1.destination.as_deref(), Some("any"));
        assert!(!r1.any_any);

        let r2 = &c.rules[1];
        assert_eq!(r2.action, "deny");
        assert_eq!(r2.protocol.as_deref(), Some("tcp"));
        assert_eq!(r2.destination.as_deref(), Some("lanip"));
        assert_eq!(r2.ports.as_deref(), Some("23"));
        assert!(!r2.any_any);

        let r3 = &c.rules[2];
        assert_eq!(r3.action, "permit");
        assert!(r3.any_any);
        assert_eq!(c.extra.get("disabled_rules").map(String::as_str), Some("1"));
        assert_eq!(c.rules.iter().filter(|r| r.any_any).count(), 1);
    }

    #[test]
    fn a_protocol_restriction_means_not_any_any() {
        let x = "<opnsense><interfaces><lan><if>em0</if></lan></interfaces><filter><rule><type>pass</type><protocol>icmp</protocol><source><any/></source><destination><any/></destination></rule></filter></opnsense>";
        let c = OpnSense.parse(x).unwrap();
        assert_eq!(c.rules.len(), 1);
        assert!(!c.rules[0].any_any);
    }

    #[test]
    fn management_is_read_without_secret_values() {
        let c = parsed();
        assert!(c.management.https_enabled);
        assert!(!c.management.http_enabled);
        assert!(c.management.ssh_enabled);
        assert_eq!(c.management.users.len(), 2);
        let root = &c.management.users[0];
        assert_eq!(root.name, "root");
        assert_eq!(root.privilege.as_deref(), Some("admins"));
        assert_eq!(root.secret_kind.as_deref(), Some("bcrypt"));
        assert_eq!(c.management.users[1].secret_kind.as_deref(), Some("password hash"));
        assert_eq!(c.management.snmp_communities.len(), 1);
        let s = &c.management.snmp_communities[0];
        assert!(!s.is_default);
        assert_eq!(s.access.as_deref(), Some("ro"));
        assert!(s.masked.chars().all(|ch| ch == '\u{2022}'));
    }

    #[test]
    fn plain_http_management_is_flagged() {
        let x = "<pfsense><system><hostname>h</hostname><webgui><protocol>http</protocol></webgui></system><interfaces></interfaces></pfsense>";
        let c = OpnSense.parse(x).unwrap();
        assert!(c.management.http_enabled);
        assert!(!c.management.https_enabled);
        assert!(!c.management.ssh_enabled);
        assert_eq!(c.hostname.as_deref(), Some("h"));
    }

    #[test]
    fn a_default_snmp_community_is_recognised_but_not_kept() {
        let x = "<opnsense><snmpd><rocommunity>public</rocommunity></snmpd><interfaces/></opnsense>";
        let c = OpnSense.parse(x).unwrap();
        assert!(c.management.snmp_communities[0].is_default);
        assert!(!serde_json::to_string(&c).unwrap().contains("public"));
    }

    #[test]
    fn no_secret_value_survives_into_the_result() {
        let json = serde_json::to_string(&parsed()).unwrap();
        for secret in [
            "example-not-a-real-password",
            "example-not-a-real-password-two",
            "example-not-a-real-hash",
            "example-community-not-real",
            "example-psk-not-real",
        ] {
            assert!(!json.contains(secret), "{secret} leaked into the result");
        }
    }

    #[test]
    fn credentials_in_descriptions_are_redacted() {
        let x = "<opnsense><interfaces><lan><if>em0</if><descr>office password hunter2example</descr></lan></interfaces></opnsense>";
        let c = OpnSense.parse(x).unwrap();
        let json = serde_json::to_string(&c).unwrap();
        assert!(!json.contains("hunter2example"));
    }

    // ---- malformed input

    #[test]
    fn malformed_input_errors_or_comes_back_empty() {
        assert!(OpnSense.parse("").is_err());
        assert!(OpnSense.parse("not xml at all").is_err());
        assert!(OpnSense.parse("<opnsense></opnsense>").is_err());
        let c = OpnSense.parse("<opnsense><system><hostname>x</hostname><interfaces><wan><if>em0").unwrap();
        assert!(c.interfaces.len() <= 1);
        let c = OpnSense
            .parse("<opnsense><vlans><vlan><tag>notanumber</tag></vlan></vlans><interfaces/></opnsense>")
            .unwrap();
        assert!(c.vlans.is_empty());
        // A leading byte-order mark must not defeat detection or parsing.
        let bom = format!("\u{feff}{FIXTURE}");
        assert_eq!(OpnSense.detect(&bom), Confidence::Strong);
        assert!(OpnSense.parse(&bom).is_ok());
    }

    #[test]
    fn works_through_the_shared_entry_point() {
        let c = parse_text(FIXTURE).unwrap();
        assert_eq!(c.format, "opnsense");
        assert!(c.total_lines > 10);
    }
}
