//! Reading router, switch and firewall configuration files.
//!
//! A configuration file describes the network as it was *designed*: the devices, their
//! interfaces, the VLANs and subnets that are supposed to exist, and the rules meant to
//! be enforced. Captures describe what actually happened. Holding both lets Wiremap show
//! the difference — a device that is configured but silent, a host talking in a VLAN
//! nobody defined, traffic that a firewall rule should have stopped.
//!
//! Every format is a parser behind one common shape, so adding a format never touches
//! the map, the flag rules or the interface.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub mod cisco;
pub mod junos;
pub mod mikrotik;
pub mod opnsense;
pub mod aruba;
pub mod unifi;
pub mod secrets;

pub use secrets::redact;

/// How sure a parser is that a file is its format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    No,
    Weak,
    Strong,
}

/// One network device, as its configuration describes it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceConfig {
    /// Stable id within the session, assigned by the caller.
    pub id: String,
    /// Format that produced this, e.g. "cisco-ios".
    pub format: String,
    /// The device's configured name.
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub os_version: Option<String>,
    pub interfaces: Vec<ConfigInterface>,
    pub vlans: Vec<ConfigVlan>,
    pub routes: Vec<ConfigRoute>,
    /// Neighbours named in the configuration, usually from interface descriptions.
    pub neighbours: Vec<Neighbour>,
    pub rules: Vec<ConfigRule>,
    pub dhcp_pools: Vec<DhcpPool>,
    pub management: Management,
    /// Anything the parser understood but has no field for, kept so nothing is silently
    /// dropped. Values here are already redacted.
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
    /// Lines the parser did not understand, counted so coverage is honest.
    pub unparsed_lines: usize,
    pub total_lines: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigInterface {
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    /// Addresses in CIDR form, e.g. "192.168.1.1/24".
    pub addresses: Vec<String>,
    /// "access", "trunk", "routed" or None when the file does not say.
    pub mode: Option<String>,
    pub access_vlan: Option<u16>,
    /// VLANs a trunk carries. Empty with `trunk_all` set means "all of them".
    pub trunk_vlans: Vec<u16>,
    pub trunk_all: bool,
    pub native_vlan: Option<u16>,
    pub mtu: Option<u32>,
    pub speed: Option<String>,
    /// Access list or policy applied, by direction.
    pub acl_in: Option<String>,
    pub acl_out: Option<String>,
    pub mac: Option<String>,
    /// Line number in the file, so a finding can point at it.
    pub line: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigVlan {
    pub id: u16,
    pub name: Option<String>,
    /// Subnets configured on this VLAN's interface.
    pub subnets: Vec<String>,
    pub line: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigRoute {
    pub destination: String,
    pub next_hop: Option<String>,
    pub interface: Option<String>,
    pub metric: Option<u32>,
    pub line: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Neighbour {
    pub local_interface: String,
    /// Device named by a description, LLDP setting or similar.
    pub name: String,
    /// How we came to believe it, e.g. "interface description".
    pub evidence: String,
    pub line: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigRule {
    /// Access list, firewall rule set or policy name.
    pub list: String,
    pub index: usize,
    /// "permit" or "deny".
    pub action: String,
    pub protocol: Option<String>,
    pub source: Option<String>,
    pub destination: Option<String>,
    pub ports: Option<String>,
    /// True when this rule allows everything from everywhere.
    pub any_any: bool,
    pub line: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DhcpPool {
    pub name: Option<String>,
    pub subnet: Option<String>,
    pub range: Option<String>,
    pub gateway: Option<String>,
    pub dns: Vec<String>,
    pub line: usize,
}

/// How the device can be managed, which is where most exposures live.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Management {
    pub telnet_enabled: bool,
    pub ssh_enabled: bool,
    pub http_enabled: bool,
    pub https_enabled: bool,
    /// SNMP communities found. The strings themselves are redacted; what is kept is
    /// whether each is one of the documented defaults.
    pub snmp_communities: Vec<SnmpCommunity>,
    /// True when management is reachable without an access list restricting it.
    pub management_unrestricted: bool,
    /// Accounts found. Passwords and hashes are never kept.
    pub users: Vec<ConfigUser>,
    /// Password storage that can be reversed, e.g. Cisco type 7.
    pub weak_password_storage: Vec<WeakSecret>,
    pub lines: Vec<ManagementLine>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnmpCommunity {
    /// Never the community itself.
    pub masked: String,
    pub is_default: bool,
    /// "ro" or "rw" when the file says.
    pub access: Option<String>,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigUser {
    pub name: String,
    pub privilege: Option<String>,
    /// How the password is stored, e.g. "type 7", "bcrypt", "plain text".
    pub secret_kind: Option<String>,
    pub line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeakSecret {
    pub what: String,
    pub reason: String,
    pub line: usize,
}

/// A management access line, e.g. Cisco `line vty 0 4`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagementLine {
    pub name: String,
    pub transports: Vec<String>,
    pub has_access_class: bool,
    pub has_login: bool,
    pub line: usize,
}

/// What every format parser implements.
pub trait ConfigParser: Send + Sync {
    /// Stable identifier, e.g. "cisco-ios".
    fn format(&self) -> &'static str;
    /// Human-readable name for the interface.
    fn label(&self) -> &'static str;
    /// How strongly this text looks like this format.
    fn detect(&self, text: &str) -> Confidence;
    /// Parses, assuming `detect` said yes.
    fn parse(&self, text: &str) -> anyhow::Result<DeviceConfig>;
}

/// Every format Wiremap understands, in the order they are tried.
pub fn parsers() -> Vec<Box<dyn ConfigParser>> {
    vec![
        Box::new(opnsense::OpnSense),
        Box::new(unifi::Unifi),
        Box::new(mikrotik::RouterOs),
        Box::new(junos::Junos),
        Box::new(cisco::CiscoIos),
        Box::new(aruba::Aruba),
    ]
}

#[derive(Debug, Clone, Serialize)]
pub struct Detected {
    pub format: String,
    pub label: String,
    pub confidence: &'static str,
}

/// Picks the parser for a file, preferring the most confident.
///
/// Formats that cannot be told apart are a real possibility — several vendors use
/// Cisco-like syntax — so detection returns the best match rather than the first, and a
/// file nothing recognises is reported as unrecognised rather than guessed at.
pub fn detect(text: &str) -> Option<(Box<dyn ConfigParser>, Confidence)> {
    let mut best: Option<(Box<dyn ConfigParser>, Confidence)> = None;
    for p in parsers() {
        let c = p.detect(text);
        if c == Confidence::No {
            continue;
        }
        let better = match &best {
            None => true,
            Some((_, bc)) => c > *bc,
        };
        if better {
            best = Some((p, c));
        }
    }
    best
}

/// Reads a configuration file.
pub fn parse_file(path: &std::path::Path, id: &str) -> anyhow::Result<DeviceConfig> {
    let bytes = std::fs::read(path)?;
    // Configuration files are text; anything else is rejected rather than mangled.
    let text = String::from_utf8_lossy(&bytes).to_string();
    let mut cfg = parse_text(&text)?;
    cfg.id = id.to_string();
    if cfg.hostname.is_none() {
        cfg.hostname = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string());
    }
    Ok(cfg)
}

pub fn parse_text(text: &str) -> anyhow::Result<DeviceConfig> {
    let Some((parser, _)) = detect(text) else {
        anyhow::bail!(
            "This file was not recognised as a device configuration. Wiremap reads Cisco \
             IOS/NX-OS, OPNsense and pfSense config.xml, MikroTik RouterOS exports, Junos, \
             ArubaOS and UniFi exports."
        )
    };
    let mut cfg = parser.parse(text)?;
    cfg.format = parser.format().to_string();
    cfg.total_lines = text.lines().count();
    Ok(cfg)
}

// ---------------------------------------------------------------- shared helpers

/// Bounds on work driven by the contents of a file.
///
/// A configuration file comes from the user and may be malformed or hostile. Several of
/// these parsers had loops whose size came straight from the input, so a few hundred
/// kilobytes could expand into gigabytes. Every such loop is capped, and whatever is
/// refused is counted into `unparsed_lines` so the file is not silently half-read.
pub mod limits {
    /// Deepest nesting followed before the rest of a block is skipped.
    pub const MAX_DEPTH: usize = 128;
    /// Most comma- or space-separated parts read from one list.
    pub const MAX_LIST_PARTS: usize = 512;
    /// There are only 4094 usable VLAN ids, so nothing can legitimately exceed this.
    pub const MAX_VLANS: usize = 4094;
    /// Most interfaces one `interface <range>` header may bind at once.
    pub const MAX_RANGE_PORTS: usize = 1024;
    /// Most entries of any one kind kept from a single file.
    pub const MAX_ENTRIES: usize = 20_000;
}

/// SNMP community strings that ship as defaults and are therefore not secrets.
pub const DEFAULT_COMMUNITIES: &[&str] = &[
    "public", "private", "cisco", "admin", "community", "manager", "write", "secret", "snmp",
    "monitor", "default",
];

pub fn is_default_community(s: &str) -> bool {
    DEFAULT_COMMUNITIES
        .iter()
        .any(|d| s.trim().eq_ignore_ascii_case(d))
}

/// Turns a dotted mask into a prefix length. Returns `None` for a non-contiguous mask,
/// which is invalid and worth noticing rather than quietly accepting.
pub fn mask_to_prefix(mask: &str) -> Option<u8> {
    let v: std::net::Ipv4Addr = mask.parse().ok()?;
    let bits = u32::from(v);
    let ones = bits.count_ones();
    // A valid mask is a run of ones followed by a run of zeros.
    let expected = if ones == 0 {
        0
    } else {
        u32::MAX.checked_shl(32 - ones).unwrap_or(0)
    };
    (bits == expected).then_some(ones as u8)
}

/// "192.168.1.1" + "255.255.255.0" becomes "192.168.1.1/24".
pub fn to_cidr(addr: &str, mask: &str) -> Option<String> {
    let prefix = if mask.contains('.') {
        mask_to_prefix(mask)?
    } else {
        mask.trim_start_matches('/').parse().ok()?
    };
    if prefix > 32 {
        return None;
    }
    Some(format!("{}/{prefix}", addr.trim()))
}

/// The network a CIDR host address sits in: "192.168.1.10/24" becomes "192.168.1.0/24".
pub fn network_of_cidr(cidr: &str) -> Option<String> {
    let (addr, prefix) = cidr.split_once('/')?;
    let p: u32 = prefix.parse().ok()?;
    let v: std::net::Ipv4Addr = addr.parse().ok()?;
    if p > 32 {
        return None;
    }
    let m = if p == 0 { 0 } else { u32::MAX.checked_shl(32 - p).unwrap_or(0) };
    let net = std::net::Ipv4Addr::from(u32::from(v) & m);
    Some(format!("{net}/{p}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_become_prefix_lengths() {
        assert_eq!(mask_to_prefix("255.255.255.0"), Some(24));
        assert_eq!(mask_to_prefix("255.255.0.0"), Some(16));
        assert_eq!(mask_to_prefix("255.255.255.252"), Some(30));
        assert_eq!(mask_to_prefix("0.0.0.0"), Some(0));
        assert_eq!(mask_to_prefix("255.255.255.255"), Some(32));
        // A mask with a gap in it is not a mask.
        assert_eq!(mask_to_prefix("255.0.255.0"), None);
        assert_eq!(mask_to_prefix("not an address"), None);
    }

    #[test]
    fn addresses_and_masks_combine_into_cidr() {
        assert_eq!(
            to_cidr("192.168.1.1", "255.255.255.0").as_deref(),
            Some("192.168.1.1/24")
        );
        assert_eq!(to_cidr("10.0.0.1", "24").as_deref(), Some("10.0.0.1/24"));
        assert_eq!(to_cidr("10.0.0.1", "/8").as_deref(), Some("10.0.0.1/8"));
        assert_eq!(to_cidr("10.0.0.1", "255.0.255.0"), None);
    }

    #[test]
    fn a_host_address_reduces_to_its_network() {
        assert_eq!(
            network_of_cidr("192.168.70.10/24").as_deref(),
            Some("192.168.70.0/24")
        );
        assert_eq!(
            network_of_cidr("10.1.2.3/16").as_deref(),
            Some("10.1.0.0/16")
        );
        assert_eq!(network_of_cidr("nonsense"), None);
    }

    #[test]
    fn default_communities_are_recognised_whatever_the_case() {
        assert!(is_default_community("public"));
        assert!(is_default_community("PUBLIC"));
        assert!(is_default_community(" private "));
        assert!(!is_default_community("s3cret-unique"));
        assert!(!is_default_community(""));
    }

    #[test]
    fn an_unrecognised_file_is_refused_rather_than_guessed_at() {
        let err = parse_text("this is just a shopping list\nmilk\neggs\n").unwrap_err();
        assert!(err.to_string().contains("not recognised"));
    }
}
