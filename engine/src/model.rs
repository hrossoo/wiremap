//! The network model: hosts, flows, links, subnets and the timeline.
//!
//! One streaming pass over the dissected packets collects *evidence* (which MAC was seen
//! with which IP, which ARP claims were made, which MAC was used as a next hop), and a
//! resolve step at the end turns that evidence into hosts. Doing identity resolution at
//! the end rather than per packet means the capture is read exactly once.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

// ---------------------------------------------------------------- MAC addresses

/// A MAC address, kept as six bytes so it can be a cheap map key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub fn parse(s: &str) -> Option<Mac> {
        let mut out = [0u8; 6];
        let mut n = 0;
        for part in s.split(':') {
            if n == 6 {
                return None;
            }
            out[n] = u8::from_str_radix(part, 16).ok()?;
            n += 1;
        }
        if n == 6 {
            Some(Mac(out))
        } else {
            None
        }
    }

    pub fn is_broadcast(&self) -> bool {
        self.0 == [0xff; 6]
    }

    /// IPv4 and IPv6 multicast MACs, which belong to no single device.
    pub fn is_multicast(&self) -> bool {
        self.0[0] & 1 == 1
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0; 6]
    }

    /// A MAC that cannot stand for a real host.
    pub fn is_group(&self) -> bool {
        self.is_broadcast() || self.is_multicast() || self.is_zero()
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl Serialize for Mac {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Mac::parse(&s).ok_or_else(|| serde::de::Error::custom("not a MAC address"))
    }
}

// ---------------------------------------------------------------- public model types

pub type HostId = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Arp,
    Other,
}

impl Transport {
    pub fn as_str(&self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
            Transport::Icmp => "icmp",
            Transport::Icmpv6 => "icmpv6",
            Transport::Arp => "arp",
            Transport::Other => "other",
        }
    }
}

/// What a host appears to do on the network. A host can have several roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    Gateway,
    Router,
    DnsServer,
    DhcpServer,
    Server,
    Client,
    Switch,
    External,
    Broadcast,
}

/// What kind of thing a device is, as far as the evidence allows.
///
/// This drives the icon on the map. It is an inference from several weak signals, so
/// every host also carries the reason it was classified this way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceType {
    Gateway,
    Router,
    Switch,
    Firewall,
    AccessPoint,
    Server,
    Nas,
    Printer,
    Camera,
    Phone,
    VoipPhone,
    Laptop,
    Workstation,
    MediaDevice,
    GameConsole,
    IoT,
    VirtualMachine,
    Internet,
    Unknown,
}

impl Default for DeviceType {
    fn default() -> Self {
        DeviceType::Unknown
    }
}

/// Where a piece of information came from, so the UI can say why it believes something.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NameSource {
    Dns,
    Dhcp,
    Mdns,
    Nbns,
    Lldp,
    Cdp,
    Tls,
    Http,
    Config,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostName {
    pub name: String,
    pub source: NameSource,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Host {
    pub id: HostId,
    pub mac: Option<Mac>,
    pub vendor: Option<String>,
    pub ips: Vec<IpAddr>,
    pub names: Vec<HostName>,
    /// Best single label for the map.
    pub label: String,
    pub roles: Vec<Role>,
    pub vlans: Vec<u16>,
    pub subnet: Option<String>,
    /// The organisation behind this host's best name, so `a.cdn.google.com` and
    /// `b.cdn.google.com` are visibly the same company's.
    #[serde(default)]
    pub domain: Option<String>,
    /// Which part of the picture this host belongs to: a subnet, the edge, a country.
    #[serde(default)]
    pub zone: Option<String>,
    /// On the capture's own link (reachable without a router).
    pub on_link: bool,
    /// A public address, i.e. out on the internet.
    pub external: bool,
    pub first_seen: f64,
    pub last_seen: f64,
    pub packets: u64,
    pub bytes: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    /// Ports this host answered on, which is what makes it a server.
    pub listening_ports: Vec<u16>,
    /// Lowest observed IP TTL, which is what the hop estimate comes from.
    pub ttl_hint: Option<u8>,
    /// Routers crossed to reach this host, estimated from the TTL. 0 means same segment.
    pub hops: Option<u8>,
    pub os_hint: Option<String>,
    /// The vendor class string the device gave DHCP, which often names its platform.
    #[serde(default)]
    pub dhcp_vendor: Option<String>,
    pub user_agents: Vec<String>,
    /// What kind of device this appears to be, and why.
    #[serde(default)]
    pub device_type: DeviceType,
    #[serde(default)]
    pub device_type_reason: Option<String>,
    /// Country and network owner, when the offline geo databases are installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<crate::geo::Place>,
    /// Which sources (captures, config files) this host was seen in.
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subnet {
    pub id: String,
    pub cidr: String,
    pub vlan: Option<u16>,
    pub host_ids: Vec<HostId>,
    /// Set when a DHCP server handed out the mask, rather than it being inferred.
    pub from_dhcp: bool,
}

/// A conversation between two endpoints: one 5-tuple.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Flow {
    pub id: String,
    pub a: HostId,
    pub b: HostId,
    pub a_ip: Option<IpAddr>,
    pub b_ip: Option<IpAddr>,
    pub a_port: Option<u16>,
    pub b_port: Option<u16>,
    pub transport: Transport,
    /// Application protocol as Wireshark named it, e.g. "HTTP", "DNS", "TLS".
    pub app: String,
    pub packets_ab: u64,
    pub packets_ba: u64,
    pub bytes_ab: u64,
    pub bytes_ba: u64,
    pub first_seen: f64,
    pub last_seen: f64,
    /// tshark's stream index, which is how packets for this flow are fetched later.
    pub tcp_stream: Option<u32>,
    /// Whether a handshake completed, so the UI can mark refused and unanswered attempts.
    pub syn: bool,
    pub syn_ack: bool,
    pub reset: bool,
    pub retransmissions: u64,
    /// Which sources this conversation's packets came from. A flow can span two
    /// captures of the same network, which is why this is a list.
    pub sources: Vec<String>,
}

/// Everything between one pair of hosts, which is what the map draws.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Link {
    pub id: String,
    pub a: HostId,
    pub b: HostId,
    pub packets: u64,
    pub bytes: u64,
    /// Bytes a→b and b→a, which is what gives the particles their direction.
    pub bytes_ab: u64,
    pub bytes_ba: u64,
    pub apps: Vec<String>,
    pub first_seen: f64,
    pub last_seen: f64,
    pub flow_count: u32,
    /// Hops the traffic passes through, from `a` to `b` inclusive.
    pub path: Vec<HostId>,
}

/// Byte counts per time bucket, for the timeline and for replay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Series {
    pub key: String,
    /// (bucket index, bytes) pairs; buckets with no traffic are left out.
    pub points: Vec<(u32, u64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Timeline {
    pub start: f64,
    pub bucket_secs: f64,
    pub buckets: u32,
    /// One series per application protocol: the swimlanes.
    pub by_app: Vec<Series>,
    /// One series per link, used to animate replay.
    pub by_link: Vec<Series>,
    pub total: Vec<(u32, u64)>,
}

/// A cleartext credential seen in the capture.
///
/// The secret itself is deliberately not stored. Only its length and the frame it was in
/// are kept, so that a deliberate "reveal" can read it back out of the capture file the
/// user already has. Wiremap never writes a captured secret to its own storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    pub id: String,
    pub protocol: String,
    pub from: HostId,
    pub to: HostId,
    pub username: Option<String>,
    pub secret_len: usize,
    pub secret_masked: String,
    pub frame: u64,
    pub source: String,
    pub at: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

/// A misconfiguration or exposure, with the evidence that produced it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Flag {
    pub id: String,
    /// Stable rule identifier, e.g. "duplicate-ip".
    pub rule: String,
    pub title: String,
    pub severity: Severity,
    /// What this means in plain language, and why it is worth attention.
    pub detail: String,
    pub hosts: Vec<HostId>,
    /// The numbers in `frames`: packet frames in a capture, or lines in a config file.
    /// Both are small integers and they used to share one field, so a rule that cited
    /// line 42 of a switch config attached itself to packet 42 of the capture and was
    /// shown in that packet's detail — a correlation that never existed. Deliberately
    /// not `#[serde(default)]`: a cached model written before this field existed must
    /// fail to parse and be rebuilt, not come back quietly as "these are frames".
    pub evidence: Evidence,
    /// The numbers that show the problem, each naming the file it was counted in;
    /// `evidence` says whether they are packet frames or lines in a config file.
    pub frames: Vec<FrameRef>,
    /// The one file this finding is about, when there is one. A finding drawn from two
    /// captures has no single file and says so rather than naming one of them: this used
    /// to be filled in with whichever capture happened to be read last, which put a
    /// finding from one file onto a packet in another.
    pub source: Option<String>,
}

/// One number of evidence, and the file it counts in. Frame numbers start again at 1 in
/// every capture and line numbers at 1 in every config file, so a number alone names a
/// different thing in each — the two have to travel together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameRef {
    pub source: String,
    pub number: u64,
}

impl FrameRef {
    pub fn new(source: impl Into<String>, number: u64) -> Self {
        FrameRef {
            source: source.into(),
            number,
        }
    }

    /// The single file every one of these came from, if they all came from one.
    pub fn one_source(refs: &[FrameRef]) -> Option<String> {
        let first = refs.first()?;
        refs.iter()
            .all(|r| r.source == first.source)
            .then(|| first.source.clone())
    }
}

/// What a flag's numbers point at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// Packet frame numbers in the capture named by `source`.
    #[default]
    Frames,
    /// Line numbers in the device configuration file named by `source`.
    ConfigLines,
}

/// What was left out of a model sent to the interface, so it can say so rather than
/// quietly showing part of the picture.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Truncation {
    pub flows_shown: usize,
    pub flows_total: usize,
    pub link_series_shown: usize,
    pub link_series_total: usize,
}

impl Truncation {
    pub fn any(&self) -> bool {
        self.flows_shown < self.flows_total || self.link_series_shown < self.link_series_total
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Stats {
    pub packets: u64,
    pub bytes: u64,
    pub hosts: usize,
    pub local_hosts: usize,
    pub external_hosts: usize,
    pub flows: usize,
    pub links: usize,
    pub duration_secs: f64,
    /// Bytes per application protocol, biggest first.
    pub by_app: Vec<(String, u64)>,
    /// Packets per application protocol, in the same order as `by_app`.
    ///
    /// Kept separate from `by_app` so a model stored by an earlier version still reads;
    /// it is missing there, and a protocol group then reports no packet count rather
    /// than a wrong one.
    #[serde(default)]
    pub by_app_packets: Vec<(String, u64)>,
    pub dns_queries: u64,
    pub dns_failures: u64,
}

/// Everything the UI needs for one session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Model {
    pub hosts: Vec<Host>,
    pub subnets: Vec<Subnet>,
    pub flows: Vec<Flow>,
    pub links: Vec<Link>,
    pub timeline: Timeline,
    pub credentials: Vec<Credential>,
    pub flags: Vec<Flag>,
    pub stats: Stats,
    pub start: f64,
    pub end: f64,
    /// The gateway all off-link traffic went through, when there is one.
    pub gateway: Option<HostId>,
    /// Set when the model handed over is a reduced view of a larger one.
    #[serde(default)]
    pub truncated: Option<Truncation>,
    /// Devices read from configuration files added to the session.
    #[serde(default)]
    pub devices: Vec<crate::configs::DeviceConfig>,
    /// The parts of the picture: subnets, the edge, the countries traffic went to.
    #[serde(default)]
    pub zones: Vec<crate::zones::Zone>,
    /// Protocol groups, biggest first, each with the filter that selects its packets.
    #[serde(default)]
    pub protocols: Vec<crate::protocols::ProtocolGroup>,
    pub sources: Vec<String>,
}

impl Default for Model {
    fn default() -> Self {
        Model {
            hosts: Vec::new(),
            subnets: Vec::new(),
            flows: Vec::new(),
            links: Vec::new(),
            timeline: Timeline {
                start: 0.0,
                bucket_secs: 1.0,
                buckets: 0,
                by_app: Vec::new(),
                by_link: Vec::new(),
                total: Vec::new(),
            },
            credentials: Vec::new(),
            flags: Vec::new(),
            stats: Stats::default(),
            start: 0.0,
            end: 0.0,
            gateway: None,
            truncated: None,
            devices: Vec::new(),
            zones: Vec::new(),
            protocols: Vec::new(),
            sources: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------- helpers

pub fn host_id_for_mac(m: Mac) -> HostId {
    format!("mac:{m}")
}

pub fn host_id_for_ip(ip: &IpAddr) -> HostId {
    format!("ip:{ip}")
}

/// Whether an address is one a host on this network could hold, as opposed to a public
/// internet address.
pub fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                // 100.64.0.0/10, carrier-grade NAT, also used by Tailscale
                || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
                // 192.0.0.0/24, IETF protocol assignments
                || (v4.octets()[0] == 192 && v4.octets()[1] == 0 && v4.octets()[2] == 0)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // fe80::/10 link-local and fc00::/7 unique-local
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

/// An address that stands for a group rather than one host.
pub fn is_group_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_multicast() || v6.is_unspecified(),
    }
}

/// The /24 an IPv4 address sits in, used when nothing told us the real mask.
pub(crate) fn slash24(v4: Ipv4Addr) -> Ipv4Addr {
    let o = v4.octets();
    Ipv4Addr::new(o[0], o[1], o[2], 0)
}

pub(crate) fn mask_prefix_len(mask: Ipv4Addr) -> u8 {
    u32::from(mask).count_ones() as u8
}

pub(crate) fn network_of(v4: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    if prefix == 0 {
        return Ipv4Addr::new(0, 0, 0, 0);
    }
    let shift = 32u32.saturating_sub(prefix as u32);
    let m: u32 = u32::MAX.checked_shl(shift).unwrap_or(0);
    Ipv4Addr::from(u32::from(v4) & m)
}

/// Chooses a timeline bucket size giving roughly 600-1500 buckets over the capture.
pub fn choose_bucket_secs(duration: f64) -> f64 {
    const CANDIDATES: &[f64] = &[
        0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0, 300.0, 900.0,
        3600.0,
    ];
    if !duration.is_finite() || duration <= 0.0 {
        return 1.0;
    }
    let target = duration / 1000.0;
    for c in CANDIDATES {
        if *c >= target {
            return *c;
        }
    }
    *CANDIDATES.last().unwrap()
}

/// Masks a secret so its presence and length are visible but its value is not.
///
/// No character of the secret is kept, not even the first: this is a security tool, and
/// the first character of a password is a real clue. The length is kept because it is
/// useful when judging whether a credential matters, and is not itself revealing.
pub fn mask_secret(s: &str) -> String {
    "•".repeat(s.chars().count().min(64))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    pub a_ip: IpAddr,
    pub b_ip: IpAddr,
    pub a_port: u16,
    pub b_port: u16,
    pub transport: Transport,
}

impl FlowKey {
    /// Orders the two endpoints so that both directions land on one key. The lower
    /// (address, port) becomes side A, which makes `bytes_ab` meaningful and stable.
    pub fn canonical(
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        transport: Transport,
    ) -> (FlowKey, bool) {
        let forward = (src_ip, src_port) <= (dst_ip, dst_port);
        if forward {
            (
                FlowKey {
                    a_ip: src_ip,
                    b_ip: dst_ip,
                    a_port: src_port,
                    b_port: dst_port,
                    transport,
                },
                true,
            )
        } else {
            (
                FlowKey {
                    a_ip: dst_ip,
                    b_ip: src_ip,
                    a_port: dst_port,
                    b_port: src_port,
                    transport,
                },
                false,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_parsing_and_display_round_trip() {
        let m = Mac::parse("02:00:00:00:00:0a").unwrap();
        assert_eq!(m.to_string(), "02:00:00:00:00:0a");
        assert!(!m.is_group());
        assert!(Mac::parse("ff:ff:ff:ff:ff:ff").unwrap().is_broadcast());
        assert!(Mac::parse("01:00:5e:00:00:fb").unwrap().is_multicast());
        assert!(Mac::parse("00:00:00:00:00:00").unwrap().is_zero());
        assert!(Mac::parse("02:00:00").is_none());
    }

    #[test]
    fn private_and_public_addresses_are_told_apart() {
        assert!(is_private(&"192.168.1.1".parse().unwrap()));
        assert!(is_private(&"10.0.0.1".parse().unwrap()));
        assert!(is_private(&"172.16.5.5".parse().unwrap()));
        assert!(is_private(&"100.80.0.1".parse().unwrap())); // Tailscale range
        assert!(is_private(&"fe80::1".parse().unwrap()));
        assert!(!is_private(&"203.0.113.10".parse().unwrap()));
        assert!(!is_private(&"8.8.8.8".parse().unwrap()));
        assert!(!is_private(&"2606:4700::1".parse().unwrap()));
    }

    #[test]
    fn flow_key_is_the_same_in_both_directions() {
        let a: IpAddr = "192.168.1.10".parse().unwrap();
        let b: IpAddr = "203.0.113.10".parse().unwrap();
        let (k1, fwd1) = FlowKey::canonical(a, b, 49200, 80, Transport::Tcp);
        let (k2, fwd2) = FlowKey::canonical(b, a, 80, 49200, Transport::Tcp);
        assert_eq!(k1, k2);
        assert!(fwd1);
        assert!(!fwd2);
    }

    #[test]
    fn subnet_maths() {
        assert_eq!(mask_prefix_len("255.255.255.0".parse().unwrap()), 24);
        assert_eq!(mask_prefix_len("255.255.0.0".parse().unwrap()), 16);
        assert_eq!(
            network_of("192.168.70.10".parse().unwrap(), 24),
            "192.168.70.0".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(
            slash24("10.1.2.3".parse().unwrap()),
            "10.1.2.0".parse::<Ipv4Addr>().unwrap()
        );
    }

    #[test]
    fn secrets_are_masked_but_their_length_shows() {
        assert_eq!(mask_secret("hunter2"), "•••••••");
        assert_eq!(mask_secret("ab"), "••");
        assert_eq!(mask_secret(""), "");
        // Not one character of the original may survive.
        for secret in ["hunter2", "p", "correct horse battery staple"] {
            let masked = mask_secret(secret);
            assert!(masked.chars().all(|c| c == '•'), "{masked} leaks characters");
        }
    }

    #[test]
    fn bucket_size_scales_with_capture_length() {
        assert_eq!(choose_bucket_secs(0.93), 0.001);
        assert_eq!(choose_bucket_secs(1000.0), 1.0);
        assert_eq!(choose_bucket_secs(86400.0), 300.0);
        assert_eq!(choose_bucket_secs(0.0), 1.0);
    }
}

impl Model {
    /// A view of this model small enough to send and draw.
    ///
    /// A capture of a busy network produces tens of thousands of conversations, and a
    /// browser cannot usefully show them all at once. The biggest are kept, because
    /// those are the ones anybody looks at first, and the model records what was left
    /// out so the interface can say "the 5,000 largest of 40,401" rather than implying
    /// it is showing everything. Hosts, links and findings are never trimmed: those are
    /// the map itself.
    pub fn trimmed(&self, max_flows: usize, max_link_series: usize) -> Model {
        let mut out = self.clone();
        let flows_total = self.flows.len();
        let series_total = self.timeline.by_link.len();

        if flows_total > max_flows {
            out.flows
                .sort_by(|a, b| (b.bytes_ab + b.bytes_ba).cmp(&(a.bytes_ab + a.bytes_ba)));
            out.flows.truncate(max_flows);
        }
        if series_total > max_link_series {
            // The per-link series only drives replay, so keeping the busiest links keeps
            // the animation honest where it is visible.
            let mut by_bytes: Vec<(String, u64)> = self
                .links
                .iter()
                .map(|l| (l.id.clone(), l.bytes))
                .collect();
            by_bytes.sort_by(|a, b| b.1.cmp(&a.1));
            let keep: std::collections::HashSet<String> = by_bytes
                .into_iter()
                .take(max_link_series)
                .map(|(id, _)| id)
                .collect();
            out.timeline.by_link.retain(|s| keep.contains(&s.key));
        }

        out.truncated = Some(Truncation {
            flows_shown: out.flows.len(),
            flows_total,
            link_series_shown: out.timeline.by_link.len(),
            link_series_total: series_total,
        });
        out
    }
}

/// Sparse per-bucket counters.
pub(crate) type BucketMap = BTreeMap<u32, u64>;

/// Accumulates bytes into a bucket map.
pub(crate) fn add_bucket(m: &mut BucketMap, bucket: u32, bytes: u64) {
    *m.entry(bucket).or_insert(0) += bytes;
}

pub(crate) fn bucket_points(m: &BucketMap) -> Vec<(u32, u64)> {
    m.iter().map(|(k, v)| (*k, *v)).collect()
}

/// Counts occurrences, used all over the evidence collection.
pub(crate) type Counter<K> = HashMap<K, u64>;

pub(crate) fn bump<K: std::hash::Hash + Eq>(c: &mut Counter<K>, k: K) {
    *c.entry(k).or_insert(0) += 1;
}

pub(crate) fn most_common<K: Clone + std::hash::Hash + Eq + Ord>(c: &Counter<K>) -> Option<K> {
    c.iter()
        .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
        .map(|(k, _)| k.clone())
}

pub(crate) type NameSet = HashSet<(String, NameSource)>;
