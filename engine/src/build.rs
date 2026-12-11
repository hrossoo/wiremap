//! Turns dissected packets into a `Model`.
//!
//! The pass collects evidence without deciding anything, then `finish` resolves host
//! identity once, when all the evidence is in. That ordering matters: whether a MAC is a
//! router, and therefore whether an IP belongs to it or merely passes through it, cannot
//! be judged from a single packet.

use crate::extract::{c, Packet};
use crate::util::decode_base64;
use crate::model::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

/// Running totals for one endpoint (a MAC or an IP).
#[derive(Debug, Default, Clone)]
struct EndpointStat {
    first: f64,
    last: f64,
    packets: u64,
    bytes: u64,
    bytes_sent: u64,
    bytes_received: u64,
    /// Lowest TTL seen on packets *from* this address, which bounds its hop distance.
    min_ttl: Option<u8>,
}

impl EndpointStat {
    fn observe(&mut self, ts: f64, len: u64, sent: bool) {
        if self.packets == 0 {
            self.first = ts;
        }
        self.last = ts;
        self.packets += 1;
        self.bytes += len;
        if sent {
            self.bytes_sent += len;
        } else {
            self.bytes_received += len;
        }
    }
}

#[derive(Debug, Default)]
struct FlowAgg {
    packets_ab: u64,
    packets_ba: u64,
    bytes_ab: u64,
    bytes_ba: u64,
    first: f64,
    last: f64,
    seen: bool,
    tcp_stream: Option<u32>,
    syn: bool,
    syn_ack: bool,
    reset: bool,
    retransmissions: u64,
    apps: Counter<String>,
    buckets_ab: BucketMap,
    buckets_ba: BucketMap,
    sources: HashSet<String>,
}

/// A credential found before host identity is known.
#[derive(Debug)]
struct RawCred {
    /// The capture this was seen in, recorded now rather than at the end: a builder can
    /// be fed several captures, and the one being read last is not the one this came
    /// from. Stamping them all with the last source put a credential found in one file
    /// onto a packet of the same number in another.
    source: String,
    protocol: String,
    src: IpAddr,
    dst: IpAddr,
    username: Option<String>,
    secret_len: usize,
    masked: String,
    frame: u64,
    at: f64,
}

/// Evidence that two MACs claimed the same IP, kept for the duplicate-address flag.
#[derive(Debug, Default)]
struct ArpClaim {
    macs: Counter<Mac>,
    frames: Vec<FrameRef>,
}

pub struct Builder {
    /// The source being read right now; several can be folded into one builder so that
    /// a device seen in two captures resolves to a single host.
    source: String,
    all_sources: Vec<String>,
    mac_sources: HashMap<Mac, HashSet<String>>,
    ip_sources: HashMap<IpAddr, HashSet<String>>,
    bucket_secs: f64,
    /// Where bucket zero sits. Supplied by the caller when it is known in advance,
    /// because a session's captures are not read in time order: anchoring on the first
    /// packet read would put an earlier capture's traffic in bucket zero.
    origin: Option<f64>,
    min_ts: Option<f64>,
    last_ts: f64,

    // --- identity evidence
    arp_claims: HashMap<Ipv4Addr, ArpClaim>,
    mac_src_ips: HashMap<Mac, Counter<IpAddr>>,
    ip_macs: HashMap<IpAddr, Counter<Mac>>,
    /// Weaker binding evidence: which MAC a packet *for* this address was handed to.
    /// For an on-link destination that MAC is the owner; for an off-link one it is the
    /// next hop, which is why this is only consulted for addresses inside a local subnet.
    ip_macs_dst: HashMap<IpAddr, Counter<Mac>>,
    nexthop: HashMap<IpAddr, Counter<Mac>>,

    // --- per-endpoint facts
    mac_stats: HashMap<Mac, EndpointStat>,
    ip_stats: HashMap<IpAddr, EndpointStat>,
    mac_vendor: HashMap<Mac, String>,
    mac_vlans: HashMap<Mac, HashSet<u16>>,
    mac_names: HashMap<Mac, NameSet>,
    ip_names: HashMap<IpAddr, NameSet>,
    user_agents: HashMap<IpAddr, HashSet<String>>,

    // --- DHCP
    dhcp_hostname: HashMap<Mac, String>,
    dhcp_vendor: HashMap<Mac, String>,
    dhcp_server_macs: Counter<Mac>,
    dhcp_server_ips: Counter<IpAddr>,
    dhcp_masks: HashMap<Ipv4Addr, Ipv4Addr>,
    dhcp_offered: HashSet<Ipv4Addr>,
    dhcp_routers: Counter<Ipv4Addr>,
    dhcp_dns: Counter<Ipv4Addr>,
    dhcp_frames: Vec<FrameRef>,

    // --- service behaviour
    answered: HashMap<(IpAddr, u16), u64>,
    initiated: Counter<IpAddr>,
    dns_responders: Counter<IpAddr>,

    // --- conversations and the timeline
    flows: HashMap<FlowKey, FlowAgg>,
    app_buckets: HashMap<String, BucketMap>,
    /// Packets per protocol-column value, which bytes alone cannot stand in for: ARP and
    /// DHCP are a handful of small packets that matter out of all proportion to their size.
    app_packets: HashMap<String, u64>,
    total_buckets: BucketMap,

    // --- findings
    creds: Vec<RawCred>,
    cleartext_admin: HashMap<(IpAddr, u16, String), Vec<FrameRef>>,
    snmp_communities: HashMap<IpAddr, (String, Vec<FrameRef>)>,
    dns_queries: u64,
    dns_failures: u64,

    packets: u64,
    bytes: u64,
}

/// Protocol column values that say nothing about the application.
fn is_generic_app(app: &str) -> bool {
    matches!(
        app,
        "TCP" | "UDP" | "IPv4" | "IPv6" | "IP" | "ETH" | "Ethernet" | "" | "Packet" | "RAW"
    )
}

/// Most credential records one model keeps.
///
/// Unlike its neighbours, this list had no cap and no dedup: a capture replaying one login
/// 50,000 times produced 50,000 identical records, which went into model.json and into
/// every reply carrying the model. The same finding repeated adds nothing a reader can use.
const MAX_CREDS: usize = 2_000;

impl Builder {
    pub fn new(source: impl Into<String>, bucket_secs: f64) -> Self {
        Self::with_origin(source, bucket_secs, None)
    }

    /// Records one credential finding, up to the cap above.
    fn push_cred(&mut self, c: RawCred) {
        if self.creds.len() < MAX_CREDS {
            self.creds.push(c);
        }
    }

    /// A builder whose timeline starts at a known moment.
    pub fn with_origin(source: impl Into<String>, bucket_secs: f64, origin: Option<f64>) -> Self {
        let source = source.into();
        Builder {
            all_sources: vec![source.clone()],
            mac_sources: HashMap::new(),
            ip_sources: HashMap::new(),
            source,
            bucket_secs: if bucket_secs > 0.0 { bucket_secs } else { 1.0 },
            origin,
            min_ts: None,
            last_ts: 0.0,
            arp_claims: HashMap::new(),
            mac_src_ips: HashMap::new(),
            ip_macs: HashMap::new(),
            ip_macs_dst: HashMap::new(),
            nexthop: HashMap::new(),
            mac_stats: HashMap::new(),
            ip_stats: HashMap::new(),
            mac_vendor: HashMap::new(),
            mac_vlans: HashMap::new(),
            mac_names: HashMap::new(),
            ip_names: HashMap::new(),
            user_agents: HashMap::new(),
            dhcp_hostname: HashMap::new(),
            dhcp_vendor: HashMap::new(),
            dhcp_server_macs: HashMap::new(),
            dhcp_server_ips: HashMap::new(),
            dhcp_masks: HashMap::new(),
            dhcp_offered: HashSet::new(),
            dhcp_routers: HashMap::new(),
            dhcp_dns: HashMap::new(),
            dhcp_frames: Vec::new(),
            answered: HashMap::new(),
            initiated: HashMap::new(),
            dns_responders: HashMap::new(),
            flows: HashMap::new(),
            app_buckets: HashMap::new(),
            app_packets: HashMap::new(),
            total_buckets: BTreeMap::new(),
            creds: Vec::new(),
            cleartext_admin: HashMap::new(),
            snmp_communities: HashMap::new(),
            dns_queries: 0,
            dns_failures: 0,
            packets: 0,
            bytes: 0,
        }
    }

    /// Switches to the next source. Evidence collected so far is kept, so identity is
    /// resolved across every source in the session at once.
    pub fn set_source(&mut self, source: &str) {
        self.source = source.to_string();
        if !self.all_sources.iter().any(|s| s == source) {
            self.all_sources.push(source.to_string());
        }
    }

    fn bucket_of(&self, ts: f64) -> u32 {
        let start = self.origin.or(self.min_ts).unwrap_or(ts);
        (((ts - start) / self.bucket_secs).floor().max(0.0)) as u32
    }

    /// Folds one packet into the evidence.
    pub fn add(&mut self, p: &Packet<'_>) {
        let ts: f64 = p.num(c::TS).unwrap_or(self.last_ts);
        // The earliest timestamp, not the first one read: packets arrive out of order
        // across sources, and a capture file can hold out-of-order frames of its own.
        self.min_ts = Some(match self.min_ts {
            Some(m) if m <= ts => m,
            _ => ts,
        });
        if ts > self.last_ts {
            self.last_ts = ts;
        }
        let len: u64 = p.num(c::LEN).unwrap_or(0);
        let frame: u64 = p.num(c::FRAME_NUM).unwrap_or(0);
        self.packets += 1;
        self.bytes += len;

        let bucket = self.bucket_of(ts);
        add_bucket(&mut self.total_buckets, bucket, len);

        let app_raw = p.get(c::PROTO).unwrap_or("").to_string();
        let app_key = if is_generic_app(&app_raw) {
            "Other".to_string()
        } else {
            app_raw.clone()
        };
        *self.app_packets.entry(app_key.clone()).or_insert(0) += 1;
        add_bucket(
            self.app_buckets.entry(app_key).or_default(),
            bucket,
            len,
        );

        let eth_src = p.first(c::ETH_SRC).and_then(Mac::parse);
        let eth_dst = p.first(c::ETH_DST).and_then(Mac::parse);

        if let Some(m) = eth_src.filter(|m| !m.is_group()) {
            self.mac_stats.entry(m).or_default().observe(ts, len, true);
            self.mac_sources
                .entry(m)
                .or_default()
                .insert(self.source.clone());
            if let Some(v) = p.first(c::ETH_SRC_VENDOR) {
                self.mac_vendor.entry(m).or_insert_with(|| v.to_string());
            }
            if let Some(vlan) = p.num::<u16>(c::VLAN) {
                self.mac_vlans.entry(m).or_default().insert(vlan);
            }
            for name_field in [c::LLDP_NAME, c::CDP_DEVICE] {
                if let Some(n) = p.first(name_field) {
                    let src = if name_field == c::LLDP_NAME {
                        NameSource::Lldp
                    } else {
                        NameSource::Cdp
                    };
                    self.mac_names
                        .entry(m)
                        .or_default()
                        .insert((n.to_string(), src));
                }
            }
        }
        if let Some(m) = eth_dst.filter(|m| !m.is_group()) {
            self.mac_stats.entry(m).or_default().observe(ts, len, false);
            self.mac_sources
                .entry(m)
                .or_default()
                .insert(self.source.clone());
            if let Some(v) = p.first(c::ETH_DST_VENDOR) {
                self.mac_vendor.entry(m).or_insert_with(|| v.to_string());
            }
        }

        self.add_arp(p, frame, eth_src);

        // Network-layer addresses.
        let src_ip = p
            .first(c::IP_SRC)
            .or_else(|| p.first(c::IP6_SRC))
            .and_then(|s| s.parse::<IpAddr>().ok());
        let dst_ip = p
            .first(c::IP_DST)
            .or_else(|| p.first(c::IP6_DST))
            .and_then(|s| s.parse::<IpAddr>().ok());

        if let Some(sip) = src_ip.filter(|i| !is_group_ip(i)) {
            self.ip_sources
                .entry(sip)
                .or_default()
                .insert(self.source.clone());
            let st = self.ip_stats.entry(sip).or_default();
            st.observe(ts, len, true);
            if let Some(ttl) = p.num::<u8>(c::TTL) {
                st.min_ttl = Some(st.min_ttl.map_or(ttl, |m| m.min(ttl)));
            }
            if let Some(m) = eth_src.filter(|m| !m.is_group()) {
                bump(self.mac_src_ips.entry(m).or_default(), sip);
                bump(self.ip_macs.entry(sip).or_default(), m);
            }
            if let Some(ua) = p.first(c::HTTP_UA) {
                self.user_agents
                    .entry(sip)
                    .or_default()
                    .insert(ua.to_string());
            }
        }
        if let Some(dip) = dst_ip.filter(|i| !is_group_ip(i)) {
            self.ip_sources
                .entry(dip)
                .or_default()
                .insert(self.source.clone());
            self.ip_stats.entry(dip).or_default().observe(ts, len, false);
            // Which MAC the sender handed this packet to. For an off-link destination
            // that MAC is the next hop, which is how the path is drawn.
            if let Some(m) = eth_dst.filter(|m| !m.is_group()) {
                bump(self.nexthop.entry(dip).or_default(), m);
                bump(self.ip_macs_dst.entry(dip).or_default(), m);
            }
        }

        self.add_names(p, src_ip, dst_ip);
        self.add_dhcp(p, frame, eth_src, src_ip);
        self.add_flow(p, ts, len, bucket, &app_raw, src_ip, dst_ip);
        self.add_findings(p, ts, frame, src_ip, dst_ip);
    }

    fn add_arp(&mut self, p: &Packet<'_>, frame: u64, _eth_src: Option<Mac>) {
        // An ARP sender tells us, authoritatively, that this MAC holds this IP on this
        // link. It is the strongest identity signal available and never crosses a router.
        let Some(sender_ip) = p.first(c::ARP_SRC_IP).and_then(|s| s.parse::<Ipv4Addr>().ok())
        else {
            return;
        };
        let Some(sender_mac) = p.first(c::ARP_SRC_MAC).and_then(Mac::parse) else {
            return;
        };
        if sender_mac.is_group() || sender_ip.is_unspecified() {
            return;
        }
        let claim = self.arp_claims.entry(sender_ip).or_default();
        bump(&mut claim.macs, sender_mac);
        if claim.frames.len() < 24 {
            claim.frames
                .push(FrameRef::new(self.source.clone(), frame));
        }
    }

    fn add_names(&mut self, p: &Packet<'_>, src_ip: Option<IpAddr>, dst_ip: Option<IpAddr>) {
        // DNS answers name the *answered* address, not the responder.
        if let Some(qname) = p.first(c::DNS_QRY) {
            let mut answered = false;
            for a in p.all(c::DNS_A).chain(p.all(c::DNS_AAAA)) {
                if let Ok(ip) = a.parse::<IpAddr>() {
                    self.ip_names
                        .entry(ip)
                        .or_default()
                        .insert((qname.to_string(), NameSource::Dns));
                    answered = true;
                }
            }
            // A query with no answers is counted for the DNS-health flag.
            if !answered {
                if let Some(rcode) = p.num::<u32>(c::DNS_RCODE) {
                    self.dns_queries += 1;
                    if rcode != 0 {
                        self.dns_failures += 1;
                    }
                    if let Some(r) = src_ip.filter(|i| !is_group_ip(i)) {
                        bump(&mut self.dns_responders, r);
                    }
                } else {
                    self.dns_queries += 1;
                }
            } else {
                self.dns_queries += 1;
                if let Some(r) = src_ip.filter(|i| !is_group_ip(i)) {
                    bump(&mut self.dns_responders, r);
                }
            }
        }

        // TLS SNI and the HTTP Host header name the destination.
        if let Some(dip) = dst_ip.filter(|i| !is_group_ip(i)) {
            if let Some(sni) = p.first(c::TLS_SNI) {
                self.ip_names
                    .entry(dip)
                    .or_default()
                    .insert((sni.to_string(), NameSource::Tls));
            }
            if let Some(host) = p.first(c::HTTP_HOST) {
                // Strip any port suffix.
                let host = host.split(':').next().unwrap_or(host);
                self.ip_names
                    .entry(dip)
                    .or_default()
                    .insert((host.to_string(), NameSource::Http));
            }
        }

        // NetBIOS names the sender.
        if let (Some(name), Some(sip)) = (p.first(c::NBNS_NAME), src_ip) {
            if !is_group_ip(&sip) {
                let name = name.trim_end_matches(|ch: char| ch.is_control()).trim();
                if !name.is_empty() {
                    self.ip_names
                        .entry(sip)
                        .or_default()
                        .insert((name.to_string(), NameSource::Nbns));
                }
            }
        }
    }

    fn add_dhcp(
        &mut self,
        p: &Packet<'_>,
        frame: u64,
        eth_src: Option<Mac>,
        src_ip: Option<IpAddr>,
    ) {
        let Some(msg_type) = p.num::<u32>(c::DHCP_MSGTYPE) else {
            return;
        };
        if self.dhcp_frames.len() < 64 {
            self.dhcp_frames
                .push(FrameRef::new(self.source.clone(), frame));
        }
        // A client naming itself is the best hostname available for a local device.
        if let (Some(hn), Some(m)) = (p.first(c::DHCP_HOSTNAME), eth_src) {
            if !m.is_group() {
                self.dhcp_hostname
                    .entry(m)
                    .or_insert_with(|| hn.to_string());
                self.mac_names
                    .entry(m)
                    .or_default()
                    .insert((hn.to_string(), NameSource::Dhcp));
            }
        }
        if let (Some(v), Some(m)) = (p.first(c::DHCP_VENDOR), eth_src) {
            if !m.is_group() {
                self.dhcp_vendor.entry(m).or_insert_with(|| v.to_string());
            }
        }

        // Offer (2) and ack (5) come from a server.
        if msg_type == 2 || msg_type == 5 {
            if let Some(m) = eth_src.filter(|m| !m.is_group()) {
                bump(&mut self.dhcp_server_macs, m);
            }
            if let Some(sip) = src_ip.filter(|i| !is_group_ip(i)) {
                bump(&mut self.dhcp_server_ips, sip);
            }
            if let Some(your) = p.first(c::DHCP_YOUR_IP).and_then(|s| s.parse::<Ipv4Addr>().ok()) {
                if !your.is_unspecified() {
                    self.dhcp_offered.insert(your);
                    if let Some(mask) = p
                        .first(c::DHCP_MASK)
                        .and_then(|s| s.parse::<Ipv4Addr>().ok())
                    {
                        self.dhcp_masks.insert(your, mask);
                    }
                }
            }
            for r in p.all(c::DHCP_ROUTER) {
                if let Ok(ip) = r.parse::<Ipv4Addr>() {
                    bump(&mut self.dhcp_routers, ip);
                }
            }
            for d in p.all(c::DHCP_DNS) {
                if let Ok(ip) = d.parse::<Ipv4Addr>() {
                    bump(&mut self.dhcp_dns, ip);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_flow(
        &mut self,
        p: &Packet<'_>,
        ts: f64,
        len: u64,
        bucket: u32,
        app_raw: &str,
        src_ip: Option<IpAddr>,
        dst_ip: Option<IpAddr>,
    ) {
        let (Some(sip), Some(dip)) = (src_ip, dst_ip) else {
            return;
        };

        let (transport, sport, dport) = if p.get(c::TCP_SPORT).is_some() {
            (
                Transport::Tcp,
                p.num::<u16>(c::TCP_SPORT).unwrap_or(0),
                p.num::<u16>(c::TCP_DPORT).unwrap_or(0),
            )
        } else if p.get(c::UDP_SPORT).is_some() {
            (
                Transport::Udp,
                p.num::<u16>(c::UDP_SPORT).unwrap_or(0),
                p.num::<u16>(c::UDP_DPORT).unwrap_or(0),
            )
        } else if p.get(c::ICMP_TYPE).is_some() {
            (Transport::Icmp, 0, 0)
        } else if p.get(c::ICMP6_TYPE).is_some() {
            (Transport::Icmpv6, 0, 0)
        } else {
            (Transport::Other, 0, 0)
        };

        let (key, forward) = FlowKey::canonical(sip, dip, sport, dport, transport);
        let f = self.flows.entry(key).or_default();
        if !f.seen {
            f.seen = true;
            f.first = ts;
        }
        f.last = ts;
        if forward {
            f.packets_ab += 1;
            f.bytes_ab += len;
            add_bucket(&mut f.buckets_ab, bucket, len);
        } else {
            f.packets_ba += 1;
            f.bytes_ba += len;
            add_bucket(&mut f.buckets_ba, bucket, len);
        }
        if !is_generic_app(app_raw) {
            bump(&mut f.apps, app_raw.to_string());
        }
        if !f.sources.contains(&self.source) {
            f.sources.insert(self.source.clone());
        }
        if let Some(s) = p.num::<u32>(c::TCP_STREAM) {
            f.tcp_stream = Some(s);
        }
        if p.flag(c::TCP_RETRANS) {
            f.retransmissions += 1;
        }
        if transport == Transport::Tcp {
            let syn = p.flag(c::TCP_SYN);
            let ack = p.flag(c::TCP_ACK);
            if syn && !ack {
                f.syn = true;
                bump(&mut self.initiated, sip);
            }
            if syn && ack {
                f.syn_ack = true;
                // Answering a handshake is what proves a listening service.
                *self.answered.entry((sip, sport)).or_insert(0) += 1;
            }
            if p.flag(c::TCP_RST) {
                f.reset = true;
            }
        }
    }

    fn add_findings(
        &mut self,
        p: &Packet<'_>,
        ts: f64,
        frame: u64,
        src_ip: Option<IpAddr>,
        dst_ip: Option<IpAddr>,
    ) {
        let (Some(sip), Some(dip)) = (src_ip, dst_ip) else {
            return;
        };

        // FTP sends the password as plain text on the wire.
        if let Some(cmdname) = p.first(c::FTP_CMD) {
            let arg = p.first(c::FTP_ARG).unwrap_or("");
            if cmdname.eq_ignore_ascii_case("PASS") && !arg.is_empty() {
                self.push_cred(RawCred {
                    source: self.source.clone(),
                    protocol: "FTP".into(),
                    src: sip,
                    dst: dip,
                    username: None,
                    secret_len: arg.len(),
                    masked: mask_secret(arg),
                    frame,
                    at: ts,
                });
            } else if cmdname.eq_ignore_ascii_case("USER") && !arg.is_empty() {
                // Remembered so the password record can name the account.
                self.push_cred(RawCred {
                    source: self.source.clone(),
                    protocol: "FTP-user".into(),
                    src: sip,
                    dst: dip,
                    username: Some(arg.to_string()),
                    secret_len: 0,
                    masked: String::new(),
                    frame,
                    at: ts,
                });
            }
        }

        // HTTP Basic carries base64 of "user:password", which is not encryption.
        if let Some(auth) = p.first(c::HTTP_AUTH) {
            // A header with no space is a bare token, not a scheme name. Splitting it as
            // one put the token itself into `protocol`, which is the one field in this
            // record that is never masked: the secret reached model.json and the API while
            // the record beside it reported a zero-length secret.
            let (scheme, rest) = match auth.split_once(' ') {
                Some((s, r)) => (s, r),
                None => ("token", auth),
            };
            let (user, secret_len) = if scheme.eq_ignore_ascii_case("Basic") {
                match decode_base64(rest.trim()) {
                    Some(decoded) => {
                        let text = String::from_utf8_lossy(decoded.as_slice()).to_string();
                        match text.split_once(':') {
                            Some((u, pw)) => (Some(u.to_string()), pw.len()),
                            None => (None, text.len()),
                        }
                    }
                    None => (None, rest.len()),
                }
            } else {
                (None, rest.len())
            };
            self.push_cred(RawCred {
                    source: self.source.clone(),
                protocol: format!("HTTP {scheme}"),
                src: sip,
                dst: dip,
                username: user,
                secret_len,
                masked: "•".repeat(secret_len.min(32)),
                frame,
                at: ts,
            });
        }

        // An SNMP community string is a shared password sent in clear text.
        if let Some(com) = p.first(c::SNMP_COMMUNITY) {
            let entry = self
                .snmp_communities
                .entry(dip)
                .or_insert_with(|| (com.to_string(), Vec::new()));
            if entry.1.len() < 8 {
                entry.1.push(FrameRef::new(self.source.clone(), frame));
            }
        }

        // Administrative protocols with no transport encryption.
        let dport = p
            .num::<u16>(c::TCP_DPORT)
            .or_else(|| p.num::<u16>(c::UDP_DPORT));
        if let Some(port) = dport {
            let proto = match port {
                23 => Some("Telnet"),
                21 => Some("FTP"),
                80 => None, // too common to be worth flagging on its own
                512 | 513 | 514 => Some("rsh/rlogin"),
                161 | 162 => Some("SNMP"),
                _ => None,
            };
            if let Some(name) = proto {
                let e = self
                    .cleartext_admin
                    .entry((dip, port, name.to_string()))
                    .or_default();
                if e.len() < 8 {
                    e.push(FrameRef::new(self.source.clone(), frame));
                }
            }
        }
    }

    // ------------------------------------------------------------ resolution

    /// Resolves identity and produces the model.
    pub fn finish(self) -> Model {
        let start = self.origin.or(self.min_ts).unwrap_or(0.0);
        let end = self.last_ts.max(start);

        // 1. Addresses proven to be on this link, from ARP and DHCP.
        let mut on_link_v4: HashSet<Ipv4Addr> = self.arp_claims.keys().copied().collect();
        on_link_v4.extend(self.dhcp_offered.iter().copied());

        // 2. Local subnets. A DHCP-supplied mask is authoritative; otherwise each
        //    on-link address contributes its /24, which is right for most networks.
        let mut subnet_prefixes: Vec<(Ipv4Addr, u8, bool)> = Vec::new();
        for (ip, mask) in &self.dhcp_masks {
            let plen = mask_prefix_len(*mask);
            let net = network_of(*ip, plen);
            if !subnet_prefixes.iter().any(|(n, p, _)| *n == net && *p == plen) {
                subnet_prefixes.push((net, plen, true));
            }
        }
        for ip in &on_link_v4 {
            if subnet_prefixes
                .iter()
                .any(|(n, p, _)| network_of(*ip, *p) == *n)
            {
                continue;
            }
            let net = slash24(*ip);
            if !subnet_prefixes.iter().any(|(n, p, _)| *n == net && *p == 24) {
                subnet_prefixes.push((net, 24, false));
            }
        }

        let in_local_subnet = |ip: &IpAddr| -> bool {
            match ip {
                IpAddr::V4(v4) => subnet_prefixes
                    .iter()
                    .any(|(net, plen, _)| network_of(*v4, *plen) == *net),
                // IPv6 link-local and unique-local addresses are treated as local.
                IpAddr::V6(_) => is_private(ip),
            }
        };

        // 3. Which MACs forward traffic. A MAC seen sourcing addresses that are not on
        //    this link is routing for them.
        let mut off_link_per_mac: HashMap<Mac, HashSet<IpAddr>> = HashMap::new();
        for (m, ips) in &self.mac_src_ips {
            for ip in ips.keys() {
                if !in_local_subnet(ip) && !is_group_ip(ip) {
                    off_link_per_mac.entry(*m).or_default().insert(*ip);
                }
            }
        }
        // The MAC holding a DHCP-advertised router address is a router by definition.
        let mut router_ips: HashSet<IpAddr> = self
            .dhcp_routers
            .keys()
            .map(|v| IpAddr::V4(*v))
            .collect();
        let mut router_macs: HashSet<Mac> = off_link_per_mac
            .iter()
            .filter(|(_, ips)| ips.len() >= 2)
            .map(|(m, _)| *m)
            .collect();
        // A MAC that frames for off-link addresses are handed to is forwarding them.
        let mut forwarded_for: HashMap<Mac, HashSet<IpAddr>> = HashMap::new();
        for (ip, macs) in &self.nexthop {
            if in_local_subnet(ip) || is_group_ip(ip) {
                continue;
            }
            for m in macs.keys() {
                forwarded_for.entry(*m).or_default().insert(*ip);
            }
        }
        for (m, ips) in &forwarded_for {
            if ips.len() >= 2 {
                router_macs.insert(*m);
            }
        }
        for (ip, macs) in &self.ip_macs {
            if router_ips.contains(ip) {
                if let Some(m) = most_common(macs) {
                    router_macs.insert(m);
                }
            }
        }

        // 4. The gateway: the next hop used for the most off-link destinations.
        let mut gateway_votes: Counter<Mac> = HashMap::new();
        for (ip, macs) in &self.nexthop {
            if in_local_subnet(ip) || is_group_ip(ip) {
                continue;
            }
            for (m, n) in macs {
                *gateway_votes.entry(*m).or_insert(0) += n;
            }
        }
        let gateway_mac = most_common(&gateway_votes);
        if let Some(g) = gateway_mac {
            router_macs.insert(g);
        }

        // 5. Decide which IP belongs to which MAC.
        //    An ARP claim wins. Otherwise the IP belongs to the MAC that sourced it most
        //    often, as long as that MAC is not a router (a router only forwards).
        let mut owner: HashMap<IpAddr, Mac> = HashMap::new();
        for (ip, claim) in &self.arp_claims {
            if let Some(m) = most_common(&claim.macs) {
                owner.insert(IpAddr::V4(*ip), m);
            }
        }
        // Senders first, then hosts only ever seen receiving.
        let src_then_dst = self
            .ip_macs
            .iter()
            .map(|(ip, c)| (ip, c, true))
            .chain(self.ip_macs_dst.iter().map(|(ip, c)| (ip, c, false)));
        for (ip, macs, _from_src) in src_then_dst {
            if owner.contains_key(ip) || is_group_ip(ip) {
                continue;
            }
            if !in_local_subnet(ip) {
                continue;
            }
            let non_router: Counter<Mac> = macs
                .iter()
                .filter(|(m, _)| !router_macs.contains(m))
                .map(|(m, n)| (*m, *n))
                .collect();
            let pick = if non_router.is_empty() {
                most_common(macs)
            } else {
                most_common(&non_router)
            };
            if let Some(m) = pick {
                owner.insert(*ip, m);
            }
        }
        // A router's own address: an ARP claim, or a DHCP-advertised router address.
        for (ip, m) in owner.clone() {
            if router_macs.contains(&m) {
                router_ips.insert(ip);
            }
        }

        // 6. Build hosts: one per real MAC, plus one per address with no local MAC.
        let mut hosts: Vec<Host> = Vec::new();
        let mut ip_to_host: HashMap<IpAddr, HostId> = HashMap::new();
        let mut host_index: HashMap<HostId, usize> = HashMap::new();

        let mut macs: Vec<Mac> = self.mac_stats.keys().copied().collect();
        macs.sort();
        for m in macs {
            let id = host_id_for_mac(m);
            let stat = self.mac_stats.get(&m).cloned().unwrap_or_default();
            let mut ips: Vec<IpAddr> = owner
                .iter()
                .filter(|(_, o)| **o == m)
                .map(|(ip, _)| *ip)
                .collect();
            ips.sort();

            let is_router = router_macs.contains(&m);
            let is_gateway = gateway_mac == Some(m);

            let mut names: Vec<HostName> = Vec::new();
            if let Some(set) = self.mac_names.get(&m) {
                let mut v: Vec<_> = set.iter().cloned().collect();
                v.sort();
                for (name, source) in v {
                    names.push(HostName { name, source });
                }
            }
            for ip in &ips {
                if let Some(set) = self.ip_names.get(ip) {
                    let mut v: Vec<_> = set.iter().cloned().collect();
                    v.sort();
                    for (name, source) in v {
                        if !names.iter().any(|n| n.name == name) {
                            names.push(HostName { name, source });
                        }
                    }
                }
            }

            let mut roles: Vec<Role> = Vec::new();
            if is_gateway {
                roles.push(Role::Gateway);
            }
            if is_router {
                roles.push(Role::Router);
            }
            if self.dhcp_server_macs.contains_key(&m) {
                roles.push(Role::DhcpServer);
            }
            let mut listening: Vec<u16> = Vec::new();
            for ip in &ips {
                for ((lip, port), _) in &self.answered {
                    if lip == ip && !listening.contains(port) {
                        listening.push(*port);
                    }
                }
                if self.dns_responders.contains_key(ip)
                    || self.dhcp_dns.contains_key(&as_v4(ip).unwrap_or(Ipv4Addr::UNSPECIFIED))
                {
                    if !roles.contains(&Role::DnsServer) {
                        roles.push(Role::DnsServer);
                    }
                }
                if self.initiated.contains_key(ip) && !roles.contains(&Role::Client) {
                    roles.push(Role::Client);
                }
            }
            listening.sort_unstable();
            if !listening.is_empty() && !roles.contains(&Role::Server) {
                roles.push(Role::Server);
            }
            roles.sort();
            roles.dedup();

            let min_ttl = ips
                .iter()
                .filter_map(|ip| self.ip_stats.get(ip).and_then(|s| s.min_ttl))
                .min();

            let vendor = self.mac_vendor.get(&m).cloned();
            let dhcp_vendor = self.dhcp_vendor.get(&m).cloned();

            let label = pick_label(&names, &ips, vendor.as_deref(), &m.to_string());

            let subnet = ips.iter().find_map(|ip| {
                as_v4(ip).and_then(|v4| {
                    subnet_prefixes
                        .iter()
                        .find(|(net, plen, _)| network_of(v4, *plen) == *net)
                        .map(|(net, plen, _)| format!("{net}/{plen}"))
                })
            });

            let mut vlans: Vec<u16> = self
                .mac_vlans
                .get(&m)
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            vlans.sort_unstable();

            let mut user_agents: Vec<String> = ips
                .iter()
                .filter_map(|ip| self.user_agents.get(ip))
                .flat_map(|s| s.iter().cloned())
                .collect();
            user_agents.sort();
            user_agents.dedup();

            for ip in &ips {
                ip_to_host.insert(*ip, id.clone());
            }
            host_index.insert(id.clone(), hosts.len());
            hosts.push(Host {
                id,
                mac: Some(m),
                vendor,
                dhcp_vendor,
                device_type: Default::default(),
                device_type_reason: None,
                os_hint: min_ttl.and_then(ttl_insight).map(|(s, _)| s),
                hops: min_ttl.and_then(ttl_insight).map(|(_, h)| h),
                ttl_hint: min_ttl,
                domain: best_domain(&names),
                zone: None,
                ips,
                names,
                label,
                roles,
                vlans,
                subnet,
                on_link: true,
                external: false,
                first_seen: stat.first,
                last_seen: stat.last,
                packets: stat.packets,
                bytes: stat.bytes,
                bytes_sent: stat.bytes_sent,
                bytes_received: stat.bytes_received,
                listening_ports: listening,
                user_agents,
                place: None,
                sources: {
                    let mut v: Vec<String> = self
                        .mac_sources
                        .get(&m)
                        .map(|s| s.iter().cloned().collect())
                        .unwrap_or_default();
                    v.sort();
                    v
                },
            });
        }

        // Addresses with no local MAC of their own: everything beyond the first router.
        let mut loose_ips: Vec<IpAddr> = self
            .ip_stats
            .keys()
            .copied()
            .filter(|ip| !ip_to_host.contains_key(ip) && !is_group_ip(ip))
            .collect();
        loose_ips.sort();
        for ip in loose_ips {
            let id = host_id_for_ip(&ip);
            let stat = self.ip_stats.get(&ip).cloned().unwrap_or_default();
            let mut names: Vec<HostName> = self
                .ip_names
                .get(&ip)
                .map(|s| {
                    let mut v: Vec<_> = s.iter().cloned().collect();
                    v.sort();
                    v.into_iter()
                        .map(|(name, source)| HostName { name, source })
                        .collect()
                })
                .unwrap_or_default();
            names.dedup_by(|a, b| a.name == b.name);

            let external = !is_private(&ip);
            let mut roles = Vec::new();
            if external {
                roles.push(Role::External);
            }
            let mut listening: Vec<u16> = self
                .answered
                .keys()
                .filter(|(lip, _)| *lip == ip)
                .map(|(_, p)| *p)
                .collect();
            listening.sort_unstable();
            if !listening.is_empty() {
                roles.push(Role::Server);
            }
            if self.initiated.contains_key(&ip) {
                roles.push(Role::Client);
            }
            if self.dns_responders.contains_key(&ip) {
                roles.push(Role::DnsServer);
            }
            roles.sort();
            roles.dedup();

            let ips = vec![ip];
            let label = pick_label(&names, &ips, None, &ip.to_string());
            ip_to_host.insert(ip, id.clone());
            host_index.insert(id.clone(), hosts.len());
            hosts.push(Host {
                id,
                mac: None,
                vendor: None,
                dhcp_vendor: None,
                device_type: Default::default(),
                device_type_reason: None,
                ttl_hint: stat.min_ttl,
                hops: stat.min_ttl.and_then(ttl_insight).map(|(_, h)| h),
                os_hint: stat.min_ttl.and_then(ttl_insight).map(|(s, _)| s),
                domain: best_domain(&names),
                zone: None,
                ips,
                names,
                label,
                roles,
                vlans: Vec::new(),
                subnet: None,
                on_link: false,
                external,
                first_seen: stat.first,
                last_seen: stat.last,
                packets: stat.packets,
                bytes: stat.bytes,
                bytes_sent: stat.bytes_sent,
                bytes_received: stat.bytes_received,
                listening_ports: listening,
                user_agents: Vec::new(),
                place: None,
                sources: {
                    let mut v: Vec<String> = self
                        .ip_sources
                        .get(&ip)
                        .map(|s| s.iter().cloned().collect())
                        .unwrap_or_default();
                    v.sort();
                    v
                },
            });
        }

        let gateway_id = gateway_mac.map(host_id_for_mac);

        // 7. Flows, then links aggregated from them.
        let mut flows: Vec<Flow> = Vec::new();
        let mut link_acc: HashMap<(HostId, HostId), LinkAcc> = HashMap::new();
        let mut keys: Vec<&FlowKey> = self.flows.keys().collect();
        keys.sort();
        for key in keys {
            let agg = &self.flows[key];
            let (Some(a_host), Some(b_host)) =
                (ip_to_host.get(&key.a_ip), ip_to_host.get(&key.b_ip))
            else {
                continue;
            };
            let app = most_common(&agg.apps).unwrap_or_else(|| match key.transport {
                Transport::Tcp => "TCP".into(),
                Transport::Udp => "UDP".into(),
                Transport::Icmp => "ICMP".into(),
                Transport::Icmpv6 => "ICMPv6".into(),
                Transport::Arp => "ARP".into(),
                Transport::Other => "Other".into(),
            });
            let id = format!(
                "{}|{}:{}-{}:{}",
                key.transport.as_str(),
                key.a_ip,
                key.a_port,
                key.b_ip,
                key.b_port
            );
            flows.push(Flow {
                id,
                a: a_host.clone(),
                b: b_host.clone(),
                a_ip: Some(key.a_ip),
                b_ip: Some(key.b_ip),
                a_port: (key.a_port != 0).then_some(key.a_port),
                b_port: (key.b_port != 0).then_some(key.b_port),
                transport: key.transport,
                app: app.clone(),
                packets_ab: agg.packets_ab,
                packets_ba: agg.packets_ba,
                bytes_ab: agg.bytes_ab,
                bytes_ba: agg.bytes_ba,
                first_seen: agg.first,
                last_seen: agg.last,
                tcp_stream: agg.tcp_stream,
                syn: agg.syn,
                syn_ack: agg.syn_ack,
                reset: agg.reset,
                retransmissions: agg.retransmissions,
                sources: {
                    let mut v: Vec<String> = agg.sources.iter().cloned().collect();
                    v.sort();
                    v
                },
            });

            // Links are undirected between hosts; order the pair so both directions meet.
            let (la, lb, swap) = if a_host <= b_host {
                (a_host.clone(), b_host.clone(), false)
            } else {
                (b_host.clone(), a_host.clone(), true)
            };
            let acc = link_acc.entry((la, lb)).or_default();
            acc.packets += agg.packets_ab + agg.packets_ba;
            acc.bytes += agg.bytes_ab + agg.bytes_ba;
            if swap {
                acc.bytes_ab += agg.bytes_ba;
                acc.bytes_ba += agg.bytes_ab;
                merge_buckets(&mut acc.buckets, &agg.buckets_ba);
                merge_buckets(&mut acc.buckets, &agg.buckets_ab);
            } else {
                acc.bytes_ab += agg.bytes_ab;
                acc.bytes_ba += agg.bytes_ba;
                merge_buckets(&mut acc.buckets, &agg.buckets_ab);
                merge_buckets(&mut acc.buckets, &agg.buckets_ba);
            }
            acc.apps.insert(app);
            acc.flow_count += 1;
            acc.first = if acc.flow_count == 1 {
                agg.first
            } else {
                acc.first.min(agg.first)
            };
            acc.last = acc.last.max(agg.last);
            // Remember the IPs so the path can be worked out below.
            acc.a_ip = Some(if swap { key.b_ip } else { key.a_ip });
            acc.b_ip = Some(if swap { key.a_ip } else { key.b_ip });
        }

        let mut links: Vec<Link> = Vec::new();
        let mut link_keys: Vec<&(HostId, HostId)> = link_acc.keys().collect();
        link_keys.sort();
        for k in link_keys {
            let acc = &link_acc[k];
            let mut apps: Vec<String> = acc.apps.iter().cloned().collect();
            apps.sort();
            let path = self.path_for(
                &k.0,
                &k.1,
                acc.a_ip,
                acc.b_ip,
                &ip_to_host,
                &router_macs,
                &in_local_subnet,
            );
            links.push(Link {
                id: format!("{}~{}", k.0, k.1),
                a: k.0.clone(),
                b: k.1.clone(),
                packets: acc.packets,
                bytes: acc.bytes,
                bytes_ab: acc.bytes_ab,
                bytes_ba: acc.bytes_ba,
                apps,
                first_seen: acc.first,
                last_seen: acc.last,
                flow_count: acc.flow_count,
                path,
            });
        }

        // 8. Subnets, with their members.
        let mut subnets: Vec<Subnet> = subnet_prefixes
            .iter()
            .map(|(net, plen, from_dhcp)| Subnet {
                id: format!("{net}/{plen}"),
                cidr: format!("{net}/{plen}"),
                vlan: None,
                host_ids: Vec::new(),
                from_dhcp: *from_dhcp,
            })
            .collect();
        for h in &hosts {
            if let Some(sn) = &h.subnet {
                if let Some(s) = subnets.iter_mut().find(|s| &s.cidr == sn) {
                    s.host_ids.push(h.id.clone());
                }
            }
        }
        subnets.retain(|s| !s.host_ids.is_empty());
        for s in &mut subnets {
            // A VLAN tag seen on any member applies to the segment.
            s.vlan = s
                .host_ids
                .iter()
                .filter_map(|id| host_index.get(id).map(|i| &hosts[*i]))
                .find_map(|h| h.vlans.first().copied());
        }

        // 9. Timeline.
        let bucket_count = (((end - start) / self.bucket_secs).ceil() as u32).max(1);
        let mut by_app: Vec<Series> = self
            .app_buckets
            .iter()
            .map(|(k, v)| Series {
                key: k.clone(),
                points: bucket_points(v),
            })
            .collect();
        by_app.sort_by(|a, b| {
            let sa: u64 = a.points.iter().map(|(_, v)| v).sum();
            let sb: u64 = b.points.iter().map(|(_, v)| v).sum();
            sb.cmp(&sa).then_with(|| a.key.cmp(&b.key))
        });
        let by_link: Vec<Series> = links
            .iter()
            .filter_map(|l| {
                link_acc
                    .get(&(l.a.clone(), l.b.clone()))
                    .map(|acc| Series {
                        key: l.id.clone(),
                        points: bucket_points(&acc.buckets),
                    })
            })
            .collect();

        // 10. Credentials and flags.
        let credentials = self.resolve_credentials(&ip_to_host);
        let mut model = Model {
            zones: Vec::new(),
            protocols: Vec::new(),
            stats: Stats {
                packets: self.packets,
                bytes: self.bytes,
                hosts: hosts.len(),
                local_hosts: hosts.iter().filter(|h| !h.external).count(),
                external_hosts: hosts.iter().filter(|h| h.external).count(),
                flows: flows.len(),
                links: links.len(),
                duration_secs: end - start,
                by_app: by_app
                    .iter()
                    .map(|s| (s.key.clone(), s.points.iter().map(|(_, v)| v).sum()))
                    .collect(),
                by_app_packets: by_app
                    .iter()
                    .map(|s| {
                        (
                            s.key.clone(),
                            self.app_packets.get(&s.key).copied().unwrap_or(0),
                        )
                    })
                    .collect(),
                dns_queries: self.dns_queries,
                dns_failures: self.dns_failures,
            },
            hosts,
            subnets,
            flows,
            links,
            timeline: Timeline {
                start,
                bucket_secs: self.bucket_secs,
                buckets: bucket_count,
                by_app,
                by_link,
                total: bucket_points(&self.total_buckets),
            },
            credentials,
            flags: Vec::new(),
            start,
            end,
            gateway: gateway_id,
            truncated: None,
            devices: Vec::new(),
            sources: self.all_sources.clone(),
        };
        model.flags = crate::flags::evaluate(&model, &FlagInputs {
            arp_claims: self
                .arp_claims
                .iter()
                .map(|(ip, c)| {
                    (
                        *ip,
                        c.macs.keys().copied().collect::<Vec<_>>(),
                        c.frames.clone(),
                    )
                })
                .collect(),
            dhcp_server_ips: self.dhcp_server_ips.keys().copied().collect(),
            dhcp_frames: self.dhcp_frames.clone(),
            cleartext_admin: self
                .cleartext_admin
                .iter()
                .map(|((ip, port, name), frames)| (*ip, *port, name.clone(), frames.clone()))
                .collect(),
            snmp_communities: self
                .snmp_communities
                .iter()
                .map(|(ip, (com, frames))| (*ip, com.clone(), frames.clone()))
                .collect(),
            ip_to_host: ip_to_host.clone(),
        });
        model
    }

    #[allow(clippy::too_many_arguments)]
    fn path_for(
        &self,
        a: &HostId,
        b: &HostId,
        a_ip: Option<IpAddr>,
        b_ip: Option<IpAddr>,
        ip_to_host: &HashMap<IpAddr, HostId>,
        router_macs: &HashSet<Mac>,
        in_local_subnet: &impl Fn(&IpAddr) -> bool,
    ) -> Vec<HostId> {
        // The next hop is directly observed: it is the MAC the sender addressed the
        // frame to when the destination was not on this link.
        let mut mid: Vec<HostId> = Vec::new();
        for (near, far) in [(a_ip, b_ip), (b_ip, a_ip)] {
            let (Some(_near), Some(far)) = (near, far) else {
                continue;
            };
            if in_local_subnet(&far) {
                continue;
            }
            if let Some(macs) = self.nexthop.get(&far) {
                let candidates: Counter<Mac> = macs
                    .iter()
                    .filter(|(m, _)| router_macs.contains(m))
                    .map(|(m, n)| (*m, *n))
                    .collect();
                if let Some(m) = most_common(&candidates) {
                    let id = host_id_for_mac(m);
                    if &id != a && &id != b && !mid.contains(&id) {
                        mid.push(id);
                    }
                }
            }
        }
        let _ = ip_to_host;
        let mut path = vec![a.clone()];
        path.extend(mid);
        path.push(b.clone());
        path
    }

    fn resolve_credentials(&self, ip_to_host: &HashMap<IpAddr, HostId>) -> Vec<Credential> {
        // FTP sends USER and PASS in separate packets, so a username recorded just
        // before a password on the same conversation belongs to it.
        let mut pending_user: HashMap<(IpAddr, IpAddr), String> = HashMap::new();
        let mut out = Vec::new();
        for (i, c) in self.creds.iter().enumerate() {
            if c.protocol == "FTP-user" {
                if let Some(u) = &c.username {
                    pending_user.insert((c.src, c.dst), u.clone());
                }
                continue;
            }
            let (Some(from), Some(to)) = (ip_to_host.get(&c.src), ip_to_host.get(&c.dst)) else {
                continue;
            };
            let username = c
                .username
                .clone()
                .or_else(|| pending_user.get(&(c.src, c.dst)).cloned());
            out.push(Credential {
                id: format!("{}-{}-{}", c.source, c.frame, i),
                protocol: c.protocol.clone(),
                from: from.clone(),
                to: to.clone(),
                username,
                secret_len: c.secret_len,
                secret_masked: c.masked.clone(),
                frame: c.frame,
                source: c.source.clone(),
                at: c.at,
            });
        }
        out
    }
}

/// What the flag rules need that is not already in the model.
pub struct FlagInputs {
    pub arp_claims: Vec<(Ipv4Addr, Vec<Mac>, Vec<FrameRef>)>,
    pub dhcp_server_ips: Vec<IpAddr>,
    pub dhcp_frames: Vec<FrameRef>,
    pub cleartext_admin: Vec<(IpAddr, u16, String, Vec<FrameRef>)>,
    pub snmp_communities: Vec<(IpAddr, String, Vec<FrameRef>)>,
    pub ip_to_host: HashMap<IpAddr, HostId>,
}

#[derive(Debug, Default)]
struct LinkAcc {
    packets: u64,
    bytes: u64,
    bytes_ab: u64,
    bytes_ba: u64,
    apps: HashSet<String>,
    first: f64,
    last: f64,
    flow_count: u32,
    buckets: BucketMap,
    a_ip: Option<IpAddr>,
    b_ip: Option<IpAddr>,
}

fn merge_buckets(into: &mut BucketMap, from: &BucketMap) {
    for (k, v) in from {
        *into.entry(*k).or_insert(0) += v;
    }
}

fn as_v4(ip: &IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v) => Some(*v),
        IpAddr::V6(_) => None,
    }
}

/// Reads an observed TTL as an operating-system family plus a hop distance.
///
/// Hosts start packets at one of three well-known TTLs, so the shortfall from the
/// nearest one above the observed value counts the routers in between. It is a hint,
/// not a measurement: an unusual initial TTL makes both numbers wrong.
fn ttl_insight(ttl: u8) -> Option<(String, u8)> {
    if ttl == 0 {
        return None;
    }
    let (initial, family) = if ttl <= 64 {
        (64u8, "Linux, macOS or BSD")
    } else if ttl <= 128 {
        (128u8, "Windows")
    } else {
        (255u8, "a network device")
    };
    let hops = initial - ttl;
    let distance = match hops {
        0 => "on this segment".to_string(),
        1 => "1 router away".to_string(),
        n => format!("about {n} routers away"),
    };
    Some((
        format!("{family} (initial TTL {initial}), {distance}"),
        hops,
    ))
}

/// The organisation behind a host's names.
///
/// A DNS answer, a TLS server name or an HTTP Host header all say which name an address
/// was answering for, which is the useful thing to show for an internet address: `8.8.8.8`
/// means little, `dns.google` means a great deal. Names a device gave itself are skipped:
/// they are not domains and would produce nonsense groupings.
fn best_domain(names: &[HostName]) -> Option<String> {
    const FROM: &[NameSource] = &[NameSource::Dns, NameSource::Tls, NameSource::Http];
    let mut best: Option<String> = None;
    for want in FROM {
        for n in names.iter().filter(|n| n.source == *want) {
            if let Some(d) = crate::util::domain_of(&n.name) {
                // The shortest registrable name wins, so one address answering for both
                // `cdn.example.com` and `example.com` groups under `example.com`.
                if best.as_ref().is_none_or(|b| d.len() < b.len()) {
                    best = Some(d);
                }
            }
        }
        if best.is_some() {
            return best;
        }
    }
    None
}

/// Chooses the single best label for a host: a real name beats an address, which beats
/// a vendor, which beats a MAC.
fn pick_label(
    names: &[HostName],
    ips: &[IpAddr],
    vendor: Option<&str>,
    fallback: &str,
) -> String {
    const PRIORITY: &[NameSource] = &[
        NameSource::Config,
        NameSource::Dhcp,
        NameSource::Lldp,
        NameSource::Cdp,
        NameSource::Mdns,
        NameSource::Nbns,
        NameSource::Dns,
        NameSource::Tls,
        NameSource::Http,
    ];
    for want in PRIORITY {
        if let Some(n) = names.iter().find(|n| n.source == *want) {
            return n.name.clone();
        }
    }
    if let Some(ip) = ips.first() {
        return ip.to_string();
    }
    if let Some(v) = vendor {
        return format!("{v} device");
    }
    fallback.to_string()
}
