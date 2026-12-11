//! Zones: the parts of the picture that belong together.
//!
//! A flat list of devices does not say what you are looking at. A network has shape —
//! the edge where traffic leaves, the subnet the computers sit in, a separate subnet for
//! the things that are not computers, a tunnel to somewhere else, and then the internet,
//! which is many places rather than one. This module works that shape out from the model
//! and names each part, with the evidence for the name recorded alongside it.
//!
//! Every judgement here is an inference from one capture, so each zone carries a `reason`
//! in plain language. Where the evidence does not support a confident name, the zone is
//! called what it certainly is — a subnet — rather than being guessed at.

use crate::model::{is_private, DeviceType, HostId, Model, Role};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ZoneKind {
    /// The edge: routers, and anything seen on the public side of one.
    Wan,
    /// An ordinary local subnet.
    Lan,
    /// One subnet, a handful of devices, one gateway: a home or small office.
    Soho,
    /// A local subnet that exchanges nothing with the other local subnets.
    Guest,
    /// A local subnet whose members are mostly not computers.
    IoT,
    /// Public addresses answering connections from outside.
    Dmz,
    /// A tunnel or overlay network.
    Vpn,
    /// Addresses a device gave itself because nothing handed it one.
    LinkLocal,
    /// Somewhere out on the internet.
    Internet,
    /// A country or region, holding internet zones.
    Region,
    /// Addresses that stand for a group rather than a device.
    Multicast,
}

impl ZoneKind {
    /// A short word for the interface.
    pub fn as_str(&self) -> &'static str {
        match self {
            ZoneKind::Wan => "WAN",
            ZoneKind::Lan => "LAN",
            ZoneKind::Soho => "SOHO",
            ZoneKind::Guest => "separated",
            ZoneKind::IoT => "IoT",
            ZoneKind::Dmz => "DMZ",
            ZoneKind::Vpn => "VPN",
            ZoneKind::LinkLocal => "link-local",
            ZoneKind::Internet => "internet",
            ZoneKind::Region => "region",
            ZoneKind::Multicast => "multicast",
        }
    }

    /// Whether this zone is part of the network being looked at, as opposed to out there.
    pub fn is_local(&self) -> bool {
        !matches!(self, ZoneKind::Internet | ZoneKind::Region)
    }

    /// Drawing order: the edge first, then the local segments, then the internet.
    fn rank(&self) -> u8 {
        match self {
            ZoneKind::Wan => 0,
            ZoneKind::Soho => 1,
            ZoneKind::Lan => 2,
            ZoneKind::Dmz => 3,
            ZoneKind::IoT => 4,
            ZoneKind::Guest => 5,
            ZoneKind::Vpn => 6,
            ZoneKind::LinkLocal => 7,
            ZoneKind::Multicast => 8,
            ZoneKind::Region => 9,
            ZoneKind::Internet => 10,
        }
    }
}

/// One part of the picture.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Zone {
    pub id: String,
    pub kind: ZoneKind,
    /// What to write on the box.
    pub label: String,
    /// Why this zone was named this way, in plain language.
    pub reason: String,
    /// The zone this one sits inside, for example a country holding its networks.
    pub parent: Option<String>,
    pub host_ids: Vec<HostId>,
    pub subnets: Vec<String>,
    pub bytes: u64,
    pub packets: u64,
    /// Set for internet zones, when the offline databases named a country.
    pub country: Option<String>,
    pub country_code: Option<String>,
}

/// Device kinds that are appliances rather than computers.
fn is_appliance(t: DeviceType) -> bool {
    matches!(
        t,
        DeviceType::Camera
            | DeviceType::IoT
            | DeviceType::MediaDevice
            | DeviceType::Printer
            | DeviceType::VoipPhone
            | DeviceType::GameConsole
    )
}

/// Whether an address is in the carrier-grade NAT range, which on a machine like this is
/// almost always an overlay network such as Tailscale rather than a real carrier.
fn is_cgnat(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (64..128).contains(&o[1])
        }
        IpAddr::V6(_) => false,
    }
}

fn is_self_assigned(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Works out the zones and records which one each host is in.
/// A zone's label: the subnet the capture revealed, and a word for what it appears to be.
///
/// When no subnet was revealed the word has to stand on its own, which is why each caller
/// gives both forms: a label that begins " · " reads as a bug, and it was one.
fn labelled(cidr: &Option<String>, with_subnet: &str, alone: &str) -> String {
    match cidr {
        Some(c) => format!("{c} · {with_subnet}"),
        None => alone.to_string(),
    }
}

pub fn annotate(model: &mut Model) {
    let gateway_ids: HashSet<&str> = model
        .hosts
        .iter()
        .filter(|h| h.roles.contains(&Role::Gateway))
        .map(|h| h.id.as_str())
        .collect();

    // ------------------------------------------------ group the hosts
    // Local hosts group by subnet; everything without one lands in a single group so a
    // capture that never revealed a mask still produces one box rather than none.
    let mut local: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut external: Vec<usize> = Vec::new();
    let mut multicast: Vec<usize> = Vec::new();

    for (i, h) in model.hosts.iter().enumerate() {
        if h.roles.contains(&Role::Broadcast) {
            multicast.push(i);
        } else if h.external {
            external.push(i);
        } else {
            let key = match &h.subnet {
                Some(cidr) => cidr.clone(),
                None => {
                    if h.ips.iter().any(is_cgnat) {
                        "unknown:overlay".to_string()
                    } else if !h.ips.is_empty() && h.ips.iter().all(is_self_assigned) {
                        "unknown:self-assigned".to_string()
                    } else if h.roles.contains(&Role::Router) || gateway_ids.contains(h.id.as_str())
                    {
                        "unknown:edge".to_string()
                    } else {
                        "unknown:local".to_string()
                    }
                }
            };
            local.entry(key).or_default().push(i);
        }
    }

    // Which local groups talk to each other, which is how a deliberately separated
    // subnet is recognised: it exchanges nothing with the rest of the network.
    let mut group_of: HashMap<&str, &str> = HashMap::new();
    for (key, members) in &local {
        for i in members {
            group_of.insert(model.hosts[*i].id.as_str(), key.as_str());
        }
    }
    let mut cross: HashMap<&str, HashSet<&str>> = HashMap::new();
    for l in &model.links {
        let (Some(ga), Some(gb)) = (
            group_of.get(l.a.as_str()).copied(),
            group_of.get(l.b.as_str()).copied(),
        ) else {
            continue;
        };
        if ga != gb {
            cross.entry(ga).or_default().insert(gb);
            cross.entry(gb).or_default().insert(ga);
        }
    }

    let local_host_count: usize = local.values().map(|v| v.len()).sum();
    let gateway_group: Option<&str> = model
        .gateway
        .as_deref()
        .and_then(|g| group_of.get(g).copied());
    let only_one_local_subnet = local
        .keys()
        .filter(|k| !k.starts_with("unknown:edge"))
        .count()
        <= 1;

    let mut zones: Vec<Zone> = Vec::new();
    // host index -> zone id
    let mut assigned: Vec<Option<String>> = vec![None; model.hosts.len()];

    // ------------------------------------------------ local zones
    for (key, members) in &local {
        let hosts: Vec<&crate::model::Host> = members.iter().map(|i| &model.hosts[*i]).collect();
        let appliances = hosts.iter().filter(|h| is_appliance(h.device_type)).count();
        let has_gateway = hosts
            .iter()
            .any(|h| h.roles.contains(&Role::Gateway) || h.roles.contains(&Role::Router));
        let all_public = !hosts.is_empty()
            && hosts
                .iter()
                .all(|h| !h.ips.is_empty() && h.ips.iter().all(|ip| !is_private(ip)));
        let answering = hosts.iter().filter(|h| !h.listening_ports.is_empty()).count();
        let isolated = cross.get(key.as_str()).map_or(true, |s| s.is_empty());
        let cidr = (!key.starts_with("unknown:")).then(|| key.clone());

        // Devices that have an address at all. Several rules below ask what every address
        // here looks like, and `all` over an empty list is true: a switch seen only
        // through STP or LLDP has no address, so it answered yes to every such question.
        let addressed: Vec<&crate::model::Host> =
            hosts.iter().filter(|h| !h.ips.is_empty()).copied().collect();

        // One member holding an overlay address does not make the group an overlay. A
        // laptop running Tailscale beside its ordinary address relabelled its whole real
        // subnet "VPN or overlay", and the label dropped the subnet while `subnets` kept it.
        let all_overlay = !addressed.is_empty()
            && addressed.iter().all(|h| h.ips.iter().any(is_cgnat));

        let (kind, label, reason) = if key == "unknown:overlay" || all_overlay {
            (
                ZoneKind::Vpn,
                "VPN or overlay".to_string(),
                "these addresses are in 100.64.0.0/10, the range used by overlay networks \
                 such as Tailscale and by carrier NAT, so they are reachable through a \
                 tunnel rather than over this link"
                    .to_string(),
            )
        } else if key == "unknown:self-assigned"
            || (!addressed.is_empty()
                && addressed.iter().all(|h| h.ips.iter().all(is_self_assigned)))
        {
            (
                ZoneKind::LinkLocal,
                "Self-assigned addresses".to_string(),
                "every address here was chosen by the device itself, which is what happens \
                 when no DHCP server answered. These devices can usually reach each other \
                 and nothing else"
                    .to_string(),
            )
        } else if key == "unknown:edge" {
            (
                ZoneKind::Wan,
                "Edge".to_string(),
                "routers seen forwarding traffic, with no address of their own in any \
                 subnet this capture revealed"
                    .to_string(),
            )
        } else if all_public && answering > 0 {
            (
                ZoneKind::Dmz,
                labelled(&cidr, "public-facing", "Public-facing devices"),
                format!(
                    "every address in this subnet is a public one and {} of them answered \
                     incoming connections, which is what a DMZ looks like",
                    answering
                ),
            )
        } else if all_public {
            (
                ZoneKind::Wan,
                labelled(&cidr, "outside", "Public addresses on this link"),
                "public addresses seen on this link, which is normally the outside of a \
                 router"
                    .to_string(),
            )
        } else if hosts.len() >= 3 && appliances * 10 >= hosts.len() * 6 {
            (
                ZoneKind::IoT,
                labelled(&cidr, "devices", "Appliances"),
                format!(
                    "{} of the {} things here are appliances rather than computers \
                     (cameras, media players, printers and the like)",
                    appliances,
                    hosts.len()
                ),
            )
        // "Separated" is a claim about one subnet among several. Where this is the only
        // local subnet there is nothing for it to be separated from, and calling it a
        // guest network says something false about an ordinary LAN: the test used to pass
        // whenever the gateway was not grouped here, which includes the common case of a
        // router whose own LAN address never appeared in the capture.
        } else if hosts.len() >= 2
            && isolated
            && cidr.is_some()
            && !only_one_local_subnet
            && Some(key.as_str()) != gateway_group
        {
            (
                ZoneKind::Guest,
                labelled(&cidr, "separated", "A separated group"),
                "nothing in this subnet exchanged a packet with any other local subnet in \
                 this capture, which is what a guest or isolated network looks like. It may \
                 also simply mean the capture did not see that traffic"
                    .to_string(),
            )
        } else if only_one_local_subnet
            && local_host_count <= 16
            && has_gateway
            && cidr.is_some()
        {
            (
                ZoneKind::Soho,
                labelled(&cidr, "home or small office", "Home or small office"),
                format!(
                    "one subnet, {} devices and a single gateway: the shape of a home or \
                     small office network",
                    local_host_count
                ),
            )
        } else if let Some(c) = &cidr {
            (
                ZoneKind::Lan,
                c.clone(),
                "a local subnet, taken from the addresses and masks seen in the capture"
                    .to_string(),
            )
        } else {
            (
                ZoneKind::Lan,
                "This network".to_string(),
                "devices on this link whose subnet mask nothing in the capture revealed"
                    .to_string(),
            )
        };

        let id = format!("zone:{key}");
        let mut zone = Zone {
            id: id.clone(),
            kind,
            label,
            reason,
            parent: None,
            host_ids: Vec::new(),
            subnets: cidr.into_iter().collect(),
            bytes: 0,
            packets: 0,
            country: None,
            country_code: None,
        };
        for i in members {
            zone.host_ids.push(model.hosts[*i].id.clone());
            zone.bytes += model.hosts[*i].bytes;
            zone.packets += model.hosts[*i].packets;
            assigned[*i] = Some(id.clone());
        }
        zones.push(zone);
    }

    // ------------------------------------------------ internet zones
    // Grouped by who operates the network, and those grouped by where they are. A
    // country box is only drawn when the geographic databases actually named somewhere:
    // a box called "unknown" around everything would be worse than no box.
    let any_country = external
        .iter()
        .any(|i| model.hosts[*i].place.as_ref().and_then(|p| p.country.as_ref()).is_some());

    let mut net_groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for i in &external {
        net_groups.entry(operator_key(&model.hosts[*i])).or_default().push(*i);
    }

    let mut regions: BTreeMap<String, Zone> = BTreeMap::new();
    for (key, members) in &net_groups {
        let hosts: Vec<&crate::model::Host> = members.iter().map(|i| &model.hosts[*i]).collect();
        let (label, reason) = operator_label(&hosts);

        // The country of this group: the one its members agree on, if they do.
        let countries: BTreeSet<(&str, &str)> = hosts
            .iter()
            .filter_map(|h| {
                let p = h.place.as_ref()?;
                Some((p.country.as_deref()?, p.country_code.as_deref().unwrap_or("")))
            })
            .collect();
        let country = (countries.len() == 1).then(|| *countries.iter().next().unwrap());

        let parent = if !any_country {
            None
        } else {
            let (rid, rlabel, rcode, rcountry) = match country {
                Some((name, code)) => (
                    format!("region:{}", if code.is_empty() { name } else { code }),
                    name.to_string(),
                    (!code.is_empty()).then(|| code.to_string()),
                    Some(name.to_string()),
                ),
                None => (
                    "region:unknown".to_string(),
                    "Location not in the database".to_string(),
                    None,
                    None,
                ),
            };
            let entry = regions.entry(rid.clone()).or_insert_with(|| Zone {
                id: rid.clone(),
                kind: ZoneKind::Region,
                label: rlabel,
                reason: match &rcountry {
                    Some(c) => format!(
                        "the offline geolocation database places these addresses in {c}"
                    ),
                    None => "the offline databases have no entry for these addresses, which \
                             is ordinary for the free editions"
                        .to_string(),
                },
                parent: None,
                host_ids: Vec::new(),
                subnets: Vec::new(),
                bytes: 0,
                packets: 0,
                country: rcountry,
                country_code: rcode,
            });
            entry.bytes += hosts.iter().map(|h| h.bytes).sum::<u64>();
            entry.packets += hosts.iter().map(|h| h.packets).sum::<u64>();
            Some(rid)
        };

        let id = format!("net:{key}");
        let mut zone = Zone {
            id: id.clone(),
            kind: ZoneKind::Internet,
            label,
            reason,
            parent,
            host_ids: Vec::new(),
            subnets: Vec::new(),
            bytes: 0,
            packets: 0,
            country: country.map(|(n, _)| n.to_string()),
            country_code: country
                .map(|(_, c)| c.to_string())
                .filter(|c| !c.is_empty()),
        };
        for i in members {
            zone.host_ids.push(model.hosts[*i].id.clone());
            zone.bytes += model.hosts[*i].bytes;
            zone.packets += model.hosts[*i].packets;
            assigned[*i] = Some(id.clone());
        }
        zones.push(zone);
    }

    // ------------------------------------------------ addresses that are not devices
    if !multicast.is_empty() {
        let id = "zone:multicast".to_string();
        let mut zone = Zone {
            id: id.clone(),
            kind: ZoneKind::Multicast,
            label: "Broadcast and multicast".to_string(),
            reason: "these addresses stand for every listener at once rather than for one \
                     device, so they are kept apart from the inventory"
                .to_string(),
            parent: None,
            host_ids: Vec::new(),
            subnets: Vec::new(),
            bytes: 0,
            packets: 0,
            country: None,
            country_code: None,
        };
        for i in &multicast {
            zone.host_ids.push(model.hosts[*i].id.clone());
            zone.bytes += model.hosts[*i].bytes;
            zone.packets += model.hosts[*i].packets;
            assigned[*i] = Some(id.clone());
        }
        zones.push(zone);
    }

    for (i, h) in model.hosts.iter_mut().enumerate() {
        h.zone = assigned[i].clone();
    }

    zones.extend(regions.into_values());
    zones.sort_by(|a, b| {
        a.kind
            .rank()
            .cmp(&b.kind.rank())
            .then_with(|| b.bytes.cmp(&a.bytes))
            .then_with(|| a.label.cmp(&b.label))
    });
    model.zones = zones;
}

/// The key an internet host groups by: its network operator if the databases know one,
/// otherwise the organisation behind its name, otherwise its address block.
fn operator_key(h: &crate::model::Host) -> String {
    if let Some(asn) = h.place.as_ref().and_then(|p| p.asn) {
        return format!("as{asn}");
    }
    if let Some(d) = &h.domain {
        return format!("dom:{d}");
    }
    match h.ips.first() {
        Some(ip) => format!("ip:{}", prefix_block(ip)),
        None => "ip:unknown".to_string(),
    }
}

fn operator_label(hosts: &[&crate::model::Host]) -> (String, String) {
    let first = hosts[0];
    if let Some(place) = &first.place {
        if let Some(org) = &place.organisation {
            let label = match place.asn {
                Some(asn) => format!("{org} · AS{asn}"),
                None => org.clone(),
            };
            return (
                label,
                "the offline database names this as the operator of the network these \
                 addresses belong to"
                    .to_string(),
            );
        }
    }
    if let Some(d) = &first.domain {
        let named = hosts.iter().filter(|h| h.domain.as_deref() == Some(d.as_str())).count();
        return (
            d.clone(),
            format!(
                "{named} of these addresses answered for a name under {d}, seen in DNS \
                 answers or in the name the connection asked for"
            ),
        );
    }
    let block = first
        .ips
        .first()
        .map(prefix_block)
        .unwrap_or_else(|| "unknown".into());
    (
        block.clone(),
        format!(
            "nothing in the capture named these addresses and no database was available, \
             so they are grouped by address block ({block})"
        ),
    )
}

/// The address block an unnamed internet host is grouped into.
fn prefix_block(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.0.0/16", o[0], o[1])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}::/32", s[0], s[1])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Host, Link};

    fn host(id: &str, ip: &str, external: bool) -> Host {
        Host {
            id: id.to_string(),
            mac: None,
            vendor: None,
            ips: if ip.is_empty() {
                vec![]
            } else {
                vec![ip.parse().unwrap()]
            },
            names: vec![],
            label: id.to_string(),
            roles: vec![],
            vlans: vec![],
            subnet: None,
            domain: None,
            zone: None,
            on_link: !external,
            external,
            first_seen: 0.0,
            last_seen: 1.0,
            packets: 1,
            bytes: 100,
            bytes_sent: 50,
            bytes_received: 50,
            listening_ports: vec![],
            ttl_hint: None,
            hops: None,
            os_hint: None,
            dhcp_vendor: None,
            user_agents: vec![],
            device_type: DeviceType::Unknown,
            device_type_reason: None,
            place: None,
            sources: vec!["s".into()],
        }
    }

    fn link(a: &str, b: &str) -> Link {
        Link {
            id: format!("{a}~{b}"),
            a: a.into(),
            b: b.into(),
            packets: 1,
            bytes: 10,
            bytes_ab: 10,
            bytes_ba: 0,
            apps: vec![],
            first_seen: 0.0,
            last_seen: 1.0,
            flow_count: 1,
            path: vec![a.into(), b.into()],
        }
    }

    fn zone_of<'a>(m: &'a Model, host: &str) -> &'a Zone {
        let id = m
            .hosts
            .iter()
            .find(|h| h.id == host)
            .and_then(|h| h.zone.clone())
            .expect("the host was given a zone");
        m.zones.iter().find(|z| z.id == id).expect("the zone exists")
    }

    #[test]
    fn a_small_single_subnet_network_is_recognised_as_a_home_or_office() {
        let mut m = Model::default();
        for i in 1..=4 {
            let mut h = host(&format!("h{i}"), &format!("192.168.1.{i}"), false);
            h.subnet = Some("192.168.1.0/24".into());
            if i == 1 {
                h.roles = vec![Role::Gateway];
            }
            m.hosts.push(h);
        }
        m.gateway = Some("h1".into());
        annotate(&mut m);
        let z = zone_of(&m, "h2");
        assert_eq!(z.kind, ZoneKind::Soho);
        assert!(z.label.contains("192.168.1.0/24"), "{}", z.label);
        assert!(z.reason.contains("4 devices"), "{}", z.reason);
    }

    #[test]
    fn a_subnet_full_of_appliances_is_called_out_as_devices() {
        let mut m = Model::default();
        // The main subnet, so the appliance subnet is not the only one.
        for i in 1..=3 {
            let mut h = host(&format!("pc{i}"), &format!("10.0.0.{i}"), false);
            h.subnet = Some("10.0.0.0/24".into());
            if i == 1 {
                h.roles = vec![Role::Gateway];
            }
            m.hosts.push(h);
        }
        m.gateway = Some("pc1".into());
        for i in 1..=4 {
            let mut h = host(&format!("cam{i}"), &format!("10.0.9.{i}"), false);
            h.subnet = Some("10.0.9.0/24".into());
            h.device_type = DeviceType::Camera;
            m.hosts.push(h);
        }
        // The cameras talk to the gateway, so they are not "separated".
        m.links.push(link("cam1", "pc1"));
        annotate(&mut m);
        let z = zone_of(&m, "cam2");
        assert_eq!(z.kind, ZoneKind::IoT);
        assert!(z.reason.contains("appliances"), "{}", z.reason);
        assert_eq!(z.host_ids.len(), 4);
    }

    #[test]
    fn a_subnet_that_talks_to_nothing_local_is_reported_as_separated() {
        let mut m = Model::default();
        for i in 1..=2 {
            let mut h = host(&format!("pc{i}"), &format!("10.0.0.{i}"), false);
            h.subnet = Some("10.0.0.0/24".into());
            if i == 1 {
                h.roles = vec![Role::Gateway];
            }
            m.hosts.push(h);
        }
        m.gateway = Some("pc1".into());
        for i in 1..=2 {
            let mut h = host(&format!("g{i}"), &format!("10.0.5.{i}"), false);
            h.subnet = Some("10.0.5.0/24".into());
            m.hosts.push(h);
        }
        m.links.push(link("g1", "g2"));
        m.links.push(link("pc1", "pc2"));
        annotate(&mut m);
        assert_eq!(zone_of(&m, "g1").kind, ZoneKind::Guest);
        // And the gateway's own subnet is never called separated.
        assert_ne!(zone_of(&m, "pc1").kind, ZoneKind::Guest);
    }

    #[test]
    fn an_overlay_address_is_a_vpn_and_a_self_assigned_one_is_link_local() {
        let mut m = Model::default();
        m.hosts.push(host("tail", "100.80.1.2", false));
        m.hosts.push(host("lonely", "169.254.3.4", false));
        annotate(&mut m);
        assert_eq!(zone_of(&m, "tail").kind, ZoneKind::Vpn);
        assert_eq!(zone_of(&m, "lonely").kind, ZoneKind::LinkLocal);
    }

    /// A device seen only through STP, LLDP or CDP has no address at all. Rules that ask
    /// what *every* address here looks like answered yes for it, because every member of
    /// an empty list satisfies anything — so a switch was told, in plain words, that it
    /// had chosen its own address.
    #[test]
    fn a_device_with_no_address_is_not_called_self_assigned() {
        let mut m = Model::default();
        let mut pc = host("pc", "192.168.1.5", false);
        pc.subnet = Some("192.168.1.0/24".into());
        m.hosts.push(pc);

        let mut sw = host("switch", "", false);
        sw.mac = crate::model::Mac::parse("00:11:22:33:44:55");
        m.hosts.push(sw);
        annotate(&mut m);

        let z = zone_of(&m, "switch");
        assert_ne!(
            z.kind,
            ZoneKind::LinkLocal,
            "it has no address, so nothing chose one for it: got {:?} / {}",
            z.kind,
            z.label
        );
    }

    /// An IP-less router must still be able to reach the Edge branch, which the
    /// self-assigned rule sat in front of.
    #[test]
    fn a_router_with_no_address_still_reaches_the_edge() {
        let mut m = Model::default();
        let mut pc = host("pc", "192.168.1.5", false);
        pc.subnet = Some("192.168.1.0/24".into());
        m.hosts.push(pc);

        let mut r = host("router", "", false);
        r.roles = vec![Role::Router, Role::Gateway];
        m.hosts.push(r);
        annotate(&mut m);

        assert_ne!(zone_of(&m, "router").kind, ZoneKind::LinkLocal);
    }

    /// One laptop running an overlay does not turn its subnet into a tunnel.
    #[test]
    fn one_overlay_address_does_not_relabel_a_real_subnet() {
        let mut m = Model::default();
        for i in 1..=4 {
            let mut h = host(&format!("pc{i}"), &format!("10.0.0.{i}"), false);
            h.subnet = Some("10.0.0.0/24".into());
            m.hosts.push(h);
        }
        // A normal laptop on that subnet that also holds a Tailscale address.
        let mut laptop = host("laptop", "10.0.0.9", false);
        laptop.subnet = Some("10.0.0.0/24".into());
        laptop.ips.push("100.80.1.2".parse().unwrap());
        m.hosts.push(laptop);
        annotate(&mut m);

        let z = zone_of(&m, "pc1");
        assert_ne!(z.kind, ZoneKind::Vpn, "got {:?} / {}", z.kind, z.label);
        assert!(z.label.contains("10.0.0.0/24"), "the subnet stays in the label: {}", z.label);
    }

    /// With one local subnet there is nothing to be separated from.
    #[test]
    fn the_only_local_subnet_is_not_called_a_guest_network() {
        let mut m = Model::default();
        for i in 1..=3 {
            let mut h = host(&format!("pc{i}"), &format!("192.168.1.{i}"), false);
            h.subnet = Some("192.168.1.0/24".into());
            m.hosts.push(h);
        }
        // A router whose own LAN address never showed up in the capture, so it is not
        // grouped with the hosts it serves.
        let mut r = host("router", "", false);
        r.roles = vec![Role::Router, Role::Gateway];
        m.hosts.push(r);
        annotate(&mut m);

        let z = zone_of(&m, "pc1");
        assert_ne!(
            z.kind,
            ZoneKind::Guest,
            "one subnet is not a separated one: got {:?} / {}",
            z.kind,
            z.label
        );
    }

    #[test]
    fn internet_hosts_group_by_operator_and_then_by_country() {
        let mut m = Model::default();
        let mut a = host("a", "203.0.113.1", true);
        a.place = Some(crate::geo::Place {
            country: Some("Germany".into()),
            country_code: Some("DE".into()),
            asn: Some(64500),
            organisation: Some("Example Networks".into()),
            ..Default::default()
        });
        let mut b = host("b", "203.0.113.2", true);
        b.place = a.place.clone();
        let mut c = host("c", "198.51.100.9", true);
        c.place = Some(crate::geo::Place {
            country: Some("Ireland".into()),
            country_code: Some("IE".into()),
            asn: Some(64501),
            organisation: Some("Other Networks".into()),
            ..Default::default()
        });
        m.hosts.extend([a, b, c]);
        annotate(&mut m);

        let za = zone_of(&m, "a");
        assert_eq!(za.kind, ZoneKind::Internet);
        assert_eq!(za.label, "Example Networks · AS64500");
        assert_eq!(za.host_ids.len(), 2, "both addresses are one operator");
        assert_eq!(za.country.as_deref(), Some("Germany"));

        let parent = za.parent.clone().expect("a country zone was created");
        let region = m.zones.iter().find(|z| z.id == parent).unwrap();
        assert_eq!(region.kind, ZoneKind::Region);
        assert_eq!(region.label, "Germany");
        assert_ne!(zone_of(&m, "c").parent, Some(parent));
    }

    #[test]
    fn without_a_geo_database_hosts_group_by_name_and_no_country_box_appears() {
        let mut m = Model::default();
        let mut a = host("a", "203.0.113.1", true);
        a.domain = Some("google.com".into());
        let mut b = host("b", "203.0.113.2", true);
        b.domain = Some("google.com".into());
        let c = host("c", "198.51.100.9", true);
        m.hosts.extend([a, b, c]);
        annotate(&mut m);

        let za = zone_of(&m, "a");
        assert_eq!(za.label, "google.com");
        assert_eq!(za.host_ids.len(), 2);
        assert!(za.parent.is_none(), "no country is known, so no country box");
        assert_eq!(zone_of(&m, "c").label, "198.51.0.0/16");
        assert!(!m.zones.iter().any(|z| z.kind == ZoneKind::Region));
    }

    #[test]
    fn every_host_lands_in_exactly_one_zone() {
        let mut m = Model::default();
        let mut h = host("pc", "192.168.1.5", false);
        h.subnet = Some("192.168.1.0/24".into());
        m.hosts.push(h);
        let mut b = host("bcast", "192.168.1.255", false);
        b.roles = vec![Role::Broadcast];
        m.hosts.push(b);
        m.hosts.push(host("ext", "8.8.8.8", true));
        annotate(&mut m);

        for host in &m.hosts {
            assert!(host.zone.is_some(), "{} has no zone", host.id);
        }
        let assigned: usize = m
            .zones
            .iter()
            .filter(|z| z.kind != ZoneKind::Region)
            .map(|z| z.host_ids.len())
            .sum();
        assert_eq!(assigned, m.hosts.len());
        assert_eq!(zone_of(&m, "bcast").kind, ZoneKind::Multicast);
    }
}
