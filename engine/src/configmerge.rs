//! Putting configured devices onto the map.
//!
//! A configuration file describes devices that may never have sent a packet past the
//! capture point — a switch two racks away, a firewall interface on another VLAN. Those
//! belong on the map: the point of dropping a configuration in is to see the network's
//! shape without having to capture everywhere at once.
//!
//! Where a configured device matches something already seen in traffic, the two are
//! merged into one asset rather than drawn twice. Matching is by address, which is the
//! only identifier both a capture and a configuration reliably carry.

use crate::configs::{network_of_cidr, DeviceConfig};
use crate::model::{Host, HostName, Link, Model, NameSource, Role, Subnet};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

/// Folds every configured device into the model's hosts, subnets and links.
pub fn merge(model: &mut Model) {
    if model.devices.is_empty() {
        return;
    }
    // Which host currently holds each address, so a configured device can be matched to
    // one that was actually seen.
    let mut by_address: HashMap<String, usize> = HashMap::new();
    for (i, h) in model.hosts.iter().enumerate() {
        for ip in &h.ips {
            by_address.insert(ip.to_string(), i);
        }
    }

    // Where each device ended up, so neighbour links can be drawn afterwards.
    let mut device_host: HashMap<String, String> = HashMap::new();

    let devices = model.devices.clone();
    for device in &devices {
        let addresses: Vec<String> = device
            .interfaces
            .iter()
            .flat_map(|i| i.addresses.iter())
            .map(|a| a.split('/').next().unwrap_or(a).to_string())
            .collect();

        let existing = addresses.iter().find_map(|a| by_address.get(a).copied());
        match existing {
            Some(i) => {
                enrich(&mut model.hosts[i], device);
                device_host.insert(device.id.clone(), model.hosts[i].id.clone());
            }
            None => {
                let host = host_from_device(device, &addresses);
                let id = host.id.clone();
                for a in &addresses {
                    by_address.insert(a.clone(), model.hosts.len());
                }
                device_host.insert(device.id.clone(), id);
                model.hosts.push(host);
            }
        }
    }

    add_configured_subnets(model, &devices);
    add_neighbour_links(model, &devices, &device_host);

    model.stats.hosts = model.hosts.len();
    model.stats.local_hosts = model.hosts.iter().filter(|h| !h.external).count();
    model.stats.external_hosts = model.hosts.iter().filter(|h| h.external).count();
    model.stats.links = model.links.len();
}

/// Adds what a configuration knows to a device already seen in traffic.
fn enrich(host: &mut Host, device: &DeviceConfig) {
    if let Some(name) = &device.hostname {
        if !host.names.iter().any(|n| &n.name == name) {
            // A configured name is the most authoritative there is, so it goes first and
            // becomes the label.
            host.names.insert(
                0,
                HostName {
                    name: name.clone(),
                    source: NameSource::Config,
                },
            );
            host.label = name.clone();
        }
    }
    if host.vendor.is_none() {
        host.vendor = device.vendor.clone();
    }
    for role in roles_for(device) {
        if !host.roles.contains(&role) {
            host.roles.push(role);
        }
    }
    host.roles.sort();
    host.roles.dedup();

    // Addresses the configuration gives it that the capture never showed.
    for i in &device.interfaces {
        for a in &i.addresses {
            if let Ok(ip) = a.split('/').next().unwrap_or(a).parse::<IpAddr>() {
                if !host.ips.contains(&ip) {
                    host.ips.push(ip);
                }
            }
        }
        if let Some(v) = i.access_vlan {
            if !host.vlans.contains(&v) {
                host.vlans.push(v);
            }
        }
    }
    host.ips.sort();
    host.vlans.sort_unstable();
    if host.subnet.is_none() {
        host.subnet = device
            .interfaces
            .iter()
            .flat_map(|i| i.addresses.iter())
            .find_map(|a| network_of_cidr(a));
    }
    if !host.sources.contains(&device.id) {
        host.sources.push(device.id.clone());
    }
}

/// A device that exists only in a configuration file.
fn host_from_device(device: &DeviceConfig, addresses: &[String]) -> Host {
    let label = device
        .hostname
        .clone()
        .or_else(|| addresses.first().cloned())
        .unwrap_or_else(|| device.id.clone());

    let ips: Vec<IpAddr> = {
        let mut v: Vec<IpAddr> = addresses.iter().filter_map(|a| a.parse().ok()).collect();
        v.sort();
        v.dedup();
        v
    };

    let mut vlans: Vec<u16> = device
        .interfaces
        .iter()
        .filter_map(|i| i.access_vlan)
        .chain(device.vlans.iter().map(|v| v.id))
        .collect();
    vlans.sort_unstable();
    vlans.dedup();

    Host {
        id: format!("cfg:{}", device.id),
        mac: None,
        vendor: device.vendor.clone(),
        domain: None,
        zone: None,
        names: device
            .hostname
            .iter()
            .map(|n| HostName {
                name: n.clone(),
                source: NameSource::Config,
            })
            .collect(),
        subnet: addresses.first().and_then(|a| {
            device
                .interfaces
                .iter()
                .flat_map(|i| i.addresses.iter())
                .find(|full| full.starts_with(a))
                .and_then(|full| network_of_cidr(full))
        }),
        label,
        roles: roles_for(device),
        vlans,
        ips,
        on_link: true,
        external: false,
        // Nothing was seen, so there is nothing to report about when or how much.
        first_seen: 0.0,
        last_seen: 0.0,
        packets: 0,
        bytes: 0,
        bytes_sent: 0,
        bytes_received: 0,
        listening_ports: Vec::new(),
        ttl_hint: None,
        hops: None,
        os_hint: device.os_version.clone(),
        dhcp_vendor: None,
        device_type: Default::default(),
        device_type_reason: None,
        user_agents: Vec::new(),
        place: None,
        sources: vec![device.id.clone()],
    }
}

/// What a configured device does, judged from what it is configured to do.
fn roles_for(device: &DeviceConfig) -> Vec<Role> {
    let mut roles = Vec::new();
    let subnets: BTreeSet<String> = device
        .interfaces
        .iter()
        .flat_map(|i| i.addresses.iter())
        .filter_map(|a| network_of_cidr(a))
        .collect();
    // Addresses on more than one subnet, or any static route, means it routes.
    if subnets.len() > 1 || !device.routes.is_empty() {
        roles.push(Role::Router);
    }
    // Switch ports are what distinguishes a switch from a router with two interfaces.
    if device
        .interfaces
        .iter()
        .any(|i| i.access_vlan.is_some() || i.trunk_all || !i.trunk_vlans.is_empty())
        || !device.vlans.is_empty()
    {
        roles.push(Role::Switch);
    }
    if !device.dhcp_pools.is_empty() {
        roles.push(Role::DhcpServer);
    }
    if roles.is_empty() {
        roles.push(Role::Switch);
    }
    roles.sort();
    roles.dedup();
    roles
}

/// Subnets a configuration defines, whether or not anything was seen using them.
fn add_configured_subnets(model: &mut Model, devices: &[DeviceConfig]) {
    for device in devices {
        for iface in &device.interfaces {
            for addr in &iface.addresses {
                let Some(cidr) = network_of_cidr(addr) else {
                    continue;
                };
                let host_id = model
                    .hosts
                    .iter()
                    .find(|h| h.sources.contains(&device.id))
                    .map(|h| h.id.clone());

                match model.subnets.iter_mut().find(|s| s.cidr == cidr) {
                    Some(existing) => {
                        if let Some(id) = host_id {
                            if !existing.host_ids.contains(&id) {
                                existing.host_ids.push(id);
                            }
                        }
                        if existing.vlan.is_none() {
                            existing.vlan = iface.access_vlan;
                        }
                    }
                    None => model.subnets.push(Subnet {
                        id: cidr.clone(),
                        cidr: cidr.clone(),
                        vlan: iface.access_vlan,
                        host_ids: host_id.into_iter().collect(),
                        // It came from a configuration, not from a DHCP offer.
                        from_dhcp: false,
                    }),
                }
            }
        }
    }
    model.subnets.sort_by(|a, b| a.cidr.cmp(&b.cidr));
    model.subnets.dedup_by(|a, b| a.cidr == b.cidr);
}

/// Links between devices that their configurations name as neighbours.
///
/// This is how a map of the physical topology appears from configuration files alone:
/// LLDP tables and interface descriptions say what is plugged into what, which no
/// capture taken at one point can tell you.
fn add_neighbour_links(
    model: &mut Model,
    devices: &[DeviceConfig],
    device_host: &HashMap<String, String>,
) {
    // Index the devices by every name they might be referred to by.
    let mut by_name: HashMap<String, String> = HashMap::new();
    for device in devices {
        if let Some(h) = device_host.get(&device.id) {
            if let Some(name) = &device.hostname {
                by_name.insert(name.to_ascii_lowercase(), h.clone());
                // Neighbour entries often give the short name only.
                if let Some(short) = name.split('.').next() {
                    by_name.insert(short.to_ascii_lowercase(), h.clone());
                }
            }
        }
    }

    for device in devices {
        let Some(from) = device_host.get(&device.id) else {
            continue;
        };
        for neighbour in &device.neighbours {
            let key = neighbour
                .name
                .split_whitespace()
                .next()
                .unwrap_or(&neighbour.name)
                .split('.')
                .next()
                .unwrap_or(&neighbour.name)
                .to_ascii_lowercase();
            let Some(to) = by_name.get(&key) else {
                // A neighbour whose configuration was not supplied is left out rather
                // than invented: a node with nothing behind it would be misleading.
                continue;
            };
            if to == from {
                continue;
            }
            let (a, b) = if from <= to {
                (from.clone(), to.clone())
            } else {
                (to.clone(), from.clone())
            };
            let id = format!("{a}~{b}");
            if model.links.iter().any(|l| l.id == id) {
                continue;
            }
            model.links.push(Link {
                id,
                a,
                b,
                // No traffic was observed over this link; it is known to exist, not used.
                packets: 0,
                bytes: 0,
                bytes_ab: 0,
                bytes_ba: 0,
                apps: vec![neighbour.evidence.clone()],
                first_seen: 0.0,
                last_seen: 0.0,
                flow_count: 0,
                path: Vec::new(),
            });
        }
    }
    for link in &mut model.links {
        if link.path.is_empty() {
            link.path = vec![link.a.clone(), link.b.clone()];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configs::{ConfigInterface, Neighbour};

    fn device(name: &str, addresses: &[&str]) -> DeviceConfig {
        DeviceConfig {
            id: format!("src-{name}"),
            format: "test".into(),
            hostname: Some(name.into()),
            vendor: Some("Test Vendor".into()),
            interfaces: addresses
                .iter()
                .enumerate()
                .map(|(i, a)| ConfigInterface {
                    name: format!("Vlan{}", i + 10),
                    addresses: vec![(*a).to_string()],
                    enabled: true,
                    access_vlan: Some((i + 10) as u16),
                    line: i + 1,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    fn host_seen(id: &str, ip: &str) -> Host {
        Host {
            id: id.into(),
            mac: crate::model::Mac::parse("02:00:00:00:00:09"),
            label: ip.into(),
            ips: vec![ip.parse().unwrap()],
            on_link: true,
            packets: 10,
            bytes: 1000,
            ..default_host()
        }
    }

    fn default_host() -> Host {
        Host {
            id: String::new(),
            mac: None,
            vendor: None,
            ips: Vec::new(),
            domain: None,
            zone: None,
            names: Vec::new(),
            label: String::new(),
            roles: Vec::new(),
            vlans: Vec::new(),
            subnet: None,
            on_link: true,
            external: false,
            first_seen: 0.0,
            last_seen: 0.0,
            packets: 0,
            bytes: 0,
            bytes_sent: 0,
            bytes_received: 0,
            listening_ports: Vec::new(),
            ttl_hint: None,
            hops: None,
            os_hint: None,
            dhcp_vendor: None,
            device_type: Default::default(),
            device_type_reason: None,
            user_agents: Vec::new(),
            place: None,
            sources: Vec::new(),
        }
    }

    #[test]
    fn a_device_never_seen_in_traffic_still_appears_on_the_map() {
        let mut model = Model {
            devices: vec![device("sw-floor2", &["192.168.20.1/24"])],
            ..Default::default()
        };
        merge(&mut model);
        assert_eq!(model.hosts.len(), 1);
        let h = &model.hosts[0];
        assert_eq!(h.label, "sw-floor2");
        assert_eq!(h.packets, 0, "nothing was seen, so nothing is claimed");
        assert!(h.roles.contains(&Role::Switch));
        assert_eq!(model.stats.hosts, 1);
    }

    #[test]
    fn a_configured_device_already_seen_is_enriched_not_duplicated() {
        let mut model = Model {
            hosts: vec![host_seen("mac:02:00:00:00:00:09", "192.168.1.1")],
            devices: vec![device("core-sw", &["192.168.1.1/24"])],
            ..Default::default()
        };
        merge(&mut model);
        assert_eq!(model.hosts.len(), 1, "the device must not be added twice");
        let h = &model.hosts[0];
        assert_eq!(h.label, "core-sw", "the configured name wins");
        assert_eq!(h.packets, 10, "what was seen is preserved");
        assert_eq!(h.vendor.as_deref(), Some("Test Vendor"));
        assert!(h.names.iter().any(|n| n.source == NameSource::Config));
        assert!(h.sources.contains(&"src-core-sw".to_string()));
    }

    #[test]
    fn addresses_a_configuration_adds_are_kept_alongside_the_seen_one() {
        let mut model = Model {
            hosts: vec![host_seen("mac:02:00:00:00:00:09", "192.168.1.1")],
            devices: vec![device("core-sw", &["192.168.1.1/24", "192.168.2.1/24"])],
            ..Default::default()
        };
        merge(&mut model);
        let h = &model.hosts[0];
        assert_eq!(h.ips.len(), 2);
        assert!(h.roles.contains(&Role::Router), "two subnets means it routes");
    }

    #[test]
    fn configured_subnets_appear_even_with_no_traffic() {
        let mut model = Model {
            devices: vec![device("sw1", &["10.10.0.1/24", "10.20.0.1/24"])],
            ..Default::default()
        };
        merge(&mut model);
        let cidrs: Vec<&str> = model.subnets.iter().map(|s| s.cidr.as_str()).collect();
        assert!(cidrs.contains(&"10.10.0.0/24"));
        assert!(cidrs.contains(&"10.20.0.0/24"));
        assert!(
            model.subnets.iter().all(|s| !s.from_dhcp),
            "these came from a configuration, not from DHCP"
        );
    }

    #[test]
    fn neighbours_become_links_when_both_configurations_are_present() {
        let mut a = device("sw1", &["192.168.1.1/24"]);
        a.neighbours = vec![Neighbour {
            local_interface: "Gi0/1".into(),
            name: "sw2".into(),
            evidence: "interface description".into(),
            line: 4,
        }];
        let b = device("sw2", &["192.168.1.2/24"]);
        let mut model = Model {
            devices: vec![a, b],
            ..Default::default()
        };
        merge(&mut model);
        assert_eq!(model.links.len(), 1);
        let l = &model.links[0];
        assert_eq!(l.bytes, 0, "the link is known to exist, not known to be used");
        assert_eq!(l.apps, vec!["interface description"]);
        assert_eq!(l.path.len(), 2);
    }

    #[test]
    fn a_neighbour_whose_configuration_is_missing_is_not_invented() {
        let mut a = device("sw1", &["192.168.1.1/24"]);
        a.neighbours = vec![Neighbour {
            local_interface: "Gi0/2".into(),
            name: "sw-not-supplied".into(),
            evidence: "interface description".into(),
            line: 6,
        }];
        let mut model = Model {
            devices: vec![a],
            ..Default::default()
        };
        merge(&mut model);
        assert_eq!(model.hosts.len(), 1, "no phantom device is created");
        assert!(model.links.is_empty());
    }

    #[test]
    fn a_model_with_no_configuration_files_is_untouched() {
        let before = Model {
            hosts: vec![host_seen("h1", "192.168.1.5")],
            ..Default::default()
        };
        let mut after = before.clone();
        merge(&mut after);
        assert_eq!(after.hosts.len(), before.hosts.len());
        assert!(after.links.is_empty());
    }
}
