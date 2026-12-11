//! Rules that read device configuration files, on their own and against the traffic.
//!
//! These are kept apart from the traffic rules in `flags.rs` because they answer a
//! different question. Traffic rules say what went wrong on the wire. These say what the
//! network was *told* to do, and — where both a configuration and a capture are present —
//! where the two disagree. A disagreement is usually the most useful finding of all: a
//! device nobody documented, a VLAN nobody defined, a gateway that was configured and
//! never answered.

use crate::configs::{network_of_cidr, DeviceConfig};
use crate::model::{Evidence, Flag, FrameRef, Host, Model, Severity};

/// Adds configuration findings to a model that already holds its devices.
pub fn evaluate(model: &Model) -> Vec<Flag> {
    let mut out = Vec::new();
    for device in &model.devices {
        management_exposed(device, &mut out);
        weak_secrets(device, &mut out);
        default_communities(device, &mut out);
        permissive_rules(device, &mut out);
        trunk_carries_everything(device, &mut out);
        no_default_route(device, &mut out);
    }
    duplicate_addresses_across_devices(model, &mut out);
    undocumented_subnets(model, &mut out);
    configured_but_silent(model, &mut out);
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}

fn device_name(d: &DeviceConfig) -> String {
    d.hostname.clone().unwrap_or_else(|| d.id.clone())
}

fn flag(
    rule: &str,
    id: String,
    title: String,
    severity: Severity,
    detail: String,
    source: &str,
    lines: Vec<u64>,
) -> Flag {
    Flag {
        id,
        rule: rule.to_string(),
        title,
        severity,
        detail,
        hosts: Vec::new(),
        evidence: Evidence::ConfigLines,
        frames: lines
            .into_iter()
            .map(|l| FrameRef::new(source, l))
            .collect(),
        // A config finding is always about one file: the device's own.
        source: Some(source.to_string()),
    }
}

/// Management services that carry credentials without encryption, or that anybody can
/// reach.
fn management_exposed(d: &DeviceConfig, out: &mut Vec<Flag>) {
    let name = device_name(d);
    if d.management.telnet_enabled {
        out.push(flag(
            "config-telnet-enabled",
            format!("config-telnet:{}", d.id),
            format!("Telnet is enabled on {name}"),
            Severity::High,
            format!(
                "{name}'s configuration leaves Telnet enabled for management. Telnet has no \
                 encryption, so the login and everything typed in the session can be read by \
                 anything on the path between the administrator and the device. Disable it and \
                 use SSH."
            ),
            &d.id,
            Vec::new(),
        ));
    }
    if d.management.http_enabled && !d.management.https_enabled {
        out.push(flag(
            "config-http-management",
            format!("config-http:{}", d.id),
            format!("{name} is managed over plain HTTP"),
            Severity::Medium,
            format!(
                "{name} serves its management interface over HTTP with no HTTPS alternative \
                 configured, so administrator passwords and session cookies cross the network \
                 in the clear. Enable HTTPS and turn the plain HTTP server off."
            ),
            &d.id,
            Vec::new(),
        ));
    }
    if d.management.management_unrestricted
        && (d.management.ssh_enabled || d.management.telnet_enabled || d.management.http_enabled)
    {
        out.push(flag(
            "config-management-unrestricted",
            format!("config-mgmt-open:{}", d.id),
            format!("Management of {name} is not restricted by address"),
            Severity::Medium,
            format!(
                "{name} accepts management connections from anywhere its network can reach it: \
                 no access list limits which addresses may try. That turns every device on the \
                 network, including a compromised laptop or an unmanaged guest, into something \
                 that can attempt to log in. Restrict management to a management network."
            ),
            &d.id,
            d.management.lines.iter().map(|l| l.line as u64).collect(),
        ));
    }
}

/// Passwords stored in a form that can be turned back into the password.
fn weak_secrets(d: &DeviceConfig, out: &mut Vec<Flag>) {
    if d.management.weak_password_storage.is_empty() {
        return;
    }
    let name = device_name(d);
    let reasons: Vec<String> = d
        .management
        .weak_password_storage
        .iter()
        .map(|w| format!("{} ({})", w.what, w.reason))
        .collect();
    out.push(flag(
        "config-weak-password-storage",
        format!("config-weak-secret:{}", d.id),
        format!("{name} stores a password reversibly"),
        Severity::High,
        format!(
            "{name}'s configuration contains {}. Anyone who obtains a copy of the \
             configuration — from a backup, a support bundle, or a repository — can recover \
             the password itself rather than merely a hash. Re-enter these credentials so \
             they are stored with a modern hash.",
            reasons.join(", ")
        ),
        &d.id,
        d.management
            .weak_password_storage
            .iter()
            .map(|w| w.line as u64)
            .collect(),
    ));
}

/// SNMP community strings left at a documented default.
fn default_communities(d: &DeviceConfig, out: &mut Vec<Flag>) {
    let defaults: Vec<_> = d
        .management
        .snmp_communities
        .iter()
        .filter(|c| c.is_default)
        .collect();
    if defaults.is_empty() {
        return;
    }
    let name = device_name(d);
    let writable = defaults
        .iter()
        .any(|c| c.access.as_deref() == Some("rw"));
    out.push(flag(
        "config-default-snmp-community",
        format!("config-snmp-default:{}", d.id),
        format!("{name} uses a default SNMP community string"),
        Severity::High,
        format!(
            "{name} is configured with an SNMP community string that is one of the published \
             defaults, so it is not a secret. Anyone who can reach the device can read its \
             configuration, interfaces and routing table.{} Change the community string, \
             restrict SNMP to a management network, or move to SNMPv3.",
            if writable {
                " One of them grants write access, which means they can also change the \
                 device's settings."
            } else {
                ""
            }
        ),
        &d.id,
        defaults.iter().map(|c| c.line as u64).collect(),
    ));
}

/// Firewall or access-list rules that permit everything.
fn permissive_rules(d: &DeviceConfig, out: &mut Vec<Flag>) {
    // Belt and braces: the parsers set `any_any`, but this rule is about traffic being
    // allowed, so it checks the action here too rather than trusting six parsers to
    // agree. A review found one of them setting `any_any` on a deny rule.
    let open: Vec<_> = d
        .rules
        .iter()
        .filter(|r| r.any_any && r.action.eq_ignore_ascii_case("permit"))
        .collect();
    if open.is_empty() {
        return;
    }
    let name = device_name(d);
    let lists: Vec<String> = {
        let mut v: Vec<String> = open.iter().map(|r| r.list.clone()).collect();
        v.sort();
        v.dedup();
        v
    };
    out.push(flag(
        "config-permit-any-any",
        format!("config-any-any:{}", d.id),
        format!("{name} has a rule that permits everything"),
        Severity::Medium,
        format!(
            "{} in {name} {} traffic from any source to any destination. A rule this broad \
             usually means the list below it never runs, so the filtering the device appears \
             to do is not happening. Check whether it was left in place after troubleshooting.",
            if lists.len() == 1 {
                format!("The rule set \"{}\"", lists[0])
            } else {
                format!("The rule sets {}", lists.join(", "))
            },
            if open.len() == 1 { "permits" } else { "permit" }
        ),
        &d.id,
        open.iter().map(|r| r.line as u64).collect(),
    ));
}

/// A trunk with no restriction on which VLANs it carries.
fn trunk_carries_everything(d: &DeviceConfig, out: &mut Vec<Flag>) {
    let open: Vec<_> = d
        .interfaces
        .iter()
        .filter(|i| i.trunk_all && i.enabled)
        .collect();
    if open.is_empty() {
        return;
    }
    let name = device_name(d);
    let ports: Vec<String> = open.iter().map(|i| i.name.clone()).collect();
    out.push(flag(
        "config-trunk-all-vlans",
        format!("config-trunk-all:{}", d.id),
        format!(
            "{} on {name} carr{} every VLAN",
            if ports.len() == 1 {
                format!("Port {}", ports[0])
            } else {
                format!("{} ports", ports.len())
            },
            if ports.len() == 1 { "ies" } else { "y" }
        ),
        Severity::Low,
        format!(
            "{} on {name} {} configured as a trunk with no list of allowed VLANs, so {} \
             carries every VLAN the switch knows about, including ones that were never meant \
             to leave the building they are in. Listing the VLANs each trunk should carry \
             keeps a fault or a misplugged cable from spreading between them.",
            ports.join(", "),
            if ports.len() == 1 { "is" } else { "are" },
            if ports.len() == 1 { "it" } else { "they" }
        ),
        &d.id,
        open.iter().map(|i| i.line as u64).collect(),
    ));
}

/// A routing device with no default route configured.
fn no_default_route(d: &DeviceConfig, out: &mut Vec<Flag>) {
    // Only meaningful for something that routes: it has addresses on more than one
    // subnet, or it has routes at all.
    let subnets: std::collections::BTreeSet<String> = d
        .interfaces
        .iter()
        .flat_map(|i| i.addresses.iter())
        .filter_map(|a| network_of_cidr(a))
        .collect();
    if subnets.len() < 2 && d.routes.is_empty() {
        return;
    }
    let has_default = d
        .routes
        .iter()
        .any(|r| r.destination == "0.0.0.0/0" || r.destination == "::/0" || r.destination == "default");
    if has_default {
        return;
    }
    let name = device_name(d);
    out.push(flag(
        "config-no-default-route",
        format!("config-no-default:{}", d.id),
        format!("{name} has no default route"),
        Severity::Low,
        format!(
            "{name} routes between {} subnets but its configuration sets no default route, so \
             anything it does not have a specific route for is dropped. That is deliberate on \
             an isolated segment and a fault anywhere else.",
            subnets.len()
        ),
        &d.id,
        Vec::new(),
    ));
}

/// The same address configured on two devices.
fn duplicate_addresses_across_devices(model: &Model, out: &mut Vec<Flag>) {
    use std::collections::HashMap;
    let mut seen: HashMap<String, Vec<(String, usize)>> = HashMap::new();
    for d in &model.devices {
        for i in &d.interfaces {
            for a in &i.addresses {
                let addr = a.split('/').next().unwrap_or(a).to_string();
                seen.entry(addr)
                    .or_default()
                    .push((device_name(d), i.line));
            }
        }
    }
    for (addr, holders) in seen {
        if holders.len() < 2 {
            continue;
        }
        let names: Vec<String> = holders.iter().map(|(n, _)| n.clone()).collect();
        out.push(flag(
            "config-duplicate-address",
            format!("config-dup-addr:{addr}"),
            format!("{addr} is configured on more than one device"),
            Severity::High,
            format!(
                "The address {addr} appears in the configuration of {}. Two devices answering \
                 for one address makes connections land on whichever replies first, so the \
                 service will seem to work intermittently and be very hard to diagnose.",
                names.join(" and ")
            ),
            "configs",
            holders.iter().map(|(_, l)| *l as u64).collect(),
        ));
    }
}

/// Hosts seen talking in a subnet no configuration defines.
fn undocumented_subnets(model: &Model, out: &mut Vec<Flag>) {
    if model.devices.is_empty() {
        return;
    }
    let configured: std::collections::BTreeSet<String> = model
        .devices
        .iter()
        .flat_map(|d| d.interfaces.iter())
        .flat_map(|i| i.addresses.iter())
        .filter_map(|a| network_of_cidr(a))
        .collect();
    if configured.is_empty() {
        return;
    }
    for subnet in &model.subnets {
        if configured.contains(&subnet.cidr) {
            continue;
        }
        let hosts: Vec<&Host> = model
            .hosts
            .iter()
            .filter(|h| h.subnet.as_deref() == Some(subnet.cidr.as_str()))
            .collect();
        if hosts.is_empty() {
            continue;
        }
        out.push(flag(
            "config-undocumented-subnet",
            format!("config-undocumented-subnet:{}", subnet.cidr),
            format!("Traffic in {}, which no configuration defines", subnet.cidr),
            Severity::Medium,
            format!(
                "{} device{} were seen using addresses in {}, but none of the configuration \
                 files supplied defines that subnet. Either a device is configured outside the \
                 documented addressing, or the configuration for whatever serves this subnet \
                 has not been added to this session.",
                hosts.len(),
                if hosts.len() == 1 { "" } else { "s" },
                subnet.cidr
            ),
            "configs",
            Vec::new(),
        ));
    }
}

/// Addresses a configuration gives a device that never appeared in the capture.
fn configured_but_silent(model: &Model, out: &mut Vec<Flag>) {
    if model.devices.is_empty() || model.stats.packets == 0 {
        return;
    }
    let seen: std::collections::BTreeSet<String> = model
        .hosts
        .iter()
        .flat_map(|h| h.ips.iter())
        .map(|i| i.to_string())
        .collect();

    for d in &model.devices {
        let mut missing: Vec<(String, usize)> = Vec::new();
        for i in d.interfaces.iter().filter(|i| i.enabled) {
            for a in &i.addresses {
                let addr = a.split('/').next().unwrap_or(a).to_string();
                // Only judge addresses the capture could plausibly have seen.
                let in_a_seen_subnet = model.subnets.iter().any(|s| {
                    network_of_cidr(a).as_deref() == Some(s.cidr.as_str())
                });
                if in_a_seen_subnet && !seen.contains(&addr) {
                    missing.push((addr, i.line));
                }
            }
        }
        if missing.is_empty() {
            continue;
        }
        let name = device_name(d);
        out.push(flag(
            "config-configured-but-silent",
            format!("config-silent:{}", d.id),
            format!(
                "{} configured on {name} said nothing",
                if missing.len() == 1 {
                    format!("The address {}", missing[0].0)
                } else {
                    format!("{} addresses", missing.len())
                }
            ),
            Severity::Low,
            format!(
                "{} configured on {name} ({}) sit{} in a subnet this capture covers, yet no \
                 packet from {} appeared. The interface may be down, the device may be off, or \
                 the capture may not reach that part of the network.",
                if missing.len() == 1 { "An address" } else { "Addresses" },
                missing
                    .iter()
                    .map(|(a, _)| a.clone())
                    .collect::<Vec<_>>()
                    .join(", "),
                if missing.len() == 1 { "s" } else { "" },
                if missing.len() == 1 { "it" } else { "them" }
            ),
            &d.id,
            missing.iter().map(|(_, l)| *l as u64).collect(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configs::{
        ConfigInterface, ConfigRule, Management, ManagementLine, SnmpCommunity, WeakSecret,
    };

    fn device(name: &str) -> DeviceConfig {
        DeviceConfig {
            id: format!("src-{name}"),
            format: "test".into(),
            hostname: Some(name.into()),
            ..Default::default()
        }
    }

    fn model_with(devices: Vec<DeviceConfig>) -> Model {
        Model {
            devices,
            ..Default::default()
        }
    }

    #[test]
    fn a_clean_configuration_raises_nothing() {
        let mut d = device("sw1");
        d.management = Management {
            ssh_enabled: true,
            https_enabled: true,
            ..Default::default()
        };
        // Management is restricted, so nothing here is worth a flag.
        assert!(evaluate(&model_with(vec![d])).is_empty());
    }

    #[test]
    fn telnet_in_a_configuration_is_flagged_high() {
        let mut d = device("sw1");
        d.management.telnet_enabled = true;
        let flags = evaluate(&model_with(vec![d]));
        let f = flags.iter().find(|f| f.rule == "config-telnet-enabled").unwrap();
        assert_eq!(f.severity, Severity::High);
        assert!(f.detail.contains("SSH"), "the fix should be named");
    }

    #[test]
    fn https_alongside_http_is_not_flagged() {
        let mut d = device("fw");
        d.management.http_enabled = true;
        d.management.https_enabled = true;
        let flags = evaluate(&model_with(vec![d]));
        assert!(!flags.iter().any(|f| f.rule == "config-http-management"));
    }

    #[test]
    fn a_default_snmp_community_is_flagged_and_write_access_is_called_out() {
        let mut d = device("sw1");
        d.management.snmp_communities = vec![SnmpCommunity {
            masked: "••••••".into(),
            is_default: true,
            access: Some("rw".into()),
            line: 42,
        }];
        let flags = evaluate(&model_with(vec![d]));
        let f = flags
            .iter()
            .find(|f| f.rule == "config-default-snmp-community")
            .unwrap();
        assert_eq!(f.severity, Severity::High);
        assert!(f.detail.contains("change the device"), "write access should be mentioned");
        assert_eq!(f.frames, vec![FrameRef::new("src-sw1", 42)]);
    }

    #[test]
    fn a_non_default_community_is_left_alone() {
        let mut d = device("sw1");
        d.management.snmp_communities = vec![SnmpCommunity {
            masked: "••••••••".into(),
            is_default: false,
            access: Some("ro".into()),
            line: 42,
        }];
        assert!(evaluate(&model_with(vec![d])).is_empty());
    }

    #[test]
    fn a_permit_any_any_rule_is_flagged() {
        let mut d = device("fw");
        d.rules = vec![ConfigRule {
            list: "outside-in".into(),
            index: 0,
            action: "permit".into(),
            any_any: true,
            line: 7,
            ..Default::default()
        }];
        let flags = evaluate(&model_with(vec![d]));
        let f = flags.iter().find(|f| f.rule == "config-permit-any-any").unwrap();
        assert!(f.detail.contains("outside-in"));
        assert_eq!(f.frames, vec![FrameRef::new("src-fw", 7)]);
    }

    #[test]
    fn reversible_password_storage_is_flagged_with_its_reason() {
        let mut d = device("sw1");
        d.management.weak_password_storage = vec![WeakSecret {
            what: "a type 7 password".into(),
            reason: "type 7 is a reversible encoding, not a hash".into(),
            line: 11,
        }];
        let flags = evaluate(&model_with(vec![d]));
        let f = flags
            .iter()
            .find(|f| f.rule == "config-weak-password-storage")
            .unwrap();
        assert_eq!(f.severity, Severity::High);
        assert!(f.detail.contains("reversible encoding"));
    }

    #[test]
    fn one_address_on_two_devices_is_flagged() {
        let mut a = device("sw1");
        a.interfaces = vec![ConfigInterface {
            name: "Vlan10".into(),
            addresses: vec!["192.168.10.1/24".into()],
            enabled: true,
            line: 3,
            ..Default::default()
        }];
        let mut b = device("sw2");
        b.interfaces = vec![ConfigInterface {
            name: "Vlan10".into(),
            addresses: vec!["192.168.10.1/24".into()],
            enabled: true,
            line: 9,
            ..Default::default()
        }];
        let flags = evaluate(&model_with(vec![a, b]));
        let f = flags
            .iter()
            .find(|f| f.rule == "config-duplicate-address")
            .unwrap();
        assert_eq!(f.severity, Severity::High);
        assert!(f.title.contains("192.168.10.1"));
        assert!(f.detail.contains("sw1") && f.detail.contains("sw2"));
    }

    #[test]
    fn the_same_address_twice_on_one_device_is_not_a_conflict() {
        // A device may legitimately list an address on a primary and a secondary line.
        let mut a = device("sw1");
        a.interfaces = vec![
            ConfigInterface {
                name: "Vlan10".into(),
                addresses: vec!["192.168.10.1/24".into()],
                enabled: true,
                line: 3,
                ..Default::default()
            },
            ConfigInterface {
                name: "Vlan20".into(),
                addresses: vec!["192.168.20.1/24".into()],
                enabled: true,
                line: 6,
                ..Default::default()
            },
        ];
        let flags = evaluate(&model_with(vec![a]));
        assert!(!flags.iter().any(|f| f.rule == "config-duplicate-address"));
    }

    #[test]
    fn a_trunk_with_no_vlan_list_is_flagged_low() {
        let mut d = device("sw1");
        d.interfaces = vec![ConfigInterface {
            name: "Gi0/1".into(),
            enabled: true,
            mode: Some("trunk".into()),
            trunk_all: true,
            line: 5,
            ..Default::default()
        }];
        let flags = evaluate(&model_with(vec![d]));
        let f = flags.iter().find(|f| f.rule == "config-trunk-all-vlans").unwrap();
        assert_eq!(f.severity, Severity::Low);
        assert!(f.title.contains("Gi0/1"));
    }

    #[test]
    fn a_router_without_a_default_route_is_flagged_but_a_single_subnet_device_is_not() {
        let mut router = device("r1");
        router.interfaces = vec![
            ConfigInterface {
                name: "Gi0/0".into(),
                addresses: vec!["192.168.1.1/24".into()],
                enabled: true,
                ..Default::default()
            },
            ConfigInterface {
                name: "Gi0/1".into(),
                addresses: vec!["192.168.2.1/24".into()],
                enabled: true,
                ..Default::default()
            },
        ];
        let flags = evaluate(&model_with(vec![router]));
        assert!(flags.iter().any(|f| f.rule == "config-no-default-route"));

        let mut host = device("sw2");
        host.interfaces = vec![ConfigInterface {
            name: "Vlan1".into(),
            addresses: vec!["192.168.1.9/24".into()],
            enabled: true,
            ..Default::default()
        }];
        let flags = evaluate(&model_with(vec![host]));
        assert!(!flags.iter().any(|f| f.rule == "config-no-default-route"));
    }

    #[test]
    fn findings_come_back_most_serious_first() {
        let mut d = device("sw1");
        d.management.telnet_enabled = true;
        d.interfaces = vec![ConfigInterface {
            name: "Gi0/1".into(),
            enabled: true,
            trunk_all: true,
            line: 5,
            ..Default::default()
        }];
        let flags = evaluate(&model_with(vec![d]));
        assert!(flags.len() >= 2);
        let mut sorted = flags.iter().map(|f| f.severity).collect::<Vec<_>>();
        let original = sorted.clone();
        sorted.sort_by(|a, b| b.cmp(a));
        assert_eq!(original, sorted);
    }

    #[test]
    fn with_no_configuration_files_nothing_is_judged() {
        assert!(evaluate(&Model::default()).is_empty());
    }

    /// A config rule's numbers are lines in a text file, not packets. They used to sit in
    /// the same field as frame numbers with nothing to tell them apart, so the packet view
    /// matched line 42 of a switch config against frame 42 of the capture and offered that
    /// packet as the evidence for it.
    #[test]
    fn a_configuration_rule_cites_lines_and_says_so() {
        let mut d = device("sw1");
        d.management.telnet_enabled = true;
        d.management.http_enabled = true;
        d.management.management_unrestricted = true;
        d.management.lines = vec![ManagementLine {
            name: "vty 0 4".into(),
            transports: vec!["telnet".into()],
            has_access_class: false,
            has_login: true,
            line: 42,
        }];
        let flags = evaluate(&model_with(vec![d]));
        assert!(!flags.is_empty(), "this device should raise something");
        for f in &flags {
            assert_eq!(
                f.evidence,
                Evidence::ConfigLines,
                "{} cites {:?} but is not marked as config lines",
                f.rule,
                f.frames
            );
        }
    }
}
