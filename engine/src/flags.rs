//! Misconfiguration and exposure rules.
//!
//! Each rule is a small function over the finished model plus the extra evidence the
//! builder kept. Every flag names the hosts involved and the frames that show the
//! problem, so a claim in the UI can always be traced back to packets.

use crate::build::FlagInputs;
use crate::model::*;
use crate::util::plural;
use std::collections::HashMap;

type Rule = fn(&Model, &FlagInputs, &mut Vec<Flag>);

const RULES: &[Rule] = &[
    duplicate_ip,
    multiple_dhcp_servers,
    cleartext_credentials,
    cleartext_admin_protocols,
    default_snmp_community,
    dns_failures,
    multiple_routers,
    refused_or_unanswered,
];

pub fn evaluate(model: &Model, inputs: &FlagInputs) -> Vec<Flag> {
    let mut out = Vec::new();
    for rule in RULES {
        rule(model, inputs, &mut out);
    }
    // Most serious first, then by rule name so the order is stable.
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}

fn host_label(model: &Model, id: &HostId) -> String {
    model
        .hosts
        .iter()
        .find(|h| &h.id == id)
        .map(|h| h.label.clone())
        .unwrap_or_else(|| id.clone())
}

/// Two MAC addresses claiming the same IP: either an address conflict or ARP spoofing.
fn duplicate_ip(model: &Model, inputs: &FlagInputs, out: &mut Vec<Flag>) {
    for (ip, macs, frames) in &inputs.arp_claims {
        let real: Vec<&Mac> = macs.iter().filter(|m| !m.is_group()).collect();
        if real.len() < 2 {
            continue;
        }
        let listed = real
            .iter()
            .map(|m| m.to_string())
            .collect::<Vec<_>>()
            .join(" and ");
        let addr = IpAddr::V4(*ip);
        let hosts: Vec<HostId> = real
            .iter()
            .filter_map(|m| {
                let id = host_id_for_mac(**m);
                model.hosts.iter().find(|h| h.id == id).map(|h| h.id.clone())
            })
            .collect();
        out.push(Flag {
            id: format!("duplicate-ip:{ip}"),
            rule: "duplicate-ip".into(),
            title: format!("Two devices are using {ip}"),
            severity: Severity::High,
            detail: format!(
                "The address {ip} was claimed over ARP by {listed}. Two devices holding one \
                 address makes connections to it land on whichever answered last, so the \
                 service will seem to work intermittently. The usual causes are a static \
                 address inside the DHCP range, a cloned virtual machine, or a device \
                 deliberately answering for an address it does not own."
            ),
            hosts,
            source: FrameRef::one_source(frames),
            frames: frames.clone(),
            evidence: Evidence::Frames,
        });
        let _ = addr;
    }
}

/// More than one DHCP server answering on one segment.
fn multiple_dhcp_servers(model: &Model, inputs: &FlagInputs, out: &mut Vec<Flag>) {
    if inputs.dhcp_server_ips.len() < 2 {
        return;
    }
    let mut listed: Vec<String> = inputs.dhcp_server_ips.iter().map(|i| i.to_string()).collect();
    listed.sort();
    let hosts: Vec<HostId> = inputs
        .dhcp_server_ips
        .iter()
        .filter_map(|ip| inputs.ip_to_host.get(ip).cloned())
        .collect();
    out.push(Flag {
        id: "multiple-dhcp-servers".into(),
        rule: "multiple-dhcp-servers".into(),
        title: format!(
            "{} answering",
            plural(inputs.dhcp_server_ips.len() as u64, "DHCP server is", "DHCP servers are")
        ),
        severity: Severity::High,
        detail: format!(
            "DHCP offers came from {}. Clients take whichever offer arrives first, so some \
             devices will get the wrong gateway and DNS server. This is what a rogue DHCP \
             server looks like, and it is also what happens when a second router is plugged \
             into the LAN with its DHCP service still switched on.",
            listed.join(", ")
        ),
        hosts,
        source: FrameRef::one_source(&inputs.dhcp_frames),
        frames: inputs.dhcp_frames.clone(),
        evidence: Evidence::Frames,
    });
    let _ = model;
}

/// Credentials that travelled in a form anybody on the path could read.
fn cleartext_credentials(model: &Model, inputs: &FlagInputs, out: &mut Vec<Flag>) {
    for cred in &model.credentials {
        let to_host = model.hosts.iter().find(|h| h.id == cred.to);
        let external = to_host.map(|h| h.external).unwrap_or(false);
        let severity = if external {
            Severity::High
        } else {
            Severity::Medium
        };
        let who = cred
            .username
            .as_deref()
            .map(|u| format!(" for the account \"{u}\""))
            .unwrap_or_default();
        let where_to = if external {
            " The server is out on the internet, so the credential crossed every network \
             between here and there."
        } else {
            " Both ends are on this network, so the exposure is to anything else on the \
             same segment."
        };
        out.push(Flag {
            id: format!("cleartext-credential:{}", cred.id),
            rule: "cleartext-credentials".into(),
            title: format!(
                "{} credential sent in the clear to {}",
                cred.protocol,
                host_label(model, &cred.to)
            ),
            severity,
            detail: format!(
                "{} sent a {} credential{} to {} with no encryption protecting it.{} \
                 Treat the credential as known to others and change it.",
                host_label(model, &cred.from),
                cred.protocol,
                who,
                host_label(model, &cred.to),
                where_to
            ),
            hosts: vec![cred.from.clone(), cred.to.clone()],
            source: Some(cred.source.clone()),
            frames: vec![FrameRef::new(cred.source.clone(), cred.frame)],
            evidence: Evidence::Frames,
        });
    }
    let _ = inputs;
}

/// Management protocols with no transport encryption.
fn cleartext_admin_protocols(model: &Model, inputs: &FlagInputs, out: &mut Vec<Flag>) {
    // One flag per (host, protocol) rather than per port, so the list stays readable.
    let mut grouped: HashMap<(HostId, String), (Vec<u16>, Vec<FrameRef>)> = HashMap::new();
    for (ip, port, name, frames) in &inputs.cleartext_admin {
        let Some(host) = inputs.ip_to_host.get(ip) else {
            continue;
        };
        let e = grouped.entry((host.clone(), name.clone())).or_default();
        if !e.0.contains(port) {
            e.0.push(*port);
        }
        for f in frames.iter().take(4) {
            if e.1.len() < 8 {
                e.1.push(f.clone());
            }
        }
    }
    let mut keys: Vec<_> = grouped.keys().cloned().collect();
    keys.sort();
    for key in keys {
        let (ports, frames) = &grouped[&key];
        let (host, name) = key.clone();
        let explain = match name.as_str() {
            "Telnet" => "Telnet has no encryption at all: the session, including the password \
                         typed at the login prompt, is readable by anything on the path. SSH \
                         replaces it.",
            "FTP" => "FTP sends its password as plain text. SFTP or FTPS replaces it.",
            "SNMP" => "SNMP v1 and v2c authenticate with a community string sent in clear \
                       text, which is effectively a readable password. SNMPv3 replaces them.",
            _ => "This protocol carries its credentials without encryption.",
        };
        out.push(Flag {
            id: format!("cleartext-admin:{host}:{name}"),
            rule: "cleartext-admin".into(),
            title: format!("{name} is in use on {}", host_label(model, &host)),
            severity: Severity::Medium,
            detail: format!(
                "Traffic to {} on port {} was dissected as {name}. {explain}",
                host_label(model, &host),
                ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            hosts: vec![host],
            source: FrameRef::one_source(frames),
            frames: frames.clone(),
            evidence: Evidence::Frames,
        });
    }
}

/// SNMP community strings left at their well-known defaults.
fn default_snmp_community(model: &Model, inputs: &FlagInputs, out: &mut Vec<Flag>) {
    const DEFAULTS: &[&str] = &["public", "private", "cisco", "admin", "community", "manager"];
    for (ip, community, frames) in &inputs.snmp_communities {
        if !DEFAULTS.iter().any(|d| community.eq_ignore_ascii_case(d)) {
            continue;
        }
        let Some(host) = inputs.ip_to_host.get(ip) else {
            continue;
        };
        out.push(Flag {
            id: format!("default-snmp-community:{host}"),
            rule: "default-snmp-community".into(),
            title: format!(
                "{} answers SNMP on a default community string",
                host_label(model, host)
            ),
            severity: Severity::High,
            detail: format!(
                "SNMP queries to {} used the community string \"{community}\", which is one of \
                 the documented defaults. Anyone who can reach the device can read its \
                 configuration, interface list and often its routing table, with no password \
                 of their own. Change the community string, restrict SNMP to a management \
                 network, or move to SNMPv3.",
                host_label(model, host)
            ),
            hosts: vec![host.clone()],
            source: FrameRef::one_source(frames),
            frames: frames.clone(),
            evidence: Evidence::Frames,
        });
    }
}

/// A DNS resolver that is failing a large share of lookups.
fn dns_failures(model: &Model, _inputs: &FlagInputs, out: &mut Vec<Flag>) {
    let q = model.stats.dns_queries;
    let f = model.stats.dns_failures;
    if q < 10 || f * 4 < q {
        return;
    }
    let pct = (f as f64 / q as f64 * 100.0).round();
    out.push(Flag {
        id: "dns-failures".into(),
        rule: "dns-failures".into(),
        title: format!("{pct}% of DNS lookups failed"),
        severity: Severity::Medium,
        detail: format!(
            "{f} of {q} DNS lookups came back as errors. A rate this high usually means a \
             resolver is unreachable or misconfigured, a search domain is wrong, or something \
             on the network is querying names that do not exist."
        ),
        hosts: model
            .hosts
            .iter()
            .filter(|h| h.roles.contains(&Role::DnsServer))
            .map(|h| h.id.clone())
            .collect(),
        frames: Vec::new(),
        source: None,
        evidence: Evidence::Frames,
    });
}

/// More than one device routing off the local segment.
fn multiple_routers(model: &Model, _inputs: &FlagInputs, out: &mut Vec<Flag>) {
    let routers: Vec<&Host> = model
        .hosts
        .iter()
        .filter(|h| h.roles.contains(&Role::Router) || h.roles.contains(&Role::Gateway))
        .collect();
    if routers.len() < 2 {
        return;
    }
    let names: Vec<String> = routers.iter().map(|h| h.label.clone()).collect();
    out.push(Flag {
        id: "multiple-routers".into(),
        rule: "multiple-routers".into(),
        title: format!(
            "{} routing off this segment",
            plural(routers.len() as u64, "device is", "devices are")
        ),
        severity: Severity::Low,
        detail: format!(
            "Traffic left the local network through more than one device: {}. That is normal \
             where a VPN, a guest network or a second uplink is in use, and a problem where it \
             is not expected: a second router on the LAN splits traffic unpredictably and can \
             bypass the firewall that is supposed to see it.",
            names.join(", ")
        ),
        hosts: routers.iter().map(|h| h.id.clone()).collect(),
        frames: Vec::new(),
        source: None,
        evidence: Evidence::Frames,
    });
}

/// Connection attempts that were refused or never answered.
fn refused_or_unanswered(model: &Model, _inputs: &FlagInputs, out: &mut Vec<Flag>) {
    let mut refused: Vec<&Flow> = Vec::new();
    let mut silent: Vec<&Flow> = Vec::new();
    for f in &model.flows {
        if f.transport != Transport::Tcp || !f.syn {
            continue;
        }
        if f.reset && !f.syn_ack {
            refused.push(f);
        } else if !f.syn_ack {
            silent.push(f);
        }
    }
    if !refused.is_empty() {
        let mut hosts: Vec<HostId> = refused.iter().map(|f| f.b.clone()).collect();
        hosts.sort();
        hosts.dedup();
        out.push(Flag {
            id: "connections-refused".into(),
            rule: "connections-refused".into(),
            title: format!(
                "{} refused",
                plural(refused.len() as u64, "connection attempt was", "connection attempts were")
            ),
            severity: Severity::Info,
            detail: format!(
                "{} answered with a reset, meaning nothing was listening on that port. \
                 Expected after a service moves or stops; worth a look when the same client \
                 keeps retrying, which usually means a stale address or port in its \
                 configuration.",
                plural(refused.len() as u64, "TCP connection was", "TCP connections were")
            ),
            hosts,
            frames: Vec::new(),
            source: None,
            evidence: Evidence::Frames,
        });
    }
    if !silent.is_empty() {
        let mut hosts: Vec<HostId> = silent.iter().map(|f| f.b.clone()).collect();
        hosts.sort();
        hosts.dedup();
        out.push(Flag {
            id: "connections-unanswered".into(),
            rule: "connections-unanswered".into(),
            title: format!(
                "{} no answer",
                plural(silent.len() as u64, "connection attempt got", "connection attempts got")
            ),
            severity: Severity::Low,
            detail: format!(
                "{} opened but never answered at all. Silence rather than a refusal points at \
                 a firewall dropping the traffic, a host that is switched off, or a route that \
                 does not reach the destination.",
                plural(silent.len() as u64, "TCP connection was", "TCP connections were")
            ),
            hosts,
            frames: Vec::new(),
            source: None,
            evidence: Evidence::Frames,
        });
    }
}

use std::net::IpAddr;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn empty_inputs() -> FlagInputs {
        FlagInputs {
            arp_claims: Vec::new(),
            dhcp_server_ips: Vec::new(),
            dhcp_frames: Vec::new(),
            cleartext_admin: Vec::new(),
            snmp_communities: Vec::new(),
            ip_to_host: HashMap::new(),
        }
    }

    /// Evidence from one capture, which is what most of these tests are about.
    fn frames(ns: &[u64]) -> Vec<FrameRef> {
        ns.iter().map(|n| FrameRef::new("src-test", *n)).collect()
    }

    #[test]
    fn one_claim_per_address_raises_nothing() {
        let model = Model::default();
        let mut inputs = empty_inputs();
        inputs.arp_claims = vec![(
            Ipv4Addr::new(192, 168, 1, 5),
            vec![Mac::parse("02:00:00:00:00:01").unwrap()],
            frames(&[1]),
        )];
        assert!(evaluate(&model, &inputs).is_empty());
    }

    #[test]
    fn two_claims_on_one_address_are_flagged_high() {
        let model = Model::default();
        let mut inputs = empty_inputs();
        inputs.arp_claims = vec![(
            Ipv4Addr::new(192, 168, 1, 5),
            vec![
                Mac::parse("02:00:00:00:00:01").unwrap(),
                Mac::parse("02:00:00:00:00:02").unwrap(),
            ],
            frames(&[1, 2]),
        )];
        let flags = evaluate(&model, &inputs);
        assert_eq!(flags.len(), 1);
        assert_eq!(flags[0].rule, "duplicate-ip");
        assert_eq!(flags[0].severity, Severity::High);
        assert_eq!(flags[0].frames, frames(&[1, 2]));
        assert_eq!(flags[0].source.as_deref(), Some("src-test"));
    }

    #[test]
    fn a_single_dhcp_server_is_normal() {
        let model = Model::default();
        let mut inputs = empty_inputs();
        inputs.dhcp_server_ips = vec!["192.168.1.1".parse().unwrap()];
        assert!(evaluate(&model, &inputs).is_empty());
    }

    #[test]
    fn two_dhcp_servers_are_flagged() {
        let model = Model::default();
        let mut inputs = empty_inputs();
        inputs.dhcp_server_ips = vec![
            "192.168.1.1".parse().unwrap(),
            "192.168.1.99".parse().unwrap(),
        ];
        let flags = evaluate(&model, &inputs);
        assert_eq!(flags.len(), 1);
        assert_eq!(flags[0].rule, "multiple-dhcp-servers");
    }

    #[test]
    fn a_non_default_snmp_community_is_not_flagged() {
        let model = Model::default();
        let mut inputs = empty_inputs();
        let ip: IpAddr = "192.168.1.30".parse().unwrap();
        inputs.ip_to_host.insert(ip, "mac:02:00:00:00:00:04".into());
        inputs.snmp_communities = vec![(ip, "s3cret-unique".into(), frames(&[9]))];
        assert!(evaluate(&model, &inputs).is_empty());
    }

    #[test]
    fn a_default_snmp_community_is_flagged_high() {
        let model = Model::default();
        let mut inputs = empty_inputs();
        let ip: IpAddr = "192.168.1.30".parse().unwrap();
        inputs.ip_to_host.insert(ip, "mac:02:00:00:00:00:04".into());
        inputs.snmp_communities = vec![(ip, "public".into(), frames(&[9]))];
        let flags = evaluate(&model, &inputs);
        assert_eq!(flags.len(), 1);
        assert_eq!(flags[0].rule, "default-snmp-community");
        assert_eq!(flags[0].severity, Severity::High);
    }

    #[test]
    fn dns_failures_need_both_volume_and_a_high_rate() {
        let mut model = Model::default();
        let inputs = empty_inputs();
        model.stats.dns_queries = 8;
        model.stats.dns_failures = 8;
        assert!(evaluate(&model, &inputs).is_empty(), "too few queries to judge");
        model.stats.dns_queries = 100;
        model.stats.dns_failures = 10;
        assert!(evaluate(&model, &inputs).is_empty(), "10% is not alarming");
        model.stats.dns_failures = 40;
        let flags = evaluate(&model, &inputs);
        assert_eq!(flags.len(), 1);
        assert_eq!(flags[0].rule, "dns-failures");
    }

    #[test]
    fn flags_come_back_most_serious_first() {
        let model = Model::default();
        let mut inputs = empty_inputs();
        let ip: IpAddr = "192.168.1.30".parse().unwrap();
        inputs.ip_to_host.insert(ip, "h".into());
        inputs.snmp_communities = vec![(ip, "public".into(), frames(&[1]))];
        inputs.cleartext_admin = vec![(ip, 23, "Telnet".into(), frames(&[2]))];
        let flags = evaluate(&model, &inputs);
        assert_eq!(flags.len(), 2);
        assert_eq!(flags[0].severity, Severity::High);
        assert_eq!(flags[1].severity, Severity::Medium);
    }
}
