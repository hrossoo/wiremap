//! Bounds on work driven by the contents of a configuration file.
//!
//! A review found five places where a file under a megabyte expanded into gigabytes:
//! unbounded nesting, VLAN lists pushed without a set, one DHCP pool per range each
//! cloning its DNS list, and a port range whose every child line was applied to every
//! port. Each is capped now. These tests assert the *bounded results* rather than
//! timings, which would be flaky, and they fail if a cap is removed.

use wiremap_engine::configs::{limits, parse_text};

/// Builds the input, parses it, and fails rather than hanging if a cap has gone.
fn parse(text: &str) -> wiremap_engine::configs::DeviceConfig {
    parse_text(text).expect("the file should still parse")
}

#[test]
fn deeply_nested_junos_is_skipped_rather_than_followed() {
    let depth = limits::MAX_DEPTH * 4;
    let text = format!(
        "interfaces {{ ge-0/0/0 {{ disable; }} }}\nsystem {{ host-name x; }}\ngroups {{ {}{}{} }}\n",
        "a { ".repeat(depth),
        "b; ".repeat(50),
        "} ".repeat(depth),
    );
    let cfg = parse(&text);
    assert_eq!(cfg.format, "junos");
    // The statements past the cap are counted, not silently dropped.
    assert!(cfg.unparsed_lines > 0, "skipped statements must be counted");
    // What sits above the cap is still read.
    assert!(
        cfg.interfaces.iter().any(|i| i.name.starts_with("ge-0/0/0")),
        "content outside the deep block should survive"
    );
}

#[test]
fn a_repeated_vlan_range_cannot_grow_without_bound() {
    // RouterOS: `vlan-ids=1-4094,1-4094,…`. There are only 4094 usable ids, so no
    // amount of repetition can legitimately produce more.
    let parts = vec!["1-4094"; 20_000].join(",");
    let text = format!(
        "/interface bridge\nadd name=b\n/ip address\nadd address=10.0.0.1/24 interface=b\n\
         /interface bridge vlan\nadd bridge=b tagged=e1 vlan-ids={parts}\n"
    );
    let cfg = parse(&text);
    assert_eq!(cfg.format, "routeros");
    assert!(
        cfg.vlans.len() <= limits::MAX_VLANS,
        "{} VLANs is more than exist",
        cfg.vlans.len()
    );
}

#[test]
fn junos_vlan_members_are_bounded_too() {
    let members = vec!["1-4094"; 20_000].join(" ");
    let text = format!(
        "system {{ host-name x; }}\ninterfaces {{ ge-0/0/0 {{ unit 0 {{ family ethernet-switching {{\n\
         interface-mode trunk; vlan {{ members [ {members} ]; }} }} }} }} }}\n"
    );
    let cfg = parse(&text);
    assert_eq!(cfg.format, "junos");
    for i in &cfg.interfaces {
        assert!(
            i.trunk_vlans.len() <= limits::MAX_VLANS,
            "{} trunk VLANs on {}",
            i.trunk_vlans.len(),
            i.name
        );
        // A set, so no id may appear twice.
        let mut seen = i.trunk_vlans.clone();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), i.trunk_vlans.len(), "duplicate VLAN ids on {}", i.name);
    }
}

#[test]
fn unifi_dhcp_ranges_do_not_multiply_by_dns_servers() {
    // The old shape produced one pool per range, each carrying a copy of every DNS
    // server, so the cost was ranges × servers.
    let n = 400;
    let dns: Vec<String> = (0..n).map(|i| format!("\"10.0.0.{}\"", i % 250)).collect();
    let starts: Vec<String> = (0..n)
        .map(|i| format!("\"10.{}.{}.1\":{{\"stop\":\"10.1.0.{}\"}}", i / 250, i % 250, i % 250))
        .collect();
    let text = format!(
        r#"{{"firewall":{{}},"interfaces":{{"ethernet":{{"eth0":{{}}}}}},
           "service":{{"dhcp-server":{{"shared-network-name":{{"N":{{"subnet":{{"10.0.0.0/8":{{
           "dns-server":[{}],"start":{{{}}}}}}}}}}}}}}}}}"#,
        dns.join(","),
        starts.join(",")
    );
    let cfg = parse(&text);
    assert_eq!(cfg.format, "unifi");
    assert!(
        cfg.dhcp_pools.len() <= 4,
        "{} pools for one subnet is a multiplication, not a reading",
        cfg.dhcp_pools.len()
    );
    // The ranges are still reported, just not one pool each.
    assert!(cfg.dhcp_pools.iter().any(|p| p.range.is_some()));
}

#[test]
fn an_aruba_port_range_does_not_multiply_its_child_lines() {
    let body: String = (0..400)
        .map(|i| format!("   name \"to core-sw{i}\"\n   ip address 10.0.0.1 255.255.255.0\n"))
        .collect();
    let text = format!(
        "; J9773A Configuration Editor; Created on release #YA.1\n\
         vlan 1\n   untagged 1\n   exit\ninterface 1-511,A1-A511\n{body}"
    );
    let cfg = parse(&text);
    assert_eq!(cfg.format, "aruba");
    assert!(
        cfg.interfaces.len() <= limits::MAX_RANGE_PORTS + 8,
        "{} interfaces from one range header",
        cfg.interfaces.len()
    );
    assert!(
        cfg.neighbours.len() <= limits::MAX_ENTRIES,
        "{} neighbours",
        cfg.neighbours.len()
    );
    // And no two neighbours may be the same port-to-device pair.
    let mut pairs: Vec<(String, String)> = cfg
        .neighbours
        .iter()
        .map(|n| (n.local_interface.clone(), n.name.clone()))
        .collect();
    let before = pairs.len();
    pairs.sort();
    pairs.dedup();
    assert_eq!(before, pairs.len(), "duplicate neighbours were recorded");
}

#[test]
fn an_oversized_xml_document_is_capped_and_says_so() {
    let text = format!(
        "<opnsense><interfaces>{}</interfaces></opnsense>",
        "<a/>".repeat(limits::MAX_ENTRIES * 3)
    );
    let cfg = parse(&text);
    assert_eq!(cfg.format, "opnsense");
    assert!(cfg.interfaces.len() <= limits::MAX_ENTRIES);
    assert!(
        cfg.unparsed_lines > 0,
        "elements refused for size must be counted, or a half-read file looks complete"
    );
}

#[test]
fn deep_junk_early_in_an_xml_file_does_not_hide_the_rest_of_it() {
    // The reader used to abandon the whole document on exceeding its depth cap, so a
    // file like this reported no hostname, no interfaces and nothing unparsed: it read
    // as "parsed cleanly, contains nothing".
    let text = format!(
        "<opnsense>{}{}<system><hostname>fw</hostname></system>\
         <interfaces><wan><if>em0</if></wan></interfaces></opnsense>",
        "<d>".repeat(limits::MAX_DEPTH + 72),
        "</d>".repeat(limits::MAX_DEPTH + 72),
    );
    let cfg = parse(&text);
    assert_eq!(cfg.hostname.as_deref(), Some("fw"), "the real content must be read");
    assert_eq!(cfg.interfaces.len(), 1);
    assert!(cfg.unparsed_lines > 0, "the skipped depth must be reported");
}
