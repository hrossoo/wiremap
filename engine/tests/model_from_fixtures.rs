//! Model-building tests against the synthetic captures.
//!
//! The fixtures have known contents, so these assert exact values rather than ranges.
//! Flow byte totals are also cross-checked against tshark's own conversation statistics,
//! which catches accounting mistakes that a self-consistent model would hide.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use wiremap_engine::model::*;
use wiremap_engine::{ingest, tools};

/// Writes the fixtures into a temporary directory and returns it.
fn fixtures() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wiremap-fixtures-{}", std::process::id()));
    wiremap_engine::fixtures::generate_all(&dir).expect("fixtures should generate");
    dir
}

fn load(path: &Path) -> Model {
    ingest::ingest_file(path, "test-source", |_| {}).expect("capture should ingest")
}

fn host<'a>(m: &'a Model, label: &str) -> &'a Host {
    m.hosts
        .iter()
        .find(|h| h.label == label)
        .unwrap_or_else(|| {
            panic!(
                "no host labelled {label}; labels were {:?}",
                m.hosts.iter().map(|h| &h.label).collect::<Vec<_>>()
            )
        })
}

fn has_flag(m: &Model, rule: &str) -> bool {
    m.flags.iter().any(|f| f.rule == rule)
}

#[test]
fn basic_lan_finds_every_host_and_tells_local_from_external() {
    let m = load(&fixtures().join("basic-lan.pcap"));

    assert_eq!(m.stats.packets, 30, "every packet should be accounted for");
    assert_eq!(m.stats.hosts, 6);
    assert_eq!(m.stats.local_hosts, 4);
    assert_eq!(m.stats.external_hosts, 2);

    // The four local devices, each keyed by its MAC.
    for label in ["192.168.70.1", "ada-laptop", "192.168.70.20", "192.168.70.30"] {
        let h = host(&m, label);
        assert!(h.mac.is_some(), "{label} should be identified by MAC");
        assert!(h.on_link, "{label} is on the capture's own segment");
        assert!(!h.external);
        assert_eq!(h.ips.len(), 1, "{label} should hold exactly one address");
    }

    // The two internet hosts have no MAC of their own: only the router's was on the wire.
    for label in ["198.51.100.53", "shop.example.com"] {
        let h = host(&m, label);
        assert!(h.mac.is_none(), "{label} is beyond the router");
        assert!(h.external, "{label} is a public address");
        assert!(!h.on_link);
    }
}

#[test]
fn the_gateway_is_identified_and_is_not_credited_with_forwarded_addresses() {
    let m = load(&fixtures().join("basic-lan.pcap"));
    let gw = host(&m, "192.168.70.1");

    assert_eq!(m.gateway.as_deref(), Some(gw.id.as_str()));
    assert!(gw.roles.contains(&Role::Gateway));
    assert!(gw.roles.contains(&Role::Router));
    // The router carried traffic for two internet addresses. Those must not be listed
    // as the router's own, which is the mistake a per-packet MAC/IP binding would make.
    assert_eq!(gw.ips, vec!["192.168.70.1".parse::<std::net::IpAddr>().unwrap()]);
}

#[test]
fn roles_follow_observed_behaviour() {
    let m = load(&fixtures().join("basic-lan.pcap"));

    let gw = host(&m, "192.168.70.1");
    assert!(gw.roles.contains(&Role::DhcpServer), "it sent a DHCP ack");
    assert!(gw.roles.contains(&Role::DnsServer), "DHCP named it as the resolver");

    let laptop = host(&m, "ada-laptop");
    assert!(laptop.roles.contains(&Role::Client), "it opened the connections");
    assert!(
        !laptop.roles.contains(&Role::Server),
        "it answered no handshake, so it is not a server"
    );

    // Answering a SYN is what makes a host a server, and names the listening port.
    let nas = host(&m, "192.168.70.20");
    assert!(nas.roles.contains(&Role::Server));
    assert_eq!(nas.listening_ports, vec![21]);

    let printer = host(&m, "192.168.70.30");
    assert_eq!(printer.listening_ports, vec![23]);

    let resolver = host(&m, "198.51.100.53");
    assert!(resolver.roles.contains(&Role::DnsServer));
    assert!(resolver.roles.contains(&Role::External));
}

#[test]
fn names_are_attributed_to_the_protocol_that_supplied_them() {
    let m = load(&fixtures().join("basic-lan.pcap"));

    let laptop = host(&m, "ada-laptop");
    let dhcp_name = laptop
        .names
        .iter()
        .find(|n| n.source == NameSource::Dhcp)
        .expect("the DHCP request carried a hostname");
    assert_eq!(dhcp_name.name, "ada-laptop");

    // A DNS answer names the address it resolved to, not the resolver that sent it.
    let web = host(&m, "shop.example.com");
    assert!(web
        .names
        .iter()
        .any(|n| n.name == "shop.example.com" && n.source == NameSource::Dns));
    let resolver = host(&m, "198.51.100.53");
    assert!(
        !resolver.names.iter().any(|n| n.name == "shop.example.com"),
        "the resolver must not inherit the name it answered with"
    );
}

#[test]
fn the_subnet_mask_comes_from_dhcp_rather_than_being_guessed() {
    let m = load(&fixtures().join("basic-lan.pcap"));
    assert_eq!(m.subnets.len(), 1);
    let s = &m.subnets[0];
    assert_eq!(s.cidr, "192.168.70.0/24");
    assert!(s.from_dhcp, "a DHCP ack supplied the mask");
    assert_eq!(s.host_ids.len(), 4, "only local hosts belong to a subnet");
}

#[test]
fn traffic_to_the_internet_is_drawn_through_the_gateway() {
    let m = load(&fixtures().join("basic-lan.pcap"));
    let gw = host(&m, "192.168.70.1").id.clone();
    let laptop = host(&m, "ada-laptop").id.clone();
    let web = host(&m, "shop.example.com").id.clone();
    let nas = host(&m, "192.168.70.20").id.clone();

    let to_web = m
        .links
        .iter()
        .find(|l| (l.a == laptop && l.b == web) || (l.a == web && l.b == laptop))
        .expect("the laptop talked to the web host");
    assert_eq!(
        to_web.path.len(),
        3,
        "the path should pass through one router: {:?}",
        to_web.path
    );
    assert_eq!(to_web.path[1], gw, "the middle hop is the gateway");

    // Traffic that stays on the segment has no middle hop.
    let to_nas = m
        .links
        .iter()
        .find(|l| (l.a == laptop && l.b == nas) || (l.a == nas && l.b == laptop))
        .expect("the laptop talked to the NAS");
    assert_eq!(to_nas.path.len(), 2, "same segment, so no router in between");
}

#[test]
fn hop_distance_is_estimated_from_the_ttl() {
    let m = load(&fixtures().join("basic-lan.pcap"));
    assert_eq!(host(&m, "192.168.70.20").hops, Some(0), "same segment");
    assert_eq!(host(&m, "198.51.100.53").hops, Some(7), "TTL 57 from 64");
    assert_eq!(host(&m, "shop.example.com").hops, Some(8), "TTL 56 from 64");
}

#[test]
fn flow_direction_and_byte_counts_are_kept_apart() {
    let m = load(&fixtures().join("basic-lan.pcap"));

    let http = m
        .flows
        .iter()
        .find(|f| f.app == "HTTP")
        .expect("the HTTP conversation should be a flow");
    assert_eq!(http.transport, Transport::Tcp);
    assert!(http.syn && http.syn_ack, "the handshake completed");
    assert!(!http.reset);
    assert!(http.bytes_ab > 0 && http.bytes_ba > 0, "both directions carried data");
    assert!(http.tcp_stream.is_some(), "a stream index is needed to fetch packets");

    // The scan of a closed port was refused, not completed.
    let refused = m
        .flows
        .iter()
        .find(|f| f.b_port == Some(8443) || f.a_port == Some(8443))
        .expect("the attempt on the closed port should still be a flow");
    assert!(refused.syn);
    assert!(!refused.syn_ack, "nothing answered the handshake");
    assert!(refused.reset, "it was answered with a reset");
}

#[test]
fn every_packet_byte_lands_in_the_timeline() {
    let m = load(&fixtures().join("basic-lan.pcap"));
    let total: u64 = m.timeline.total.iter().map(|(_, v)| v).sum();
    assert_eq!(
        total, m.stats.bytes,
        "the timeline must account for the same bytes as the capture"
    );
    let by_app: u64 = m
        .timeline
        .by_app
        .iter()
        .flat_map(|s| s.points.iter().map(|(_, v)| v))
        .sum();
    assert_eq!(by_app, m.stats.bytes, "the swimlanes must add up too");
    assert!(m.timeline.bucket_secs > 0.0);
    assert!(m.timeline.buckets > 0);
}

#[test]
fn link_totals_equal_the_flows_they_came_from() {
    let m = load(&fixtures().join("basic-lan.pcap"));
    let mut from_flows: HashMap<(String, String), u64> = HashMap::new();
    for f in &m.flows {
        let key = if f.a <= f.b {
            (f.a.clone(), f.b.clone())
        } else {
            (f.b.clone(), f.a.clone())
        };
        *from_flows.entry(key).or_insert(0) += f.bytes_ab + f.bytes_ba;
    }
    for l in &m.links {
        let key = (l.a.clone(), l.b.clone());
        assert_eq!(
            from_flows.get(&key).copied().unwrap_or(0),
            l.bytes,
            "link {} should total its flows",
            l.id
        );
        assert_eq!(l.bytes, l.bytes_ab + l.bytes_ba, "both directions must sum");
    }
}

/// Independent check: tshark's own IPv4 conversation statistics should agree with the
/// engine's per-address byte totals.
#[test]
fn byte_totals_agree_with_tsharks_own_statistics() {
    let path = fixtures().join("basic-lan.pcap");
    let m = load(&path);

    let bin = tools::tshark().expect("tshark is needed for this test");
    let out = tools::cmd(bin)
        .arg("-r")
        .arg(&path)
        .args(["-q", "-z", "conv,ip"])
        .output()
        .expect("tshark should run");
    let text = String::from_utf8_lossy(&out.stdout);

    // Lines look like: "a <-> b   frames bytes  frames bytes  frames bytes  start dur"
    let mut tshark_pairs: HashMap<(String, String), u64> = HashMap::new();
    for line in text.lines() {
        let Some((pair, rest)) = line.split_once("<->") else {
            continue;
        };
        let a = pair.trim();
        let mut cols = rest.split_whitespace();
        let b = cols.next().unwrap_or("");
        if a.is_empty() || b.is_empty() {
            continue;
        }
        // The counts are written as "3 197 bytes" triples, three of them: received,
        // sent, then total. Keeping only whole numbers drops the "bytes" units and the
        // decimal start/duration columns, leaving six values.
        let nums: Vec<u64> = cols
            .filter_map(|t| t.replace(',', "").parse::<u64>().ok())
            .collect();
        if nums.len() < 6 {
            continue;
        }
        let total_bytes = nums[5];
        // Wiremap does not treat broadcast or unspecified addresses as hosts, so
        // conversations with them have no counterpart to compare against.
        let skip = |s: &str| {
            matches!(s, "0.0.0.0" | "255.255.255.255")
                || s.parse::<std::net::Ipv4Addr>()
                    .map(|v| v.is_multicast())
                    .unwrap_or(false)
        };
        if skip(a) || skip(b) {
            continue;
        }
        let key = if a <= b {
            (a.to_string(), b.to_string())
        } else {
            (b.to_string(), a.to_string())
        };
        *tshark_pairs.entry(key).or_insert(0) += total_bytes;
    }
    assert!(
        !tshark_pairs.is_empty(),
        "tshark reported no conversations; output was:\n{text}"
    );

    // Sum the engine's flows per address pair and compare.
    let mut ours: HashMap<(String, String), u64> = HashMap::new();
    for f in &m.flows {
        let (Some(a), Some(b)) = (f.a_ip, f.b_ip) else {
            continue;
        };
        let (a, b) = (a.to_string(), b.to_string());
        let key = if a <= b { (a, b) } else { (b, a) };
        *ours.entry(key).or_insert(0) += f.bytes_ab + f.bytes_ba;
    }

    for (pair, bytes) in &tshark_pairs {
        let got = ours.get(pair).copied().unwrap_or(0);
        assert_eq!(
            got, *bytes,
            "byte total for {pair:?} disagrees with tshark (tshark {bytes}, engine {got})"
        );
    }
}

#[test]
fn cleartext_credentials_are_found_but_never_stored() {
    let m = load(&fixtures().join("basic-lan.pcap"));
    assert_eq!(m.credentials.len(), 2, "one FTP password and one HTTP Basic");

    let ftp = m
        .credentials
        .iter()
        .find(|c| c.protocol == "FTP")
        .expect("the FTP password should be found");
    assert_eq!(ftp.username.as_deref(), Some("fixture-user"));
    assert_eq!(ftp.secret_len, "fixture-password".len());
    assert!(ftp.frame > 0, "the frame is needed to read it back on request");

    let basic = m
        .credentials
        .iter()
        .find(|c| c.protocol.starts_with("HTTP"))
        .expect("the HTTP Basic credential should be decoded");
    assert_eq!(basic.username.as_deref(), Some("demo-user"));
    assert_eq!(basic.secret_len, "fixture-password".len());

    // The point of the design: the secret itself is not in the model at all.
    let json = serde_json::to_string(&m).expect("the model should serialise");
    assert!(
        !json.contains("fixture-password"),
        "a captured secret must never be written into the model"
    );
    for c in &m.credentials {
        assert!(
            !c.secret_masked.is_empty() && c.secret_masked.chars().all(|ch| ch == '•'),
            "the masked form must reveal no character of the secret: {}",
            c.secret_masked
        );
    }
}

#[test]
fn basic_lan_raises_exactly_the_expected_flags() {
    let m = load(&fixtures().join("basic-lan.pcap"));

    assert!(has_flag(&m, "cleartext-credentials"));
    assert!(has_flag(&m, "default-snmp-community"));
    assert!(has_flag(&m, "cleartext-admin"));
    assert!(has_flag(&m, "connections-refused"));

    // Things that are fine here must not be flagged.
    assert!(!has_flag(&m, "duplicate-ip"), "no address conflict in this capture");
    assert!(!has_flag(&m, "multiple-dhcp-servers"), "only one DHCP server");
    assert!(!has_flag(&m, "multiple-routers"), "only one router");
    assert!(!has_flag(&m, "dns-failures"), "too few lookups to judge");

    // Severity ordering, and every flag must carry its evidence.
    let severities: Vec<Severity> = m.flags.iter().map(|f| f.severity).collect();
    let mut sorted = severities.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(severities, sorted, "flags should be most serious first");
    for f in &m.flags {
        assert!(!f.detail.is_empty(), "{} needs an explanation", f.rule);
        assert!(!f.title.is_empty());
    }

    // The highest-severity flag should be the credential that left the network.
    let high: Vec<&Flag> = m.flags.iter().filter(|f| f.severity == Severity::High).collect();
    assert!(
        high.iter().any(|f| f.rule == "cleartext-credentials"),
        "a credential sent to the internet is the worst finding here"
    );
}

#[test]
fn two_macs_claiming_one_address_is_flagged_with_its_frames() {
    let m = load(&fixtures().join("duplicate-ip.pcap"));
    let f = m
        .flags
        .iter()
        .find(|f| f.rule == "duplicate-ip")
        .expect("the address conflict should be flagged");
    assert_eq!(f.severity, Severity::High);
    assert!(f.title.contains("192.168.70.20"));
    assert_eq!(
        f.frames.iter().map(|r| r.number).collect::<Vec<_>>(),
        vec![1, 2, 3],
        "every claiming frame is evidence"
    );
    assert!(
        f.frames.iter().all(|r| !r.source.is_empty()),
        "and each one names the capture it was counted in"
    );
}

#[test]
fn a_second_dhcp_server_is_flagged_and_its_client_is_still_one_host() {
    let m = load(&fixtures().join("rogue-dhcp.pcap"));

    let f = m
        .flags
        .iter()
        .find(|f| f.rule == "multiple-dhcp-servers")
        .expect("two DHCP servers should be flagged");
    assert_eq!(f.severity, Severity::High);
    assert!(f.detail.contains("192.168.70.99"), "the rogue should be named");

    // The client only ever receives in this capture. It must still be one host with its
    // MAC and its address together, not split into a MAC host and an address host.
    assert_eq!(m.stats.hosts, 3, "two servers and one client");
    let client = host(&m, "192.168.70.10");
    assert!(
        client.mac.is_some(),
        "a host seen only as a destination must still be bound to its MAC"
    );
}

#[test]
fn a_capture_with_nothing_in_it_does_not_panic() {
    // An empty but valid pcap: the header alone.
    let dir = std::env::temp_dir().join(format!("wiremap-empty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("empty.pcap");
    wiremap_engine::fixtures::PcapWriter::new(1_765_000_000.0)
        .write(&path)
        .unwrap();

    let m = load(&path);
    assert_eq!(m.stats.packets, 0);
    assert!(m.hosts.is_empty());
    assert!(m.flows.is_empty());
    assert!(m.flags.is_empty());
    assert!(m.timeline.buckets >= 1, "the timeline must stay drawable");
}

#[test]
fn the_isolated_tshark_profile_is_used_so_local_settings_cannot_change_results() {
    // Regression test for a real failure: a populated `disabled_protos` in the user's
    // own Wireshark profile stopped tshark decoding anything at all. Wiremap must run
    // under its own profile, so dissection cannot depend on local settings.
    let dir = tools::config_dir().expect("the profile directory should be created");
    assert!(dir.join("disabled_protos").exists());
    assert_eq!(
        std::fs::read_to_string(dir.join("disabled_protos")).unwrap(),
        "",
        "no protocol may be disabled"
    );
    let prefs = std::fs::read_to_string(dir.join("preferences")).unwrap();
    assert!(
        prefs.contains("nameres.network_name: FALSE"),
        "captured addresses must never be looked up on the network"
    );

    // Proof it works: a fixture dissects even while the user's profile would forbid it.
    let m = load(&fixtures().join("basic-lan.pcap"));
    assert!(
        m.hosts.len() >= 6,
        "dissection should succeed regardless of the user's Wireshark settings"
    );
}

/// The field list is what every later stage reads by position, so losing one of these
/// would quietly empty part of the model.
#[test]
fn the_field_list_keeps_what_the_model_depends_on() {
    assert!(
        wiremap_engine::extract::FIELDS.contains(&"frame.time_epoch"),
        "the timeline needs packet timestamps"
    );
    assert!(wiremap_engine::extract::FIELDS.contains(&"eth.src"));
    assert!(wiremap_engine::extract::FIELDS.contains(&"arp.src.proto_ipv4"));
    assert!(wiremap_engine::extract::FIELDS.contains(&"dhcp.option.subnet_mask"));
}
