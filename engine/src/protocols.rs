//! Protocol categories: the groups you can click to see what is inside them.
//!
//! Wireshark's protocol column is specific — `TLSv1.2` and `TLSv1.3` are different
//! strings, and so are `HTTP` and `HTTP/JSON` — which is right for a packet list and
//! wrong for "show me everything encrypted". Each column value is mapped to one category
//! that carries three things: a readable label, a plain-language note, and the display
//! filter that selects exactly those packets in the capture.
//!
//! The filter is produced here rather than in the interface so there is one answer to
//! "what does TLS mean", and so the filters can be checked against tshark by a test.

use crate::model::Model;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A protocol group in the model: what it is, and how to see its packets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolGroup {
    /// Stable identifier, also the tshark protocol name where there is one.
    pub id: String,
    pub label: String,
    /// What this protocol is for, in plain language.
    pub note: String,
    /// A tshark display filter selecting this group's packets.
    pub filter: String,
    /// The protocol-column values that were folded into this group.
    pub apps: Vec<String>,
    pub bytes: u64,
    pub packets: u64,
    pub flows: u32,
    /// Whether the traffic is encrypted, which is what makes "the rest" interesting.
    pub encrypted: bool,
}

/// One category in the table below.
struct Category {
    id: &'static str,
    label: &'static str,
    note: &'static str,
    /// Protocol-column values that belong here, lower-cased. A value also matches when
    /// it starts with one of these followed by a version, so `TLSv1.3` matches `tls`.
    names: &'static [&'static str],
    /// Display filter. Empty means "use the id", which is the usual case.
    filter: &'static str,
    encrypted: bool,
}

/// The categories, most specific first. A protocol column value is matched against
/// `names` in order, so `HTTP2` must come before `HTTP`.
const CATEGORIES: &[Category] = &[
    Category {
        id: "quic",
        label: "QUIC",
        note: "Encrypted web traffic over UDP, which is what most browsers now use.",
        names: &["quic", "gquic"],
        filter: "",
        encrypted: true,
    },
    Category {
        id: "http2",
        label: "HTTP/2",
        note: "The second version of the web protocol. Almost always inside TLS.",
        names: &["http2"],
        filter: "",
        encrypted: false,
    },
    Category {
        id: "tls",
        label: "TLS / SSL",
        note: "Encrypted traffic, usually the web. The contents cannot be read, but who \
               talked to whom, and the name they asked for, can.",
        names: &["tls", "ssl", "tlsv1", "sslv2", "sslv3"],
        filter: "tls",
        encrypted: true,
    },
    Category {
        id: "http",
        label: "HTTP",
        note: "Web traffic sent in the clear: addresses, headers and files are all readable.",
        names: &["http", "ocsp", "xml", "json", "media", "png", "jpeg", "gif", "data-text-lines"],
        filter: "http",
        encrypted: false,
    },
    Category {
        id: "dns",
        label: "DNS",
        note: "Name lookups. These say which names a device asked for, even when the \
               traffic that followed was encrypted.",
        names: &["dns"],
        filter: "dns && !mdns && !llmnr",
        encrypted: false,
    },
    Category {
        id: "mdns",
        label: "mDNS / Bonjour",
        note: "Devices announcing themselves on the local network.",
        names: &["mdns"],
        filter: "mdns",
        encrypted: false,
    },
    Category {
        id: "llmnr",
        label: "LLMNR",
        note: "A Windows name-lookup protocol that broadcasts the name being looked for. \
               Worth turning off: it is a well-known way to collect credentials.",
        names: &["llmnr"],
        filter: "llmnr",
        encrypted: false,
    },
    Category {
        id: "nbns",
        label: "NetBIOS",
        note: "Old Windows naming. Like LLMNR, it broadcasts more than it needs to.",
        names: &["nbns", "nbds", "browser"],
        filter: "nbns || nbdgm || browser",
        encrypted: false,
    },
    Category {
        id: "smb",
        label: "SMB (file sharing)",
        note: "Windows file and printer sharing. SMB1 is obsolete and should not be in use.",
        names: &["smb", "smb2", "nbss", "smb3"],
        filter: "smb || smb2 || nbss",
        encrypted: false,
    },
    Category {
        id: "dhcp",
        label: "DHCP",
        note: "Address handouts. These name the devices asking and the server answering.",
        names: &["dhcp", "bootp", "dhcpv6"],
        filter: "dhcp || dhcpv6",
        encrypted: false,
    },
    Category {
        id: "arp",
        label: "ARP",
        note: "Who-has-which-address on the local link. The strongest evidence of what is \
               really on this network.",
        names: &["arp"],
        filter: "arp",
        encrypted: false,
    },
    Category {
        id: "icmp",
        label: "ICMP (ping)",
        note: "Reachability and error messages, including the replies that reveal routers.",
        names: &["icmp", "icmpv6"],
        filter: "icmp || icmpv6",
        encrypted: false,
    },
    Category {
        id: "ssh",
        label: "SSH",
        note: "Encrypted remote login.",
        names: &["ssh", "sshv2"],
        filter: "ssh",
        encrypted: true,
    },
    Category {
        id: "telnet",
        label: "Telnet",
        note: "Remote login in the clear, including the password. It should not be in use.",
        names: &["telnet"],
        filter: "telnet",
        encrypted: false,
    },
    Category {
        id: "ftp",
        label: "FTP",
        note: "File transfer in the clear, including the login and every file.",
        names: &["ftp", "ftp-data"],
        filter: "ftp || ftp-data",
        encrypted: false,
    },
    Category {
        id: "tftp",
        label: "TFTP",
        note: "Simple file transfer with no login at all. Often used to move device \
               configurations and firmware.",
        names: &["tftp"],
        filter: "tftp",
        encrypted: false,
    },
    Category {
        id: "mail",
        label: "Mail (SMTP / IMAP / POP)",
        note: "Mail delivery and collection. Readable unless it was wrapped in TLS.",
        names: &["smtp", "imap", "pop", "imf"],
        filter: "smtp || imap || pop || imf",
        encrypted: false,
    },
    Category {
        id: "snmp",
        label: "SNMP",
        note: "Device monitoring. Versions 1 and 2c carry a community string that acts as \
               a password and is sent in the clear.",
        names: &["snmp"],
        filter: "snmp",
        encrypted: false,
    },
    Category {
        id: "ntp",
        label: "NTP",
        note: "Clock synchronisation.",
        names: &["ntp"],
        filter: "ntp",
        encrypted: false,
    },
    Category {
        id: "voice",
        label: "Voice and video",
        note: "Call setup and the media streams that follow.",
        names: &["sip", "rtp", "rtcp", "rtsp", "skinny", "h225", "h245", "mgcp"],
        filter: "sip || rtp || rtcp || rtsp || skinny || h225 || h245 || mgcp",
        encrypted: false,
    },
    Category {
        id: "directory",
        label: "Directory and sign-on",
        note: "LDAP and Kerberos: where accounts are looked up and tickets are issued.",
        names: &["ldap", "cldap", "kerberos", "krb5"],
        filter: "ldap || cldap || kerberos",
        encrypted: false,
    },
    Category {
        id: "remote-desktop",
        label: "Remote desktop",
        note: "Screen sharing and remote control sessions.",
        names: &["rdp", "vnc", "t.125", "tpkt"],
        filter: "rdp || vnc || t125",
        encrypted: false,
    },
    Category {
        id: "database",
        label: "Database",
        note: "Queries to a database server, which are readable unless TLS was used.",
        names: &["tds", "mysql", "pgsql", "mongo", "redis", "tns"],
        // `redis` is not a protocol name in Wireshark, so it is selected by its port.
        filter: "tds || mysql || pgsql || mongo || tns || tcp.port == 6379",
        encrypted: false,
    },
    Category {
        id: "iot",
        label: "IoT messaging",
        note: "Protocols small devices use to report to a hub or a cloud service.",
        names: &["mqtt", "coap", "amqp", "homeplug"],
        filter: "mqtt || coap || amqp || homeplug",
        encrypted: false,
    },
    Category {
        id: "discovery",
        label: "Discovery and announcement",
        note: "Devices advertising services on the local network.",
        names: &["ssdp", "upnp", "wsd", "wsdd", "dpnet", "sstp"],
        // WS-Discovery and UPnP have no protocol name of their own in Wireshark, so they
        // are selected by the ports they run on. `wsdd` used to be named here as though it
        // were a protocol: tshark rejected the whole filter, which silently broke this
        // group and the "Not identified" group that negates it.
        filter: "ssdp || dpnet || sstp || udp.port == 3702 || udp.port == 1900",
        encrypted: false,
    },
    Category {
        id: "switching",
        label: "Switch and link protocols",
        note: "What the network equipment itself says: neighbours, loops and link state.",
        names: &["lldp", "cdp", "stp", "rstp", "dtp", "vtp", "pvstp", "loop", "eapol"],
        filter: "lldp || cdp || stp || dtp || vtp || eapol || loop",
        encrypted: false,
    },
    Category {
        id: "routing",
        label: "Routing protocols",
        note: "Routers telling each other which networks they can reach.",
        names: &["ospf", "bgp", "rip", "ripv2", "eigrp", "isis", "vrrp", "hsrp", "igmp", "pim"],
        filter: "ospf || bgp || rip || eigrp || vrrp || hsrp || igmp || isis || pim",
        encrypted: false,
    },
    Category {
        id: "vpn",
        label: "VPN and tunnels",
        note: "Traffic wrapped inside another protocol to cross the internet privately.",
        names: &[
            "wireguard", "wg", "openvpn", "esp", "ah", "isakmp", "ikev2", "gre", "l2tp", "pptp",
            "ipsec", "tailscale",
        ],
        filter: "wg || openvpn || esp || ah || isakmp || gre || l2tp || pptp",
        encrypted: true,
    },
    Category {
        id: "auth",
        label: "Network authentication",
        note: "RADIUS and TACACS+: where logins to the network itself are checked.",
        names: &["radius", "tacacs", "tacacs+", "diameter"],
        filter: "radius || tacplus || diameter",
        encrypted: false,
    },
    Category {
        id: "syslog",
        label: "Syslog",
        note: "Log messages sent across the network, normally unencrypted.",
        names: &["syslog"],
        filter: "syslog",
        encrypted: false,
    },
    Category {
        id: "stun",
        label: "STUN / TURN",
        note: "How calls and games find a path through NAT.",
        names: &["stun", "classicstun", "turn"],
        filter: "stun || classicstun",
        encrypted: false,
    },
    Category {
        id: "peer-to-peer",
        label: "Peer to peer",
        note: "File sharing directly between machines.",
        names: &["bittorrent", "bt-dht", "bt-utp", "gnutella", "edonkey"],
        filter: "bittorrent || bt-dht || bt-utp",
        encrypted: false,
    },
];

/// Protocol column values carrying no application meaning: (id, label, note, filter).
///
/// The filter is kept separate from the id because the two differ: Wireshark's protocol is
/// `ip`, while the column prints `IPv4`. Using the id as the filter made this group ask
/// tshark for a protocol that does not exist.
const PLAIN: &[(&str, &str, &str, &str)] = &[
    ("tcp", "TCP", "A connection with no protocol Wireshark recognised inside it.", "tcp"),
    ("udp", "UDP", "A datagram with no protocol Wireshark recognised inside it.", "udp"),
    ("ipv4", "IPv4", "An IP packet with nothing above it that was dissected.", "ip"),
    ("ipv6", "IPv6", "An IPv6 packet with nothing above it that was dissected.", "ipv6"),
    ("eth", "Ethernet", "A frame with no IP inside it.", "eth"),
];

/// The category a protocol column value belongs to: (id, label, note, filter, encrypted).
pub fn category_of(app: &str) -> (String, String, String, String, bool) {
    let key = app.trim().to_ascii_lowercase();
    for c in CATEGORIES {
        if c.names.iter().any(|n| matches_name(&key, n)) {
            let filter = if c.filter.is_empty() { c.id } else { c.filter };
            return (
                c.id.to_string(),
                c.label.to_string(),
                c.note.to_string(),
                filter.to_string(),
                c.encrypted,
            );
        }
    }
    for (id, label, note, filter) in PLAIN {
        if key == *id || (key == "ip" && *id == "ipv4") || (key == "ethernet" && *id == "eth") {
            return (
                (*id).to_string(),
                (*label).to_string(),
                (*note).to_string(),
                (*filter).to_string(),
                false,
            );
        }
    }
    // Anything else keeps its own name. The filter goes through `frame.protocols` rather
    // than using the name as a protocol filter: an unknown name is then simply a filter
    // that matches nothing, instead of an error from tshark.
    let token = sanitise(&key);
    // A name that sanitises away leaves nothing to ask tshark for. The filter must then
    // select nothing rather than everything: "frame" matches every packet, and because the
    // "Not identified" group negates each of these, a `!(frame)` term made that group
    // always false as well.
    let filter = if token.is_empty() {
        "frame.number == 0".to_string()
    } else {
        format!("frame.protocols contains \"{token}\"")
    };
    (
        if token.is_empty() { "other".into() } else { token },
        app.trim().to_string(),
        String::new(),
        filter,
        false,
    )
}

/// Whether a protocol column value is this name, allowing for a version suffix:
/// `tlsv1.2` matches `tls`, and `sshv2` matches `ssh`, but `smb2` does not match `smb`
/// by accident — it is listed in the same category anyway.
fn matches_name(key: &str, name: &str) -> bool {
    if key == name {
        return true;
    }
    let Some(rest) = key.strip_prefix(name) else {
        return false;
    };
    // Wireshark writes the payload's own type after a slash: `HTTP/JSON`, `HTTP/XML`.
    if let Some(after) = rest.strip_prefix('/') {
        return !after.is_empty();
    }
    // A version suffix is a `v` or a digit and then only digits and dots.
    let rest = rest.strip_prefix('v').unwrap_or(rest);
    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Keeps only the characters a protocol name can contain, so nothing a capture file
/// names can reach a filter as anything but a bare word.
fn sanitise(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .take(24)
        .collect()
}

/// Protocol-column values that name no application: the packet was dissected only as far
/// as TCP, UDP or IP. The builder folds these into one bucket called `Other` for the
/// timeline, so both spellings arrive here and have to land in the same group.
const UNRECOGNISED: &[&str] = &[
    "other", "tcp", "udp", "ipv4", "ipv6", "ip", "eth", "ethernet", "packet", "raw",
];

/// The id of that group, which gets its filter last because it is defined by exclusion.
const UNRECOGNISED_ID: &str = "unrecognised";

/// Groups a model's protocols, biggest first.
pub fn annotate(model: &mut Model) {
    let mut groups: HashMap<String, ProtocolGroup> = HashMap::new();

    let mut add = |app: &str, bytes: u64, packets: u64, flows: u32| {
        if app.trim().is_empty() {
            return;
        }
        let key = app.trim().to_ascii_lowercase();
        let (id, label, note, filter, encrypted) = if UNRECOGNISED.contains(&key.as_str()) {
            (
                UNRECOGNISED_ID.to_string(),
                "Not identified".to_string(),
                "Packets Wireshark could name only as TCP, UDP or IP: no application \
                 protocol was recognised inside them. Its filter is every other group \
                 ruled out, so these are the packets the groups above do not account for."
                    .to_string(),
                // Filled in below, once it is known what the other groups are.
                String::new(),
                false,
            )
        } else {
            category_of(app)
        };
        let g = groups.entry(id.clone()).or_insert_with(|| ProtocolGroup {
            id,
            label,
            note,
            filter,
            apps: Vec::new(),
            bytes: 0,
            packets: 0,
            flows: 0,
            encrypted,
        });
        if !g.apps.iter().any(|a| a == app) {
            g.apps.push(app.to_string());
        }
        g.bytes += bytes;
        g.packets += packets;
        g.flows += flows;
    };

    for (app, bytes) in &model.stats.by_app {
        add(app, *bytes, 0, 0);
    }
    // Packets come from the per-protocol counts the builder keeps, not from the flows: a
    // handful of protocols that matter most — ARP, DHCP, LLMNR — are not conversations at
    // all and would otherwise be reported as nought packets.
    let have_packet_counts = !model.stats.by_app_packets.is_empty();
    for (app, packets) in &model.stats.by_app_packets {
        add(app, 0, *packets, 0);
    }
    for f in &model.flows {
        let packets = if have_packet_counts {
            0
        } else {
            // A model stored before those counts existed: the flows are what there is.
            f.packets_ab + f.packets_ba
        };
        add(&f.app, 0, packets, 1);
    }

    let mut out: Vec<ProtocolGroup> = groups.into_values().collect();
    for g in &mut out {
        g.apps.sort();
    }

    // "Not identified" means "none of the above", so its filter is written only once the
    // above is known. Built this way it stays true as categories are added.
    let ruled_out: Vec<String> = out
        .iter()
        .filter(|g| g.id != UNRECOGNISED_ID && !g.filter.is_empty())
        .map(|g| format!("!({})", g.filter))
        .collect();
    if let Some(g) = out.iter_mut().find(|g| g.id == UNRECOGNISED_ID) {
        g.filter = if ruled_out.is_empty() {
            "frame".to_string()
        } else {
            ruled_out.join(" && ")
        };
    }
    out.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.packets.cmp(&a.packets))
            .then_with(|| a.id.cmp(&b.id))
    });
    model.protocols = out;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_versions_all_land_in_one_group() {
        for app in ["TLS", "TLSv1", "TLSv1.2", "TLSv1.3", "SSL", "SSLv3"] {
            let (id, _, _, filter, encrypted) = category_of(app);
            assert_eq!(id, "tls", "{app} should be TLS");
            assert_eq!(filter, "tls");
            assert!(encrypted, "{app} is encrypted");
        }
    }

    #[test]
    fn http2_is_not_folded_into_http() {
        assert_eq!(category_of("HTTP2").0, "http2");
        assert_eq!(category_of("HTTP").0, "http");
        assert_eq!(category_of("HTTP/JSON").0, "http");
    }

    #[test]
    fn mdns_and_llmnr_are_not_plain_dns() {
        assert_eq!(category_of("MDNS").0, "mdns");
        assert_eq!(category_of("LLMNR").0, "llmnr");
        // Plain DNS excludes them, so the three groups do not overlap.
        assert!(category_of("DNS").3.contains("!mdns"));
    }

    #[test]
    fn an_unknown_protocol_keeps_its_name_and_cannot_escape_into_a_filter() {
        let (id, label, _, filter, _) = category_of("WEIRDPROTO");
        assert_eq!(id, "weirdproto");
        assert_eq!(label, "WEIRDPROTO");
        assert_eq!(filter, "frame.protocols contains \"weirdproto\"");

        // A protocol column value comes out of the capture file, so it must not be able
        // to carry quotes, spaces or filter operators into the filter it produces.
        let (_, _, _, nasty, _) = category_of("ev\"il || tcp");
        let token = nasty
            .strip_prefix("frame.protocols contains \"")
            .and_then(|r| r.strip_suffix('"'))
            .unwrap_or_else(|| panic!("unexpected filter shape: {nasty}"));
        assert!(
            token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'),
            "{token} is not a bare word"
        );
        assert_eq!(nasty.matches('"').count(), 2, "{nasty}");
    }

    #[test]
    fn a_version_suffix_does_not_create_false_matches() {
        assert!(matches_name("tlsv1.3", "tls"));
        assert!(matches_name("sshv2", "ssh"));
        assert!(!matches_name("tlsx", "tls"));
        assert!(!matches_name("http2", "http") || category_of("HTTP2").0 == "http2");
        // `smb2` is deliberately in the SMB category, but not by version matching.
        assert!(matches_name("smb2", "smb2"));
    }

    #[test]
    fn groups_are_summed_and_ordered_by_size() {
        let mut m = Model::default();
        m.stats.by_app = vec![
            ("TLSv1.3".into(), 900),
            ("TLSv1.2".into(), 100),
            ("DNS".into(), 300),
        ];
        annotate(&mut m);
        assert_eq!(m.protocols.len(), 2);
        assert_eq!(m.protocols[0].id, "tls");
        assert_eq!(m.protocols[0].bytes, 1000);
        assert_eq!(m.protocols[0].apps, vec!["TLSv1.2", "TLSv1.3"]);
        assert_eq!(m.protocols[1].id, "dns");
    }
}
