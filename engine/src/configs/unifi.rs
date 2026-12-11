//! UniFi exports.
//!
//! Two shapes turn up under the name "UniFi config". A `config.gateway.json` is the EdgeOS
//! style tree a UniFi gateway reads for settings the controller cannot express: interfaces,
//! firewall, DHCP, static routes. A site export is the controller's own view, an array of
//! device objects with port tables and LLDP neighbours. Exports vary between controller
//! versions, so both are walked as loose `serde_json::Value` trees rather than fixed structs.

use super::secrets::{mask_value, redact};
use super::*;
use serde_json::{Map, Value};

pub struct Unifi;

// ---------------------------------------------------------------- JSON helpers

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object()?.get(key)
}

fn path<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().try_fold(v, |cur, k| get(cur, k))
}

fn object<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Map<String, Value>> {
    path(v, keys)?.as_object()
}

/// A scalar rendered as text. Controllers write numbers as numbers or strings
/// interchangeably, so both are accepted.
fn text_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn str_at(v: &Value, key: &str) -> Option<String> {
    get(v, key).and_then(text_of)
}

/// A string or an array of strings, as EdgeOS lets either stand for a list.
fn list_of(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().filter_map(text_of).collect(),
        Some(other) => text_of(other).into_iter().collect(),
        None => Vec::new(),
    }
}

/// Free text from a file may sit next to credentials, so it goes through the redactor.
fn clean(s: String) -> String {
    redact(&s)
}

fn is_any(s: &str) -> bool {
    matches!(s.trim(), "" | "any" | "0.0.0.0/0" | "::/0")
}

// ---------------------------------------------------------------- detection

fn looks_like_device(v: &Value) -> bool {
    let Some(o) = v.as_object() else { return false };
    o.contains_key("port_table")
        || o.contains_key("lldp_table")
        || (o.contains_key("_id") && o.contains_key("mac"))
}

/// The device array, when the document is one or wraps one in a `devices` key.
fn device_array(v: &Value) -> Option<&Vec<Value>> {
    match v {
        Value::Array(a) => Some(a),
        Value::Object(_) => get(v, "devices").and_then(Value::as_array),
        _ => None,
    }
}

impl ConfigParser for Unifi {
    fn format(&self) -> &'static str {
        "unifi"
    }

    fn label(&self) -> &'static str {
        "UniFi"
    }

    fn detect(&self, text: &str) -> Confidence {
        let Ok(v) = serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')) else {
            return Confidence::No;
        };
        if let Some(devs) = device_array(&v) {
            if devs.iter().any(looks_like_device) {
                return Confidence::Strong;
            }
        }
        if v.is_object() {
            if get(&v, "firewall").is_some() && path(&v, &["interfaces", "ethernet"]).is_some() {
                return Confidence::Strong;
            }
            if get(&v, "interfaces").is_some() {
                return Confidence::Weak;
            }
        }
        Confidence::No
    }

    fn parse(&self, text: &str) -> anyhow::Result<DeviceConfig> {
        let v: Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .map_err(|e| anyhow::anyhow!("This file is not valid JSON: {e}"))?;
        if !v.is_object() && !v.is_array() {
            anyhow::bail!("This JSON file is neither a UniFi export nor a gateway configuration.");
        }

        let mut cfg = DeviceConfig {
            format: self.format().to_string(),
            vendor: Some("Ubiquiti".to_string()),
            ..Default::default()
        };

        // The two shapes can coexist in one document, so each is tried on whatever fits.
        if v.is_object() {
            parse_gateway(&v, &mut cfg);
        }
        if let Some(devs) = device_array(&v) {
            parse_devices(&v, devs, &mut cfg);
        }
        Ok(cfg)
    }
}

// ---------------------------------------------------------------- gateway JSON

fn parse_gateway(v: &Value, cfg: &mut DeviceConfig) {
    cfg.hostname = path(v, &["system", "host-name"])
        .and_then(text_of)
        .or_else(|| str_at(v, "site_name"))
        .or_else(|| str_at(v, "name"))
        .map(clean);

    // Switch and bridge interfaces are addressed the same way as Ethernet ones.
    for kind in ["ethernet", "switch", "bridge"] {
        if let Some(group) = object(v, &["interfaces", kind]) {
            for (name, node) in group {
                parse_interface(name, node, cfg);
            }
        }
    }
    parse_firewall(v, cfg);
    parse_dhcp(v, cfg);
    parse_routes(v, cfg);
    parse_management(v, cfg);
}

/// Ranks only for ordering. EdgeOS keys VLAN ids as strings.
fn vlan_id(key: &str) -> Option<u16> {
    key.parse::<u16>().ok().filter(|id| (1..=4094).contains(id))
}

fn parse_interface(name: &str, node: &Value, cfg: &mut DeviceConfig) {
    let addresses: Vec<String> = list_of(get(node, "address"))
        .into_iter()
        // "dhcp" and "dhcpv6" are methods; only a prefix is an address.
        .filter(|a| a.contains('/'))
        .collect();
    let mode = if addresses.is_empty() {
        None
    } else {
        Some("routed".to_string())
    };
    cfg.interfaces.push(ConfigInterface {
        name: name.to_string(),
        description: str_at(node, "description").map(clean),
        enabled: get(node, "disable").is_none(),
        addresses,
        mode,
        mtu: str_at(node, "mtu").and_then(|m| m.parse().ok()),
        speed: str_at(node, "speed"),
        ..Default::default()
    });

    // `vif` is EdgeOS's name for a VLAN sub-interface; `vlan` is accepted for exports that
    // spell it out.
    for key in ["vif", "vlan"] {
        let Some(subs) = object(node, &[key]) else {
            continue;
        };
        for (id_text, sub) in subs {
            let Some(id) = vlan_id(id_text) else { continue };
            let addresses: Vec<String> = list_of(get(sub, "address"))
                .into_iter()
                .filter(|a| a.contains('/'))
                .collect();
            let description = str_at(sub, "description").map(clean);
            let subnets = addresses.iter().filter_map(|a| network_of_cidr(a)).collect();
            cfg.interfaces.push(ConfigInterface {
                name: format!("{name}.{id}"),
                description: description.clone(),
                enabled: get(sub, "disable").is_none(),
                mode: Some(if addresses.is_empty() { "access" } else { "routed" }.to_string()),
                addresses,
                access_vlan: Some(id),
                mtu: str_at(sub, "mtu").and_then(|m| m.parse().ok()),
                ..Default::default()
            });
            cfg.vlans.push(ConfigVlan {
                id,
                name: description,
                subnets,
                line: 0,
            });
        }
    }
}

fn parse_firewall(v: &Value, cfg: &mut DeviceConfig) {
    let Some(sets) = object(v, &["firewall", "name"]) else {
        return;
    };
    for (list, set) in sets {
        let Some(rules) = object(set, &["rule"]) else {
            continue;
        };
        let mut found: Vec<ConfigRule> = Vec::new();
        for (num, r) in rules {
            if get(r, "disable").is_some() {
                continue;
            }
            let action = match str_at(r, "action").as_deref() {
                Some("accept") => "permit",
                Some("drop") | Some("reject") => "deny",
                // "inspect" and friends have no permit/deny reading.
                _ => continue,
            };
            let protocol = str_at(r, "protocol").filter(|p| !p.eq_ignore_ascii_case("all") && !p.eq_ignore_ascii_case("any"));
            let src_addr = path(r, &["source", "address"]).and_then(text_of);
            let dst_addr = path(r, &["destination", "address"]).and_then(text_of);
            let sport = path(r, &["source", "port"]).and_then(text_of);
            let dport = path(r, &["destination", "port"]).and_then(text_of);
            let ports = match (sport, dport) {
                (None, None) => None,
                (None, Some(d)) => Some(d),
                (Some(s), None) => Some(format!("src {s}")),
                (Some(s), Some(d)) => Some(format!("src {s} dst {d}")),
            };
            // EdgeOS restricts a rule in several ways besides an address: an address
            // or network group, a connection state, an inbound interface, a source MAC.
            // Judging only on addresses reported those as wide open, which is a false
            // security finding. Anything on the rule that is not in this list of keys
            // that do not narrow it counts as a restriction.
            const NOT_A_RESTRICTION: &[&str] =
                &["action", "description", "log", "disable", "name", "rule-number"];
            let unrestricted = r
                .as_object()
                .map(|o| {
                    o.iter().all(|(k, v)| {
                        if NOT_A_RESTRICTION.contains(&k.as_str()) {
                            return true;
                        }
                        // A source or destination block counts as a restriction unless
                        // the only thing in it is an address meaning "anywhere".
                        matches!(k.as_str(), "source" | "destination")
                            && v.as_object().map_or(true, |inner| {
                                inner.iter().all(|(ik, iv)| {
                                    ik == "address" && text_of(iv).as_deref().map_or(true, is_any)
                                })
                            })
                    })
                })
                .unwrap_or(false);
            let any_any = action == "permit"
                && unrestricted
                && src_addr.as_deref().map_or(true, is_any)
                && dst_addr.as_deref().map_or(true, is_any)
                && protocol.is_none()
                && ports.is_none();

            // What narrowed the rule is shown rather than being replaced by "any",
            // which previously made a group-restricted rule read as wide open.
            let describe = |addr: Option<String>, side: &str| -> Option<String> {
                if let Some(a) = addr {
                    return Some(a);
                }
                for key in ["address-group", "network-group", "port-group"] {
                    if let Some(g) = path(r, &[side, "group", key]).and_then(text_of) {
                        return Some(format!("{key} {g}"));
                    }
                }
                if let Some(m) = path(r, &[side, "mac-address"]).and_then(text_of) {
                    return Some(format!("MAC {m}"));
                }
                Some("any".to_string())
            };
            let source = describe(src_addr, "source");
            let destination = describe(dst_addr, "destination");

            found.push(ConfigRule {
                list: list.clone(),
                // Rule numbers drive evaluation order; a non-numeric key sorts last.
                index: num.parse().unwrap_or(usize::MAX),
                action: action.to_string(),
                protocol,
                source,
                destination,
                ports,
                any_any,
                line: 0,
            });
        }
        // JSON object keys are text, so "10" would otherwise precede "9".
        found.sort_by_key(|r| r.index);
        cfg.rules.extend(found);
    }
}

fn parse_dhcp(v: &Value, cfg: &mut DeviceConfig) {
    let Some(nets) = object(v, &["service", "dhcp-server", "shared-network-name"]) else {
        return;
    };
    for (net_name, net) in nets {
        let Some(subnets) = object(net, &["subnet"]) else {
            continue;
        };
        for (subnet, s) in subnets {
            let gateway = str_at(s, "default-router");
            let dns = list_of(get(s, "dns-server"));
            let ranges: Vec<String> = object(s, &["start"])
                .map(|starts| {
                    starts
                        .iter()
                        .filter_map(|(from, body)| {
                            let to = str_at(body, "stop")?;
                            Some(format!("{from}\u{2013}{to}"))
                        })
                        .collect()
                })
                .unwrap_or_default();
            if ranges.is_empty() {
                cfg.dhcp_pools.push(DhcpPool {
                    name: Some(net_name.clone()),
                    subnet: Some(subnet.clone()),
                    range: None,
                    gateway,
                    dns,
                    line: 0,
                });
            } else {
                // One pool per subnet with its ranges joined, rather than one pool per
                // range each carrying its own copy of the DNS list. The old shape was
                // ranges × servers and reached 664 MB on a 187 KB file.
                let shown: Vec<String> = ranges
                    .iter()
                    .take(crate::configs::limits::MAX_LIST_PARTS)
                    .cloned()
                    .collect();
                let mut range = shown.join(", ");
                if ranges.len() > shown.len() {
                    range.push_str(&format!(", and {} more", ranges.len() - shown.len()));
                }
                cfg.dhcp_pools.push(DhcpPool {
                    name: Some(net_name.clone()),
                    subnet: Some(subnet.clone()),
                    range: Some(range),
                    gateway,
                    dns,
                    line: 0,
                });
            }
        }
    }
}

fn parse_routes(v: &Value, cfg: &mut DeviceConfig) {
    if let Some(routes) = object(v, &["protocols", "static", "route"]) {
        for (dest, r) in routes {
            let metric_of = |n: &Value| str_at(n, "distance").and_then(|d| d.parse().ok());
            if let Some(hops) = object(r, &["next-hop"]) {
                for (hop, h) in hops {
                    cfg.routes.push(ConfigRoute {
                        destination: dest.clone(),
                        next_hop: Some(hop.clone()),
                        interface: None,
                        metric: metric_of(h),
                        line: 0,
                    });
                }
            }
            if get(r, "blackhole").is_some() {
                cfg.routes.push(ConfigRoute {
                    destination: dest.clone(),
                    next_hop: None,
                    interface: Some("blackhole".to_string()),
                    metric: path(r, &["blackhole"]).and_then(metric_of),
                    line: 0,
                });
            }
        }
    }
    if let Some(routes) = object(v, &["protocols", "static", "interface-route"]) {
        for (dest, r) in routes {
            if let Some(ifs) = object(r, &["next-hop-interface"]) {
                for (iface, _) in ifs {
                    cfg.routes.push(ConfigRoute {
                        destination: dest.clone(),
                        next_hop: None,
                        interface: Some(iface.clone()),
                        metric: None,
                        line: 0,
                    });
                }
            }
        }
    }
}

fn parse_management(v: &Value, cfg: &mut DeviceConfig) {
    let m = &mut cfg.management;
    m.ssh_enabled = path(v, &["service", "ssh"]).is_some();
    m.telnet_enabled = path(v, &["service", "telnet"]).is_some();
    if let Some(gui) = path(v, &["service", "gui"]) {
        let on = |k: &str| str_at(gui, k).is_some_and(|p| p != "0");
        m.http_enabled = on("http-port");
        m.https_enabled = on("https-port");
    }

    if let Some(users) = object(v, &["system", "login", "user"]) {
        for (name, u) in users {
            // Only which field held the secret is recorded, never what it held.
            let auth = get(u, "authentication");
            let plain = auth.and_then(|a| get(a, "plaintext-password")).is_some();
            let hashed = auth.and_then(|a| get(a, "encrypted-password")).is_some();
            let secret_kind = if plain {
                Some("plain text".to_string())
            } else if hashed {
                Some("hash".to_string())
            } else {
                None
            };
            if plain {
                m.weak_password_storage.push(WeakSecret {
                    what: format!("user {}", clean(name.clone())),
                    reason: "The password is stored as plain text in the file.".to_string(),
                    line: 0,
                });
            }
            m.users.push(ConfigUser {
                name: clean(name.clone()),
                privilege: str_at(u, "level"),
                secret_kind,
                line: 0,
            });
        }
    }

    // The community name is the object key, which is the secret itself. Only a mask and
    // the default-or-not verdict are kept.
    if let Some(comms) = object(v, &["service", "snmp", "community"]) {
        for (name, c) in comms {
            m.snmp_communities.push(SnmpCommunity {
                masked: mask_value(name),
                is_default: is_default_community(name),
                access: str_at(c, "authorization"),
                line: 0,
            });
        }
    }
}

// ---------------------------------------------------------------- site export

fn device_name(d: &Value) -> Option<String> {
    str_at(d, "name")
        .or_else(|| str_at(d, "hostname"))
        .or_else(|| str_at(d, "mac"))
        .map(clean)
}

/// Gateways first, because they hold the routing and are what a site is named after.
fn is_gateway(d: &Value) -> bool {
    let kind = str_at(d, "type").unwrap_or_default();
    let model = str_at(d, "model").unwrap_or_default().to_ascii_uppercase();
    matches!(kind.as_str(), "ugw" | "udm" | "uxg")
        || ["UDM", "UXG", "UGW", "USG", "UCG"].iter().any(|p| model.starts_with(p))
}

fn parse_devices(root: &Value, devs: &[Value], cfg: &mut DeviceConfig) {
    let devices: Vec<&Value> = devs.iter().filter(|d| looks_like_device(d)).collect();
    if devices.is_empty() {
        return;
    }
    let primary = devices
        .iter()
        .copied()
        .find(|d| is_gateway(d))
        .unwrap_or(devices[0]);

    if cfg.hostname.is_none() {
        cfg.hostname = if root.is_object() {
            str_at(root, "site_name").or_else(|| str_at(root, "name")).map(clean)
        } else {
            None
        }
        .or_else(|| device_name(primary));
    }
    cfg.model = str_at(primary, "model");
    cfg.os_version = str_at(primary, "version");

    // Port and neighbour names carry the device name once there is more than one device,
    // since "Port 1" alone would be ambiguous.
    let many = devices.len() > 1;
    for d in &devices {
        let dev = device_name(d).unwrap_or_else(|| "device".to_string());
        let qualify = |p: &str| if many { format!("{dev}/{p}") } else { p.to_string() };

        let facts: Vec<String> = [
            ("model", str_at(d, "model")),
            ("mac", str_at(d, "mac")),
            ("ip", str_at(d, "ip")),
            ("version", str_at(d, "version")),
        ]
        .into_iter()
        .filter_map(|(k, v)| v.map(|v| format!("{k}={v}")))
        .collect();
        if !facts.is_empty() {
            cfg.extra.insert(format!("device.{dev}"), clean(facts.join(" ")));
        }

        if let Some(ports) = get(d, "port_table").and_then(Value::as_array) {
            for p in ports {
                let port_name = str_at(p, "ifname")
                    .or_else(|| str_at(p, "port_idx").map(|i| format!("port{i}")))
                    .or_else(|| str_at(p, "name"));
                let Some(port_name) = port_name else { continue };
                // `enable` is the administrative setting and `up` is link state.
                // Reading `up` first reported every enabled-but-unplugged port as
                // disabled, and `or_else` meant a present `up` blocked the fallback.
                let up = get(p, "enable")
                    .and_then(Value::as_bool)
                    .or_else(|| get(p, "up").and_then(Value::as_bool))
                    .unwrap_or(true);
                cfg.interfaces.push(ConfigInterface {
                    name: qualify(&port_name),
                    description: str_at(p, "name").map(clean),
                    enabled: up,
                    speed: str_at(p, "speed").map(|s| format!("{s} Mbps")),
                    mac: str_at(p, "mac"),
                    ..Default::default()
                });
            }
        }

        if let Some(table) = get(d, "lldp_table").and_then(Value::as_array) {
            for n in table {
                let local = str_at(n, "local_port_name")
                    .or_else(|| str_at(n, "local_port_idx").map(|i| format!("port{i}")));
                let remote = str_at(n, "chassis_name").or_else(|| str_at(n, "chassis_id"));
                let (Some(local), Some(remote)) = (local, remote) else {
                    continue;
                };
                let name = match str_at(n, "port_id") {
                    Some(port) => format!("{remote} ({port})"),
                    None => remote,
                };
                cfg.neighbours.push(Neighbour {
                    local_interface: qualify(&local),
                    name: clean(name),
                    evidence: "LLDP neighbour reported by the controller".to_string(),
                    line: 0,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GATEWAY: &str = r#"{
      "system": {
        "host-name": "usg-main",
        "login": { "user": {
          "admin": { "level": "admin", "authentication": { "plaintext-password": "example-not-a-real-password" } },
          "ops": { "level": "operator", "authentication": { "encrypted-password": "$6$example-not-a-real-hash" } }
        } }
      },
      "interfaces": {
        "ethernet": {
          "eth0": {
            "description": "WAN uplink",
            "address": ["203.0.113.2/30"],
            "mtu": "1500"
          },
          "eth1": {
            "description": "LAN trunk",
            "address": ["192.168.1.1/24", "dhcp"],
            "vif": {
              "20": { "description": "Guests", "address": ["192.168.20.1/24"] },
              "30": { "description": "Cameras" }
            }
          },
          "eth2": { "description": "Spare", "disable": "" }
        },
        "switch": {
          "switch0": { "address": ["10.9.0.1/16"], "description": "Internal switch" }
        }
      },
      "firewall": {
        "name": {
          "WAN_IN": {
            "rule": {
              "10": { "action": "accept", "protocol": "tcp", "destination": { "address": "192.168.1.10", "port": "443" } },
              "9": { "action": "drop", "protocol": "tcp", "destination": { "port": "23" } },
              "20": { "action": "reject", "source": { "address": "198.51.100.0/24" } }
            }
          },
          "LAB_LOCAL": {
            "rule": {
              "1": { "action": "accept" },
              "2": { "action": "accept", "disable": "" }
            }
          }
        }
      },
      "service": {
        "ssh": { "port": "22" },
        "gui": { "https-port": "443" },
        "snmp": { "community": { "example-community-not-real": { "authorization": "ro" } } },
        "dhcp-server": {
          "shared-network-name": {
            "LAN": {
              "subnet": {
                "192.168.1.0/24": {
                  "default-router": "192.168.1.1",
                  "dns-server": ["192.168.1.1", "9.9.9.9"],
                  "start": { "192.168.1.100": { "stop": "192.168.1.199" } }
                }
              }
            }
          }
        }
      },
      "protocols": {
        "static": {
          "route": {
            "10.50.0.0/16": { "next-hop": { "192.168.1.254": { "distance": "5" } } }
          },
          "interface-route": {
            "172.16.0.0/12": { "next-hop-interface": { "eth1": {} } }
          }
        }
      },
      "vpn": { "ipsec": { "site-to-site": { "peer": { "203.0.113.9": {
        "authentication": { "pre-shared-secret": "example-psk-not-real" } } } } } }
    }"#;

    const DEVICES: &str = r#"[
      {
        "_id": "aaaa1111", "mac": "00:11:22:33:44:55", "name": "core-switch",
        "model": "USW-24", "ip": "192.168.1.2", "version": "6.5.59",
        "x_authkey": "example-not-a-real-authkey",
        "x_ssh_password": "example-not-a-real-ssh-password",
        "port_table": [
          { "port_idx": 1, "name": "Uplink", "up": true, "speed": 1000, "mac": "00:11:22:33:44:56" },
          { "port_idx": 2, "name": "Port 2", "up": false },
          { "ifname": "eth9", "name": "SFP", "up": true }
        ],
        "lldp_table": [
          { "local_port_name": "Port 1", "chassis_id": "aa:bb:cc:dd:ee:01", "port_id": "gi1/0/1" },
          { "local_port_name": "Port 5", "chassis_id": "aa:bb:cc:dd:ee:02" },
          { "chassis_id": "no-local-port" }
        ]
      },
      {
        "_id": "bbbb2222", "mac": "66:77:88:99:aa:bb", "name": "gateway",
        "model": "UDM-Pro", "type": "udm", "ip": "192.168.1.1", "version": "3.2.9"
      }
    ]"#;

    fn gw() -> DeviceConfig {
        Unifi.parse(GATEWAY).expect("gateway fixture should parse")
    }

    // ---- detection

    #[test]
    fn detects_gateway_json_strongly() {
        assert_eq!(Unifi.detect(GATEWAY), Confidence::Strong);
    }

    #[test]
    fn detects_device_exports_strongly_in_both_wrappings() {
        assert_eq!(Unifi.detect(DEVICES), Confidence::Strong);
        let wrapped = format!(r#"{{"name":"Home","devices":{DEVICES}}}"#);
        assert_eq!(Unifi.detect(&wrapped), Confidence::Strong);
        let ids = r#"[{"_id":"x","mac":"00:00:00:00:00:01"}]"#;
        assert_eq!(Unifi.detect(ids), Confidence::Strong);
    }

    #[test]
    fn other_json_with_interfaces_is_weak() {
        assert_eq!(Unifi.detect(r#"{"interfaces":{"lo":{}}}"#), Confidence::Weak);
        assert_eq!(
            Unifi.detect(r#"{"interfaces":{"ethernet":{}}}"#),
            Confidence::Weak,
            "no firewall block, so only weak"
        );
    }

    #[test]
    fn refuses_what_is_not_unifi() {
        assert_eq!(Unifi.detect(""), Confidence::No);
        assert_eq!(Unifi.detect("not json"), Confidence::No);
        assert_eq!(Unifi.detect("42"), Confidence::No);
        assert_eq!(Unifi.detect("{}"), Confidence::No);
        assert_eq!(Unifi.detect(r#"[{"foo":1},{"bar":2}]"#), Confidence::No);
        assert_eq!(Unifi.detect(" hostname sw1\n interface Vlan10\n"), Confidence::No);
        // An OPNsense backup is XML, so it is not JSON and must be refused.
        let xml = "<opnsense><system><hostname>fw</hostname></system><interfaces><wan/></interfaces></opnsense>";
        assert_eq!(Unifi.detect(xml), Confidence::No);
    }

    // ---- gateway shape

    #[test]
    fn identity_and_vendor() {
        let c = gw();
        assert_eq!(c.hostname.as_deref(), Some("usg-main"));
        assert_eq!(c.vendor.as_deref(), Some("Ubiquiti"));
        assert_eq!(c.format, "unifi");
    }

    #[test]
    fn interfaces_and_addresses() {
        let c = gw();
        let by = |n: &str| c.interfaces.iter().find(|i| i.name == n).unwrap();
        assert_eq!(by("eth0").addresses, ["203.0.113.2/30"]);
        assert_eq!(by("eth0").description.as_deref(), Some("WAN uplink"));
        assert_eq!(by("eth0").mtu, Some(1500));
        assert!(by("eth0").enabled);
        // "dhcp" is a method, not an address.
        assert_eq!(by("eth1").addresses, ["192.168.1.1/24"]);
        assert!(!by("eth2").enabled);
        assert_eq!(by("switch0").addresses, ["10.9.0.1/16"]);
    }

    #[test]
    fn vlan_sub_interfaces_become_vlans() {
        let c = gw();
        let sub = c.interfaces.iter().find(|i| i.name == "eth1.20").unwrap();
        assert_eq!(sub.access_vlan, Some(20));
        assert_eq!(sub.addresses, ["192.168.20.1/24"]);
        assert_eq!(c.vlans.len(), 2);
        let guests = c.vlans.iter().find(|v| v.id == 20).unwrap();
        assert_eq!(guests.name.as_deref(), Some("Guests"));
        assert_eq!(guests.subnets, ["192.168.20.0/24"]);
        assert!(c.vlans.iter().find(|v| v.id == 30).unwrap().subnets.is_empty());
    }

    #[test]
    fn the_vlan_spelling_is_accepted_too() {
        let j = r#"{"firewall":{},"interfaces":{"ethernet":{"eth0":{"vlan":{"7":{"address":["10.7.0.1/24"]}}}}}}"#;
        let c = Unifi.parse(j).unwrap();
        assert_eq!(c.vlans.len(), 1);
        assert_eq!(c.vlans[0].id, 7);
    }

    #[test]
    fn firewall_rules_translate_and_sort_numerically() {
        let c = gw();
        let wan: Vec<_> = c.rules.iter().filter(|r| r.list == "WAN_IN").collect();
        assert_eq!(wan.len(), 3);
        // "9" must come before "10" even though it sorts after it as text.
        assert_eq!(wan.iter().map(|r| r.index).collect::<Vec<_>>(), [9, 10, 20]);
        assert_eq!(wan[0].action, "deny");
        assert_eq!(wan[0].ports.as_deref(), Some("23"));
        assert_eq!(wan[1].action, "permit");
        assert_eq!(wan[1].destination.as_deref(), Some("192.168.1.10"));
        assert_eq!(wan[1].protocol.as_deref(), Some("tcp"));
        assert!(!wan[1].any_any);
        assert_eq!(wan[2].action, "deny");
        assert_eq!(wan[2].source.as_deref(), Some("198.51.100.0/24"));
    }

    #[test]
    fn an_unrestricted_accept_is_any_any() {
        let c = gw();
        let lab: Vec<_> = c.rules.iter().filter(|r| r.list == "LAB_LOCAL").collect();
        // The disabled rule is skipped.
        assert_eq!(lab.len(), 1);
        assert!(lab[0].any_any);
        assert_eq!(lab[0].source.as_deref(), Some("any"));
        assert_eq!(c.rules.iter().filter(|r| r.any_any).count(), 1);
    }

    #[test]
    fn an_explicit_any_address_is_still_any_any_but_a_drop_is_not() {
        let j = r#"{"firewall":{"name":{"X":{"rule":{
            "1":{"action":"accept","source":{"address":"0.0.0.0/0"},"destination":{"address":"0.0.0.0/0"}},
            "2":{"action":"drop"}}}}},"interfaces":{"ethernet":{}}}"#;
        let c = Unifi.parse(j).unwrap();
        assert!(c.rules[0].any_any);
        assert!(!c.rules[1].any_any);
    }

    #[test]
    fn dhcp_pool_is_parsed() {
        let c = gw();
        assert_eq!(c.dhcp_pools.len(), 1);
        let p = &c.dhcp_pools[0];
        assert_eq!(p.name.as_deref(), Some("LAN"));
        assert_eq!(p.subnet.as_deref(), Some("192.168.1.0/24"));
        assert_eq!(p.range.as_deref(), Some("192.168.1.100\u{2013}192.168.1.199"));
        assert_eq!(p.gateway.as_deref(), Some("192.168.1.1"));
        assert_eq!(p.dns, ["192.168.1.1", "9.9.9.9"]);
    }

    #[test]
    fn static_routes() {
        let c = gw();
        let r = c.routes.iter().find(|r| r.destination == "10.50.0.0/16").unwrap();
        assert_eq!(r.next_hop.as_deref(), Some("192.168.1.254"));
        assert_eq!(r.metric, Some(5));
        let i = c.routes.iter().find(|r| r.destination == "172.16.0.0/12").unwrap();
        assert_eq!(i.interface.as_deref(), Some("eth1"));
        assert_eq!(i.next_hop, None);
    }

    #[test]
    fn management_is_read_without_secret_values() {
        let c = gw();
        assert!(c.management.ssh_enabled);
        assert!(c.management.https_enabled);
        assert!(!c.management.http_enabled);
        assert!(!c.management.telnet_enabled);
        assert_eq!(c.management.users.len(), 2);
        let admin = c.management.users.iter().find(|u| u.name == "admin").unwrap();
        assert_eq!(admin.secret_kind.as_deref(), Some("plain text"));
        assert_eq!(admin.privilege.as_deref(), Some("admin"));
        assert_eq!(c.management.weak_password_storage.len(), 1);
        let ops = c.management.users.iter().find(|u| u.name == "ops").unwrap();
        assert_eq!(ops.secret_kind.as_deref(), Some("hash"));
        assert_eq!(c.management.snmp_communities.len(), 1);
        let s = &c.management.snmp_communities[0];
        assert!(!s.is_default);
        assert_eq!(s.access.as_deref(), Some("ro"));
    }

    #[test]
    fn a_default_community_is_flagged_but_never_stored() {
        let j = r#"{"firewall":{},"interfaces":{"ethernet":{}},"service":{"snmp":{"community":{"public":{"authorization":"rw"}}}}}"#;
        let c = Unifi.parse(j).unwrap();
        assert!(c.management.snmp_communities[0].is_default);
        assert_eq!(c.management.snmp_communities[0].access.as_deref(), Some("rw"));
        assert!(!serde_json::to_string(&c).unwrap().contains("public"));
    }

    // ---- device export shape

    #[test]
    fn device_export_identity_prefers_the_gateway() {
        let c = Unifi.parse(DEVICES).unwrap();
        assert_eq!(c.hostname.as_deref(), Some("gateway"));
        assert_eq!(c.model.as_deref(), Some("UDM-Pro"));
        assert_eq!(c.os_version.as_deref(), Some("3.2.9"));
        assert_eq!(c.vendor.as_deref(), Some("Ubiquiti"));
        let facts = c.extra.get("device.core-switch").unwrap();
        assert!(facts.contains("model=USW-24"));
        assert!(facts.contains("ip=192.168.1.2"));
    }

    #[test]
    fn site_name_wins_over_a_device_name() {
        let wrapped = format!(r#"{{"name":"Home site","devices":{DEVICES}}}"#);
        let c = Unifi.parse(&wrapped).unwrap();
        assert_eq!(c.hostname.as_deref(), Some("Home site"));
    }

    #[test]
    fn ports_become_interfaces() {
        let c = Unifi.parse(DEVICES).unwrap();
        assert_eq!(c.interfaces.len(), 3);
        let up = c.interfaces.iter().find(|i| i.name == "core-switch/port1").unwrap();
        assert!(up.enabled);
        assert_eq!(up.description.as_deref(), Some("Uplink"));
        assert_eq!(up.speed.as_deref(), Some("1000 Mbps"));
        assert_eq!(up.mac.as_deref(), Some("00:11:22:33:44:56"));
        let down = c.interfaces.iter().find(|i| i.name == "core-switch/port2").unwrap();
        assert!(!down.enabled);
        assert!(c.interfaces.iter().any(|i| i.name == "core-switch/eth9"));
    }

    #[test]
    fn a_single_device_keeps_plain_port_names() {
        let one = r#"[{"_id":"a","mac":"00:00:00:00:00:01","name":"sw","port_table":[{"port_idx":3,"name":"Desk","up":true}],"lldp_table":[{"local_port_name":"port3","chassis_id":"x"}]}]"#;
        let c = Unifi.parse(one).unwrap();
        assert_eq!(c.interfaces[0].name, "port3");
        assert_eq!(c.neighbours[0].local_interface, "port3");
    }

    #[test]
    fn lldp_entries_become_neighbours() {
        let c = Unifi.parse(DEVICES).unwrap();
        // The entry with no local port is skipped.
        assert_eq!(c.neighbours.len(), 2);
        let n = &c.neighbours[0];
        assert_eq!(n.local_interface, "core-switch/Port 1");
        assert_eq!(n.name, "aa:bb:cc:dd:ee:01 (gi1/0/1)");
        assert_eq!(n.evidence, "LLDP neighbour reported by the controller");
        assert_eq!(c.neighbours[1].name, "aa:bb:cc:dd:ee:02");
    }

    #[test]
    fn both_shapes_in_one_document_are_both_read() {
        let mixed = format!(
            r#"{{"firewall":{{}},"interfaces":{{"ethernet":{{"eth0":{{"address":["10.0.0.1/24"]}}}}}},"system":{{"host-name":"edge"}},"devices":{DEVICES}}}"#
        );
        let c = Unifi.parse(&mixed).unwrap();
        assert_eq!(c.hostname.as_deref(), Some("edge"));
        assert!(c.interfaces.iter().any(|i| i.name == "eth0"));
        assert!(c.interfaces.iter().any(|i| i.name.starts_with("core-switch/")));
    }

    // ---- secrets and malformed input

    #[test]
    fn no_secret_value_survives_into_the_result() {
        let secrets = [
            "example-not-a-real-password",
            "example-not-a-real-hash",
            "example-community-not-real",
            "example-psk-not-real",
            "example-not-a-real-authkey",
            "example-not-a-real-ssh-password",
        ];
        for input in [GATEWAY, DEVICES] {
            let c = Unifi.parse(input).unwrap();
            let json = serde_json::to_string(&c).unwrap();
            for s in secrets {
                assert!(!json.contains(s), "{s} leaked into the result");
            }
        }
    }

    #[test]
    fn credentials_in_descriptions_are_redacted() {
        let j = r#"{"firewall":{},"interfaces":{"ethernet":{"eth0":{"description":"wifi password hunter2example"}}}}"#;
        let c = Unifi.parse(j).unwrap();
        assert!(!serde_json::to_string(&c).unwrap().contains("hunter2example"));
    }

    #[test]
    fn malformed_input_errors_or_comes_back_empty() {
        assert!(Unifi.parse("").is_err());
        assert!(Unifi.parse("not json").is_err());
        assert!(Unifi.parse("{\"interfaces\":").is_err());
        assert!(Unifi.parse("42").is_err());
        assert!(Unifi.parse("\"just a string\"").is_err());

        let c = Unifi.parse("{}").unwrap();
        assert!(c.interfaces.is_empty() && c.rules.is_empty());
        let c = Unifi.parse("[]").unwrap();
        assert!(c.interfaces.is_empty());
        // Wrong types where objects or arrays are expected must not panic.
        let weird = r#"{"firewall":{"name":{"A":{"rule":[1,2]},"B":7}},"interfaces":{"ethernet":{"eth0":5,"eth1":{"address":7,"vif":{"x":{},"99999":{}}}}},"service":{"dhcp-server":{"shared-network-name":{"N":{"subnet":{"10.0.0.0/24":{"start":{"10.0.0.5":3}}}}}}},"protocols":{"static":{"route":{"1.0.0.0/8":{"next-hop":[]}}}},"devices":[null,1,{"port_table":"no","lldp_table":[1,{}]}]}"#;
        let c = Unifi.parse(weird).unwrap();
        assert!(c.rules.is_empty());
        let c = Unifi.parse(r#"[{"_id":"a","mac":"m","port_table":[null,{},{"up":"yes","port_idx":"x"}]}]"#).unwrap();
        assert!(c.interfaces.len() <= 1);
        // A byte-order mark must not defeat detection or parsing.
        let bom = format!("\u{feff}{GATEWAY}");
        assert_eq!(Unifi.detect(&bom), Confidence::Strong);
        assert!(Unifi.parse(&bom).is_ok());
    }

    #[test]
    fn works_through_the_shared_entry_point() {
        let c = parse_text(GATEWAY).unwrap();
        assert_eq!(c.format, "unifi");
        assert!(c.total_lines > 10);
    }

    /// Reported by review: rules restricted by an address group, a connection state or
    /// a source MAC were all reported as permitting everything, from "any" to "any".
    #[test]
    fn a_rule_narrowed_by_something_other_than_an_address_is_not_wide_open() {
        const DOC: &str = r#"{
          "firewall": { "name": { "WAN_IN": { "rule": {
            "1": { "action": "accept",
                   "source": { "group": { "address-group": "TRUSTED" } },
                   "destination": { "group": { "network-group": "SERVERS" } } },
            "2": { "action": "accept", "protocol": "all",
                   "state": { "established": "enable" } },
            "3": { "action": "accept",
                   "source": { "mac-address": "02:00:00:00:00:09" } },
            "4": { "action": "accept" }
          } } } },
          "interfaces": { "ethernet": { "eth0": {} } }
        }"#;
        let cfg = Unifi.parse(DOC).expect("the document should parse");
        let rule = |i: usize| cfg.rules.iter().find(|r| r.index == i).expect("rule");

        assert!(!rule(1).any_any, "an address-group rule is restricted");
        assert!(
            rule(1).source.as_deref().unwrap_or("").contains("TRUSTED"),
            "the group should be named rather than shown as any: {:?}",
            rule(1).source
        );
        assert!(
            rule(1).destination.as_deref().unwrap_or("").contains("SERVERS"),
            "{:?}",
            rule(1).destination
        );
        assert!(!rule(2).any_any, "a state-restricted rule is not wide open");
        assert!(!rule(3).any_any, "a MAC-restricted rule is not wide open");
        assert!(
            rule(3).source.as_deref().unwrap_or("").contains("02:00:00:00:00:09"),
            "{:?}",
            rule(3).source
        );

        // A rule with nothing narrowing it at all still has to be flagged.
        assert!(rule(4).any_any, "an unrestricted accept is wide open");
    }
}
