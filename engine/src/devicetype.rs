//! Working out what kind of thing each device is.
//!
//! Nothing on the wire announces "I am a printer". The kind is inferred from several
//! weak signals — the ports a host answers on, the vendor who made its network card, the
//! name it gave DHCP, the software it identifies as — and weak signals disagree. So the
//! rules are ordered by how much they can be trusted: a device whose configuration file
//! we hold is known, a device answering on a printing port is nearly certain, a device
//! merely built by a printer manufacturer is a guess.
//!
//! Every guess carries its reason, so the interface can say why it drew what it drew and
//! a wrong icon is a correctable observation rather than a mystery.

use crate::model::{DeviceType, Host, Role};

/// A classification and the evidence behind it.
pub struct Verdict {
    pub kind: DeviceType,
    pub reason: String,
}

/// Ports that identify a service strongly enough to name the device.
fn from_ports(host: &Host) -> Option<Verdict> {
    let has = |p: u16| host.listening_ports.contains(&p);
    // Printing protocols: IPP, raw JetDirect, LPD.
    if has(631) || has(9100) || has(515) {
        return Some(Verdict {
            kind: DeviceType::Printer,
            reason: "it answers on a printing port".into(),
        });
    }
    // RTSP and the ONVIF discovery port are cameras far more often than anything else.
    if has(554) || has(3702) {
        return Some(Verdict {
            kind: DeviceType::Camera,
            reason: "it answers on a video streaming port".into(),
        });
    }
    // SMB or AFP plus iSCSI or a NAS management port.
    if (has(445) || has(139) || has(548)) && (has(5000) || has(5001) || has(3260)) {
        return Some(Verdict {
            kind: DeviceType::Nas,
            reason: "it offers file sharing and storage management".into(),
        });
    }
    if has(5060) || has(5061) {
        return Some(Verdict {
            kind: DeviceType::VoipPhone,
            reason: "it answers on a SIP telephony port".into(),
        });
    }
    if has(3389) {
        return Some(Verdict {
            kind: DeviceType::Workstation,
            reason: "it accepts Windows remote desktop connections".into(),
        });
    }
    if has(445) || has(139) || has(548) || has(2049) {
        return Some(Verdict {
            kind: DeviceType::Nas,
            reason: "it offers file sharing".into(),
        });
    }
    None
}

/// Manufacturers whose network cards nearly always sit inside one kind of thing.
fn from_vendor(vendor: &str) -> Option<Verdict> {
    let v = vendor.to_ascii_lowercase();
    let matches = |needles: &[&str]| needles.iter().any(|n| v.contains(n));

    if matches(&["hikvision", "dahua", "axis comm", "reolink", "amcrest", "uniview"]) {
        return Some(Verdict {
            kind: DeviceType::Camera,
            reason: format!("{vendor} makes cameras"),
        });
    }
    if matches(&["synology", "qnap", "western digital", "drobo", "terramaster"]) {
        return Some(Verdict {
            kind: DeviceType::Nas,
            reason: format!("{vendor} makes network storage"),
        });
    }
    if matches(&["brother", "canon", "epson", "lexmark", "kyocera", "zebra tech", "ricoh", "xerox"])
    {
        return Some(Verdict {
            kind: DeviceType::Printer,
            reason: format!("{vendor} makes printers"),
        });
    }
    if matches(&["ubiquiti", "aruba", "ruckus", "mikrotik", "tp-link", "netgear", "zyxel"]) {
        return Some(Verdict {
            kind: DeviceType::AccessPoint,
            reason: format!("{vendor} makes network equipment"),
        });
    }
    if matches(&["cisco", "juniper", "arista", "extreme net", "fortinet", "palo alto"]) {
        return Some(Verdict {
            kind: DeviceType::Switch,
            reason: format!("{vendor} makes network equipment"),
        });
    }
    if matches(&["sonos", "roku", "vizio", "nvidia", "amazon tech", "google, inc"]) {
        return Some(Verdict {
            kind: DeviceType::MediaDevice,
            reason: format!("{vendor} makes media devices"),
        });
    }
    if matches(&["raspberry", "espressif", "tuya", "shelly", "sonoff", "signify", "philips light"])
    {
        return Some(Verdict {
            kind: DeviceType::IoT,
            reason: format!("{vendor} makes small connected devices"),
        });
    }
    if matches(&["sony interactive", "nintendo", "microsoft"]) && v.contains("interactive") {
        return Some(Verdict {
            kind: DeviceType::GameConsole,
            reason: format!("{vendor} makes games consoles"),
        });
    }
    if matches(&["vmware", "xensource", "parallels", "proxmox", "qemu", "oracle virt"]) {
        return Some(Verdict {
            kind: DeviceType::VirtualMachine,
            reason: "its MAC address belongs to virtualisation software".into(),
        });
    }
    None
}

/// What a device calls itself, which is often the clearest signal of all.
fn from_name(names: &str) -> Option<Verdict> {
    let n = names.to_ascii_lowercase();
    // The matched word is returned so the reason can quote it back.
    fn has<'a>(haystack: &str, needles: &[&'a str]) -> Option<&'a str> {
        needles.iter().find(|x| haystack.contains(**x)).copied()
    }
    let has = |needles: &[&'static str]| has(&n, needles);

    if let Some(w) = has(&["iphone", "ipad", "android", "pixel", "galaxy", "oneplus"]) {
        return Some(Verdict {
            kind: DeviceType::Phone,
            reason: format!("its name contains \"{w}\""),
        });
    }
    if let Some(w) = has(&["macbook", "laptop", "thinkpad", "notebook", "xps"]) {
        return Some(Verdict {
            kind: DeviceType::Laptop,
            reason: format!("its name contains \"{w}\""),
        });
    }
    if let Some(w) = has(&["imac", "desktop", "workstation", "-pc", "mac-mini", "macmini"]) {
        return Some(Verdict {
            kind: DeviceType::Workstation,
            reason: format!("its name contains \"{w}\""),
        });
    }
    if let Some(w) = has(&["printer", "officejet", "laserjet", "envy", "deskjet", "mfc-"]) {
        return Some(Verdict {
            kind: DeviceType::Printer,
            reason: format!("its name contains \"{w}\""),
        });
    }
    if let Some(w) = has(&["nas", "synology", "diskstation", "truenas", "unraid", "freenas"]) {
        return Some(Verdict {
            kind: DeviceType::Nas,
            reason: format!("its name contains \"{w}\""),
        });
    }
    if let Some(w) = has(&["appletv", "apple-tv", "chromecast", "firetv", "roku", "shield", "sonos"])
    {
        return Some(Verdict {
            kind: DeviceType::MediaDevice,
            reason: format!("its name contains \"{w}\""),
        });
    }
    if let Some(w) = has(&["switch", "sw-", "-sw", "catalyst", "procurve"]) {
        return Some(Verdict {
            kind: DeviceType::Switch,
            reason: format!("its name contains \"{w}\""),
        });
    }
    if let Some(w) = has(&["firewall", "fw-", "-fw", "pfsense", "opnsense", "fortigate"]) {
        return Some(Verdict {
            kind: DeviceType::Firewall,
            reason: format!("its name contains \"{w}\""),
        });
    }
    if let Some(w) = has(&["router", "gateway", "gw-", "-gw", "edgerouter", "openwrt"]) {
        return Some(Verdict {
            kind: DeviceType::Router,
            reason: format!("its name contains \"{w}\""),
        });
    }
    if let Some(w) = has(&["ap-", "-ap", "access-point", "accesspoint", "unifi", "wifi", "wap"]) {
        return Some(Verdict {
            kind: DeviceType::AccessPoint,
            reason: format!("its name contains \"{w}\""),
        });
    }
    if let Some(w) = has(&["camera", "cam-", "-cam", "doorbell", "ipcam"]) {
        return Some(Verdict {
            kind: DeviceType::Camera,
            reason: format!("its name contains \"{w}\""),
        });
    }
    if let Some(w) = has(&["server", "srv", "-vm", "vm-", "proxmox", "esxi", "docker"]) {
        return Some(Verdict {
            kind: DeviceType::Server,
            reason: format!("its name contains \"{w}\""),
        });
    }
    if let Some(w) = has(&["playstation", "xbox", "nintendo", "steamdeck"]) {
        return Some(Verdict {
            kind: DeviceType::GameConsole,
            reason: format!("its name contains \"{w}\""),
        });
    }
    if let Some(w) = has(&["thermostat", "bulb", "plug", "sensor", "echo", "nest", "hue"]) {
        return Some(Verdict {
            kind: DeviceType::IoT,
            reason: format!("its name contains \"{w}\""),
        });
    }
    None
}

/// What the operating system hint and DHCP vendor class suggest.
fn from_software(host: &Host) -> Option<Verdict> {
    if let Some(class) = &host.dhcp_vendor {
        let c = class.to_ascii_lowercase();
        if c.starts_with("msft") {
            return Some(Verdict {
                kind: DeviceType::Workstation,
                reason: "it identified itself to DHCP as Windows".into(),
            });
        }
        if c.contains("android") {
            return Some(Verdict {
                kind: DeviceType::Phone,
                reason: "it identified itself to DHCP as Android".into(),
            });
        }
        if c.contains("udhcp") || c.contains("dhcpcd") || c.contains("busybox") {
            return Some(Verdict {
                kind: DeviceType::IoT,
                reason: "its DHCP client is one used by small embedded devices".into(),
            });
        }
    }
    for ua in &host.user_agents {
        let u = ua.to_ascii_lowercase();
        if u.contains("iphone") {
            return Some(Verdict {
                kind: DeviceType::Phone,
                reason: "its web requests identify an iPhone".into(),
            });
        }
        if u.contains("android") {
            return Some(Verdict {
                kind: DeviceType::Phone,
                reason: "its web requests identify an Android device".into(),
            });
        }
        if u.contains("macintosh") || u.contains("windows nt") || u.contains("x11") {
            return Some(Verdict {
                kind: DeviceType::Workstation,
                reason: "its web requests identify a desktop browser".into(),
            });
        }
    }
    None
}

/// Classifies one host.
pub fn classify(host: &Host) -> Verdict {
    // A device out on the internet is a service somewhere else; nothing here can tell
    // what kind of machine it runs on, and pretending otherwise would be invention.
    if host.external {
        return Verdict {
            kind: DeviceType::Internet,
            reason: "it is a public address out on the internet".into(),
        };
    }

    // Roles come first when they are unambiguous: these are observed behaviour, not
    // inference from a name or a vendor.
    if host.roles.contains(&Role::Gateway) {
        return Verdict {
            kind: DeviceType::Gateway,
            reason: "traffic leaving this network went through it".into(),
        };
    }

    // A device whose configuration file we hold is not guessed at.
    let from_config = host.names.iter().any(|n| n.source == crate::model::NameSource::Config);
    if from_config {
        if host.roles.contains(&Role::Router) {
            return Verdict {
                kind: DeviceType::Router,
                reason: "its configuration shows it routing between subnets".into(),
            };
        }
        if host.roles.contains(&Role::Switch) {
            return Verdict {
                kind: DeviceType::Switch,
                reason: "its configuration shows switch ports and VLANs".into(),
            };
        }
    }

    // A name the device chose for itself beats a guess from its manufacturer.
    let names: String = host
        .names
        .iter()
        .map(|n| n.name.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    if let Some(v) = from_name(&names) {
        return v;
    }

    // Answering on a service port is strong evidence about what it does.
    if let Some(v) = from_ports(host) {
        return v;
    }

    if host.roles.contains(&Role::Router) {
        return Verdict {
            kind: DeviceType::Router,
            reason: "it forwarded traffic for other networks".into(),
        };
    }

    if let Some(v) = from_software(host) {
        return v;
    }

    if let Some(vendor) = &host.vendor {
        if let Some(v) = from_vendor(vendor) {
            return v;
        }
    }

    // Apple is deliberately low down: it makes phones, laptops, desktops and set-top
    // boxes, so on its own it says very little.
    if let Some(vendor) = &host.vendor {
        if vendor.to_ascii_lowercase().contains("apple") {
            return Verdict {
                kind: DeviceType::Laptop,
                reason: format!("{vendor} made its network card, which is a weak hint"),
            };
        }
    }

    if host.roles.contains(&Role::Server) || !host.listening_ports.is_empty() {
        return Verdict {
            kind: DeviceType::Server,
            reason: "it answered connections on a port".into(),
        };
    }
    if host.roles.contains(&Role::Client) {
        return Verdict {
            kind: DeviceType::Workstation,
            reason: "it opened connections but answered none".into(),
        };
    }

    Verdict {
        kind: DeviceType::Unknown,
        reason: "nothing in the capture said what kind of device this is".into(),
    }
}

/// Classifies every host in a model.
pub fn annotate(model: &mut crate::model::Model) {
    for host in &mut model.hosts {
        let v = classify(host);
        host.device_type = v.kind;
        host.device_type_reason = Some(v.reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HostName, NameSource};

    fn host() -> Host {
        Host {
            id: "h".into(),
            mac: None,
            vendor: None,
            ips: Vec::new(),
            domain: None,
            zone: None,
            names: Vec::new(),
            label: "h".into(),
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
            user_agents: Vec::new(),
            place: None,
            device_type: DeviceType::Unknown,
            device_type_reason: None,
            sources: Vec::new(),
        }
    }

    fn named(name: &str, source: NameSource) -> Host {
        Host {
            names: vec![HostName {
                name: name.into(),
                source,
            }],
            ..host()
        }
    }

    #[test]
    fn the_gateway_is_recognised_from_what_it_did_not_what_it_is_called() {
        let h = Host {
            roles: vec![Role::Gateway],
            vendor: Some("Brother Industries".into()),
            ..host()
        };
        // Observed behaviour must beat a vendor guess, however suggestive the vendor is.
        assert_eq!(classify(&h).kind, DeviceType::Gateway);
    }

    #[test]
    fn an_internet_host_is_never_guessed_at() {
        let h = Host {
            external: true,
            listening_ports: vec![9100],
            ..host()
        };
        assert_eq!(classify(&h).kind, DeviceType::Internet);
    }

    #[test]
    fn printing_ports_identify_a_printer() {
        let h = Host {
            listening_ports: vec![9100, 631],
            ..host()
        };
        let v = classify(&h);
        assert_eq!(v.kind, DeviceType::Printer);
        assert!(v.reason.contains("printing"));
    }

    #[test]
    fn file_sharing_with_storage_management_identifies_a_nas() {
        let h = Host {
            listening_ports: vec![445, 5000],
            ..host()
        };
        assert_eq!(classify(&h).kind, DeviceType::Nas);
        // File sharing on its own is weaker, but still points at storage.
        let h = Host {
            listening_ports: vec![445],
            ..host()
        };
        assert_eq!(classify(&h).kind, DeviceType::Nas);
    }

    #[test]
    fn a_device_names_itself_more_reliably_than_its_vendor_does() {
        let h = Host {
            vendor: Some("Cisco Systems".into()),
            ..named("ada-iphone", NameSource::Dhcp)
        };
        assert_eq!(classify(&h).kind, DeviceType::Phone);
    }

    #[test]
    fn names_cover_the_usual_kinds() {
        for (name, want) in [
            ("ada-macbook", DeviceType::Laptop),
            ("office-printer", DeviceType::Printer),
            ("diskstation", DeviceType::Nas),
            ("sw-floor2", DeviceType::Switch),
            ("edge-fw", DeviceType::Firewall),
            ("ap-lobby", DeviceType::AccessPoint),
            ("front-door-cam", DeviceType::Camera),
            ("build-server", DeviceType::Server),
            ("living-room-appletv", DeviceType::MediaDevice),
            ("playstation-5", DeviceType::GameConsole),
        ] {
            assert_eq!(
                classify(&named(name, NameSource::Dhcp)).kind,
                want,
                "{name} should be {want:?}"
            );
        }
    }

    #[test]
    fn a_configured_switch_is_known_rather_than_guessed() {
        let h = Host {
            roles: vec![Role::Switch],
            ..named("core-sw", NameSource::Config)
        };
        let v = classify(&h);
        assert_eq!(v.kind, DeviceType::Switch);
        assert!(v.reason.contains("configuration"), "the reason should say so");
    }

    #[test]
    fn the_dhcp_vendor_class_identifies_windows_and_android() {
        let h = Host {
            dhcp_vendor: Some("MSFT 5.0".into()),
            ..host()
        };
        assert_eq!(classify(&h).kind, DeviceType::Workstation);
        let h = Host {
            dhcp_vendor: Some("android-dhcp-14".into()),
            ..host()
        };
        assert_eq!(classify(&h).kind, DeviceType::Phone);
    }

    #[test]
    fn apple_alone_is_treated_as_a_weak_hint() {
        let h = Host {
            vendor: Some("Apple, Inc.".into()),
            ..host()
        };
        let v = classify(&h);
        assert_eq!(v.kind, DeviceType::Laptop);
        assert!(
            v.reason.contains("weak"),
            "the reason must admit how little this says: {}",
            v.reason
        );
    }

    #[test]
    fn a_host_with_no_evidence_is_left_unknown_rather_than_invented() {
        let v = classify(&host());
        assert_eq!(v.kind, DeviceType::Unknown);
        assert!(!v.reason.is_empty());
    }

    #[test]
    fn every_verdict_explains_itself() {
        let cases = [
            host(),
            Host { external: true, ..host() },
            Host { roles: vec![Role::Gateway], ..host() },
            Host { listening_ports: vec![9100], ..host() },
            named("ada-iphone", NameSource::Dhcp),
        ];
        for h in cases {
            let v = classify(&h);
            assert!(!v.reason.is_empty(), "{:?} came with no reason", v.kind);
        }
    }
}
