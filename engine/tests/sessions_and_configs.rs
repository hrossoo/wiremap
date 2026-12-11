//! End-to-end tests for sessions: adding sources, building the model from all of them,
//! and the configuration-file pipeline.
//!
//! Every credential in the fixtures below is invented. The test that matters most here
//! is the last one: no secret from a configuration file may reach the model.

use std::path::PathBuf;
use wiremap_engine::model::{DeviceType, NameSource, Role};
use wiremap_engine::session::{SourceKind, Store};

/// A Cisco switch configuration. The hash and the type 7 string are not real.
const CISCO: &str = r#"!
version 15.2
service timestamps debug datetime msec
hostname core-sw
!
enable secret 5 $1$abcd$EXAMPLENOTAREALHASH
username netadmin privilege 15 password 7 09461D4A1B5C
!
spanning-tree mode rapid-pvst
!
vlan 10
 name users
!
vlan 20
 name servers
!
interface Vlan10
 description user network
 ip address 192.168.70.1 255.255.255.0
!
interface Vlan20
 description server network
 ip address 192.168.80.1 255.255.255.0
!
interface GigabitEthernet0/1
 description uplink to edge-fw
 switchport mode trunk
!
interface GigabitEthernet0/2
 switchport mode access
 switchport access vlan 10
!
ip route 0.0.0.0 0.0.0.0 192.168.70.254
!
snmp-server community public RO
ip http server
no ip http secure-server
!
line vty 0 4
 transport input telnet ssh
 login
!
end
"#;

/// Each test gets its own data directory so they cannot see each other's sessions.
struct Sandbox {
    dir: PathBuf,
}

impl Sandbox {
    fn new(name: &str) -> Sandbox {
        let dir = std::env::temp_dir().join(format!("wiremap-it-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("WIREMAP_DATA_DIR", &dir);
        Sandbox { dir }
    }

    fn store(&self) -> Store {
        std::env::set_var("WIREMAP_DATA_DIR", &self.dir);
        Store::open().unwrap()
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let p = self.dir.join(name);
        std::fs::write(&p, contents).unwrap();
        p
    }

    fn fixtures(&self) -> PathBuf {
        let d = self.dir.join("fixtures");
        wiremap_engine::fixtures::generate_all(&d).unwrap();
        d
    }
}

/// The data directory is process-wide, so these tests must not run at the same time.
fn lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn a_session_keeps_its_sources_and_rebuilds_its_model() {
    let _g = lock();
    let sb = Sandbox::new("session");
    let store = sb.store();
    let fixtures = sb.fixtures();

    let meta = store.create("Test session").unwrap();
    store
        .add_file_source(&meta.id, &fixtures.join("basic-lan.pcap"), SourceKind::Capture)
        .unwrap();

    let model = store.model(&meta.id, |_| {}).unwrap();
    assert_eq!(model.stats.packets, 30);
    assert_eq!(model.stats.hosts, 6);

    // Reading again must come from the cache and give the same answer.
    let again = store.model(&meta.id, |_| {}).unwrap();
    assert_eq!(again.stats.hosts, model.stats.hosts);

    // And the session must survive being reopened.
    let reopened = store.load_meta(&meta.id).unwrap();
    assert_eq!(reopened.sources.len(), 1);
    assert_eq!(reopened.name, "Test session");
}

#[test]
fn two_captures_of_one_network_resolve_to_one_set_of_devices() {
    let _g = lock();
    let sb = Sandbox::new("twocaps");
    let store = sb.store();
    let fixtures = sb.fixtures();

    let meta = store.create("Two captures").unwrap();
    for f in ["basic-lan.pcap", "mixed-devices.pcap"] {
        store
            .add_file_source(&meta.id, &fixtures.join(f), SourceKind::Capture)
            .unwrap();
    }
    let model = store.model(&meta.id, |_| {}).unwrap();

    // The gateway appears in both captures and must be one host, not two.
    let gateways: Vec<_> = model
        .hosts
        .iter()
        .filter(|h| h.ips.iter().any(|i| i.to_string() == "192.168.70.1"))
        .collect();
    assert_eq!(gateways.len(), 1, "the gateway must not be duplicated");
    assert_eq!(
        gateways[0].sources.len(),
        2,
        "it should record that it was seen in both captures"
    );
    assert_eq!(model.stats.packets, 55);
}

/// Every piece of evidence has to name the file it was counted in. Frame numbers start
/// again at 1 in every capture, so a finding citing "frame 15" without saying which
/// capture points at a different packet in each of them — and the interface, matching on
/// the number alone, showed a credential found in one capture as the evidence for an
/// unrelated packet in another. Found by looking at the running app, not by a test.
#[test]
fn a_finding_names_the_capture_its_evidence_is_in() {
    let _g = lock();
    let sb = Sandbox::new("evidence");
    let store = sb.store();
    let fixtures = sb.fixtures();

    let meta = store.create("Several captures").unwrap();
    let mut ids = Vec::new();
    // basic-lan.pcap holds the credential and is read FIRST here, deliberately: the
    // defect stamped everything with whichever capture was read last, which is invisible
    // if the interesting one happens to be it.
    for f in ["basic-lan.pcap", "mixed-devices.pcap", "file-transfers.pcap"] {
        ids.push(
            store
                .add_file_source(&meta.id, &fixtures.join(f), SourceKind::Capture)
                .unwrap()
                .id,
        );
    }
    let model = store.model(&meta.id, |_| {}).unwrap();

    let known: std::collections::HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
    assert!(
        model.flags.iter().any(|f| !f.frames.is_empty()),
        "these fixtures should raise findings with evidence"
    );
    for f in &model.flags {
        for r in &f.frames {
            assert!(
                known.contains(r.source.as_str()),
                "{} cites frame {} in {:?}, which is not a capture in this session",
                f.rule,
                r.number,
                r.source
            );
        }
        // A finding gathered from two captures names neither rather than one of them.
        if let Some(one) = &f.source {
            assert!(
                f.frames.is_empty() || f.frames.iter().all(|r| &r.source == one),
                "{} is attributed to {one:?} but cites evidence elsewhere",
                f.rule
            );
        }
    }

    // The credential is frame 15 of basic-lan.pcap; frame 15 of the two captures read
    // after it has nothing to do with it.
    let cred = model
        .credentials
        .iter()
        .find(|c| c.protocol.starts_with("HTTP"))
        .expect("the HTTP Basic login should be found");
    assert_eq!(cred.frame, 15);
    assert_eq!(
        &cred.source, &ids[0],
        "a credential belongs to the capture it was read from"
    );
}

#[test]
fn a_configuration_file_is_recognised_when_it_is_added() {
    let _g = lock();
    let sb = Sandbox::new("cfgdetect");
    let store = sb.store();
    let meta = store.create("Config").unwrap();

    let path = sb.write("core-sw.cfg", CISCO);
    let source = store
        .add_file_source(&meta.id, &path, SourceKind::Config)
        .unwrap();
    assert_eq!(source.format.as_deref(), Some("cisco-ios"));
    assert!(source.error.is_none());

    // Something that is not a configuration is reported as such rather than guessed at.
    let junk = sb.write("notes.txt", "milk\neggs\nbread\n");
    let bad = store
        .add_file_source(&meta.id, &junk, SourceKind::Config)
        .unwrap();
    assert!(bad.format.is_none());
    assert!(
        bad.error.as_deref().unwrap_or("").contains("not recognised"),
        "an unrecognised file should say so: {:?}",
        bad.error
    );
}

#[test]
fn a_configuration_puts_its_devices_and_subnets_on_the_map() {
    let _g = lock();
    let sb = Sandbox::new("cfgmap");
    let store = sb.store();
    let meta = store.create("Config only").unwrap();
    let path = sb.write("core-sw.cfg", CISCO);
    store
        .add_file_source(&meta.id, &path, SourceKind::Config)
        .unwrap();

    // With no capture at all, the configuration alone must still draw a network.
    let model = store.model(&meta.id, |_| {}).unwrap();
    assert_eq!(model.devices.len(), 1);
    assert_eq!(model.devices[0].hostname.as_deref(), Some("core-sw"));

    let host = model
        .hosts
        .iter()
        .find(|h| h.label == "core-sw")
        .expect("the configured switch should be on the map");
    assert!(host.names.iter().any(|n| n.source == NameSource::Config));
    assert_eq!(host.packets, 0, "nothing was seen, so nothing is claimed");
    assert!(host.ips.len() >= 2, "both VLAN addresses should be present");

    let cidrs: Vec<&str> = model.subnets.iter().map(|s| s.cidr.as_str()).collect();
    assert!(cidrs.contains(&"192.168.70.0/24"));
    assert!(cidrs.contains(&"192.168.80.0/24"));
}

#[test]
fn a_configured_device_already_seen_in_traffic_becomes_one_asset() {
    let _g = lock();
    let sb = Sandbox::new("cfgmerge");
    let store = sb.store();
    let fixtures = sb.fixtures();
    let meta = store.create("Both").unwrap();

    store
        .add_file_source(&meta.id, &fixtures.join("basic-lan.pcap"), SourceKind::Capture)
        .unwrap();
    let path = sb.write("core-sw.cfg", CISCO);
    store
        .add_file_source(&meta.id, &path, SourceKind::Config)
        .unwrap();

    let model = store.model(&meta.id, |_| {}).unwrap();

    // 192.168.70.1 is the gateway in the capture and Vlan10 in the configuration.
    let matching: Vec<_> = model
        .hosts
        .iter()
        .filter(|h| h.ips.iter().any(|i| i.to_string() == "192.168.70.1"))
        .collect();
    assert_eq!(matching.len(), 1, "it must not appear twice");
    let host = matching[0];
    assert_eq!(host.label, "core-sw", "the configured name should win");
    assert!(host.roles.contains(&Role::Gateway), "what was seen is kept");
    assert!(host.roles.contains(&Role::Switch), "what was configured is added");
    assert!(
        host.ips.iter().any(|i| i.to_string() == "192.168.80.1"),
        "the address only the configuration knew about should be there too"
    );
    assert_eq!(
        host.device_type,
        DeviceType::Gateway,
        "observed behaviour outranks the configuration for the icon"
    );
}

#[test]
fn configuration_findings_are_raised_with_their_evidence() {
    let _g = lock();
    let sb = Sandbox::new("cfgflags");
    let store = sb.store();
    let meta = store.create("Findings").unwrap();
    let path = sb.write("core-sw.cfg", CISCO);
    store
        .add_file_source(&meta.id, &path, SourceKind::Config)
        .unwrap();

    let model = store.model(&meta.id, |_| {}).unwrap();
    let rules: Vec<&str> = model.flags.iter().map(|f| f.rule.as_str()).collect();

    for want in [
        "config-telnet-enabled",
        "config-default-snmp-community",
        "config-weak-password-storage",
        "config-http-management",
        "config-trunk-all-vlans",
    ] {
        assert!(rules.contains(&want), "{want} should have been raised, got {rules:?}");
    }

    // This configuration has a default route, so that rule must stay quiet.
    assert!(!rules.contains(&"config-no-default-route"));

    for f in model.flags.iter().filter(|f| f.rule.starts_with("config-")) {
        assert!(!f.detail.is_empty(), "{} needs an explanation", f.rule);
    }
}

#[test]
fn no_secret_from_a_configuration_file_reaches_the_model() {
    let _g = lock();
    let sb = Sandbox::new("cfgsecret");
    let store = sb.store();
    let meta = store.create("Secrets").unwrap();
    let path = sb.write("core-sw.cfg", CISCO);
    store
        .add_file_source(&meta.id, &path, SourceKind::Config)
        .unwrap();

    let model = store.model(&meta.id, |_| {}).unwrap();
    let json = serde_json::to_string(&model).unwrap();

    for secret in [
        "EXAMPLENOTAREALHASH",
        "$1$abcd$",
        "09461D4A1B5C",
        // The community string is evidence that one exists, never the value.
        "\"public\"",
    ] {
        assert!(
            !json.contains(secret),
            "{secret:?} leaked into the model; a configuration's credentials must never be stored"
        );
    }

    // The model written to disk must be clean too, since that file persists.
    let cached = std::fs::read_to_string(sb.dir.join("sessions").join(&meta.id).join("model.json"))
        .unwrap();
    assert!(!cached.contains("09461D4A1B5C"));
}

#[test]
fn removing_a_source_rebuilds_the_model_without_it() {
    let _g = lock();
    let sb = Sandbox::new("remove");
    let store = sb.store();
    let fixtures = sb.fixtures();
    let meta = store.create("Removal").unwrap();

    let a = store
        .add_file_source(&meta.id, &fixtures.join("basic-lan.pcap"), SourceKind::Capture)
        .unwrap();
    store
        .add_file_source(&meta.id, &fixtures.join("mixed-devices.pcap"), SourceKind::Capture)
        .unwrap();
    assert_eq!(store.model(&meta.id, |_| {}).unwrap().stats.packets, 55);

    store.remove_source(&meta.id, &a.id).unwrap();
    let after = store.model(&meta.id, |_| {}).unwrap();
    assert_eq!(after.stats.packets, 25, "the removed capture must be gone");
    assert!(!sb
        .dir
        .join("sessions")
        .join(&meta.id)
        .join("sources")
        .join(&a.id)
        .exists());
}

#[test]
fn two_captures_of_the_same_network_are_scored_as_overlapping() {
    let _g = lock();
    let sb = Sandbox::new("overlap");
    let store = sb.store();
    let fixtures = sb.fixtures();

    let same_a = store.create("A").unwrap();
    store
        .add_file_source(&same_a.id, &fixtures.join("basic-lan.pcap"), SourceKind::Capture)
        .unwrap();
    let same_b = store.create("B").unwrap();
    store
        .add_file_source(&same_b.id, &fixtures.join("mixed-devices.pcap"), SourceKind::Capture)
        .unwrap();
    // A different site: different hardware, different addressing.
    let other = store.create("C").unwrap();
    store
        .add_file_source(&other.id, &fixtures.join("other-network.pcap"), SourceKind::Capture)
        .unwrap();

    // Build all three so the comparison has something to read.
    for id in [&same_a.id, &same_b.id, &other.id] {
        store.model(id, |_| {}).unwrap();
    }

    // These two share the gateway's MAC address and its subnet.
    let related = store.overlap(&same_a.id, &same_b.id).unwrap();
    assert!(related.shared_macs >= 1, "they share the gateway");
    assert!(
        related.score > 0.0,
        "two captures of one network should score above nothing"
    );
    assert!(!related.reasons.is_empty());

    // Scoring must be able to say "no" as well as "yes".
    let unrelated = store.overlap(&same_a.id, &other.id).unwrap();
    assert_eq!(unrelated.shared_macs, 0, "they have no hardware in common");
    assert!(
        unrelated.score < related.score,
        "an unrelated capture should score lower: {} vs {}",
        unrelated.score,
        related.score
    );
    assert!(
        unrelated.score < 0.1,
        "a capture of a different site should score near nothing, got {}",
        unrelated.score
    );
}

#[test]
fn devices_are_classified_from_how_they_behave_and_what_they_call_themselves() {
    let _g = lock();
    let sb = Sandbox::new("kinds");
    let store = sb.store();
    let fixtures = sb.fixtures();
    let meta = store.create("Kinds").unwrap();
    store
        .add_file_source(&meta.id, &fixtures.join("mixed-devices.pcap"), SourceKind::Capture)
        .unwrap();

    let model = store.model(&meta.id, |_| {}).unwrap();
    let kind = |label: &str| {
        model
            .hosts
            .iter()
            .find(|h| h.label == label)
            .unwrap_or_else(|| panic!("no host called {label}"))
            .device_type
    };

    assert_eq!(kind("ada-macbook"), DeviceType::Laptop);
    assert_eq!(kind("ada-iphone"), DeviceType::Phone);
    assert_eq!(kind("office-printer"), DeviceType::Printer);
    assert_eq!(kind("diskstation"), DeviceType::Nas);
    assert_eq!(kind("front-door-cam"), DeviceType::Camera);
    assert_eq!(kind("living-room-appletv"), DeviceType::MediaDevice);

    // Every classification must be able to explain itself.
    for h in &model.hosts {
        assert!(
            h.device_type_reason.as_deref().unwrap_or("").len() > 3,
            "{} was classified with no reason",
            h.label
        );
    }
}

#[test]
fn the_timeline_covers_every_capture_in_the_session() {
    let _g = lock();
    let sb = Sandbox::new("timeline");
    let store = sb.store();
    let fixtures = sb.fixtures();
    let meta = store.create("Timeline").unwrap();

    // These two fixtures are recorded over half an hour apart, and the later one is
    // added first. The timeline must still start at the earlier capture.
    store
        .add_file_source(&meta.id, &fixtures.join("mixed-devices.pcap"), SourceKind::Capture)
        .unwrap();
    store
        .add_file_source(&meta.id, &fixtures.join("basic-lan.pcap"), SourceKind::Capture)
        .unwrap();

    let model = store.model(&meta.id, |_| {}).unwrap();
    let t = &model.timeline;

    assert!(
        t.buckets > 1,
        "a session spanning two captures needs more than one bucket, got {}",
        t.buckets
    );
    assert!(t.bucket_secs > 0.0);
    assert!(!t.by_app.is_empty(), "the swimlanes should have something in them");

    // Bucket zero belongs to the earlier capture, whichever order they were added in.
    assert!(
        model.start <= 1_765_000_001.0,
        "the timeline should start at the earlier capture, not the one added first"
    );
    assert!(model.end > model.start);

    // Every byte must land somewhere on the timeline.
    let charted: u64 = t.total.iter().map(|(_, v)| v).sum();
    assert_eq!(charted, model.stats.bytes);

    // And the traffic must be spread, not piled into bucket zero.
    let used: Vec<u32> = t.total.iter().map(|(b, _)| *b).collect();
    assert!(
        used.iter().max() > used.iter().min(),
        "both captures should occupy different parts of the timeline: {used:?}"
    );
}

#[test]
fn a_packet_summary_never_hands_over_a_credential() {
    let _g = lock();
    let sb = Sandbox::new("packetsecret");
    let store = sb.store();
    let fixtures = sb.fixtures();
    let meta = store.create("Packets").unwrap();
    let source = store
        .add_file_source(&meta.id, &fixtures.join("basic-lan.pcap"), SourceKind::Capture)
        .unwrap();

    let path = store.path_of(&meta.id, &source).unwrap();
    // Stream 1 is the FTP conversation, which carries USER and PASS in clear text.
    let rows = wiremap_engine::ingest::packet_rows(&path, "tcp.stream==1", 100, 0).unwrap();
    assert!(!rows.is_empty(), "the conversation should have packets");

    let all: String = rows.iter().map(|r| r.info.clone()).collect::<Vec<_>>().join(" ");
    assert!(
        !all.contains("fixture-password"),
        "the packet list must not reveal a credential: {all}"
    );
    assert!(
        all.contains("PASS"),
        "it should still be clear that a password was sent: {all}"
    );
}

/// The session list can be arranged by hand, by dragging rows. These are the rules that
/// arrangement follows, which are the ones easy to get wrong: a session nobody has placed
/// has to stay where the date put it rather than falling to the bottom of an old
/// arrangement, and a deleted session has to drop out without leaving a hole or needing
/// anything tidied up.
#[test]
fn a_hand_made_order_for_the_session_list_is_kept() {
    let _g = lock();
    let sb = Sandbox::new("order");
    let store = sb.store();

    let a = store.create("first made").unwrap();
    let b = store.create("second made").unwrap();
    let c = store.create("third made").unwrap();

    let names = |s: &Store| {
        s.list()
            .unwrap()
            .into_iter()
            .map(|x| x.meta.name)
            .collect::<Vec<_>>()
    };

    // With nothing arranged, all three are listed and none is lost. Which order they come
    // in is not asserted here: they were made within the same second, and the date they
    // are sorted by is only stored to the second, so all three are tied and the order is
    // whatever reading the directory happened to give.
    assert_eq!(names(&store).len(), 3);

    // Arranged by hand, oldest first.
    store
        .save_order(&[a.id.clone(), b.id.clone(), c.id.clone()])
        .unwrap();
    assert_eq!(names(&store), vec!["first made", "second made", "third made"]);

    // A session made after the arrangement has not been placed in it, so it belongs at
    // the top where a new session is looked for, not at the end.
    let _d = store.create("made afterwards").unwrap();
    assert_eq!(
        names(&store),
        vec!["made afterwards", "first made", "second made", "third made"]
    );

    // Deleting one in the middle leaves the rest in order.
    store.delete(&b.id).unwrap();
    assert_eq!(
        names(&store),
        vec!["made afterwards", "first made", "third made"]
    );

    // An id that names nothing, and a repeat, are not stored.
    let kept = store
        .save_order(&[
            c.id.clone(),
            "s-does-not-exist".to_string(),
            c.id.clone(),
            a.id.clone(),
        ])
        .unwrap();
    assert_eq!(kept, vec![c.id.clone(), a.id.clone()]);
    assert_eq!(names(&store), vec!["made afterwards", "third made", "first made"]);

    // The order is a file in the directory the sessions are folders in, so listing must
    // not mistake it for a session.
    assert_eq!(store.list().unwrap().len(), 3, "the order file is not a session");
}
