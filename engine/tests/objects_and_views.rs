//! The views added for inspecting a capture: the files that crossed the network, the
//! packet inspector, the protocol groups and the zones.
//!
//! These run against the synthetic captures, whose contents are known exactly, so they
//! assert names, sizes, digests and directions rather than ranges.

use std::path::{Path, PathBuf};
use wiremap_engine::objects::{Direction, HostIndex, Transfer};
use wiremap_engine::{ingest, objects, tools};

fn fixtures() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wiremap-objects-{}", std::process::id()));
    wiremap_engine::fixtures::generate_all(&dir).expect("fixtures should generate");
    dir
}

fn cache(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wiremap-objcache-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn load(path: &Path) -> wiremap_engine::model::Model {
    ingest::ingest_file(path, "test-source", |_| {}).expect("capture should ingest")
}

fn find<'a>(ts: &'a [Transfer], name: &str) -> &'a Transfer {
    ts.iter().find(|t| t.name == name).unwrap_or_else(|| {
        panic!(
            "no transfer named {name}; found {:?}",
            ts.iter().map(|t| &t.name).collect::<Vec<_>>()
        )
    })
}

/// The one test that matters most for the files view: which way each file went.
#[test]
fn every_file_in_the_capture_is_found_with_the_direction_it_travelled() {
    if tools::tshark().is_err() {
        eprintln!("skipped: tshark is not installed");
        return;
    }
    let dir = fixtures();
    let capture = dir.join("file-transfers.pcap");
    let model = load(&capture);
    let hosts = HostIndex::of(&model);
    let report = objects::report(&capture, "test-source", &cache("dirs"), &hosts, false)
        .expect("the files should be read");

    assert!(!report.extraction_skipped, "a small capture is extracted at once");
    // Name them: an unmatched file means tshark carved bytes that no transfer record
    // could be tied to, and the count alone does not say which, or what it was offered.
    assert_eq!(
        report.unmatched,
        0,
        "every extracted file matched a transfer; unmatched: {:?}, all transfers: {:?}",
        report
            .transfers
            .iter()
            .filter(|t| t.direction == Direction::Unknown)
            .map(|t| (&t.protocol, &t.name))
            .collect::<Vec<_>>(),
        report
            .transfers
            .iter()
            .map(|t| (&t.protocol, &t.name, t.frame))
            .collect::<Vec<_>>(),
    );

    // A download arrives.
    let png = find(&report.transfers, "logo.png");
    assert_eq!(png.direction, Direction::In, "the image was downloaded");
    assert_eq!(png.protocol, "HTTP");
    assert_eq!(png.content_type.as_deref(), Some("image/png"));
    assert_eq!(png.bytes, Some(69), "the reassembled PNG is 69 bytes");
    assert_eq!(png.sniffed.as_deref(), Some("PNG image"));
    assert!(!png.size_from_header, "the size came from the bytes themselves");

    // An upload leaves.
    let csv = find(&report.transfers, "upload");
    assert_eq!(csv.direction, Direction::Out, "the spreadsheet left the network");
    assert_eq!(csv.operation, "POST upload");
    assert_eq!(csv.content_type.as_deref(), Some("text/csv"));
    assert_eq!(csv.sniffed.as_deref(), Some("text"));

    // An FTP store leaves, and is flagged as an archive worth a look.
    let zip = find(&report.transfers, "quarterly-export.zip");
    assert_eq!(zip.direction, Direction::Out);
    assert_eq!(zip.protocol, "FTP");
    assert_eq!(zip.operation, "STOR");
    assert_eq!(zip.sniffed.as_deref(), Some("ZIP archive or Office document"));
    assert!(
        zip.notable.as_deref().unwrap_or("").contains("archive"),
        "an archive leaving the network is worth a remark: {:?}",
        zip.notable
    );

    // And a configuration pushed between two devices here stays inside.
    let cfg = find(&report.transfers, "switch-config.cfg");
    assert_eq!(cfg.direction, Direction::Internal);
    assert_eq!(cfg.protocol, "TFTP");
    assert_eq!(cfg.operation, "write");

    // One transfer, not one per packet. Wireshark repeats the file name on the data and
    // acknowledgement packets of a TFTP transfer, and taking each of those for another
    // transfer reported this one file four times, three of them in the wrong direction.
    let tftp: Vec<&Transfer> = report
        .transfers
        .iter()
        .filter(|t| t.protocol == "TFTP")
        .collect();
    assert_eq!(
        tftp.len(),
        1,
        "the capture holds one TFTP transfer, found {:?}",
        tftp.iter().map(|t| (&t.operation, t.direction)).collect::<Vec<_>>()
    );

    // Both ends of every transfer are named as hosts, so the view can link to them.
    for t in [png, csv, zip, cfg] {
        assert!(
            t.from_host.is_some() || t.to_host.is_some(),
            "{} has neither end bound to a host",
            t.name
        );
    }
}

#[test]
fn an_extracted_file_is_identified_by_digest_and_can_be_fetched_again() {
    if tools::tshark().is_err() {
        eprintln!("skipped: tshark is not installed");
        return;
    }
    let dir = fixtures();
    let capture = dir.join("file-transfers.pcap");
    let model = load(&capture);
    let cache_dir = cache("digest");
    let report = objects::report(
        &capture,
        "test-source",
        &cache_dir,
        &HostIndex::of(&model),
        false,
    )
    .expect("the files should be read");

    let png = find(&report.transfers, "logo.png");
    let file = png.file.as_deref().expect("the image was extracted");
    assert_eq!(file, "http/logo.png");

    let path = objects::resolve(&cache_dir, file).expect("the file resolves inside the session");
    let bytes = std::fs::read(&path).expect("the file reads");
    assert_eq!(bytes.len(), 69);
    assert!(bytes.starts_with(b"\x89PNG"), "the bytes are the image itself");
    assert_eq!(
        png.sha256.as_deref(),
        Some(wiremap_engine::hash::sha256_hex(&bytes).as_str()),
        "the digest in the listing is the digest of the file"
    );

    // A second run reuses what was extracted rather than reading the capture again.
    let again = objects::report(
        &capture,
        "test-source",
        &cache_dir,
        &HostIndex::of(&model),
        false,
    )
    .expect("the second read should work");
    assert_eq!(again.extracted, report.extracted);
    assert_eq!(
        find(&again.transfers, "logo.png").sha256,
        png.sha256,
        "the same file, the same digest"
    );

    // And asking for it afresh does read the capture again. `force` used to be ignored
    // once anything had been extracted, so the interface's "Re-extract" button handed
    // back the same files and called them newly carved.
    //
    // Removing one of the extracted files first is what tells the two apart: a real
    // re-extraction writes it again, while listing the folder can only report it gone.
    // The count has to be the same afterwards too — a second pass into a folder it had
    // not cleared would leave both `logo.png` and `logo(1).png` and report twice as many.
    std::fs::remove_file(&path).expect("the extracted image should be removable");
    let forced = objects::report(
        &capture,
        "test-source",
        &cache_dir,
        &HostIndex::of(&model),
        true,
    )
    .expect("a forced read should work");
    assert_eq!(
        forced.extracted, report.extracted,
        "re-extracting must replace the files, not add to them"
    );
    assert_eq!(
        forced.unmatched, report.unmatched,
        "and must not leave extra files with nothing to match"
    );
    let forced_png = find(&forced.transfers, "logo.png");
    assert_eq!(forced_png.file.as_deref(), Some("http/logo.png"));
    assert_eq!(forced_png.sha256, png.sha256, "the bytes are the same bytes");
    assert_eq!(
        std::fs::read(objects::resolve(&cache_dir, "http/logo.png").unwrap())
            .unwrap()
            .len(),
        69,
        "the file was written again, not merely listed"
    );
}

#[test]
fn the_inspector_shows_a_packets_fields_and_withholds_its_credential() {
    if tools::tshark().is_err() {
        eprintln!("skipped: tshark is not installed");
        return;
    }
    let dir = fixtures();
    let capture = dir.join("basic-lan.pcap");

    // Frame 15 of this fixture is the HTTP request carrying a Basic login.
    let detail = ingest::packet_detail(&capture, 15, false, false).expect("the packet reads");
    assert_eq!(detail.frame, 15);
    assert!(
        detail.protocols.contains(&"http".to_string()),
        "the protocol stack is reported: {:?}",
        detail.protocols
    );
    let tops: Vec<&str> = detail.tree.iter().map(|n| n.text.as_str()).collect();
    assert!(tops.iter().any(|t| t.starts_with("Frame 15")), "{tops:?}");
    assert!(
        tops.iter().any(|t| t.contains("Hypertext")),
        "the HTTP layer is in the tree: {tops:?}"
    );

    let flat = format!("{:?}", detail.tree);
    assert!(!flat.contains("fixture-password"), "the password is in the tree");
    assert!(
        !flat.contains("ZGVtby11c2Vy"),
        "the encoded credential is in the tree"
    );
    assert!(detail.redactions > 0, "something was redacted");
    assert!(detail.bytes.is_none(), "the bytes were not asked for");

    // This packet's bytes hold the same credential the tree just hid, so asking for the
    // bytes alone does not hand it over.
    let with_bytes = ingest::packet_detail(&capture, 15, true, false).expect("the packet reads");
    assert!(with_bytes.bytes.is_none(), "a secret is in those bytes");
    assert!(with_bytes.bytes_withheld, "and the reply says so");
    assert!(
        !format!("{with_bytes:?}").contains("fixture-password"),
        "the password is not anywhere in the reply"
    );

    // An ordinary packet still shows its bytes, as blocks of hex.
    let plain = ingest::packet_detail(&capture, 1, true, false).expect("the packet reads");
    let blocks = plain.bytes.expect("a packet with no secret shows its bytes");
    assert!(!blocks.is_empty());
    assert_eq!(blocks[0].label, "Frame");
    assert!(
        blocks[0].lines.iter().all(|l| l.len() > 6),
        "each line is a hex dump line"
    );

    // Revealed deliberately, the credential is there. This is the same decision as the
    // reveal button on a credential finding.
    let revealed = ingest::packet_detail(&capture, 15, false, true).expect("the packet reads");
    assert!(format!("{:?}", revealed.tree).contains("fixture-password"));
}

#[test]
fn packets_can_be_listed_by_protocol_and_paged_through() {
    if tools::tshark().is_err() {
        eprintln!("skipped: tshark is not installed");
        return;
    }
    let dir = fixtures();
    let capture = dir.join("basic-lan.pcap");

    let all = ingest::packet_rows(&capture, "frame", 5_000, 0).expect("every packet lists");
    assert!(all.len() > 20, "the fixture has more than 20 packets");
    assert!(all[0].frame < all[1].frame, "rows come in capture order");

    // Paging: the second page starts where the first left off, with nothing skipped.
    let first = ingest::packet_rows(&capture, "frame", 5, 0).expect("page one");
    let second = ingest::packet_rows(&capture, "frame", 5, 5).expect("page two");
    assert_eq!(first.len(), 5);
    assert_eq!(first[0].frame, all[0].frame);
    assert_eq!(second[0].frame, all[5].frame);

    // A protocol group's filter selects that protocol and nothing else.
    for (group, expect) in [("arp", "ARP"), ("dns", "DNS")] {
        let (_, _, _, filter, _) = wiremap_engine::protocols::category_of(group);
        let rows = ingest::packet_rows(&capture, &filter, 500, 0)
            .unwrap_or_else(|e| panic!("{group} should list: {e:#}"));
        assert!(!rows.is_empty(), "{group} matched nothing with {filter:?}");
        assert!(
            rows.iter().all(|r| r.protocol.contains(expect)),
            "{group} returned something else: {:?}",
            rows.iter().map(|r| &r.protocol).collect::<Vec<_>>()
        );
    }

    // A conversation's packets, which is how the inspector follows a flow.
    let stream = ingest::packet_rows(&capture, "tcp.stream==0", 500, 0).expect("stream 0 lists");
    assert!(stream.len() >= 4, "a handshake and a request at least");
    assert!(stream.iter().all(|r| r.stream == Some(0)));

    // A password in a packet summary is not handed over with the list.
    assert!(
        all.iter().all(|r| !r.info.contains("fixture-password")),
        "the packet list leaked a credential"
    );
}

/// Every filter the interface can offer has to be one tshark accepts: a filter that is
/// rejected would show up as an error where a person expected packets.
#[test]
fn every_protocol_filter_the_model_offers_is_one_tshark_accepts() {
    if tools::tshark().is_err() {
        eprintln!("skipped: tshark is not installed");
        return;
    }
    let dir = fixtures();
    let capture = dir.join("basic-lan.pcap");
    let mut model = wiremap_engine::model::Model::default();
    // Every category in the table, not only the ones this capture happens to contain.
    model.stats.by_app = [
        "TLSv1.3", "HTTP", "HTTP2", "QUIC", "DNS", "MDNS", "LLMNR", "NBNS", "SMB2", "DHCP", "ARP",
        "ICMP", "SSH", "TELNET", "FTP", "TFTP", "SMTP", "SNMP", "NTP", "SIP", "LDAP", "RDP",
        "MySQL", "MQTT", "SSDP", "LLDP", "OSPF", "WireGuard", "RADIUS", "Syslog", "STUN",
        "BitTorrent", "TCP", "UDP", "WEIRDPROTO",
    ]
    .iter()
    .map(|a| (a.to_string(), 10u64))
    .collect();
    wiremap_engine::protocols::annotate(&mut model);
    assert!(model.protocols.len() > 25, "the table produced few groups");

    for g in &model.protocols {
        // An empty result is fine; an error is not.
        match ingest::packet_rows(&capture, &g.filter, 1, 0) {
            Ok(_) => {}
            Err(e) => panic!(
                "the filter offered for {} ({:?}) is not valid: {e:#}",
                g.id, g.filter
            ),
        }
    }
}

/// The test above can only mean something if a filter tshark rejects actually comes back
/// as an error. It did not: the engine matched Wireshark 3.x wordings that 4.x no longer
/// prints, so every bad filter returned an empty result and the test could not fail. This
/// asserts the detection itself, so the two cannot drift apart again.
#[test]
fn a_filter_tshark_rejects_is_reported_as_an_error_not_an_empty_result() {
    if tools::tshark().is_err() {
        eprintln!("skipped: tshark is not installed");
        return;
    }
    let capture = fixtures().join("basic-lan.pcap");

    for bad in [
        "nosuchproto",          // not a protocol
        "wsdd",                 // the one that was shipped in a real group
        "tcp &&",               // unfinished expression
        "ssdp || wsdd",         // one bad term poisons a good one
        "frame.number == zzz",  // wrong kind of value
    ] {
        let got = ingest::packet_rows(&capture, bad, 1, 0);
        assert!(
            got.is_err(),
            "tshark rejects {bad:?}, so the engine has to report it rather than return no rows"
        );
    }

    // And a filter that is merely unmatched is still an ordinary empty answer.
    let none = ingest::packet_rows(&capture, "ssdp", 1, 0).expect("a valid filter still works");
    assert!(none.is_empty(), "this capture holds no SSDP");
    let some = ingest::packet_rows(&capture, "frame", 1, 0).expect("a valid filter still works");
    assert!(!some.is_empty(), "every capture holds frames");
}

#[test]
fn a_captures_zones_name_the_parts_of_the_network() {
    if tools::tshark().is_err() {
        eprintln!("skipped: tshark is not installed");
        return;
    }
    let dir = fixtures();
    let model = load(&dir.join("basic-lan.pcap"));

    assert!(!model.zones.is_empty(), "the model has zones");
    for h in &model.hosts {
        assert!(h.zone.is_some(), "{} has no zone", h.label);
        let zone = h.zone.as_deref().unwrap();
        assert!(
            model.zones.iter().any(|z| z.id == zone),
            "{} points at a zone that does not exist: {zone}",
            h.label
        );
    }

    // The local devices of this fixture are one small subnet behind one gateway.
    let local = model
        .zones
        .iter()
        .find(|z| z.kind.is_local() && !z.subnets.is_empty())
        .expect("a local zone with a subnet");
    assert_eq!(local.subnets, ["192.168.70.0/24"]);
    assert!(
        !local.reason.is_empty(),
        "a zone always says why it was named that way"
    );

    // The internet side is grouped by the organisation behind the name, since no
    // geographic database need be installed for a test to pass.
    let ext = model
        .zones
        .iter()
        .find(|z| !z.kind.is_local())
        .expect("an internet zone");
    assert!(!ext.host_ids.is_empty());

    // And the addresses the capture named keep their names.
    let named = model
        .hosts
        .iter()
        .find(|h| h.ips.iter().any(|ip| ip.to_string() == "203.0.113.10"))
        .expect("the external web host");
    assert_eq!(named.domain.as_deref(), Some("example.com"));
    assert_eq!(named.label, "shop.example.com");
}

#[test]
fn protocol_groups_cover_the_capture_and_carry_their_own_filter() {
    if tools::tshark().is_err() {
        eprintln!("skipped: tshark is not installed");
        return;
    }
    let dir = fixtures();
    let model = load(&dir.join("basic-lan.pcap"));

    assert!(!model.protocols.is_empty());
    // Nothing is lost between the by-protocol byte totals and the groups.
    let grouped: u64 = model.protocols.iter().map(|g| g.bytes).sum();
    let listed: u64 = model.stats.by_app.iter().map(|(_, b)| *b).sum();
    assert_eq!(grouped, listed, "a protocol's bytes went missing in grouping");

    let ids: Vec<&str> = model.protocols.iter().map(|g| g.id.as_str()).collect();
    for want in ["http", "dns", "arp"] {
        assert!(ids.contains(&want), "{want} is missing from {ids:?}");
    }
    for g in &model.protocols {
        assert!(!g.filter.is_empty(), "{} has no filter", g.id);
        assert!(!g.label.is_empty(), "{} has no label", g.id);
        assert!(g.bytes > 0 || g.packets > 0, "{} is empty", g.id);
    }
}
