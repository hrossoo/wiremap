//! Deterministic test captures, built byte by byte.
//!
//! Fixtures are synthesised rather than captured so that tests can assert exact host,
//! flow and flag counts, and so that no real MAC address, IP address or credential from
//! anybody's network ends up in the repository. Every credential here is obviously fake.

use anyhow::Result;
use std::io::Write;
use std::path::Path;

// ---------------------------------------------------------------- pcap container

pub struct PcapWriter {
    out: Vec<u8>,
    t: f64,
}

impl PcapWriter {
    pub fn new(start: f64) -> Self {
        let mut out = Vec::new();
        out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes()); // magic, microsecond pcap
        out.extend_from_slice(&2u16.to_le_bytes()); // version major
        out.extend_from_slice(&4u16.to_le_bytes()); // version minor
        out.extend_from_slice(&0i32.to_le_bytes()); // thiszone
        out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
        out.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
        out.extend_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET
        PcapWriter { out, t: start }
    }

    /// Appends a frame and advances the clock.
    pub fn push(&mut self, frame: &[u8], dt: f64) {
        let secs = self.t.trunc() as u32;
        let usecs = ((self.t.fract() * 1e6).round() as u32).min(999_999);
        self.out.extend_from_slice(&secs.to_le_bytes());
        self.out.extend_from_slice(&usecs.to_le_bytes());
        self.out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        self.out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        self.out.extend_from_slice(frame);
        self.t += dt;
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let mut f = std::fs::File::create(path)?;
        f.write_all(&self.out)?;
        Ok(())
    }
}

// ---------------------------------------------------------------- header builders

fn mac(s: &str) -> [u8; 6] {
    let mut out = [0u8; 6];
    for (i, part) in s.split(':').enumerate().take(6) {
        out[i] = u8::from_str_radix(part, 16).unwrap_or(0);
    }
    out
}

fn ip(s: &str) -> [u8; 4] {
    let mut out = [0u8; 4];
    for (i, part) in s.split('.').enumerate().take(4) {
        out[i] = part.parse().unwrap_or(0);
    }
    out
}

fn checksum16(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn eth(dst: &str, src: &str, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(14 + payload.len());
    f.extend_from_slice(&mac(dst));
    f.extend_from_slice(&mac(src));
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    // Pad to the 60-byte Ethernet minimum so captures look like real wire frames.
    while f.len() < 60 {
        f.push(0);
    }
    f
}

/// Builds an IPv4 packet with a correct header checksum.
fn ipv4(src: &str, dst: &str, proto: u8, ttl: u8, ident: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut h = Vec::with_capacity(total);
    h.push(0x45); // version 4, 5 words of header
    h.push(0x00); // DSCP/ECN
    h.extend_from_slice(&(total as u16).to_be_bytes());
    h.extend_from_slice(&ident.to_be_bytes());
    h.extend_from_slice(&0x4000u16.to_be_bytes()); // don't fragment
    h.push(ttl);
    h.push(proto);
    h.extend_from_slice(&[0, 0]); // checksum placeholder
    h.extend_from_slice(&ip(src));
    h.extend_from_slice(&ip(dst));
    let ck = checksum16(&h);
    h[10..12].copy_from_slice(&ck.to_be_bytes());
    h.extend_from_slice(payload);
    h
}

fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut h = Vec::with_capacity(8 + payload.len());
    h.extend_from_slice(&sport.to_be_bytes());
    h.extend_from_slice(&dport.to_be_bytes());
    h.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    h.extend_from_slice(&[0, 0]); // checksum: 0 means "not computed", which is legal for IPv4
    h.extend_from_slice(payload);
    h
}

#[allow(clippy::too_many_arguments)]
fn tcp(sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut h = Vec::with_capacity(20 + payload.len());
    h.extend_from_slice(&sport.to_be_bytes());
    h.extend_from_slice(&dport.to_be_bytes());
    h.extend_from_slice(&seq.to_be_bytes());
    h.extend_from_slice(&ack.to_be_bytes());
    h.push(0x50); // 5 words of header, no options
    h.push(flags);
    h.extend_from_slice(&8192u16.to_be_bytes()); // window
    h.extend_from_slice(&[0, 0]); // checksum: tshark does not validate it by default
    h.extend_from_slice(&[0, 0]); // urgent pointer
    h.extend_from_slice(payload);
    h
}

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const PSH: u8 = 0x08;
const FIN: u8 = 0x01;
const RST: u8 = 0x04;

fn arp(opcode: u16, sender_mac: &str, sender_ip: &str, target_mac: &str, target_ip: &str) -> Vec<u8> {
    let mut p = Vec::with_capacity(28);
    p.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
    p.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    p.push(6);
    p.push(4);
    p.extend_from_slice(&opcode.to_be_bytes());
    p.extend_from_slice(&mac(sender_mac));
    p.extend_from_slice(&ip(sender_ip));
    p.extend_from_slice(&mac(target_mac));
    p.extend_from_slice(&ip(target_ip));
    p
}

// ---------------------------------------------------------------- protocol payloads

/// Encodes a DNS name as length-prefixed labels.
fn dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, recursion desired
    p.extend_from_slice(&1u16.to_be_bytes()); // questions
    p.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // no answers, authority or additional
    p.extend_from_slice(&dns_name(name));
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes()); // class IN
    p
}

/// A DNS response carrying A records, or an rcode when `addrs` is empty.
fn dns_response(id: u16, name: &str, addrs: &[&str], rcode: u16) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&(0x8180u16 | rcode).to_be_bytes()); // response, recursion available
    p.extend_from_slice(&1u16.to_be_bytes()); // questions
    p.extend_from_slice(&(addrs.len() as u16).to_be_bytes()); // answers
    p.extend_from_slice(&[0, 0, 0, 0]);
    p.extend_from_slice(&dns_name(name));
    p.extend_from_slice(&1u16.to_be_bytes()); // type A
    p.extend_from_slice(&1u16.to_be_bytes()); // class IN
    for a in addrs {
        p.extend_from_slice(&0xc00cu16.to_be_bytes()); // pointer back to the question name
        p.extend_from_slice(&1u16.to_be_bytes()); // type A
        p.extend_from_slice(&1u16.to_be_bytes()); // class IN
        p.extend_from_slice(&300u32.to_be_bytes()); // TTL
        p.extend_from_slice(&4u16.to_be_bytes()); // rdlength
        p.extend_from_slice(&ip(a));
    }
    p
}

struct DhcpOpts<'a> {
    msg_type: u8,
    hostname: Option<&'a str>,
    vendor: Option<&'a str>,
    mask: Option<&'a str>,
    router: Option<&'a str>,
    dns: Option<&'a str>,
    requested_ip: Option<&'a str>,
}

fn dhcp(client_mac: &str, your_ip: &str, opts: &DhcpOpts) -> Vec<u8> {
    let mut p = Vec::new();
    // BOOTP: 1 = request from client, 2 = reply from server.
    p.push(if opts.msg_type == 2 || opts.msg_type == 5 { 2 } else { 1 });
    p.push(1); // Ethernet
    p.push(6); // hardware address length
    p.push(0); // hops
    p.extend_from_slice(&0x3903f326u32.to_be_bytes()); // transaction id
    p.extend_from_slice(&0u16.to_be_bytes()); // seconds elapsed
    p.extend_from_slice(&0u16.to_be_bytes()); // flags
    p.extend_from_slice(&ip("0.0.0.0")); // client address
    p.extend_from_slice(&ip(your_ip)); // address offered to the client
    p.extend_from_slice(&ip("0.0.0.0")); // next server
    p.extend_from_slice(&ip("0.0.0.0")); // relay agent
    p.extend_from_slice(&mac(client_mac));
    p.extend_from_slice(&[0u8; 10]); // client hardware address padding
    p.extend_from_slice(&[0u8; 64]); // server host name
    p.extend_from_slice(&[0u8; 128]); // boot file name
    p.extend_from_slice(&0x63825363u32.to_be_bytes()); // DHCP magic cookie

    p.extend_from_slice(&[53, 1, opts.msg_type]);
    if let Some(h) = opts.hostname {
        p.push(12);
        p.push(h.len() as u8);
        p.extend_from_slice(h.as_bytes());
    }
    if let Some(m) = opts.mask {
        p.extend_from_slice(&[1, 4]);
        p.extend_from_slice(&ip(m));
    }
    if let Some(r) = opts.router {
        p.extend_from_slice(&[3, 4]);
        p.extend_from_slice(&ip(r));
    }
    if let Some(d) = opts.dns {
        p.extend_from_slice(&[6, 4]);
        p.extend_from_slice(&ip(d));
    }
    if let Some(r) = opts.requested_ip {
        p.extend_from_slice(&[50, 4]);
        p.extend_from_slice(&ip(r));
    }
    if let Some(v) = opts.vendor {
        p.push(60);
        p.push(v.len() as u8);
        p.extend_from_slice(v.as_bytes());
    }
    p.push(255); // end of options
    p
}

/// An SNMPv1 GetRequest for sysDescr, carrying a community string.
fn snmp_get(community: &str) -> Vec<u8> {
    // varbind: OID 1.3.6.1.2.1.1.1.0 with a null value
    let oid: [u8; 10] = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00];
    let mut varbind = Vec::new();
    varbind.push(0x30);
    varbind.push((oid.len() + 2) as u8);
    varbind.extend_from_slice(&oid);
    varbind.extend_from_slice(&[0x05, 0x00]); // null

    let mut varbind_list = vec![0x30, varbind.len() as u8];
    varbind_list.extend_from_slice(&varbind);

    let mut pdu_body = Vec::new();
    pdu_body.extend_from_slice(&[0x02, 0x04, 0x00, 0x00, 0x00, 0x01]); // request id
    pdu_body.extend_from_slice(&[0x02, 0x01, 0x00]); // error status
    pdu_body.extend_from_slice(&[0x02, 0x01, 0x00]); // error index
    pdu_body.extend_from_slice(&varbind_list);

    let mut pdu = vec![0xa0, pdu_body.len() as u8]; // GetRequest
    pdu.extend_from_slice(&pdu_body);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x02, 0x01, 0x00]); // version 1
    body.push(0x04); // community, as an octet string
    body.push(community.len() as u8);
    body.extend_from_slice(community.as_bytes());
    body.extend_from_slice(&pdu);

    let mut msg = vec![0x30, body.len() as u8];
    msg.extend_from_slice(&body);
    msg
}

// ---------------------------------------------------------------- the fixtures

/// MAC and IP addresses here are from documentation ranges and locally-administered
/// MAC prefixes, so they cannot collide with a real device.
mod net {
    pub const GW_MAC: &str = "02:00:00:00:00:01";
    pub const GW_IP: &str = "192.168.70.1";
    pub const LAPTOP_MAC: &str = "02:00:00:00:00:02";
    pub const LAPTOP_IP: &str = "192.168.70.10";
    pub const NAS_MAC: &str = "02:00:00:00:00:03";
    pub const NAS_IP: &str = "192.168.70.20";
    pub const PRINTER_MAC: &str = "02:00:00:00:00:04";
    pub const PRINTER_IP: &str = "192.168.70.30";
    pub const IMPOSTOR_MAC: &str = "02:00:00:00:00:05";
    pub const BCAST_MAC: &str = "ff:ff:ff:ff:ff:ff";
    pub const ZERO_MAC: &str = "00:00:00:00:00:00";
    // Documentation addresses reserved by RFC 5737, never routed on the internet.
    pub const EXT_WEB: &str = "203.0.113.10";
    pub const EXT_DNS: &str = "198.51.100.53";
}

/// A small, well-understood capture: one LAN, a gateway, three local hosts, two
/// external hosts, and one of each interesting protocol.
///
/// Expected model: 4 local hosts (gateway, laptop, NAS, printer) + 2 external hosts.
pub fn basic_lan(path: &Path) -> Result<()> {
    use net::*;
    let mut w = PcapWriter::new(1_765_000_000.0);
    let mut ident = 1u16;
    let mut next_id = || {
        ident += 1;
        ident
    };

    // -- ARP: binds each local IP to its MAC, which is what makes these hosts "local".
    w.push(
        &eth(BCAST_MAC, LAPTOP_MAC, 0x0806, &arp(1, LAPTOP_MAC, LAPTOP_IP, ZERO_MAC, GW_IP)),
        0.01,
    );
    w.push(
        &eth(LAPTOP_MAC, GW_MAC, 0x0806, &arp(2, GW_MAC, GW_IP, LAPTOP_MAC, LAPTOP_IP)),
        0.01,
    );
    w.push(
        &eth(BCAST_MAC, NAS_MAC, 0x0806, &arp(1, NAS_MAC, NAS_IP, ZERO_MAC, LAPTOP_IP)),
        0.01,
    );
    w.push(
        &eth(NAS_MAC, LAPTOP_MAC, 0x0806, &arp(2, LAPTOP_MAC, LAPTOP_IP, NAS_MAC, NAS_IP)),
        0.01,
    );
    w.push(
        &eth(BCAST_MAC, PRINTER_MAC, 0x0806, &arp(1, PRINTER_MAC, PRINTER_IP, ZERO_MAC, GW_IP)),
        0.01,
    );

    // -- DHCP: gives the model a hostname, a vendor class and the subnet mask.
    w.push(
        &eth(
            BCAST_MAC,
            LAPTOP_MAC,
            0x0800,
            &ipv4(
                "0.0.0.0",
                "255.255.255.255",
                17,
                64,
                next_id(),
                &udp(
                    68,
                    67,
                    &dhcp(
                        LAPTOP_MAC,
                        "0.0.0.0",
                        &DhcpOpts {
                            msg_type: 3, // request
                            hostname: Some("ada-laptop"),
                            vendor: Some("MSFT 5.0"),
                            mask: None,
                            router: None,
                            dns: None,
                            requested_ip: Some(LAPTOP_IP),
                        },
                    ),
                ),
            ),
        ),
        0.02,
    );
    w.push(
        &eth(
            LAPTOP_MAC,
            GW_MAC,
            0x0800,
            &ipv4(
                GW_IP,
                LAPTOP_IP,
                17,
                64,
                next_id(),
                &udp(
                    67,
                    68,
                    &dhcp(
                        LAPTOP_MAC,
                        LAPTOP_IP,
                        &DhcpOpts {
                            msg_type: 5, // ack
                            hostname: None,
                            vendor: None,
                            mask: Some("255.255.255.0"),
                            router: Some(GW_IP),
                            dns: Some(GW_IP),
                            requested_ip: None,
                        },
                    ),
                ),
            ),
        ),
        0.05,
    );

    // -- DNS through the gateway, then out to an external resolver.
    w.push(
        &eth(
            GW_MAC,
            LAPTOP_MAC,
            0x0800,
            &ipv4(LAPTOP_IP, EXT_DNS, 17, 64, next_id(), &udp(51000, 53, &dns_query(0x1a2b, "shop.example.com", 1))),
        ),
        0.03,
    );
    w.push(
        &eth(
            LAPTOP_MAC,
            GW_MAC,
            0x0800,
            &ipv4(
                EXT_DNS,
                LAPTOP_IP,
                17,
                57, // a TTL below 64 shows the host is several hops away
                next_id(),
                &udp(53, 51000, &dns_response(0x1a2b, "shop.example.com", &[EXT_WEB], 0)),
            ),
        ),
        0.02,
    );
    // A failed lookup, for the DNS-failure flag.
    w.push(
        &eth(
            GW_MAC,
            LAPTOP_MAC,
            0x0800,
            &ipv4(LAPTOP_IP, EXT_DNS, 17, 64, next_id(), &udp(51001, 53, &dns_query(0x1a2c, "missing.example.com", 1))),
        ),
        0.01,
    );
    w.push(
        &eth(
            LAPTOP_MAC,
            GW_MAC,
            0x0800,
            &ipv4(EXT_DNS, LAPTOP_IP, 17, 57, next_id(), &udp(53, 51001, &dns_response(0x1a2c, "missing.example.com", &[], 3))),
        ),
        0.02,
    );

    // -- TCP handshake and an HTTP request to the external web host, over the gateway.
    //    eth.dst is the gateway MAC, which is how the next hop is observed.
    let http_req = b"GET /admin HTTP/1.1\r\n\
Host: shop.example.com\r\n\
User-Agent: Wiremap-Fixture/1.0 (synthetic)\r\n\
Authorization: Basic ZGVtby11c2VyOmZpeHR1cmUtcGFzc3dvcmQ=\r\n\
Accept: */*\r\n\r\n";
    w.push(
        &eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, EXT_WEB, 6, 64, next_id(), &tcp(49200, 80, 1000, 0, SYN, &[]))),
        0.01,
    );
    w.push(
        &eth(LAPTOP_MAC, GW_MAC, 0x0800, &ipv4(EXT_WEB, LAPTOP_IP, 6, 56, next_id(), &tcp(80, 49200, 5000, 1001, SYN | ACK, &[]))),
        0.01,
    );
    w.push(
        &eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, EXT_WEB, 6, 64, next_id(), &tcp(49200, 80, 1001, 5001, ACK, &[]))),
        0.01,
    );
    w.push(
        &eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, EXT_WEB, 6, 64, next_id(), &tcp(49200, 80, 1001, 5001, PSH | ACK, http_req))),
        0.04,
    );
    let http_resp = b"HTTP/1.1 200 OK\r\nServer: fixture\r\nContent-Length: 2\r\n\r\nhi";
    w.push(
        &eth(LAPTOP_MAC, GW_MAC, 0x0800, &ipv4(EXT_WEB, LAPTOP_IP, 6, 56, next_id(), &tcp(80, 49200, 5001, 1001 + http_req.len() as u32, PSH | ACK, http_resp))),
        0.03,
    );
    w.push(
        &eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, EXT_WEB, 6, 64, next_id(), &tcp(49200, 80, 1001 + http_req.len() as u32, 5001 + http_resp.len() as u32, FIN | ACK, &[]))),
        0.02,
    );

    // -- FTP to the NAS, in the clear.
    w.push(
        &eth(NAS_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, NAS_IP, 6, 64, next_id(), &tcp(49300, 21, 2000, 0, SYN, &[]))),
        0.01,
    );
    w.push(
        &eth(LAPTOP_MAC, NAS_MAC, 0x0800, &ipv4(NAS_IP, LAPTOP_IP, 6, 64, next_id(), &tcp(21, 49300, 7000, 2001, SYN | ACK, &[]))),
        0.01,
    );
    w.push(
        &eth(LAPTOP_MAC, NAS_MAC, 0x0800, &ipv4(NAS_IP, LAPTOP_IP, 6, 64, next_id(), &tcp(21, 49300, 7001, 2001, PSH | ACK, b"220 fixture ftp ready\r\n"))),
        0.01,
    );
    w.push(
        &eth(NAS_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, NAS_IP, 6, 64, next_id(), &tcp(49300, 21, 2001, 7024, PSH | ACK, b"USER fixture-user\r\n"))),
        0.01,
    );
    w.push(
        &eth(NAS_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, NAS_IP, 6, 64, next_id(), &tcp(49300, 21, 2020, 7024, PSH | ACK, b"PASS fixture-password\r\n"))),
        0.01,
    );

    // -- Telnet to the printer, also in the clear.
    w.push(
        &eth(PRINTER_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, PRINTER_IP, 6, 64, next_id(), &tcp(49400, 23, 3000, 0, SYN, &[]))),
        0.01,
    );
    w.push(
        &eth(LAPTOP_MAC, PRINTER_MAC, 0x0800, &ipv4(PRINTER_IP, LAPTOP_IP, 6, 64, next_id(), &tcp(23, 49400, 9000, 3001, SYN | ACK, &[]))),
        0.01,
    );
    w.push(
        &eth(LAPTOP_MAC, PRINTER_MAC, 0x0800, &ipv4(PRINTER_IP, LAPTOP_IP, 6, 64, next_id(), &tcp(23, 49400, 9001, 3001, PSH | ACK, b"login: "))),
        0.01,
    );

    // -- SNMP to the printer with a default community string.
    w.push(
        &eth(PRINTER_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, PRINTER_IP, 17, 64, next_id(), &udp(51100, 161, &snmp_get("public")))),
        0.01,
    );

    // -- ICMP echo to the gateway.
    let mut echo = vec![8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01];
    echo.extend_from_slice(b"wiremap-fixture-ping");
    let ck = checksum16(&echo);
    echo[2..4].copy_from_slice(&ck.to_be_bytes());
    w.push(&eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, GW_IP, 1, 64, next_id(), &echo)), 0.01);
    let mut reply = echo.clone();
    reply[0] = 0; // echo reply
    reply[2..4].copy_from_slice(&[0, 0]);
    let ck = checksum16(&reply);
    reply[2..4].copy_from_slice(&ck.to_be_bytes());
    w.push(&eth(LAPTOP_MAC, GW_MAC, 0x0800, &ipv4(GW_IP, LAPTOP_IP, 1, 64, next_id(), &reply)), 0.01);

    // -- An unanswered SYN to a closed port, then a reset.
    w.push(
        &eth(NAS_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, NAS_IP, 6, 64, next_id(), &tcp(49500, 8443, 4000, 0, SYN, &[]))),
        0.5,
    );
    w.push(
        &eth(LAPTOP_MAC, NAS_MAC, 0x0800, &ipv4(NAS_IP, LAPTOP_IP, 6, 64, next_id(), &tcp(8443, 49500, 0, 4001, RST | ACK, &[]))),
        0.01,
    );

    w.write(path)
}

/// Two different MAC addresses claiming one IP address, which is an address conflict.
pub fn duplicate_ip(path: &Path) -> Result<()> {
    use net::*;
    let mut w = PcapWriter::new(1_765_000_500.0);
    w.push(
        &eth(BCAST_MAC, NAS_MAC, 0x0806, &arp(2, NAS_MAC, NAS_IP, BCAST_MAC, NAS_IP)),
        0.2,
    );
    w.push(
        &eth(BCAST_MAC, IMPOSTOR_MAC, 0x0806, &arp(2, IMPOSTOR_MAC, NAS_IP, BCAST_MAC, NAS_IP)),
        0.2,
    );
    w.push(
        &eth(BCAST_MAC, NAS_MAC, 0x0806, &arp(2, NAS_MAC, NAS_IP, BCAST_MAC, NAS_IP)),
        0.2,
    );
    w.write(path)
}

/// Two DHCP servers answering on one segment: one real, one rogue.
pub fn rogue_dhcp(path: &Path) -> Result<()> {
    use net::*;
    let mut w = PcapWriter::new(1_765_001_000.0);
    let opts = |mask, router| DhcpOpts {
        msg_type: 2, // offer
        hostname: None,
        vendor: None,
        mask: Some(mask),
        router: Some(router),
        dns: Some(router),
        requested_ip: None,
    };
    w.push(
        &eth(LAPTOP_MAC, GW_MAC, 0x0800, &ipv4(GW_IP, LAPTOP_IP, 17, 64, 1, &udp(67, 68, &dhcp(LAPTOP_MAC, LAPTOP_IP, &opts("255.255.255.0", GW_IP))))),
        0.1,
    );
    w.push(
        &eth(LAPTOP_MAC, IMPOSTOR_MAC, 0x0800, &ipv4("192.168.70.99", LAPTOP_IP, 17, 64, 2, &udp(67, 68, &dhcp(LAPTOP_MAC, "192.168.70.111", &opts("255.255.255.0", "192.168.70.99"))))),
        0.1,
    );
    w.write(path)
}

/// A mixed home or small-office network: a laptop, a phone, a printer, network storage,
/// a camera and a media device, each identifying itself the way its kind usually does.
///
/// This exists to exercise device classification, so every device here announces itself
/// by DHCP hostname and, where its kind would, answers on its characteristic port.
pub fn mixed_devices(path: &Path) -> Result<()> {
    use net::*;
    const LAPTOP: &str = "02:00:00:00:01:01";
    const PHONE: &str = "02:00:00:00:01:02";
    const PRINTER: &str = "02:00:00:00:01:03";
    const NAS: &str = "02:00:00:00:01:04";
    const CAMERA: &str = "02:00:00:00:01:05";
    const TV: &str = "02:00:00:00:01:06";

    let mut w = PcapWriter::new(1_765_002_000.0);
    let mut ident = 1000u16;
    let mut next_id = || {
        ident += 1;
        ident
    };

    let devices: &[(&str, &str, &str, Option<&str>)] = &[
        (LAPTOP, "192.168.70.41", "ada-macbook", None),
        (PHONE, "192.168.70.42", "ada-iphone", Some("android-dhcp-14")),
        (PRINTER, "192.168.70.43", "office-printer", None),
        (NAS, "192.168.70.44", "diskstation", None),
        (CAMERA, "192.168.70.45", "front-door-cam", None),
        (TV, "192.168.70.46", "living-room-appletv", None),
    ];

    // Each device claims its address over ARP, then names itself to DHCP.
    for (mac, ip, name, vendor) in devices {
        w.push(
            &eth(BCAST_MAC, mac, 0x0806, &arp(2, mac, ip, BCAST_MAC, ip)),
            0.01,
        );
        w.push(
            &eth(
                BCAST_MAC,
                mac,
                0x0800,
                &ipv4(
                    "0.0.0.0",
                    "255.255.255.255",
                    17,
                    64,
                    next_id(),
                    &udp(
                        68,
                        67,
                        &dhcp(
                            mac,
                            "0.0.0.0",
                            &DhcpOpts {
                                msg_type: 3,
                                hostname: Some(name),
                                vendor: *vendor,
                                mask: None,
                                router: None,
                                dns: None,
                                requested_ip: Some(ip),
                            },
                        ),
                    ),
                ),
            ),
            0.02,
        );
    }

    // The gateway acknowledges, which is what establishes the subnet mask.
    w.push(
        &eth(
            LAPTOP,
            GW_MAC,
            0x0800,
            &ipv4(
                GW_IP,
                "192.168.70.41",
                17,
                64,
                next_id(),
                &udp(
                    67,
                    68,
                    &dhcp(
                        LAPTOP,
                        "192.168.70.41",
                        &DhcpOpts {
                            msg_type: 5,
                            hostname: None,
                            vendor: None,
                            mask: Some("255.255.255.0"),
                            router: Some(GW_IP),
                            dns: Some(GW_IP),
                            requested_ip: None,
                        },
                    ),
                ),
            ),
        ),
        0.03,
    );

    // Services answer a handshake on the port that identifies them, which is stronger
    // evidence of what a device is than its name.
    let mut handshake = |client_mac: &str, client_ip: &str, server_mac: &str, server_ip: &str, port: u16, sport: u16| {
        w.push(
            &eth(server_mac, client_mac, 0x0800, &ipv4(client_ip, server_ip, 6, 64, next_id(), &tcp(sport, port, 100, 0, SYN, &[]))),
            0.01,
        );
        w.push(
            &eth(client_mac, server_mac, 0x0800, &ipv4(server_ip, client_ip, 6, 64, next_id(), &tcp(port, sport, 500, 101, SYN | ACK, &[]))),
            0.01,
        );
        w.push(
            &eth(server_mac, client_mac, 0x0800, &ipv4(client_ip, server_ip, 6, 64, next_id(), &tcp(sport, port, 101, 501, ACK, &[]))),
            0.01,
        );
    };
    handshake(LAPTOP, "192.168.70.41", PRINTER, "192.168.70.43", 9100, 51200);
    handshake(LAPTOP, "192.168.70.41", NAS, "192.168.70.44", 445, 51201);
    handshake(LAPTOP, "192.168.70.41", NAS, "192.168.70.44", 5000, 51202);
    handshake(TV, "192.168.70.46", CAMERA, "192.168.70.45", 554, 51203);

    w.write(path)
}

/// A different site entirely: different hardware, different addressing, no overlap with
/// any other fixture. This is what "these are not the same network" has to look like.
pub fn other_network(path: &Path) -> Result<()> {
    const GW: &str = "02:00:00:00:99:01";
    const PC: &str = "02:00:00:00:99:02";
    const GW_IP: &str = "10.50.0.1";
    const PC_IP: &str = "10.50.0.25";
    let mut w = PcapWriter::new(1_765_500_000.0);

    w.push(&eth(net::BCAST_MAC, PC, 0x0806, &arp(1, PC, PC_IP, net::ZERO_MAC, GW_IP)), 0.01);
    w.push(&eth(PC, GW, 0x0806, &arp(2, GW, GW_IP, PC, PC_IP)), 0.01);
    w.push(
        &eth(
            PC,
            GW,
            0x0800,
            &ipv4(
                GW_IP,
                PC_IP,
                17,
                64,
                1,
                &udp(
                    67,
                    68,
                    &dhcp(
                        PC,
                        PC_IP,
                        &DhcpOpts {
                            msg_type: 5,
                            hostname: None,
                            vendor: None,
                            mask: Some("255.255.255.0"),
                            router: Some(GW_IP),
                            dns: Some(GW_IP),
                            requested_ip: None,
                        },
                    ),
                ),
            ),
        ),
        0.02,
    );
    w.push(
        &eth(GW, PC, 0x0800, &ipv4(PC_IP, "198.51.100.53", 17, 64, 2, &udp(51500, 53, &dns_query(0x55aa, "branch.example.net", 1)))),
        0.02,
    );
    w.push(
        &eth(PC, GW, 0x0800, &ipv4("198.51.100.53", PC_IP, 17, 58, 3, &udp(53, 51500, &dns_response(0x55aa, "branch.example.net", &["203.0.113.77"], 0)))),
        0.02,
    );
    w.write(path)
}

/// A large capture, for measuring rather than for assertions.
///
/// Built here rather than downloaded so the measurement can be repeated anywhere. The
/// shape matters more than the realism: many hosts, many conversations and a long tail
/// of small packets is what makes a model expensive to build and to draw.
pub fn stress(path: &Path, local_hosts: usize, external_hosts: usize, packets: usize) -> Result<()> {
    let mut w = PcapWriter::new(1_766_000_000.0);
    let gw_mac = "02:00:00:00:00:01";
    let gw_ip = "10.80.0.1";

    let local_mac = |i: usize| format!("02:00:{:02x}:{:02x}:{:02x}:{:02x}", (i >> 24) & 0xff, (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff);
    let local_ip = |i: usize| format!("10.80.{}.{}", (i / 250) % 250 + 1, i % 250 + 1);
    // RFC 5737 documentation space, extended across a /16 so there are many of them.
    let ext_ip = |i: usize| format!("198.51.{}.{}", (i / 250) % 250, i % 250 + 1);

    // Each local host claims its address, which is what makes it a known device.
    for i in 0..local_hosts {
        let mac = local_mac(i);
        let ip = local_ip(i);
        w.push(
            &eth(net::BCAST_MAC, &mac, 0x0806, &arp(2, &mac, &ip, net::BCAST_MAC, &ip)),
            0.0005,
        );
    }

    let mut n = local_hosts;
    let mut ident = 1u16;
    let mut i = 0usize;
    while n < packets {
        let li = i % local_hosts;
        let mac = local_mac(li);
        let ip = local_ip(li);
        let outbound = i % 3 != 0;
        if outbound {
            let dst = ext_ip(i % external_hosts.max(1));
            let sport = 40000 + (i % 20000) as u16;
            ident = ident.wrapping_add(1);
            w.push(
                &eth(gw_mac, &mac, 0x0800, &ipv4(&ip, &dst, 6, 64, ident, &tcp(sport, 443, 1000, 1, ACK, b"payload"))),
                0.0002,
            );
            ident = ident.wrapping_add(1);
            w.push(
                &eth(&mac, gw_mac, 0x0800, &ipv4(&dst, &ip, 6, 57, ident, &tcp(443, sport, 2000, 1008, ACK, b"response-payload"))),
                0.0002,
            );
            n += 2;
        } else {
            // Some traffic stays on the segment, so the map is not only fan-out.
            let peer = local_mac((li + 7) % local_hosts);
            let peer_ip = local_ip((li + 7) % local_hosts);
            ident = ident.wrapping_add(1);
            w.push(
                &eth(&peer, &mac, 0x0800, &ipv4(&ip, &peer_ip, 17, 64, ident, &udp(5353, 5353, b"local-chatter"))),
                0.0002,
            );
            n += 1;
        }
        i += 1;
    }

    // One DHCP ack so the subnet mask is known rather than guessed.
    w.push(
        &eth(
            &local_mac(0),
            gw_mac,
            0x0800,
            &ipv4(gw_ip, &local_ip(0), 17, 64, 9999, &udp(67, 68, &dhcp(&local_mac(0), &local_ip(0), &DhcpOpts {
                msg_type: 5,
                hostname: None,
                vendor: None,
                mask: Some("255.255.0.0"),
                router: Some(gw_ip),
                dns: Some(gw_ip),
                requested_ip: None,
            }))),
        ),
        0.001,
    );
    w.write(path)
}

/// Files moving in both directions: a download, an upload to the internet, an FTP store
/// to an outside server, and a configuration pushed to a device over TFTP.
///
/// This is the fixture for the files view. The point of it is the *directions*: one file
/// arrives, two leave the network and one stays inside it, so a test can check that
/// "left the network" means what it says.
pub fn file_transfers(path: &Path) -> Result<()> {
    use net::*;
    /// An outside FTP server. Also an RFC 5737 documentation address.
    const EXT_FTP: &str = "203.0.113.77";
    let mut w = PcapWriter::new(1_765_100_000.0);
    let mut ident = 1u16;
    let mut next_id = || {
        ident += 1;
        ident
    };

    // -- ARP, so the local devices are known by MAC and counted as on this link.
    w.push(
        &eth(BCAST_MAC, LAPTOP_MAC, 0x0806, &arp(1, LAPTOP_MAC, LAPTOP_IP, ZERO_MAC, GW_IP)),
        0.01,
    );
    w.push(
        &eth(LAPTOP_MAC, GW_MAC, 0x0806, &arp(2, GW_MAC, GW_IP, LAPTOP_MAC, LAPTOP_IP)),
        0.01,
    );
    w.push(
        &eth(BCAST_MAC, NAS_MAC, 0x0806, &arp(1, NAS_MAC, NAS_IP, ZERO_MAC, LAPTOP_IP)),
        0.01,
    );

    // -- A download: GET /logo.png, answered with real PNG bytes.
    // A real one-pixel PNG, header chunks and checksums included, so Wireshark dissects
    // it as an image rather than reporting a malformed one.
    let png: Vec<u8> = vec![
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8,
        0xcf, 0xc0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0xc9, 0xfe, 0x92, 0xef, 0x00, 0x00, 0x00,
        0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];
    let get = b"GET /assets/logo.png HTTP/1.1\r\nHost: cdn.example.com\r\n\r\n".to_vec();
    let mut ok = format!(
        "HTTP/1.1 200 OK\r\nServer: fixture\r\nContent-Type: image/png\r\n\
         Content-Length: {}\r\n\r\n",
        png.len()
    )
    .into_bytes();
    ok.extend_from_slice(&png);
    w.push(
        &eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, EXT_WEB, 6, 64, next_id(), &tcp(49700, 80, 100, 0, SYN, &[]))),
        0.02,
    );
    w.push(
        &eth(LAPTOP_MAC, GW_MAC, 0x0800, &ipv4(EXT_WEB, LAPTOP_IP, 6, 56, next_id(), &tcp(80, 49700, 900, 101, SYN | ACK, &[]))),
        0.01,
    );
    w.push(
        &eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, EXT_WEB, 6, 64, next_id(), &tcp(49700, 80, 101, 901, PSH | ACK, &get))),
        0.01,
    );
    w.push(
        &eth(LAPTOP_MAC, GW_MAC, 0x0800, &ipv4(EXT_WEB, LAPTOP_IP, 6, 56, next_id(), &tcp(80, 49700, 901, 101 + get.len() as u32, PSH | ACK, &ok))),
        0.03,
    );

    // -- An upload: a spreadsheet posted out to the internet.
    let csv = b"account,balance\nfixture-1,100\nfixture-2,250\n".to_vec();
    let mut post = format!(
        "POST /intake/upload HTTP/1.1\r\nHost: files.example.net\r\n\
         Content-Type: text/csv\r\nContent-Length: {}\r\n\r\n",
        csv.len()
    )
    .into_bytes();
    post.extend_from_slice(&csv);
    w.push(
        &eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, EXT_WEB, 6, 64, next_id(), &tcp(49701, 80, 200, 0, SYN, &[]))),
        0.05,
    );
    w.push(
        &eth(LAPTOP_MAC, GW_MAC, 0x0800, &ipv4(EXT_WEB, LAPTOP_IP, 6, 56, next_id(), &tcp(80, 49701, 1900, 201, SYN | ACK, &[]))),
        0.01,
    );
    w.push(
        &eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, EXT_WEB, 6, 64, next_id(), &tcp(49701, 80, 201, 1901, PSH | ACK, &post))),
        0.01,
    );
    w.push(
        &eth(LAPTOP_MAC, GW_MAC, 0x0800, &ipv4(EXT_WEB, LAPTOP_IP, 6, 56, next_id(), &tcp(80, 49701, 1901, 201 + post.len() as u32, PSH | ACK, b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"))),
        0.02,
    );

    // -- An FTP store to an outside server, with the data on the passive port the server
    //    named. Wireshark follows that announcement, which is what makes the second
    //    connection dissect as FTP data rather than as unknown TCP.
    let mut c_seq = 300u32;
    let mut s_seq = 2900u32;
    w.push(
        &eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, EXT_FTP, 6, 64, next_id(), &tcp(49800, 21, c_seq, 0, SYN, &[]))),
        0.05,
    );
    c_seq += 1;
    w.push(
        &eth(LAPTOP_MAC, GW_MAC, 0x0800, &ipv4(EXT_FTP, LAPTOP_IP, 6, 56, next_id(), &tcp(21, 49800, s_seq, c_seq, SYN | ACK, &[]))),
        0.01,
    );
    s_seq += 1;
    let from_server = |w: &mut PcapWriter, payload: &[u8], s: &mut u32, c: u32, id: u16| {
        w.push(
            &eth(LAPTOP_MAC, GW_MAC, 0x0800, &ipv4(EXT_FTP, LAPTOP_IP, 6, 56, id, &tcp(21, 49800, *s, c, PSH | ACK, payload))),
            0.01,
        );
        *s += payload.len() as u32;
    };
    from_server(&mut w, b"220 fixture ftp ready\r\n", &mut s_seq, c_seq, next_id());
    let user = b"USER fixture-user\r\n";
    w.push(
        &eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, EXT_FTP, 6, 64, next_id(), &tcp(49800, 21, c_seq, s_seq, PSH | ACK, user))),
        0.01,
    );
    c_seq += user.len() as u32;
    from_server(&mut w, b"230 logged in\r\n", &mut s_seq, c_seq, next_id());
    // 195*256 + 80 = port 50000.
    from_server(
        &mut w,
        b"227 Entering Passive Mode (203,0,113,77,195,80)\r\n",
        &mut s_seq,
        c_seq,
        next_id(),
    );
    let stor = b"STOR quarterly-export.zip\r\n";
    w.push(
        &eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, EXT_FTP, 6, 64, next_id(), &tcp(49800, 21, c_seq, s_seq, PSH | ACK, stor))),
        0.01,
    );
    c_seq += stor.len() as u32;
    from_server(&mut w, b"150 opening data connection\r\n", &mut s_seq, c_seq, next_id());

    // The data connection itself, carrying something that really is a ZIP.
    let zip: Vec<u8> = {
        let mut v = vec![b'P', b'K', 0x03, 0x04];
        v.extend_from_slice(b"wiremap fixture archive contents, not a real zip directory");
        v
    };
    w.push(
        &eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, EXT_FTP, 6, 64, next_id(), &tcp(49801, 50000, 400, 0, SYN, &[]))),
        0.01,
    );
    w.push(
        &eth(LAPTOP_MAC, GW_MAC, 0x0800, &ipv4(EXT_FTP, LAPTOP_IP, 6, 56, next_id(), &tcp(50000, 49801, 3900, 401, SYN | ACK, &[]))),
        0.01,
    );
    w.push(
        &eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, EXT_FTP, 6, 64, next_id(), &tcp(49801, 50000, 401, 3901, PSH | ACK, &zip))),
        0.01,
    );
    w.push(
        &eth(GW_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, EXT_FTP, 6, 64, next_id(), &tcp(49801, 50000, 401 + zip.len() as u32, 3901, FIN | ACK, &[]))),
        0.01,
    );
    from_server(&mut w, b"226 transfer complete\r\n", &mut s_seq, c_seq, next_id());

    // -- A configuration file pushed to the NAS over TFTP: inside the network, and in a
    //    protocol with no login at all. The whole transfer stays on port 69, as several
    //    embedded servers do, which keeps it recognisable without the capture having to
    //    include the port negotiation.
    let config = b"hostname fixture-switch\n! written by the wiremap fixture\n";
    let mut wrq = vec![0x00, 0x02];
    wrq.extend_from_slice(b"switch-config.cfg\0octet\0");
    w.push(
        &eth(NAS_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, NAS_IP, 17, 64, next_id(), &udp(49900, 69, &wrq))),
        0.05,
    );
    w.push(
        &eth(LAPTOP_MAC, NAS_MAC, 0x0800, &ipv4(NAS_IP, LAPTOP_IP, 17, 64, next_id(), &udp(69, 49900, &[0x00, 0x04, 0x00, 0x00]))),
        0.01,
    );
    let mut data = vec![0x00, 0x03, 0x00, 0x01];
    data.extend_from_slice(config);
    w.push(
        &eth(NAS_MAC, LAPTOP_MAC, 0x0800, &ipv4(LAPTOP_IP, NAS_IP, 17, 64, next_id(), &udp(49900, 69, &data))),
        0.01,
    );
    w.push(
        &eth(LAPTOP_MAC, NAS_MAC, 0x0800, &ipv4(NAS_IP, LAPTOP_IP, 17, 64, next_id(), &udp(69, 49900, &[0x00, 0x04, 0x00, 0x01]))),
        0.01,
    );

    w.write(path)
}

/// Writes every fixture into `dir`.
pub fn generate_all(dir: &Path) -> Result<Vec<String>> {
    std::fs::create_dir_all(dir)?;
    let mut made = Vec::new();
    let jobs: &[(&str, fn(&Path) -> Result<()>)] = &[
        ("basic-lan.pcap", basic_lan),
        ("duplicate-ip.pcap", duplicate_ip),
        ("rogue-dhcp.pcap", rogue_dhcp),
        ("mixed-devices.pcap", mixed_devices),
        ("other-network.pcap", other_network),
        ("file-transfers.pcap", file_transfers),
    ];
    for (name, f) in jobs {
        let p = dir.join(name);
        f(&p)?;
        made.push(p.display().to_string());
    }
    Ok(made)
}

/// Path to the fixtures directory, for tests. Generated on demand.
#[cfg(test)]
pub fn ensure_fixtures() -> std::path::PathBuf {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures");
    generate_all(&dir).expect("fixtures could not be generated");
    dir.canonicalize().unwrap_or(dir)
}
