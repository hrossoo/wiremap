//! The dissection pipeline: tshark emits one tab-separated line per packet and this
//! module turns those lines into `Packet` records.
//!
//! Design notes:
//! * `-N m` limits name resolution to MAC/OUI lookups. Without it a user's Wireshark
//!   preference could enable network name resolution, which would send DNS queries for
//!   captured addresses. Wiremap never looks up a captured address on the network.
//! * `-E aggregator=|` joins repeated occurrences of a field. A comma (tshark's default)
//!   appears inside User-Agent strings and DNS records, so it cannot be the separator.
//! * Fields are read by position. The index constants and the field list are generated
//!   from one declaration so they cannot drift apart.

use anyhow::{Context, Result};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};

/// Declares the tshark field list and the column index for each field at once.
macro_rules! def_fields {
    (@step $_i:expr,) => {};
    (@step $i:expr, $head:ident = $name:literal, $($tail:ident = $tname:literal,)*) => {
        pub const $head: usize = $i;
        def_fields!(@step $i + 1usize, $($tail = $tname,)*);
    };
    ($($n:ident = $v:literal),* $(,)?) => {
        /// The `-e` field list handed to tshark, in column order.
        pub const FIELDS: &[&str] = &[$($v),*];
        /// Column index of each field.
        pub mod c {
            def_fields!(@step 0usize, $($n = $v,)*);
        }
    };
}

def_fields! {
    FRAME_NUM        = "frame.number",
    TS               = "frame.time_epoch",
    LEN              = "frame.len",
    PROTO            = "_ws.col.protocol",
    PROTOCOLS        = "frame.protocols",
    ETH_SRC          = "eth.src",
    ETH_DST          = "eth.dst",
    ETH_SRC_VENDOR   = "eth.src.oui_resolved",
    ETH_DST_VENDOR   = "eth.dst.oui_resolved",
    VLAN             = "vlan.id",
    IP_SRC           = "ip.src",
    IP_DST           = "ip.dst",
    IP6_SRC          = "ipv6.src",
    IP6_DST          = "ipv6.dst",
    TTL              = "ip.ttl",
    IP_PROTO         = "ip.proto",
    IP_ID            = "ip.id",
    IP_MF            = "ip.flags.mf",
    IP_FRAG_OFF      = "ip.frag_offset",
    TCP_SPORT        = "tcp.srcport",
    TCP_DPORT        = "tcp.dstport",
    TCP_STREAM       = "tcp.stream",
    TCP_SYN          = "tcp.flags.syn",
    TCP_ACK          = "tcp.flags.ack",
    TCP_RST          = "tcp.flags.reset",
    TCP_RETRANS      = "tcp.analysis.retransmission",
    UDP_SPORT        = "udp.srcport",
    UDP_DPORT        = "udp.dstport",
    ICMP_TYPE        = "icmp.type",
    ICMP6_TYPE       = "icmpv6.type",
    ARP_OPCODE       = "arp.opcode",
    ARP_SRC_IP       = "arp.src.proto_ipv4",
    ARP_SRC_MAC      = "arp.src.hw_mac",
    ARP_DST_IP       = "arp.dst.proto_ipv4",
    ARP_DST_MAC      = "arp.dst.hw_mac",
    DNS_QRY          = "dns.qry.name",
    DNS_RESP_NAME    = "dns.resp.name",
    DNS_A            = "dns.a",
    DNS_AAAA         = "dns.aaaa",
    DNS_CNAME        = "dns.cname",
    DNS_RCODE        = "dns.flags.rcode",
    DHCP_MSGTYPE     = "dhcp.option.dhcp",
    DHCP_HOSTNAME    = "dhcp.option.hostname",
    DHCP_VENDOR      = "dhcp.option.vendor_class_id",
    DHCP_YOUR_IP     = "dhcp.ip.your",
    DHCP_MASK        = "dhcp.option.subnet_mask",
    DHCP_ROUTER      = "dhcp.option.router",
    DHCP_DNS         = "dhcp.option.domain_name_server",
    HTTP_HOST        = "http.host",
    HTTP_UA          = "http.user_agent",
    HTTP_AUTH        = "http.authorization",
    TLS_SNI          = "tls.handshake.extensions_server_name",
    TLS_VERSION      = "tls.handshake.version",
    LLDP_NAME        = "lldp.tlv.system.name",
    CDP_DEVICE       = "cdp.deviceid",
    NBNS_NAME        = "nbns.name",
    SNMP_COMMUNITY   = "snmp.community",
    FTP_CMD          = "ftp.request.command",
    FTP_ARG          = "ftp.request.arg",
    STP_ROOT         = "stp.root.hw",
}

/// Character joining repeated occurrences of one field within a packet.
pub const AGG: char = '|';

/// One dissected packet. Field accessors return `None` for an empty column.
pub struct Packet<'a> {
    cols: Vec<&'a str>,
}

impl<'a> Packet<'a> {
    pub fn parse(line: &'a str) -> Self {
        Packet {
            cols: line.split('\t').collect(),
        }
    }

    /// Raw column, or `None` when tshark emitted nothing for it.
    #[inline]
    pub fn get(&self, i: usize) -> Option<&'a str> {
        match self.cols.get(i) {
            Some(s) if !s.is_empty() => Some(*s),
            _ => None,
        }
    }

    /// First occurrence of a repeated field.
    #[inline]
    pub fn first(&self, i: usize) -> Option<&'a str> {
        self.get(i).map(|s| s.split(AGG).next().unwrap_or(s))
    }

    /// Every occurrence of a repeated field.
    #[inline]
    pub fn all(&self, i: usize) -> impl Iterator<Item = &'a str> {
        self.get(i)
            .into_iter()
            .flat_map(|s| s.split(AGG))
            .filter(|s| !s.is_empty())
    }

    #[inline]
    pub fn num<T: std::str::FromStr>(&self, i: usize) -> Option<T> {
        self.first(i).and_then(|s| s.trim().parse().ok())
    }

    /// A boolean-valued tshark field. tshark writes flags as "1"/"0" or "True"/"False"
    /// depending on the field's type, so both spellings are accepted.
    #[inline]
    pub fn flag(&self, i: usize) -> bool {
        matches!(
            self.first(i),
            Some("1") | Some("True") | Some("true") | Some("Set")
        )
    }
}

/// Builds the common part of a tshark command line.
fn base_args() -> Vec<String> {
    let mut args: Vec<String> = vec![
        "-n".into(), // no network/transport name resolution at all...
        "-N".into(),
        "m".into(), // ...except MAC/OUI, which is a local table lookup
        "-T".into(),
        "fields".into(),
        "-E".into(),
        "separator=/t".into(),
        "-E".into(),
        "occurrence=a".into(),
        "-E".into(),
        format!("aggregator={AGG}"),
        "-E".into(),
        "quote=n".into(),
    ];
    for f in FIELDS {
        args.push("-e".into());
        // Translated because the `_ws.col.*` names differ before Wireshark 4.2.
        args.push(crate::tools::column_field(f).into());
    }
    args
}

/// A running tshark process whose output is being read line by line.
pub struct Dissector {
    child: Child,
    reader: BufReader<ChildStdout>,
    line: String,
}

impl Dissector {
    /// Dissects a capture file.
    pub fn from_file(path: &Path) -> Result<Self> {
        let mut cmd = crate::tools::cmd(crate::tools::tshark()?);
        cmd.arg("-r").arg(path).args(base_args());
        Self::spawn(cmd, &format!("reading {}", path.display()))
    }

    /// Dissects a pcap stream arriving on stdin (used for live capture).
    pub fn from_stdin_stream() -> Result<Self> {
        let mut cmd = crate::tools::cmd(crate::tools::tshark()?);
        cmd.arg("-r")
            .arg("-")
            .arg("-l") // flush after every packet so the UI updates live
            .args(base_args())
            .stdin(Stdio::piped());
        Self::spawn(cmd, "reading the live capture stream")
    }

    fn spawn(mut cmd: Command, what: &str) -> Result<Self> {
        let mut child = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("could not start tshark while {what}"))?;
        let stdout = child.stdout.take().expect("stdout was piped");
        Ok(Dissector {
            child,
            reader: BufReader::with_capacity(1 << 20, stdout),
            line: String::new(),
        })
    }

    /// Writable handle to tshark's stdin, for the live-capture path.
    pub fn stdin(&mut self) -> Option<std::process::ChildStdin> {
        self.child.stdin.take()
    }

    /// Next packet, or `None` at end of stream. The borrow ends when the next packet
    /// is requested, which keeps the whole pipeline allocation-free per packet.
    pub fn next_packet(&mut self) -> Result<Option<Packet<'_>>> {
        self.line.clear();
        let n = self.reader.read_line(&mut self.line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = self.line.trim_end_matches(['\n', '\r']);
        Ok(Some(Packet::parse(trimmed)))
    }

    /// Reaps the process and reports anything tshark wrote to stderr.
    pub fn finish(mut self) -> Result<()> {
        use std::io::Read;
        let status = self.child.wait()?;
        let mut err = String::new();
        if let Some(mut s) = self.child.stderr.take() {
            let _ = s.read_to_string(&mut err);
        }
        // tshark exits non-zero when a capture file is truncated, which is common and
        // recoverable: everything read up to that point is still valid.
        let err = err.trim();
        if !status.success() && !err.is_empty() {
            let fatal = err.contains("aren't valid")
                || err.contains("was unexpected")
                || err.contains("isn't a valid")
                || err.contains("not found")
                || err.contains("Permission denied");
            if fatal {
                anyhow::bail!("tshark failed: {err}");
            }
            tracing::warn!("tshark finished with a warning: {err}");
        }
        Ok(())
    }
}

impl Drop for Dissector {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_indices_match_the_field_list() {
        assert_eq!(FIELDS[c::FRAME_NUM], "frame.number");
        assert_eq!(FIELDS[c::TS], "frame.time_epoch");
        assert_eq!(FIELDS[c::ETH_SRC], "eth.src");
        assert_eq!(FIELDS[c::IP_SRC], "ip.src");
        assert_eq!(FIELDS[c::TLS_SNI], "tls.handshake.extensions_server_name");
        assert_eq!(FIELDS[c::STP_ROOT], "stp.root.hw");
        assert_eq!(FIELDS.len(), c::STP_ROOT + 1);
    }

    #[test]
    fn parses_columns_and_repeated_values() {
        let mut cols = vec![""; FIELDS.len()];
        cols[c::FRAME_NUM] = "7";
        cols[c::TS] = "1700000000.500";
        cols[c::DNS_A] = "1.1.1.1|8.8.8.8";
        let line = cols.join("\t");
        let p = Packet::parse(&line);
        assert_eq!(p.num::<u64>(c::FRAME_NUM), Some(7));
        assert_eq!(p.first(c::DNS_A), Some("1.1.1.1"));
        assert_eq!(p.all(c::DNS_A).collect::<Vec<_>>(), ["1.1.1.1", "8.8.8.8"]);
        assert_eq!(p.get(c::IP_SRC), None);
        assert!(!p.flag(c::TCP_SYN));
    }
}
