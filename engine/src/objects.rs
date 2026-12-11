//! Files that crossed the network, and which way they went.
//!
//! A capture is not only a list of conversations: it contains the things that were moved.
//! Wireshark can reassemble those back into files, and this module does two jobs around
//! that. It reads the metadata of every transfer — the name, the size, the type, and
//! crucially the *direction*, so a file that left the network is told apart from one that
//! arrived — and it extracts the bytes themselves into the session's own folder so each
//! one can be identified by digest and saved.
//!
//! Nothing is sent anywhere: the extraction is `tshark` reading the user's own capture
//! into the user's own session directory.

use crate::model::{HostId, Model};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Which way a file went, relative to the network being looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Direction {
    /// From this network out to the internet: the direction that matters for data loss.
    Out,
    /// From the internet into this network: a download.
    In,
    /// Between two devices on this network.
    Internal,
    /// Neither end could be placed.
    Unknown,
}

impl Direction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Direction::Out => "left the network",
            Direction::In => "came in",
            Direction::Internal => "stayed inside",
            Direction::Unknown => "unclear",
        }
    }
}

/// One file, or one attempt at moving one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transfer {
    pub id: String,
    /// "HTTP", "FTP", "TFTP", "SMB" or "Email".
    pub protocol: String,
    /// GET, POST, STOR, RETR, read, write: what was actually asked for.
    pub operation: String,
    pub direction: Direction,
    /// The file's name, as the protocol gave it.
    pub name: String,
    /// The full address or path, when there is more than the name.
    pub detail: String,
    pub content_type: Option<String>,
    /// Size in bytes. `None` when the protocol never said and nothing was extracted.
    pub bytes: Option<u64>,
    /// Whether the size came from a header the sender wrote, rather than from the bytes
    /// Wiremap reassembled. A header can be wrong; the reassembled length cannot.
    pub size_from_header: bool,
    pub frame: u64,
    pub at: f64,
    pub stream: Option<u32>,
    pub from: String,
    pub to: String,
    pub from_host: Option<HostId>,
    pub to_host: Option<HostId>,
    pub source: String,
    /// The extracted copy inside the session folder, when there is one.
    pub file: Option<String>,
    pub sha256: Option<String>,
    /// What the bytes themselves say this is, which can differ from what was claimed.
    pub sniffed: Option<String>,
    /// Set when the sniffed type is one worth a second look in a file that left.
    pub notable: Option<String>,
}

/// What a listing run produced.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectReport {
    pub transfers: Vec<Transfer>,
    /// Files whose bytes were reassembled and saved.
    pub extracted: usize,
    pub bytes_extracted: u64,
    /// Extracted files that no transfer record could be matched to. They are listed as
    /// transfers with an unknown direction rather than being dropped.
    pub unmatched: usize,
    /// True when the capture was large enough that extraction was not done unasked.
    pub extraction_skipped: bool,
    pub note: String,
    /// Set when the metadata pass hit its row limit.
    pub truncated: bool,
}

/// Which addresses belong to this network, so a direction can be worked out.
pub struct HostIndex {
    by_ip: HashMap<IpAddr, (HostId, bool)>,
}

impl HostIndex {
    pub fn of(model: &Model) -> HostIndex {
        let mut by_ip = HashMap::new();
        for h in &model.hosts {
            for ip in &h.ips {
                by_ip.insert(*ip, (h.id.clone(), h.external));
            }
        }
        HostIndex { by_ip }
    }

    fn look(&self, addr: &str) -> Option<&(HostId, bool)> {
        let ip: IpAddr = addr.parse().ok()?;
        self.by_ip.get(&ip)
    }

    fn direction(&self, src: &str, dst: &str) -> Direction {
        match (self.look(src), self.look(dst)) {
            (Some((_, false)), Some((_, true))) => Direction::Out,
            (Some((_, true)), Some((_, false))) => Direction::In,
            (Some((_, false)), Some((_, false))) => Direction::Internal,
            _ => {
                // Fall back to the addresses themselves, so a transfer still gets a
                // direction when one end never appeared as a host in its own right.
                match (src.parse::<IpAddr>(), dst.parse::<IpAddr>()) {
                    (Ok(s), Ok(d)) => {
                        match (crate::model::is_private(&s), crate::model::is_private(&d)) {
                            (true, false) => Direction::Out,
                            (false, true) => Direction::In,
                            (true, true) => Direction::Internal,
                            _ => Direction::Unknown,
                        }
                    }
                    _ => Direction::Unknown,
                }
            }
        }
    }
}

/// The protocols whose files tshark can reassemble, and the name shown for each.
const EXPORTABLE: &[(&str, &str)] = &[
    ("http", "HTTP"),
    ("ftp-data", "FTP"),
    ("tftp", "TFTP"),
    ("smb", "SMB"),
    ("imf", "Email"),
];

/// Above this size, a capture's files are not extracted until asked for: the extraction
/// writes every file in the capture to disk, which for a very large capture is a lot.
const EXTRACT_LIMIT_BYTES: u64 = 1_500_000_000;

/// Most rows the metadata pass will read.
const MAX_ROWS: usize = 400_000;

/// Most extracted bytes this will hash and list, whatever the capture's own size was.
const MAX_EXTRACTED_BYTES: u64 = 4_000_000_000;

/// Most transfers one report will carry. Each row of the metadata pass can emit several,
/// and the API merges every source into one response, so without this a capture of many
/// small requests produced a reply of hundreds of megabytes.
const MAX_TRANSFERS: usize = 20_000;

// ---------------------------------------------------------------- the metadata pass

/// Field list for the transfer pass. Kept here rather than in `extract.rs` because it is
/// read once on demand, not for every packet of every capture.
const FIELDS: &[&str] = &[
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.stream",
    "udp.stream",
    "http.request.method",
    "http.request.full_uri",
    "http.request.uri",
    "http.host",
    "http.response.code",
    "http.content_type",
    "http.content_length",
    "ftp.request.command",
    "ftp.request.arg",
    "ftp-data.command",
    "data.len",
    "tftp.opcode",
    "tftp.source_file",
    "tftp.destination_file",
    "tftp.reassembled.length",
    "smb2.filename",
    "smb2.cmd",
    "smb2.write_length",
    "smb2.read_length",
];

/// What a response says it was a response to, on the versions that have it.
///
/// Wireshark puts the request's URI on the response frame, under a name that changed:
/// before 4.2 it is `http.response_for.uri`, and `http.request.uri` is empty there; from
/// 4.2 the reverse, and this name is gone. It cannot simply be asked for alongside the
/// other, because a field the version does not have is rejected and fails the whole run.
/// Without it a downloaded file has no name on Debian's tshark, and the bytes carved out
/// of the capture match no transfer.
const LEGACY_RESPONSE_URI: &str = "http.response_for.uri";

/// The field list for this tshark. One column longer on versions before 4.2.
fn fields() -> Vec<&'static str> {
    let mut f = FIELDS.to_vec();
    if !crate::tools::tshark_renames_columns() {
        f.push(LEGACY_RESPONSE_URI);
    }
    f
}

/// The display filter selecting only the packets that can describe a transfer.
const FILTER: &str = "http.request.method || http.response.code || ftp.request.command \
                      || ftp-data || tftp.opcode || tftp.reassembled.length \
                      || (smb2.filename && (smb2.cmd == 8 || smb2.cmd == 9))";

struct Row<'a> {
    f: Vec<&'a str>,
}

impl<'a> Row<'a> {
    fn get(&self, i: usize) -> Option<&'a str> {
        match self.f.get(i) {
            Some(s) if !s.is_empty() => Some(*s),
            _ => None,
        }
    }
    fn num<T: std::str::FromStr>(&self, i: usize) -> Option<T> {
        self.get(i)?.split(',').next()?.trim().parse().ok()
    }
}

// Column indices, in the order of FIELDS.
const C_FRAME: usize = 0;
const C_TIME: usize = 1;
const C_IP_SRC: usize = 2;
const C_IP_DST: usize = 3;
const C_IP6_SRC: usize = 4;
const C_IP6_DST: usize = 5;
const C_TCP_STREAM: usize = 6;
const C_UDP_STREAM: usize = 7;
const C_HTTP_METHOD: usize = 8;
const C_HTTP_FULL_URI: usize = 9;
const C_HTTP_URI: usize = 10;
/// Where `LEGACY_RESPONSE_URI` lands when it is asked for. On a tshark that does not
/// have it the row is one column shorter, so reading it gives nothing, which is right.
const C_HTTP_RESPONSE_FOR_URI: usize = FIELDS.len();
const C_HTTP_HOST: usize = 11;
const C_HTTP_CODE: usize = 12;
const C_HTTP_TYPE: usize = 13;
const C_HTTP_LEN: usize = 14;
const C_FTP_CMD: usize = 15;
const C_FTP_ARG: usize = 16;
const C_FTPDATA_CMD: usize = 17;
const C_DATA_LEN: usize = 18;
const C_TFTP_OPCODE: usize = 19;
const C_TFTP_SRC_FILE: usize = 20;
const C_TFTP_DST_FILE: usize = 21;
const C_TFTP_REASM: usize = 22;
const C_SMB_FILE: usize = 23;
const C_SMB_CMD: usize = 24;
const C_SMB_WRITE: usize = 25;
const C_SMB_READ: usize = 26;

/// Reads every transfer the capture describes, and whether the read was cut short.
pub fn transfers(path: &Path, source_id: &str, hosts: &HostIndex) -> Result<(Vec<Transfer>, bool)> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let mut cmd = crate::tools::cmd(crate::tools::tshark()?);
    cmd.arg("-r")
        .arg(path)
        .args(["-n", "-N", "m"])
        .arg("-Y")
        .arg(FILTER)
        .args([
            "-T",
            "fields",
            "-E",
            "separator=/t",
            "-E",
            "occurrence=f",
            "-E",
            "quote=n",
        ]);
    for f in fields() {
        cmd.arg("-e").arg(f);
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("tshark could not be started to look for files in the capture")?;
    let stdout = child.stdout.take().expect("stdout was piped");

    let mut out: Vec<Transfer> = Vec::new();
    // FTP and SMB describe one file over many packets, so those are accumulated.
    let mut ftp_bytes: HashMap<String, u64> = HashMap::new();
    let mut tftp_bytes: HashMap<String, u64> = HashMap::new();
    let mut smb: HashMap<(String, String, String, String), Transfer> = HashMap::new();
    let mut rows = 0usize;
    let mut truncated = false;

    for line in BufReader::new(stdout).lines() {
        let Ok(line) = line else { break };
        rows += 1;
        // Bounded by rows read and by transfers produced: one row can emit several, and a
        // capture of very many small requests reached hundreds of megabytes of JSON while
        // staying under the row cap.
        if rows > MAX_ROWS || out.len() >= MAX_TRANSFERS {
            truncated = true;
            break;
        }
        let row = Row {
            f: line.split('\t').collect(),
        };
        let frame: u64 = row.num(C_FRAME).unwrap_or(0);
        if frame == 0 {
            continue;
        }
        let at: f64 = row.num(C_TIME).unwrap_or(0.0);
        let src = row
            .get(C_IP_SRC)
            .or_else(|| row.get(C_IP6_SRC))
            .unwrap_or("")
            .to_string();
        let dst = row
            .get(C_IP_DST)
            .or_else(|| row.get(C_IP6_DST))
            .unwrap_or("")
            .to_string();
        let stream: Option<u32> = row.num(C_TCP_STREAM).or_else(|| row.num(C_UDP_STREAM));
        let dir = hosts.direction(&src, &dst);
        let from_host = hosts.look(&src).map(|(id, _)| id.clone());
        let to_host = hosts.look(&dst).map(|(id, _)| id.clone());

        let base = |protocol: &str,
                    operation: String,
                    name: String,
                    detail: String,
                    content_type: Option<String>,
                    bytes: Option<u64>,
                    size_from_header: bool| Transfer {
            id: format!("{source_id}:{frame}:{protocol}"),
            protocol: protocol.to_string(),
            operation,
            direction: dir,
            // A name and a detail are built from the capture: an HTTP detail is the whole
            // URI, query string included, so a credential passed in a URL arrived here in
            // clear text and was stored in the report. Masked at the one place every
            // protocol below goes through, rather than at each call.
            name: crate::ingest::mask_credentials_in_summary(&name),
            detail: crate::ingest::mask_credentials_in_summary(&detail),
            content_type,
            bytes,
            size_from_header,
            frame,
            at,
            stream,
            from: src.clone(),
            to: dst.clone(),
            from_host: from_host.clone(),
            to_host: to_host.clone(),
            source: source_id.to_string(),
            file: None,
            sha256: None,
            sniffed: None,
            notable: None,
        };

        // ---- HTTP
        if let Some(code) = row.get(C_HTTP_CODE) {
            let len: u64 = row.num(C_HTTP_LEN).unwrap_or(0);
            let ctype = row.get(C_HTTP_TYPE).map(str::to_string);
            // A response is only a transfer when it carried something. A redirect or a
            // "not modified" is an answer, not a file.
            if len > 0 {
                let uri = row
                    .get(C_HTTP_FULL_URI)
                    .or_else(|| row.get(C_HTTP_URI))
                    .or_else(|| row.get(C_HTTP_RESPONSE_FOR_URI));
                let name = uri.map(name_from_uri).unwrap_or_else(|| "(no name)".into());
                out.push(base(
                    "HTTP",
                    format!("served {code}"),
                    name,
                    uri.unwrap_or("").to_string(),
                    ctype,
                    Some(len),
                    true,
                ));
            }
        } else if let Some(method) = row.get(C_HTTP_METHOD) {
            let len: u64 = row.num(C_HTTP_LEN).unwrap_or(0);
            let uploading = matches!(
                method.to_ascii_uppercase().as_str(),
                "POST" | "PUT" | "PATCH" | "REPORT"
            );
            // A request is only a transfer when it carried a body. A plain GET asks for
            // a file; the file itself appears in the response.
            if len > 0 && uploading {
                let uri = row
                    .get(C_HTTP_FULL_URI)
                    .or_else(|| row.get(C_HTTP_URI))
                    .unwrap_or("");
                let host = row.get(C_HTTP_HOST).unwrap_or("");
                out.push(base(
                    "HTTP",
                    format!("{method} upload"),
                    name_from_uri(uri),
                    if uri.starts_with("http") || host.is_empty() {
                        uri.to_string()
                    } else {
                        format!("{host}{uri}")
                    },
                    row.get(C_HTTP_TYPE).map(str::to_string),
                    Some(len),
                    true,
                ));
            }
        }

        // ---- FTP: the command names the file, the data connection carries it.
        if let Some(cmd) = row.get(C_FTP_CMD) {
            let verb = cmd.to_ascii_uppercase();
            if matches!(verb.as_str(), "STOR" | "STOU" | "APPE" | "RETR") {
                let arg = row.get(C_FTP_ARG).unwrap_or("(no name)");
                let mut t = base(
                    "FTP",
                    verb.clone(),
                    file_name_of(arg),
                    arg.to_string(),
                    None,
                    None,
                    false,
                );
                // RETR fetches a file, so the file travels the opposite way to the
                // command that asked for it.
                if verb == "RETR" {
                    t.direction = reverse(dir);
                    std::mem::swap(&mut t.from, &mut t.to);
                    std::mem::swap(&mut t.from_host, &mut t.to_host);
                }
                out.push(t);
            }
        }
        if let Some(setup) = row.get(C_FTPDATA_CMD) {
            let bytes: u64 = row.num(C_DATA_LEN).unwrap_or(0);
            *ftp_bytes.entry(normalise_ftp(setup)).or_insert(0) += bytes;
        }

        // ---- TFTP: a request names the file and says which way it is going.
        if let Some(op) = row.num::<u32>(C_TFTP_OPCODE) {
            // Only the two request opcodes announce a transfer: 1 asks to read a file, 2
            // asks to write one. Wireshark attaches the file name to the DATA and ACK
            // packets that follow as well, and counting those would report one transfer
            // several times over, each in the wrong direction.
            let request = op == 1 || op == 2;
            if let Some(name) = row
                .get(C_TFTP_SRC_FILE)
                .or_else(|| row.get(C_TFTP_DST_FILE))
                .filter(|_| request)
            {
                // 1 = read request (the file comes back), 2 = write request.
                let operation = if op == 2 { "write" } else { "read" };
                let mut t = base(
                    "TFTP",
                    operation.to_string(),
                    file_name_of(name),
                    name.to_string(),
                    None,
                    None,
                    false,
                );
                if op != 2 {
                    t.direction = reverse(dir);
                    std::mem::swap(&mut t.from, &mut t.to);
                    std::mem::swap(&mut t.from_host, &mut t.to_host);
                }
                out.push(t);
            }
        }
        if let Some(len) = row.num::<u64>(C_TFTP_REASM) {
            // Keyed by the pair of addresses, since the data transfer uses fresh ports.
            let e = tftp_bytes.entry(pair_key(&src, &dst)).or_insert(0);
            *e = (*e).max(len);
        }

        // ---- SMB: one row per read or write, summed per file.
        if let (Some(file), Some(cmd)) = (row.get(C_SMB_FILE), row.num::<u32>(C_SMB_CMD)) {
            let writing = cmd == 9;
            let len: u64 = if writing {
                row.num(C_SMB_WRITE).unwrap_or(0)
            } else {
                row.num(C_SMB_READ).unwrap_or(0)
            };
            let key = (
                file.to_string(),
                if writing { "write" } else { "read" }.to_string(),
                src.clone(),
                dst.clone(),
            );
            let entry = smb.entry(key).or_insert_with(|| {
                let mut t = base(
                    "SMB",
                    if writing { "write" } else { "read" }.to_string(),
                    file_name_of(file),
                    file.to_string(),
                    None,
                    Some(0),
                    false,
                );
                // As with TFTP, a read moves the file the other way.
                if !writing {
                    t.direction = reverse(dir);
                    std::mem::swap(&mut t.from, &mut t.to);
                    std::mem::swap(&mut t.from_host, &mut t.to_host);
                }
                t
            });
            entry.bytes = Some(entry.bytes.unwrap_or(0) + len);
        }
    }

    let mut err = String::new();
    if let Some(mut e) = child.stderr.take() {
        use std::io::Read;
        let _ = e.read_to_string(&mut err);
    }
    let _ = child.kill();
    let _ = child.wait();
    if out.is_empty() && smb.is_empty() {
        let err = err.trim();
        if err.contains("aren't valid") || err.contains("isn't a valid") {
            anyhow::bail!("tshark could not look for files: {err}");
        }
    }

    // Fill in the sizes that only the data connections knew.
    for t in &mut out {
        if t.bytes.is_some() {
            continue;
        }
        if t.protocol == "FTP" {
            let key = normalise_ftp(&format!("{} {}", t.operation, t.detail));
            if let Some(b) = ftp_bytes.get(&key) {
                t.bytes = Some(*b);
            }
        } else if t.protocol == "TFTP" {
            if let Some(b) = tftp_bytes.get(&pair_key(&t.from, &t.to)) {
                t.bytes = Some(*b);
            }
        }
    }
    out.extend(smb.into_values());
    out.sort_by(|a, b| a.frame.cmp(&b.frame).then_with(|| a.name.cmp(&b.name)));
    Ok((out, truncated))
}

fn reverse(d: Direction) -> Direction {
    match d {
        Direction::Out => Direction::In,
        Direction::In => Direction::Out,
        other => other,
    }
}

/// A key naming a pair of addresses whichever way round they appear.
fn pair_key(a: &str, b: &str) -> String {
    let mut ends = [a, b];
    ends.sort_unstable();
    format!("{}~{}", ends[0], ends[1])
}

/// The file name part of a URI, which is what a person recognises.
fn name_from_uri(uri: &str) -> String {
    let no_query = uri.split(['?', '#']).next().unwrap_or(uri);
    let trimmed = no_query.trim_end_matches('/');
    let last = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if last.is_empty() || last.contains(':') {
        // A bare host with no path: name it after the host.
        let host = trimmed
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        return host.split('/').next().unwrap_or(trimmed).to_string();
    }
    last.to_string()
}

/// The last component of a path, for protocols that give a whole path.
fn file_name_of(path: &str) -> String {
    let p = path.replace('\\', "/");
    let last = p.rsplit('/').find(|s| !s.is_empty()).unwrap_or("");
    if last.is_empty() {
        path.to_string()
    } else {
        last.to_string()
    }
}

/// `STOR /data/report.csv` and `STOR report.csv` both reduce to the same key, so the
/// command and its data connection can be matched up.
fn normalise_ftp(setup: &str) -> String {
    let mut parts = setup.split_whitespace();
    let verb = parts.next().unwrap_or("").to_ascii_uppercase();
    let rest = parts.collect::<Vec<_>>().join(" ");
    format!("{verb} {}", file_name_of(&rest))
}

// ---------------------------------------------------------------- extraction

/// Reassembles the files in a capture into `dir`, one folder per protocol.
///
/// The folder is inside the session, so the files go away with it. Extraction is skipped
/// for a very large capture unless `force` is set, because it writes every file the
/// capture carried.
fn extract(path: &Path, dir: &Path, force: bool) -> Result<(bool, String)> {
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if size > EXTRACT_LIMIT_BYTES && !force {
        return Ok((
            true,
            format!(
                "This capture is {}. Reassembling its files writes every one of them to \
                 disk, so it was not done without asking.",
                crate::util::human_bytes(size)
            ),
        ));
    }
    for (proto, _) in EXPORTABLE {
        let out = dir.join(proto);
        std::fs::create_dir_all(&out)
            .with_context(|| format!("{} could not be created", out.display()))?;
        let result = crate::tools::cmd(crate::tools::tshark()?)
            .arg("-r")
            .arg(path)
            .args(["-n", "-q"])
            .arg("--export-objects")
            .arg(format!("{proto},{}", out.display()))
            .output();
        match result {
            Ok(o) if !o.status.success() => tracing::warn!(
                "tshark could not export {proto} objects: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => tracing::warn!("tshark could not be run to export {proto} objects: {e}"),
            _ => {}
        }
    }
    Ok((false, String::new()))
}

/// One extracted file on disk.
struct Extracted {
    protocol: &'static str,
    /// Path relative to the session's object folder, e.g. `http/report.csv`.
    relative: String,
    name: String,
    bytes: u64,
    sha256: String,
    sniffed: Option<&'static str>,
}

fn index_extracted(dir: &Path) -> Vec<Extracted> {
    let mut out: Vec<Extracted> = Vec::new();
    // Bounds this pass by what was written, not by the capture's size. The gate before
    // extraction measures the capture file, which bounds nothing: one gzipped response can
    // turn a 214 kB capture into a 200 MB object, so a capture under that gate can still
    // produce far more than is worth hashing, listing and sending.
    let mut budget = MAX_EXTRACTED_BYTES;
    for (proto, label) in EXPORTABLE {
        let folder = dir.join(proto);
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            // Only plain files, and never a symlink: a capture names these files.
            let Ok(meta) = e.metadata() else { continue };
            if !meta.is_file() {
                continue;
            }
            let Some(name) = p.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
                continue;
            };
            // Hashing is the expensive part, so stop before it rather than after.
            budget = budget.saturating_sub(meta.len());
            if budget == 0 {
                out.sort_by(|a, b| a.relative.cmp(&b.relative));
                return out;
            }
            out.push(Extracted {
                protocol: label,
                relative: format!("{proto}/{name}"),
                name,
                bytes: meta.len(),
                sha256: crate::hash::sha256_file(&p).unwrap_or_default(),
                sniffed: sniff(&p),
            });
        }
    }
    out.sort_by(|a, b| a.relative.cmp(&b.relative));
    out
}

/// What a file's first bytes say it is.
fn sniff(path: &Path) -> Option<&'static str> {
    use std::io::Read;
    let mut head = [0u8; 64];
    let mut f = std::fs::File::open(path).ok()?;
    let n = f.read(&mut head).ok()?;
    Some(sniff_bytes(&head[..n]))
}

/// Recognises a file from its leading bytes.
///
/// This exists because what a file *is* matters more than what it was called: a transfer
/// named `logo.png` whose bytes begin `MZ` is a Windows program, and that is worth
/// knowing about a file that left the network.
pub fn sniff_bytes(head: &[u8]) -> &'static str {
    const MAGIC: &[(&[u8], &str)] = &[
        (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"\xff\xd8\xff", "JPEG image"),
        (b"GIF87a", "GIF image"),
        (b"GIF89a", "GIF image"),
        (b"%PDF-", "PDF document"),
        (b"PK\x03\x04", "ZIP archive or Office document"),
        (b"\x1f\x8b", "gzip archive"),
        (b"BZh", "bzip2 archive"),
        (b"\xfd7zXZ\x00", "xz archive"),
        (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
        (b"Rar!\x1a\x07", "RAR archive"),
        (b"MZ", "Windows executable"),
        (b"\x7fELF", "Linux executable"),
        (b"\xcf\xfa\xed\xfe", "macOS executable"),
        (b"\xca\xfe\xba\xbe", "macOS universal binary or Java class"),
        (b"SQLite format 3\x00", "SQLite database"),
        (b"\xd0\xcf\x11\xe0", "older Office document"),
        (b"#!", "script"),
        (b"\xd4\xc3\xb2\xa1", "packet capture"),
        (b"\n\r\r\n", "packet capture"),
        (b"ID3", "MP3 audio"),
        (b"RIFF", "WAV or AVI media"),
        (b"-----BEGIN ", "key or certificate"),
    ];
    for (magic, label) in MAGIC {
        if head.starts_with(magic) {
            return label;
        }
    }
    // `ftyp` sits at offset 4 in MP4 and friends, whatever the box length says.
    if head.len() > 8 && &head[4..8] == b"ftyp" {
        return "MP4 video";
    }
    if head.is_empty() {
        return "empty";
    }
    let text = head
        .iter()
        .take(32)
        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t'));
    if text {
        let start = String::from_utf8_lossy(&head[..head.len().min(16)])
            .trim_start()
            .to_ascii_lowercase();
        if start.starts_with("<!doctype html") || start.starts_with("<html") {
            return "HTML page";
        }
        if start.starts_with("<?xml") || start.starts_with('<') {
            return "XML";
        }
        if start.starts_with('{') || start.starts_with('[') {
            return "JSON";
        }
        return "text";
    }
    "unrecognised bytes"
}

/// Types worth a remark when the file left the network.
pub fn notable_for(sniffed: &str) -> Option<String> {
    let kind = match sniffed {
        s if s.contains("executable") || s.contains("Java class") => "a program",
        s if s.contains("archive") || s.contains("ZIP") => "an archive, which can hold anything",
        "SQLite database" => "a database file",
        "packet capture" => "a packet capture",
        "key or certificate" => "a key or a certificate",
        _ => return None,
    };
    Some(format!(
        "the bytes say this is {kind}, which is worth a look when it left the network"
    ))
}

// ---------------------------------------------------------------- putting it together

/// Everything about the files in one capture: the transfers, and the extracted bytes
/// joined onto them where the two can be matched.
pub fn report(
    capture: &Path,
    source_id: &str,
    cache: &Path,
    hosts: &HostIndex,
    force: bool,
) -> Result<ObjectReport> {
    let (mut transfers, truncated) = transfers(capture, source_id, hosts)?;

    // The extraction only runs once per source: the files stay in the session folder.
    let marker = cache.join(".extracted");

    // ...unless it is asked for again. `force` used to be passed in and then ignored
    // whenever the marker existed, so the interface's "Re-extract" read the same files
    // back and reported them as freshly carved. The folder is cleared first because
    // tshark makes a new name rather than overwriting — a second pass into the same
    // folder leaves `logo.png` and `logo(1).png`, doubling both the file count and the
    // number said to have matched no request.
    if force && marker.exists() {
        std::fs::remove_dir_all(cache)
            .with_context(|| format!("{} could not be cleared", cache.display()))?;
    }

    let mut skipped = false;
    let mut note = String::new();
    if !marker.exists() {
        std::fs::create_dir_all(cache)
            .with_context(|| format!("{} could not be created", cache.display()))?;
        let (was_skipped, why) = extract(capture, cache, force)?;
        skipped = was_skipped;
        note = why;
        if !skipped {
            let _ = std::fs::write(&marker, b"");
        }
    }

    let extracted = index_extracted(cache);
    let bytes_extracted: u64 = extracted.iter().map(|e| e.bytes).sum();

    // Join the extracted files onto the transfers. Matching is by protocol and name:
    // tshark names an exported file after the name in the protocol, so the two agree
    // except where it had to make a name unique. Each file is used at most once, and the
    // ones left over are listed on their own rather than being thrown away.
    let mut used = vec![false; extracted.len()];
    for t in &mut transfers {
        let want = t.name.to_ascii_lowercase();
        let found = extracted.iter().enumerate().position(|(i, e)| {
            !used[i] && e.protocol == t.protocol && stem_matches(&e.name, &want)
        });
        let Some(i) = found else { continue };
        used[i] = true;
        let e = &extracted[i];
        t.file = Some(e.relative.clone());
        t.sha256 = Some(e.sha256.clone());
        t.sniffed = e.sniffed.map(str::to_string);
        // The reassembled length is the truth; a header can disagree with it.
        t.bytes = Some(e.bytes);
        t.size_from_header = false;
        if t.direction == Direction::Out {
            t.notable = e.sniffed.and_then(notable_for);
        }
    }

    let mut unmatched = 0usize;
    for (i, e) in extracted.iter().enumerate() {
        if used[i] {
            continue;
        }
        unmatched += 1;
        transfers.push(Transfer {
            id: format!("{source_id}:file:{}", e.relative),
            protocol: e.protocol.to_string(),
            operation: "reassembled".into(),
            direction: Direction::Unknown,
            // tshark names an exported object after the URI it came from, query string
            // included, so these two are capture text and are masked like any other.
            // `file` below is deliberately not: it is the real path on disk and has to
            // match for the download to find it.
            name: crate::ingest::mask_credentials_in_summary(&e.name),
            detail: crate::ingest::mask_credentials_in_summary(&e.relative),
            content_type: None,
            bytes: Some(e.bytes),
            size_from_header: false,
            frame: 0,
            at: 0.0,
            stream: None,
            from: String::new(),
            to: String::new(),
            from_host: None,
            to_host: None,
            source: source_id.to_string(),
            file: Some(e.relative.clone()),
            sha256: Some(e.sha256.clone()),
            sniffed: e.sniffed.map(str::to_string),
            notable: None,
        });
    }

    Ok(ObjectReport {
        transfers,
        extracted: extracted.len(),
        bytes_extracted,
        unmatched,
        extraction_skipped: skipped,
        note,
        truncated,
    })
}

/// Whether an exported name is a transfer's name, allowing for tshark's uniqueness
/// suffix: `report(1).csv` for a second `report.csv`.
fn stem_matches(exported: &str, want: &str) -> bool {
    let lower = exported.to_ascii_lowercase();
    if lower == want {
        return true;
    }
    let (stem, ext) = match lower.rsplit_once('.') {
        Some((s, e)) => (s.to_string(), format!(".{e}")),
        None => (lower.clone(), String::new()),
    };
    if let Some(open) = stem.rfind('(') {
        if stem.ends_with(')') {
            return format!("{}{}", &stem[..open], ext) == want;
        }
    }
    false
}

/// Resolves a request for an extracted file to a real path inside the session.
///
/// Every part of the name came out of a capture file, so this is the place that refuses
/// anything which is not a plain name inside one of the protocol folders: no absolute
/// path, no `..`, and no symlink leading out of the folder.
pub fn resolve(cache: &Path, relative: &str) -> Result<PathBuf> {
    let mut parts = relative.split('/');
    let (Some(folder), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        anyhow::bail!("{relative:?} does not name an extracted file");
    };
    if !EXPORTABLE.iter().any(|(p, _)| *p == folder) {
        anyhow::bail!("{folder:?} is not one of the protocols Wiremap extracts");
    }
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('\\')
        || name.contains('\0')
    {
        anyhow::bail!("{name:?} is not a file name");
    }
    let root = cache
        .join(folder)
        .canonicalize()
        .with_context(|| format!("no {folder} files have been extracted from this capture"))?;
    let real = cache
        .join(folder)
        .join(name)
        .canonicalize()
        .with_context(|| format!("{name} is not among the extracted files"))?;
    if !real.starts_with(&root) || !real.is_file() {
        anyhow::bail!("{name} is not among the extracted files");
    }
    Ok(real)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index() -> HostIndex {
        let mut by_ip = HashMap::new();
        by_ip.insert(
            "192.168.1.10".parse().unwrap(),
            ("mac:aa".to_string(), false),
        );
        by_ip.insert("203.0.113.5".parse().unwrap(), ("ip:ext".to_string(), true));
        HostIndex { by_ip }
    }

    #[test]
    fn direction_is_judged_from_which_side_is_local() {
        let i = index();
        assert_eq!(i.direction("192.168.1.10", "203.0.113.5"), Direction::Out);
        assert_eq!(i.direction("203.0.113.5", "192.168.1.10"), Direction::In);
        assert_eq!(
            i.direction("192.168.1.10", "192.168.1.10"),
            Direction::Internal
        );
        // Addresses that were never hosts still get a direction from their own range.
        assert_eq!(i.direction("10.0.0.1", "8.8.8.8"), Direction::Out);
        assert_eq!(i.direction("8.8.8.8", "10.0.0.1"), Direction::In);
        assert_eq!(i.direction("8.8.8.8", "1.1.1.1"), Direction::Unknown);
        assert_eq!(i.direction("", ""), Direction::Unknown);
    }

    #[test]
    fn names_are_taken_from_the_end_of_a_path_or_address() {
        assert_eq!(name_from_uri("http://x.example/a/b/report.csv"), "report.csv");
        assert_eq!(
            name_from_uri("http://x.example/a/b/report.csv?v=2"),
            "report.csv"
        );
        assert_eq!(name_from_uri("http://x.example/"), "x.example");
        assert_eq!(name_from_uri("/admin"), "admin");
        assert_eq!(
            file_name_of("\\\\server\\share\\payroll.xlsx"),
            "payroll.xlsx"
        );
        assert_eq!(file_name_of("/var/tmp/config.bin"), "config.bin");
        assert_eq!(file_name_of("plain.txt"), "plain.txt");
        assert_eq!(file_name_of("/"), "/");
    }

    #[test]
    fn an_ftp_command_and_its_data_connection_match_up() {
        assert_eq!(normalise_ftp("STOR /data/report.csv"), "STOR report.csv");
        assert_eq!(normalise_ftp("stor report.csv"), "STOR report.csv");
        assert_eq!(
            normalise_ftp("RETR backup.tar.gz"),
            normalise_ftp("retr /srv/backup.tar.gz")
        );
    }

    #[test]
    fn a_files_real_type_is_read_from_its_bytes() {
        assert_eq!(sniff_bytes(b"\x89PNG\r\n\x1a\n...."), "PNG image");
        assert_eq!(sniff_bytes(b"MZ\x90\x00"), "Windows executable");
        assert_eq!(sniff_bytes(b"PK\x03\x04junk"), "ZIP archive or Office document");
        assert_eq!(sniff_bytes(b"%PDF-1.7"), "PDF document");
        assert_eq!(sniff_bytes(b"{\"a\":1}"), "JSON");
        assert_eq!(sniff_bytes(b"<!DOCTYPE html><p>"), "HTML page");
        assert_eq!(sniff_bytes(b"hello there"), "text");
        assert_eq!(sniff_bytes(b""), "empty");
        assert_eq!(sniff_bytes(&[0x00, 0x01, 0x02, 0xff]), "unrecognised bytes");
        // A name says one thing, the bytes another: that is the case worth catching.
        assert!(notable_for(sniff_bytes(b"MZ\x90\x00")).is_some());
        assert!(notable_for(sniff_bytes(b"hello")).is_none());
    }

    #[test]
    fn an_exported_name_with_a_uniqueness_suffix_still_matches() {
        assert!(stem_matches("report.csv", "report.csv"));
        assert!(stem_matches("report(1).csv", "report.csv"));
        assert!(stem_matches("REPORT(12).CSV", "report.csv"));
        assert!(!stem_matches("other.csv", "report.csv"));
    }

    #[test]
    fn a_file_name_from_a_capture_cannot_escape_the_session_folder() {
        let dir = std::env::temp_dir().join(format!("wiremap-obj-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("http")).unwrap();
        std::fs::write(dir.join("http").join("real.bin"), b"ok").unwrap();
        std::fs::write(dir.join("secret.txt"), b"not for download").unwrap();

        assert!(resolve(&dir, "http/real.bin").is_ok());
        for bad in [
            "http/../secret.txt",
            "../secret.txt",
            "http/..",
            "/etc/passwd",
            "etc/passwd",
            "http/sub/real.bin",
            "http/",
            "http/real.bin/x",
            "nothttp/real.bin",
            "http/missing.bin",
        ] {
            assert!(resolve(&dir, bad).is_err(), "{bad} was allowed through");
        }

        // A symlink planted under the folder must not be followed out of it.
        #[cfg(unix)]
        {
            let link = dir.join("http").join("escape");
            let _ = std::os::unix::fs::symlink(dir.join("secret.txt"), &link);
            assert!(
                resolve(&dir, "http/escape").is_err(),
                "a symlink was followed out of the folder"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
