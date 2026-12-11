//! Reading a capture into a model.

use crate::build::Builder;
use crate::extract::Dissector;
use crate::model::{choose_bucket_secs, Model};
use crate::tools;
use serde::Serialize;
use anyhow::Result;
use std::path::Path;

/// Progress during a long ingest, so the UI can say what is happening rather than
/// showing an unexplained spinner.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct Progress {
    pub packets: u64,
    /// Total packets, when the capture file told us up front.
    pub total: Option<u64>,
}

/// Feeds one capture file into an existing builder, so a session holding several
/// captures resolves host identity across all of them at once.
pub fn ingest_into(
    path: &Path,
    builder: &mut Builder,
    mut on_progress: impl FnMut(Progress),
) -> Result<u64> {
    let info = tools::capture_info(path);
    let mut d = Dissector::from_file(path)?;
    let mut n: u64 = 0;
    while let Some(p) = d.next_packet()? {
        builder.add(&p);
        n += 1;
        if n % 5_000 == 0 {
            on_progress(Progress {
                packets: n,
                total: info.packets,
            });
        }
    }
    d.finish()?;
    on_progress(Progress {
        packets: n,
        total: info.packets,
    });
    Ok(n)
}

/// Reads a capture file and builds its model.
///
/// `on_progress` is called every few thousand packets.
pub fn ingest_file(
    path: &Path,
    source_id: &str,
    mut on_progress: impl FnMut(Progress),
) -> Result<Model> {
    let info = tools::capture_info(path);
    let bucket = choose_bucket_secs(info.duration_secs.unwrap_or(0.0));
    let mut builder = Builder::with_origin(source_id, bucket, info.first_ts);

    let mut d = Dissector::from_file(path)?;
    let mut n: u64 = 0;
    while let Some(p) = d.next_packet()? {
        builder.add(&p);
        n += 1;
        if n % 5_000 == 0 {
            on_progress(Progress {
                packets: n,
                total: info.packets,
            });
        }
    }
    d.finish()?;
    on_progress(Progress {
        packets: n,
        total: info.packets,
    });
    let mut model = builder.finish();
    crate::geo::annotate(&mut model);
    crate::devicetype::annotate(&mut model);
    crate::finish_model(&mut model);
    Ok(model)
}

/// One row of the packet list.
#[derive(Debug, Clone, Serialize)]
pub struct PacketRow {
    pub frame: u64,
    pub time: f64,
    pub source: String,
    pub destination: String,
    pub protocol: String,
    pub length: u64,
    pub info: String,
    /// The TCP conversation this packet is part of, so the list can jump to the rest.
    pub stream: Option<u32>,
}

/// One line of a packet's detail tree, with the lines beneath it.
#[derive(Debug, Clone, Serialize)]
pub struct DetailNode {
    pub text: String,
    /// Set when a value was taken out of this line because it is a credential.
    pub redacted: bool,
    pub children: Vec<DetailNode>,
}

/// A block of a packet's bytes: the frame itself, or something reassembled from it.
#[derive(Debug, Clone, Serialize)]
pub struct ByteBlock {
    pub label: String,
    pub lines: Vec<String>,
}

/// Everything the inspector shows for one packet.
#[derive(Debug, Clone, Serialize)]
pub struct PacketDetail {
    pub frame: u64,
    pub tree: Vec<DetailNode>,
    /// The protocol stack, as Wireshark names it.
    pub protocols: Vec<String>,
    /// Present only when the bytes were asked for.
    pub bytes: Option<Vec<ByteBlock>>,
    /// The bytes were asked for and held back, because they carry a credential this
    /// packet's tree is hiding. Reveal to see them.
    #[serde(default)]
    pub bytes_withheld: bool,
    /// How many lines had a value removed.
    pub redactions: usize,
}

/// Reads packets matching a display filter straight out of the capture.
///
/// Packets are never held in the model, so this is how the UI shows them: rows read on
/// demand, which stays fast however large the capture is.
///
/// tshark's own `-c` counts packets *read*, not packets matched, so it cannot be used to
/// cap a filtered result without truncating it. The output is streamed instead and the
/// process is dropped once enough rows have arrived.
pub fn packet_rows(path: &Path, filter: &str, limit: usize, skip: usize) -> Result<Vec<PacketRow>> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    check_filter(filter)?;
    let mut child = tools::cmd(tools::tshark()?)
        .arg("-r")
        .arg(path)
        .args(["-n", "-N", "m"])
        .arg("-Y")
        .arg(filter)
        .args([
            "-T", "fields",
            "-E", "separator=/t",
            "-E", "occurrence=f",
            "-E", "quote=n",
            "-e", "frame.number",
            "-e", "frame.time_relative",
            // The `_ws.col.*` names differ before Wireshark 4.2; see tools::column_field.
            "-e", crate::tools::column_field("_ws.col.def_src"),
            "-e", crate::tools::column_field("_ws.col.def_dst"),
            "-e", crate::tools::column_field("_ws.col.protocol"),
            "-e", "frame.len",
            "-e", crate::tools::column_field("_ws.col.info"),
            "-e", "tcp.stream",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout = child.stdout.take().expect("stdout was piped");
    let mut rows = Vec::new();
    let mut seen = 0usize;
    for line in BufReader::new(stdout).lines() {
        let Ok(line) = line else { break };
        let f: Vec<&str> = line.split('\t').collect();
        if f.is_empty() || f[0].is_empty() {
            continue;
        }
        // Paging is done here rather than with a tshark option: its own count applies to
        // packets read, not packets matched, so it cannot page a filtered result.
        seen += 1;
        if seen <= skip {
            continue;
        }
        rows.push(PacketRow {
            frame: f.first().and_then(|v| v.parse().ok()).unwrap_or(0),
            time: f.get(1).and_then(|v| v.parse().ok()).unwrap_or(0.0),
            source: f.get(2).unwrap_or(&"").to_string(),
            destination: f.get(3).unwrap_or(&"").to_string(),
            protocol: f.get(4).unwrap_or(&"").to_string(),
            length: f.get(5).and_then(|v| v.parse().ok()).unwrap_or(0),
            info: mask_credentials_in_summary(f.get(6).unwrap_or(&"")),
            stream: f.get(7).and_then(|v| v.parse().ok()),
        });
        if rows.len() >= limit {
            break;
        }
    }

    // Report a bad filter rather than returning an empty list that looks like "no match".
    //
    // This asks tshark how it exited rather than matching its words. Matching words is what
    // was here before, against Wireshark 3.x phrasings ("aren't valid", "isn't a valid")
    // that 4.x no longer emits: every rejected filter came back as a clean empty result, so
    // a typo and a genuine no-match were indistinguishable, and the test that runs every
    // filter the model offers could not fail. An exit status does not get reworded.
    if rows.is_empty() {
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            use std::io::Read;
            let _ = e.read_to_string(&mut err);
        }
        let status = child.wait()?;
        if !status.success() {
            let err = err.trim();
            let err = if err.is_empty() { "no reason given" } else { err };
            anyhow::bail!("tshark could not read those packets: {err}");
        }
        return Ok(rows);
    }
    let _ = child.kill();
    let _ = child.wait();
    Ok(rows)
}

/// Refuses a display filter that could not have come from the interface.
///
/// tshark is run with arguments rather than through a shell, so a filter cannot become a
/// command. The checks here are about keeping a filter to one readable line, and giving
/// a clear message instead of a confusing one from tshark.
fn check_filter(filter: &str) -> Result<()> {
    if filter.trim().is_empty() {
        anyhow::bail!("there is no filter to apply");
    }
    // Generous rather than tight: the engine builds some of these itself, and the "none
    // of the above" protocol group is every other group's filter negated, which is long
    // by construction. tshark handles a filter of this size without trouble.
    const MAX: usize = 4_000;
    if filter.len() > MAX {
        anyhow::bail!(
            "that filter is too long: {} characters, limit {MAX}",
            filter.len()
        );
    }
    if filter.chars().any(|c| c.is_control()) {
        anyhow::bail!("a filter cannot contain control characters");
    }
    Ok(())
}

/// Reads one packet in full: the detail tree Wireshark would show, and optionally its
/// bytes.
///
/// Credentials are taken out of the tree unless `reveal` is set, for the same reason the
/// packet list masks them: seeing a password should be a decision, not a side effect of
/// clicking a row. The bytes are a separate request again, because a hex dump of a login
/// packet contains the password whatever the tree says — and because `-x` also dumps what
/// Wireshark reassembled, which for an HTTP Basic login is the decoded credential itself.
pub fn packet_detail(
    path: &Path,
    frame: u64,
    want_bytes: bool,
    reveal: bool,
) -> Result<PacketDetail> {
    let mut cmd = tools::cmd(tools::tshark()?);
    cmd.arg("-r")
        .arg(path)
        .args(["-n", "-N", "m"])
        .arg("-Y")
        .arg(format!("frame.number=={frame}"))
        .arg("-V");
    if want_bytes {
        cmd.arg("-x");
    }
    let out = cmd.output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("tshark could not read that packet: {}", err.trim());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_detail(&text, frame, want_bytes, reveal))
}

/// Turns tshark's verbose output into a tree, a protocol list and the byte blocks.
///
/// The verbose format indents each level by four spaces, so the indentation is the
/// structure. This is parsed rather than `-T json` because these are the lines Wireshark
/// itself shows: a person comparing the two sees the same words.
fn parse_detail(text: &str, frame: u64, want_bytes: bool, reveal: bool) -> PacketDetail {
    let mut roots: Vec<DetailNode> = Vec::new();
    // Indentation level -> path into the tree.
    let mut stack: Vec<usize> = Vec::new();
    let mut protocols: Vec<String> = Vec::new();
    let mut blocks: Vec<ByteBlock> = Vec::new();
    let mut in_bytes = false;
    let mut redactions = 0usize;
    // Whether the line just read announced that the next one carries a secret.
    let mut secret_follows = false;

    for raw in text.lines() {
        let line = raw.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        let is_hex = is_hex_dump_line(line);
        let is_block_header = !line.starts_with(' ') && line.ends_with("bytes):");
        if is_hex || (in_bytes && is_block_header) {
            in_bytes = true;
            if is_block_header {
                blocks.push(ByteBlock {
                    label: line.trim_end_matches(':').to_string(),
                    lines: Vec::new(),
                });
                continue;
            }
            if blocks.is_empty() {
                blocks.push(ByteBlock {
                    label: "Frame".to_string(),
                    lines: Vec::new(),
                });
            }
            blocks.last_mut().expect("just pushed").lines.push(line.to_string());
            continue;
        }
        if in_bytes {
            // Anything else after the dump began is not part of the tree.
            continue;
        }

        let indent = line.len() - line.trim_start().len();
        let depth = indent / 4;
        let body = line.trim_start();

        if let Some(list) = body
            .strip_prefix("[Protocols in frame: ")
            .and_then(|r| r.strip_suffix(']'))
        {
            protocols = list.split(':').map(str::to_string).collect();
        }

        // Some secrets are only recognisable from the line before them. tshark prints an
        // FTP password as `Request arg:` under a `Request command: PASS`, and an HTML form
        // password as a `Value:` under a `Form item: "password"`. Read one line at a time,
        // both look like ordinary data, which is how they reached the interface in clear
        // text beside a banner promising they were hidden.
        let (text, was_redacted) = if reveal {
            (body.to_string(), false)
        } else if secret_follows && starts_label(body, &["request arg", "value", "password"]) {
            let label = body.split_once(':').map(|(l, _)| l).unwrap_or("Value");
            (format!("{label}: •••"), true)
        } else {
            redact_detail_line(body)
        };
        secret_follows = names_a_secret(body);
        if was_redacted {
            redactions += 1;
        }
        let node = DetailNode {
            text,
            redacted: was_redacted,
            children: Vec::new(),
        };

        // Walk down the stack to the parent at `depth`, then add this line there.
        stack.truncate(depth);
        let mut level = &mut roots;
        for i in &stack {
            level = &mut level[*i].children;
        }
        level.push(node);
        stack.push(level.len() - 1);
    }

    // The dump is the packet's own bytes, so a credential this tree just hid is sitting in
    // it in clear text, down to the ASCII column beside the hex. Withholding it in the
    // tree and printing it two panes below is not withholding it, so a packet that holds a
    // secret hands over its bytes only once that secret has been asked for. Every other
    // packet is unaffected.
    let withheld = redactions > 0 && !reveal;
    PacketDetail {
        frame,
        tree: roots,
        protocols,
        bytes: (want_bytes && !withheld).then_some(blocks),
        bytes_withheld: want_bytes && withheld,
        redactions,
    }
}

/// Whether a line is part of a hex dump: four hex digits, two spaces, then hex pairs.
fn is_hex_dump_line(line: &str) -> bool {
    let bytes = line.as_bytes();
    if bytes.len() < 8 {
        return false;
    }
    bytes[..4].iter().all(|b| b.is_ascii_hexdigit()) && &bytes[4..6] == b"  "
}

/// Field labels whose value is a credential. A label matches when it is one of these or
/// ends with one, so `NT Password` and `Proxy-Authorization` are both caught.
const SECRET_LABELS: &[&str] = &[
    "authorization",
    "credentials",
    "basic credentials",
    "password",
    "passwd",
    "passphrase",
    "community",
    "community string",
    "secret",
    "shared secret",
    "token",
    "cookie",
    "set-cookie",
    "pre-shared key",
    "shared key",
    "private key",
    "wpa key",
    "psk",
    "auth",
    "authentication",
    // LDAP prints a simple bind's password as `simple: hunter2`.
    "simple",
];

/// Whether this line says that the *next* line's value is a credential.
///
/// `Request command: PASS` is followed by the password as a plain `Request arg`, and a
/// `Form item: "password" = "…"` is followed by a plain `Value`.
fn names_a_secret(body: &str) -> bool {
    let low = body.to_ascii_lowercase();
    let after_colon = low.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
    if low.starts_with("request command") || low.starts_with("command") {
        let cmd = after_colon.split_whitespace().next().unwrap_or("");
        return matches!(cmd, "pass" | "authenticate" | "auth" | "login");
    }
    if low.starts_with("form item") || low.starts_with("key") {
        return ["password", "passwd", "pass", "secret", "token", "pin"]
            .iter()
            .any(|k| after_colon.contains(k));
    }
    false
}

/// Whether a line carries one of these labels before its colon.
fn starts_label(body: &str, labels: &[&str]) -> bool {
    let key = body
        .split_once(':')
        .map(|(l, _)| l.trim().to_ascii_lowercase())
        .unwrap_or_default();
    labels.iter().any(|l| key == *l || key.ends_with(l))
}

/// Takes the value out of a detail line that holds a credential.
///
/// Two shapes have to be handled: a labelled field, which is most of the tree, and a
/// protocol summary line such as `Request: PASS hunter2`, which has no label at all.
pub fn redact_detail_line(body: &str) -> (String, bool) {
    if let Some((label, value)) = body.split_once(':') {
        let key = label
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let is_secret = SECRET_LABELS
            .iter()
            .any(|s| key == *s || key.ends_with(&format!(" {s}")) || key.ends_with(&format!("-{s}")));
        if is_secret && !value.trim().is_empty() {
            // An HTTP header line keeps its line ending, which is part of the tree text.
            let tail = if value.ends_with("\\r\\n") { "\\r\\n" } else { "" };
            return (format!("{label}: •••{tail}"), true);
        }
    }
    let masked = mask_credentials_in_summary(body);
    let changed = masked != body;
    (masked, changed)
}

/// Removes a credential from a packet summary line.
///
/// Wireshark's summary for an FTP password is literally `Request: PASS hunter2`, so
/// showing the packet list unfiltered would hand over every cleartext secret in the
/// capture with no deliberate step. Revealing one is meant to be a decision, so the
/// value is taken out here and only `reveal_secret` returns it.
pub fn mask_credentials_in_summary(info: &str) -> String {
    // (prefix that may precede the value, how many words of value to drop)
    const AFTER: &[&str] = &[
        "PASS ",
        "Authorization: ",
        "Proxy-Authorization: ",
        "community=",
        "community: ",
        // A user name is not a secret, and hiding it would take the most useful thing in
        // an FTP or POP summary away for nothing: the credentials table shows it in the
        // clear already. `LOGIN` stays because IMAP puts the password on that same line.
        "LOGIN ",
        "AUTH ",
        "password=",
        "password: ",
        "passwd=",
    ];
    let mut out = info.to_string();
    for marker in AFTER {
        // Case-insensitive search, since the summaries are not consistent.
        let lower = out.to_ascii_lowercase();
        let needle = marker.to_ascii_lowercase();
        let Some(at) = lower.find(&needle) else {
            continue;
        };
        let value_start = at + marker.len();
        if value_start >= out.len() {
            continue;
        }
        // The credential runs to the end of the summary, which is where Wireshark puts
        // it; anything after would be guesswork, so the rest of the line goes too.
        out = format!("{}{}", &out[..value_start], "•••");
    }
    out
}

/// Reads a credential back out of one frame of the capture, on explicit request.
///
/// Wiremap stores no captured secret, so the only copy is the one in the user's own
/// capture file. This reads that frame and returns whichever credential field it holds.
pub fn reveal_secret(path: &Path, frame: u64) -> Result<Option<String>> {
    const CANDIDATES: &[&str] = &[
        "ftp.request.arg",
        "http.authorization",
        "snmp.community",
        "pop.request.parameter",
        "imap.request",
    ];
    let mut cmd = tools::cmd(tools::tshark()?);
    cmd.arg("-r")
        .arg(path)
        .args(["-n", "-N", "m"])
        .arg("-Y")
        .arg(format!("frame.number=={frame}"))
        // No -c: it counts packets read, not packets matched, so it would stop before
        // reaching the frame asked for.
        .args(["-T", "fields", "-E", "separator=/t", "-E", "quote=n"]);
    for f in CANDIDATES {
        cmd.arg("-e").arg(f);
    }
    let out = cmd.output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("tshark could not read that frame: {}", err.trim());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next().unwrap_or("");
    for value in line.split('\t') {
        let v = value.trim();
        if !v.is_empty() {
            return Ok(Some(v.to_string()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::mask_credentials_in_summary as mask;

    #[test]
    fn a_password_in_a_packet_summary_is_taken_out() {
        assert_eq!(mask("Request: PASS fixture-password"), "Request: PASS •••");
        // The account name is left alone: it is not the secret, and the view is poorer
        // without it.
        assert_eq!(mask("Request: USER fixture-user"), "Request: USER fixture-user");
        assert_eq!(mask("a1 LOGIN ada hunter2"), "a1 LOGIN •••");
        assert_eq!(
            mask("GET /admin HTTP/1.1 Authorization: Basic ZmFrZQ=="),
            "GET /admin HTTP/1.1 Authorization: •••"
        );
        assert_eq!(mask("get-request community=public"), "get-request community=•••");
    }

    #[test]
    fn an_ordinary_summary_is_left_alone() {
        for line in [
            "49300 \u{2192} 21 [SYN] Seq=0 Win=8192 Len=0",
            "Standard query 0x1a2b A shop.example.com",
            "Response: 220 fixture ftp ready",
            "Echo (ping) request id=0x1234 seq=1/256",
        ] {
            assert_eq!(mask(line), line, "{line} should not be altered");
        }
    }

    #[test]
    fn masking_never_leaves_the_secret_behind() {
        let masked = mask("Request: PASS correct-horse-battery-staple");
        assert!(!masked.contains("horse"), "{masked}");
    }

    /// A trimmed-down copy of what `tshark -V -x` prints, including the decoded
    /// credential it helpfully adds for an HTTP Basic login.
    const VERBOSE: &str = "\
Frame 15: Packet, 218 bytes on wire (1744 bits)
    Frame Number: 15
    [Protocols in frame: eth:ethertype:ip:tcp:http]
Ethernet II, Src: 02:00:00:00:00:02, Dst: 02:00:00:00:00:01
    Destination: 02:00:00:00:00:01
        Address: 02:00:00:00:00:01
    Type: IPv4 (0x0800)
Hypertext Transfer Protocol
    GET /admin HTTP/1.1\\r\\n
        Request Method: GET
    Authorization: Basic ZGVtby11c2VyOmZpeHR1cmUtcGFzc3dvcmQ=\\r\\n
        Credentials: demo-user:fixture-password
    Accept: */*\\r\\n
0000  02 00 00 00 00 01 02 00 00 00 00 02 08 00 45 00   ..............E.
0010  00 cc 00 0f 00 00 40 06 00 00 c0 a8 46 0a cb 00   ......@.....F...
Basic Credentials (26 bytes):
0000  64 65 6d 6f 2d 75 73 65 72 3a 66 69 78 74 75 72   demo-user:fixtur
";

    #[test]
    fn the_detail_tree_keeps_wiresharks_structure() {
        let d = super::parse_detail(VERBOSE, 15, false, false);
        assert_eq!(d.frame, 15);
        // Three top-level protocols, each with its own lines beneath it.
        let tops: Vec<&str> = d.tree.iter().map(|n| n.text.as_str()).collect();
        assert_eq!(tops.len(), 3, "{tops:?}");
        assert!(tops[0].starts_with("Frame 15"));
        assert!(tops[1].starts_with("Ethernet II"));
        assert_eq!(tops[2], "Hypertext Transfer Protocol");
        assert_eq!(d.protocols, ["eth", "ethertype", "ip", "tcp", "http"]);

        // Nesting: Ethernet → Destination → Address.
        let eth = &d.tree[1];
        assert_eq!(eth.children[0].text, "Destination: 02:00:00:00:00:01");
        assert_eq!(eth.children[0].children[0].text, "Address: 02:00:00:00:00:01");
        assert_eq!(eth.children.len(), 2, "Destination and Type");

        // The hex dump is not part of the tree, and is withheld unless asked for.
        assert!(d.bytes.is_none());
        let flat = format!("{:?}", d.tree);
        assert!(!flat.contains("0000  02 00"), "the dump leaked into the tree");
    }

    #[test]
    fn a_credential_in_the_tree_is_removed_until_it_is_asked_for() {
        let d = super::parse_detail(VERBOSE, 15, false, false);
        let flat = format!("{:?}", d.tree);
        assert!(!flat.contains("fixture-password"), "{flat}");
        assert!(!flat.contains("ZGVtby11c2Vy"), "the header value survived: {flat}");
        assert_eq!(d.redactions, 2, "the header and the decoded credential");

        // The line is still there, so the inspector shows that a login happened.
        let http = d.tree.iter().find(|n| n.text.starts_with("Hyper")).unwrap();
        let auth = http
            .children
            .iter()
            .find(|n| n.text.starts_with("Authorization"))
            .expect("the Authorization line is kept");
        assert!(auth.redacted);
        assert_eq!(auth.text, "Authorization: •••\\r\\n");

        // Asked for deliberately, nothing is held back.
        let shown = super::parse_detail(VERBOSE, 15, false, true);
        assert!(format!("{:?}", shown.tree).contains("fixture-password"));
        assert_eq!(shown.redactions, 0);
    }

    #[test]
    fn the_bytes_come_back_in_blocks_only_when_requested() {
        // This packet carries a credential, and its dump is labelled "Basic Credentials":
        // the secret is in there in clear text. Asking for the bytes is not the same as
        // asking for the secret, so they are held back until it is revealed.
        let d = super::parse_detail(VERBOSE, 15, true, false);
        assert!(d.bytes.is_none(), "a packet holding a secret withholds its bytes too");
        assert!(d.bytes_withheld, "and says that is why they are missing");

        let d = super::parse_detail(VERBOSE, 15, true, true);
        let blocks = d.bytes.expect("revealed, the bytes come back");
        assert!(!d.bytes_withheld);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].label, "Frame");
        assert_eq!(blocks[0].lines.len(), 2);
        assert_eq!(blocks[1].label, "Basic Credentials (26 bytes)");
        assert_eq!(blocks[1].lines.len(), 1);
    }

    /// The dump is the one place a hidden secret could still be read in full.
    #[test]
    fn a_withheld_credential_is_not_in_the_bytes_either() {
        let d = super::parse_detail(VERBOSE, 15, true, false);
        let whole = format!("{d:?}");
        assert!(!whole.contains("fixture-password"), "the secret is not in the reply");
        // The base64 of the same credential must not survive either.
        assert!(!whole.contains("Zml4dHVyZS1wYXNzd29yZA"), "nor an encoded copy of it");
    }

    #[test]
    fn labels_that_hold_a_secret_are_recognised_and_ordinary_ones_are_not() {
        for line in [
            "Password: hunter2",
            "NT Password: hunter2",
            "Proxy-Authorization: Basic x",
            "Community: public",
            "Cookie: session=abcdef",
            "Pre-Shared Key: hunter2",
            "Credentials: bob:hunter2",
        ] {
            let (out, redacted) = super::redact_detail_line(line);
            assert!(redacted, "{line} was not redacted");
            assert!(out.ends_with("•••"), "{out}");
        }
        for line in [
            "Request Method: GET",
            "Key Length: 32",
            "Session ID: 1a2b",
            "Type: IPv4 (0x0800)",
            "Total Length: 204",
        ] {
            let (out, redacted) = super::redact_detail_line(line);
            assert!(!redacted, "{line} should be left alone");
            assert_eq!(out, line);
        }
    }

    #[test]
    fn a_filter_has_to_be_one_readable_line() {
        assert!(super::check_filter("tls").is_ok());
        assert!(super::check_filter("").is_err());
        assert!(super::check_filter("  ").is_err());
        // Long is allowed — the engine writes long filters itself — absurd is not.
        assert!(super::check_filter(&"a".repeat(900)).is_ok());
        assert!(super::check_filter(&"a".repeat(4_001)).is_err());
        assert!(super::check_filter("tls\nfoo").is_err());
        assert!(super::check_filter("tls\0").is_err());
    }
}
