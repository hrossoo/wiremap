//! Locating the Wireshark command-line tools.
//!
//! An app launched from Finder does not inherit the shell's PATH, so PATH is tried
//! first and then the standard macOS/Linux install locations.

use anyhow::{anyhow, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// What to do about being refused a capture interface, which is a different thing to do
/// on each platform: macOS gates the BPF devices behind a group, Linux gates the packet
/// socket behind a capability on `dumpcap` itself.
pub fn capture_permission_hint() -> &'static str {
    if cfg!(target_os = "macos") {
        "On macOS your user must be in the access_bpf group; log out and back in after \
         being added. Wireshark's installer offers to set this up."
    } else if cfg!(target_os = "linux") {
        "On Linux dumpcap needs the capabilities to open a capture: install Wireshark's \
         own package and answer yes to letting non-root users capture, or grant them by \
         hand with `sudo setcap cap_net_raw,cap_net_admin+eip $(which dumpcap)` and put \
         your user in the `wireshark` group. Log out and back in afterwards."
    } else {
        "Capturing needs privileges this process does not have."
    }
}

const SEARCH_DIRS: &[&str] = &[
    "/Applications/Wireshark.app/Contents/MacOS",
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/usr/bin",
    "/usr/sbin",
];

fn find(name: &str) -> Option<PathBuf> {
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':').filter(|d| !d.is_empty()) {
            let p = Path::new(dir).join(name);
            if is_exec(&p) {
                return Some(p);
            }
        }
    }
    for dir in SEARCH_DIRS {
        let p = Path::new(dir).join(name);
        if is_exec(&p) {
            return Some(p);
        }
    }
    None
}

fn is_exec(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        p.metadata()
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}

macro_rules! tool {
    ($fname:ident, $cell:ident, $bin:literal) => {
        pub fn $fname() -> Result<&'static Path> {
            static CELL: OnceLock<Option<PathBuf>> = OnceLock::new();
            CELL.get_or_init(|| find($bin))
                .as_deref()
                .ok_or_else(|| {
                    anyhow!(
                        "{} not found. Install Wireshark (https://www.wireshark.org/download.html) \
                         or add it to PATH.",
                        $bin
                    )
                })
        }
        #[allow(dead_code)]
        pub fn $cell() -> bool {
            $fname().is_ok()
        }
    };
}

tool!(tshark, has_tshark, "tshark");
tool!(dumpcap, has_dumpcap, "dumpcap");
tool!(capinfos, has_capinfos, "capinfos");
tool!(editcap, has_editcap, "editcap");
tool!(mergecap, has_mergecap, "mergecap");

/// Wiremap's own Wireshark configuration directory.
///
/// This is deliberately isolated from the user's `~/.config/wireshark`. That directory
/// can disable protocol dissectors (a `disabled_protos` file), change name resolution or
/// alter dissector preferences, any of which would silently change Wiremap's results —
/// on this machine a populated `disabled_protos` made tshark decode nothing at all.
/// Running under our own profile makes dissection reproducible and keeps the
/// "no captured address is ever looked up on the network" guarantee enforced by
/// preferences as well as by command-line flags. The user's own profile is never read
/// or written.
pub fn config_dir() -> Result<&'static Path> {
    static CELL: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    CELL.get_or_init(|| init_config_dir().map_err(|e| e.to_string()))
        .as_deref()
        .map_err(|e| anyhow!("{e}"))
}

fn init_config_dir() -> Result<PathBuf> {
    let dir = crate::paths::data_dir()?.join("tshark-profile");
    std::fs::create_dir_all(&dir)?;
    // An empty disabled_protos keeps every dissector on; an empty enabled_protos means
    // "no overrides". Writing both stops a stray file from changing behaviour later.
    std::fs::write(dir.join("disabled_protos"), b"")?;
    std::fs::write(dir.join("enabled_protos"), b"")?;
    std::fs::write(dir.join("heuristic_protos"), b"")?;
    std::fs::write(
        dir.join("preferences"),
        b"# Written by Wiremap. Edits here are overwritten on every start.\n\
          # Name resolution that would send traffic to the network is off: Wiremap never\n\
          # looks up a captured address.\n\
          nameres.network_name: FALSE\n\
          nameres.dns_pkt_addr_resolution: FALSE\n\
          nameres.use_external_name_resolver: FALSE\n\
          nameres.transport_name: FALSE\n\
          nameres.mac_name: TRUE\n\
          # The column set is pinned because the `_ws.col.*` fields only exist for\n\
          # columns that are configured.\n\
          gui.column.format: \"No.\", \"%m\", \"Source\", \"%s\", \"Destination\", \"%d\", \
          \"Protocol\", \"%p\", \"Info\", \"%i\"\n",
    )?;
    Ok(dir)
}

/// A command for one of the Wireshark tools, with the isolated profile applied.
pub fn cmd(bin: &Path) -> Command {
    let mut c = Command::new(bin);
    if let Ok(dir) = config_dir() {
        c.env("WIRESHARK_CONFIG_DIR", dir);
    }
    // Keep the tools' own locale-dependent formatting predictable.
    c.env("LC_ALL", "C");
    c
}

/// The name this tshark knows a `_ws.col.*` column field by.
///
/// Wireshark renamed these in 4.2: `_ws.col.Protocol` became `_ws.col.protocol`, and the
/// old spellings were later removed. Asking a 4.0 for the new name is not an error — it
/// returns an empty column for every packet, so every application protocol silently
/// disappears and a capture full of HTTP reads as plain TCP. Debian 12 ships 4.0, so this
/// is the difference between working and quietly useless on a stable Linux.
pub fn column_field(modern: &str) -> &str {
    if tshark_renames_columns() {
        return modern;
    }
    match modern {
        "_ws.col.protocol" => "_ws.col.Protocol",
        "_ws.col.info" => "_ws.col.Info",
        "_ws.col.def_src" => "_ws.col.Source",
        "_ws.col.def_dst" => "_ws.col.Destination",
        other => other,
    }
}

/// Whether this tshark is 4.2 or newer, and so uses the current field names.
///
/// Two kinds of difference hang off this. A `_ws.col.*` name that the version does not
/// use is still accepted and simply yields nothing, so the wrong one fails silently. A
/// field that a version does not have at all — `http.response_for.uri`, dropped after
/// 4.0 — is rejected outright and takes the whole tshark run down with it.
pub fn tshark_renames_columns() -> bool {
    static CELL: OnceLock<bool> = OnceLock::new();
    *CELL.get_or_init(|| {
        tshark_version()
            .ok()
            .and_then(|v| version_at_least_4_2(&v))
            // An unreadable version string is treated as current: a new tshark is the
            // likelier case, and the old names are gone from it altogether.
            .unwrap_or(true)
    })
}

/// `TShark (Wireshark) 4.0.17 (Git v4.0.17 …)` -> false, `… 4.6.8 …` -> true.
fn version_at_least_4_2(v: &str) -> Option<bool> {
    let digits = v.split_whitespace().find(|w| {
        w.split('.').count() >= 2 && w.chars().next().is_some_and(|c| c.is_ascii_digit())
    })?;
    let mut parts = digits.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    Some((major, minor) >= (4, 2))
}

/// Version string of tshark, for the UI's about/diagnostics panel.
pub fn tshark_version() -> Result<String> {
    let out = cmd(tshark()?).arg("-v").output()?;
    let s = String::from_utf8_lossy(&out.stdout);
    Ok(s.lines().next().unwrap_or("unknown").trim().to_string())
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ToolStatus {
    pub tshark: Option<String>,
    pub dumpcap: Option<String>,
    pub version: Option<String>,
    pub can_capture: bool,
    pub capture_hint: Option<String>,
}

/// Whether this process can open a capture device, and if not, why.
pub fn status() -> ToolStatus {
    let tshark_path = tshark().ok().map(|p| p.display().to_string());
    let dumpcap_path = dumpcap().ok().map(|p| p.display().to_string());
    let version = tshark_version().ok();

    let (can_capture, capture_hint) = match dumpcap() {
        Err(e) => (false, Some(e.to_string())),
        Ok(_) => match list_interfaces() {
            Ok(ifaces) if !ifaces.is_empty() => (true, None),
            Ok(_) => (
                false,
                Some(format!(
                    "No capture interfaces are available to this process. {}",
                    capture_permission_hint()
                )),
            ),
            Err(e) => (false, Some(e.to_string())),
        },
    };

    ToolStatus {
        tshark: tshark_path,
        dumpcap: dumpcap_path,
        version,
        can_capture,
        capture_hint,
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Interface {
    /// Name to pass to `dumpcap -i`.
    pub name: String,
    /// Friendly name, when the OS supplies one.
    pub description: Option<String>,
    pub addresses: Vec<String>,
    pub loopback: bool,
}

/// Capture interfaces, from `dumpcap -D -M` (machine-readable form).
///
/// Wireshark changed this output: 4.x emits JSON, earlier versions emitted one
/// tab-separated line per interface. Both are accepted so Wiremap works against
/// whichever Wireshark is installed.
pub fn list_interfaces() -> Result<Vec<Interface>> {
    let out = cmd(dumpcap()?).args(["-D", "-M"]).output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("dumpcap could not list interfaces: {}", err.trim()));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_interfaces(&text))
}

pub(crate) fn parse_interfaces(text: &str) -> Vec<Interface> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('[') {
        // Output that was meant to be JSON but did not parse yields nothing. Falling
        // back to the line parser here would invent an interface named after a fragment
        // of JSON, and that name would later be handed to dumpcap.
        return parse_interfaces_json(trimmed).unwrap_or_default();
    }
    parse_interfaces_tsv(text)
}

/// Wireshark 4.x: a JSON array of one-key objects, `[{"en0": {...}}, ...]`.
fn parse_interfaces_json(text: &str) -> Option<Vec<Interface>> {
    let parsed: Vec<serde_json::Map<String, serde_json::Value>> =
        serde_json::from_str(text).ok()?;
    let mut out = Vec::new();
    for entry in parsed {
        for (name, body) in entry {
            if name.is_empty() {
                continue;
            }
            let friendly = body
                .get("friendly_name")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty());
            let vendor = body
                .get("vendor_description")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty());
            let addresses = body
                .get("addrs")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            out.push(Interface {
                name,
                description: friendly.or(vendor).map(str::to_string),
                addresses,
                loopback: body
                    .get("loopback")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            });
        }
    }
    Some(out)
}

/// Older Wireshark: `n. name\tvendor_desc\tfriendly_name\taddrs\tloopback_flag\textcap`.
fn parse_interfaces_tsv(text: &str) -> Vec<Interface> {
    let mut ifaces = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let rest = match line.split_once(". ") {
            Some((n, rest)) if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) => rest,
            _ => line,
        };
        let cols: Vec<&str> = rest.split('\t').collect();
        let name = cols.first().copied().unwrap_or("").trim().to_string();
        if name.is_empty() {
            continue;
        }
        let vendor_desc = cols.get(1).copied().unwrap_or("").trim();
        let friendly = cols.get(2).copied().unwrap_or("").trim();
        let addrs = cols.get(3).copied().unwrap_or("").trim();
        let loopback = cols.get(4).copied().unwrap_or("").trim() == "loopback";

        let description = if !friendly.is_empty() {
            Some(friendly.to_string())
        } else if !vendor_desc.is_empty() {
            Some(vendor_desc.to_string())
        } else {
            None
        };

        ifaces.push(Interface {
            name,
            description,
            addresses: addrs
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
            loopback,
        });
    }
    ifaces
}

#[cfg(test)]
mod tests {
    #[test]
    fn column_fields_follow_the_tshark_that_is_installed() {
        // The rename landed in 4.2. Either side of it, asking for the wrong spelling is
        // not an error: tshark returns an empty column and the protocol vanishes.
        assert_eq!(version_at_least_4_2("TShark (Wireshark) 4.0.17 (Git v4.0.17)"), Some(false));
        assert_eq!(version_at_least_4_2("TShark (Wireshark) 4.1.0 (Git v4.1.0)"), Some(false));
        assert_eq!(version_at_least_4_2("TShark (Wireshark) 4.2.0 (Git v4.2.0)"), Some(true));
        assert_eq!(version_at_least_4_2("TShark (Wireshark) 4.6.8 (v4.6.8-0-ge677bf)"), Some(true));
        assert_eq!(version_at_least_4_2("TShark (Wireshark) 5.0.0"), Some(true));
        assert_eq!(version_at_least_4_2("TShark (Wireshark) 3.6.2 (Git v3.6.2)"), Some(false));
        // 3.x is older than 4.2 even though 6 > 2: compared as numbers, not as text.
        assert_eq!(version_at_least_4_2("TShark (Wireshark) 3.6.0"), Some(false));
        // Nothing version-shaped to read.
        assert_eq!(version_at_least_4_2("TShark (Wireshark)"), None);
    }

    use super::*;

    #[test]
    fn reads_the_json_interface_list_of_wireshark_4() {
        // Shape taken from `dumpcap -D -M` on Wireshark 4.6; addresses are examples.
        let text = r#"[{"en0":{"friendly_name":"Wi-Fi","vendor_description":null,"type":5,
            "addrs":["192.0.2.10","fe80::1"],"loopback":false,"extcap":""}},
            {"lo0":{"friendly_name":"Loopback","vendor_description":null,"type":0,
            "addrs":["127.0.0.1"],"loopback":true,"extcap":""}},
            {"anpi0":{"friendly_name":null,"vendor_description":null,"type":0,
            "addrs":[],"loopback":false,"extcap":""}}]"#;
        let got = parse_interfaces(text);
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].name, "en0");
        assert_eq!(got[0].description.as_deref(), Some("Wi-Fi"));
        assert_eq!(got[0].addresses.len(), 2);
        assert!(!got[0].loopback);
        assert!(got[1].loopback);
        assert_eq!(got[2].description, None, "no name means no description");
        assert!(got[2].addresses.is_empty());
    }

    #[test]
    fn still_reads_the_older_tab_separated_list() {
        let text = "1. en0\tvendor text\tWi-Fi\t192.0.2.10,fe80::1\tnetwork\t\n\
                    2. lo0\t\tLoopback\t127.0.0.1\tloopback\t\n";
        let got = parse_interfaces(text);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].name, "en0");
        assert_eq!(got[0].description.as_deref(), Some("Wi-Fi"));
        assert_eq!(got[0].addresses, vec!["192.0.2.10", "fe80::1"]);
        assert!(!got[0].loopback);
        assert_eq!(got[1].name, "lo0");
        assert!(got[1].loopback);
    }

    #[test]
    fn an_unreadable_list_yields_no_interfaces_rather_than_nonsense() {
        assert!(parse_interfaces("").is_empty());
        // Malformed JSON must not be parsed as a single tab-separated interface.
        assert!(parse_interfaces("[{\"en0\": ").is_empty());
    }
}

/// Capture duration and packet count, used to choose a timeline bucket size
/// before the dissection pass starts.
#[derive(Debug, Clone, Copy, Default)]
pub struct CaptureInfo {
    pub packets: Option<u64>,
    pub duration_secs: Option<f64>,
    pub first_ts: Option<f64>,
}

pub fn capture_info(path: &Path) -> CaptureInfo {
    let mut info = CaptureInfo::default();
    let Ok(bin) = capinfos() else {
        return info;
    };
    // -M: machine-readable values, no unit suffixes. -c: packets, -u: duration, -S: start as epoch.
    let Ok(out) = cmd(bin)
        .args(["-M", "-c", "-u", "-S", "-a"])
        .arg(path)
        .output()
    else {
        return info;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let val = val.trim();
        if key.starts_with("number of packets") {
            info.packets = val.parse().ok();
        } else if key.starts_with("capture duration") {
            info.duration_secs = val.split_whitespace().next().and_then(|v| v.parse().ok());
        } else if key.starts_with("earliest packet time") || key.starts_with("first packet time") {
            // capinfos 4.x writes "Earliest packet time"; older builds wrote "First
            // packet time". Getting this wrong is silent: the start time is simply
            // missing, and the timeline then has nothing to scale itself against.
            info.first_ts = val.split_whitespace().next().and_then(|v| v.parse().ok());
        }
    }
    info
}
