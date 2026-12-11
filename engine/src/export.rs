//! Carving packets back out of a capture.
//!
//! Analysis produces a question — "what did this device actually send?" — and the answer
//! is usually a smaller capture file to open in Wireshark or hand to somebody else.
//! Carving writes exactly the packets matching a selection, which turns a very large
//! capture into something shareable.

use crate::tools;
use anyhow::{bail, Result};
use std::net::IpAddr;
use std::path::Path;

/// Builds a Wireshark display filter for a set of addresses.
///
/// Addresses are parsed before use rather than being pasted into the filter, so a value
/// arriving from a request can only ever become a well-formed address in the filter.
pub fn filter_for_addresses(addresses: &[String]) -> Result<String> {
    let mut parts = Vec::new();
    for raw in addresses {
        let ip: IpAddr = raw
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("{raw:?} is not an IP address"))?;
        let field = if ip.is_ipv4() { "ip.addr" } else { "ipv6.addr" };
        parts.push(format!("{field}=={ip}"));
    }
    if parts.is_empty() {
        bail!("no addresses were given to carve");
    }
    if parts.len() > 512 {
        bail!("that is too many addresses to carve in one go");
    }
    Ok(parts.join(" || "))
}

/// Filter for a set of TCP streams.
pub fn filter_for_streams(streams: &[u32]) -> Result<String> {
    if streams.is_empty() {
        bail!("no conversations were given to carve");
    }
    if streams.len() > 512 {
        bail!("that is too many conversations to carve in one go");
    }
    Ok(streams
        .iter()
        .map(|s| format!("tcp.stream=={s}"))
        .collect::<Vec<_>>()
        .join(" || "))
}

/// Writes the packets matching `filter` from `source` into `dest`.
///
/// Returns how many packets were written, so the caller can say "nothing matched"
/// rather than handing over an empty file.
pub fn carve(source: &Path, dest: &Path, filter: &str) -> Result<u64> {
    if filter.len() > 8192 {
        bail!("that filter is too long");
    }
    let out = tools::cmd(tools::tshark()?)
        .arg("-r")
        .arg(source)
        .args(["-n", "-Y"])
        .arg(filter)
        .arg("-w")
        .arg(dest)
        .output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("the packets could not be carved out: {}", err.trim());
    }
    let info = tools::capture_info(dest);
    Ok(info.packets.unwrap_or(0))
}

/// Merges several captures into one, which is what a session holding more than one
/// capture needs before it can be handed over as a single file.
pub fn merge(sources: &[&Path], dest: &Path) -> Result<()> {
    if sources.is_empty() {
        bail!("there is nothing to merge");
    }
    if sources.len() == 1 {
        std::fs::copy(sources[0], dest)?;
        return Ok(());
    }
    let mut cmd = tools::cmd(tools::mergecap()?);
    cmd.arg("-w").arg(dest);
    for s in sources {
        cmd.arg(s);
    }
    let out = cmd.output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("the captures could not be merged: {}", err.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_become_a_well_formed_filter() {
        let f = filter_for_addresses(&["192.168.1.10".into(), "2001:db8::1".into()]).unwrap();
        assert_eq!(f, "ip.addr==192.168.1.10 || ipv6.addr==2001:db8::1");
    }

    #[test]
    fn anything_that_is_not_an_address_is_refused() {
        // The point of parsing first: a value from a request cannot become filter syntax.
        for bad in ["192.168.1.1 || tcp", "; rm -rf /", "", "999.1.1.1"] {
            assert!(
                filter_for_addresses(&[bad.into()]).is_err(),
                "{bad:?} should be refused"
            );
        }
        assert!(filter_for_addresses(&[]).is_err());
    }

    #[test]
    fn stream_filters_are_built_from_numbers_only() {
        assert_eq!(filter_for_streams(&[0, 3]).unwrap(), "tcp.stream==0 || tcp.stream==3");
        assert!(filter_for_streams(&[]).is_err());
    }

    #[test]
    fn carving_writes_only_the_matching_packets() {
        let dir = std::env::temp_dir().join(format!("wiremap-carve-{}", std::process::id()));
        crate::fixtures::generate_all(&dir).unwrap();
        let source = dir.join("basic-lan.pcap");
        let dest = dir.join("carved.pcap");

        // The printer is 192.168.70.30: Telnet and SNMP, four packets in the fixture.
        let filter = filter_for_addresses(&["192.168.70.30".into()]).unwrap();
        let written = carve(&source, &dest, &filter).unwrap();
        assert!(written > 0, "the carve should contain packets");
        assert!(
            written < 30,
            "carving one device must not return the whole capture"
        );

        // The carved file must be a real capture that the engine can read back.
        let model = crate::ingest::ingest_file(&dest, "carved", |_| {}).unwrap();
        assert_eq!(model.stats.packets, written);
        assert!(
            model
                .hosts
                .iter()
                .any(|h| h.ips.iter().any(|i| i.to_string() == "192.168.70.30")),
            "the carved capture should still contain the device it was carved for"
        );
    }

    #[test]
    fn a_filter_matching_nothing_gives_an_empty_capture_not_an_error() {
        let dir = std::env::temp_dir().join(format!("wiremap-carve2-{}", std::process::id()));
        crate::fixtures::generate_all(&dir).unwrap();
        let source = dir.join("basic-lan.pcap");
        let dest = dir.join("none.pcap");
        let filter = filter_for_addresses(&["203.0.113.254".into()]).unwrap();
        assert_eq!(carve(&source, &dest, &filter).unwrap(), 0);
    }
}
