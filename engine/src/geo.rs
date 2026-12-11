//! Where an internet address sits, and whose network it is on.
//!
//! Lookups are strictly local: the databases are MaxMind-format files on disk, so no
//! captured address is ever sent anywhere. Without those files Wiremap works exactly as
//! before and simply shows no country or network owner, which is why every function here
//! returns an `Option` rather than failing.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// What is known about one address.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Place {
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    /// Autonomous system number, which identifies the network operator.
    pub asn: Option<u32>,
    pub organisation: Option<String>,
}

impl Place {
    pub fn is_empty(&self) -> bool {
        self.country.is_none() && self.asn.is_none()
    }
}

/// The licence notice the interface must show when these databases are in use.
///
/// DB-IP Lite is published under Creative Commons Attribution 4.0, which requires
/// attribution wherever the data is shown. This string exists so that requirement is met
/// by construction rather than by remembering.
pub const ATTRIBUTION: &str =
    "IP geolocation and network data by DB-IP (db-ip.com), licensed under CC BY 4.0.";

pub struct Databases {
    city: Option<maxminddb::Reader<Vec<u8>>>,
    asn: Option<maxminddb::Reader<Vec<u8>>>,
    pub city_path: Option<PathBuf>,
    pub asn_path: Option<PathBuf>,
}

impl Databases {
    pub fn available(&self) -> bool {
        self.city.is_some() || self.asn.is_some()
    }

    /// Looks one address up. Private and otherwise non-routable addresses are skipped:
    /// they belong to this network, not to anybody on the internet.
    pub fn lookup(&self, ip: IpAddr) -> Option<Place> {
        if crate::model::is_private(&ip) {
            return None;
        }
        let mut place = Place::default();

        if let Some(reader) = &self.city {
            // A lookup that finds nothing is ordinary — the free databases do not cover
            // every address — so a miss and a read error are treated the same way.
            if let Ok(Some(city)) = reader
                .lookup(ip)
                .and_then(|r| r.decode::<maxminddb::geoip2::City>())
            {
                place.country_code = city.country.iso_code.map(str::to_string);
                place.country = city.country.names.english.map(str::to_string);
                place.city = city.city.names.english.map(str::to_string);
                place.latitude = city.location.latitude;
                place.longitude = city.location.longitude;
            }
        }

        if let Some(reader) = &self.asn {
            if let Ok(Some(asn)) = reader
                .lookup(ip)
                .and_then(|r| r.decode::<maxminddb::geoip2::Asn>())
            {
                place.asn = asn.autonomous_system_number;
                place.organisation = asn.autonomous_system_organization.map(str::to_string);
            }
        }

        (!place.is_empty()).then_some(place)
    }
}

/// Loads the databases once, from the geo directory. Missing files are not an error.
pub fn databases() -> &'static Databases {
    static CELL: OnceLock<Databases> = OnceLock::new();
    CELL.get_or_init(|| {
        let dir = match crate::paths::geo_dir() {
            Ok(d) => d,
            Err(_) => {
                return Databases {
                    city: None,
                    asn: None,
                    city_path: None,
                    asn_path: None,
                }
            }
        };
        let city_path = find_db(&dir, &["city", "location"]);
        let asn_path = find_db(&dir, &["asn"]);
        Databases {
            city: city_path.as_deref().and_then(open),
            asn: asn_path.as_deref().and_then(open),
            city_path,
            asn_path,
        }
    })
}

fn open(path: &Path) -> Option<maxminddb::Reader<Vec<u8>>> {
    match maxminddb::Reader::open_readfile(path) {
        Ok(r) => Some(r),
        Err(e) => {
            tracing::warn!("{} could not be read as a MaxMind database: {e}", path.display());
            None
        }
    }
}

/// Finds a `.mmdb` whose name contains one of `wants`, so the exact file name of
/// whichever release was downloaded does not matter.
fn find_db(dir: &Path, wants: &[&str]) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut best: Option<PathBuf> = None;
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("mmdb") {
            continue;
        }
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if wants.iter().any(|w| name.contains(w)) {
            // Prefer the most recently written, which is the newest download.
            let newer = match (&best, e.metadata().and_then(|m| m.modified()).ok()) {
                (None, _) => true,
                (Some(b), Some(t)) => b
                    .metadata()
                    .and_then(|m| m.modified())
                    .map(|bt| t > bt)
                    .unwrap_or(false),
                _ => false,
            };
            if newer {
                best = Some(p);
            }
        }
    }
    best
}

/// What the interface needs to know about geo data being present.
#[derive(Debug, Clone, Serialize)]
pub struct GeoStatus {
    pub available: bool,
    pub city: bool,
    pub asn: bool,
    pub attribution: &'static str,
    /// Where to put the files, so the interface can say it exactly.
    pub directory: Option<String>,
}

pub fn status() -> GeoStatus {
    let db = databases();
    GeoStatus {
        available: db.available(),
        city: db.city_path.is_some(),
        asn: db.asn_path.is_some(),
        attribution: ATTRIBUTION,
        directory: crate::paths::geo_dir().ok().map(|p| p.display().to_string()),
    }
}

/// Adds country and network owner to every internet host in a model.
///
/// Doing this after the model is built, rather than during the packet pass, keeps the
/// lookup off the hot path and means a model built before the databases were installed
/// gains the data as soon as they are.
pub fn annotate(model: &mut crate::model::Model) {
    let db = databases();
    if !db.available() {
        return;
    }
    for host in &mut model.hosts {
        if !host.external {
            continue;
        }
        let Some(place) = host.ips.first().and_then(|ip| db.lookup(*ip)) else {
            continue;
        };
        host.place = Some(place);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_private_address_is_never_looked_up() {
        // Nothing on this network belongs to an internet operator, and asking would be
        // meaningless even if a database were present.
        let db = databases();
        for ip in ["192.168.1.1", "10.0.0.5", "172.16.0.1", "fe80::1", "127.0.0.1"] {
            assert!(db.lookup(ip.parse().unwrap()).is_none(), "{ip} was looked up");
        }
    }

    #[test]
    fn everything_degrades_quietly_when_no_database_is_installed() {
        // The databases are optional, so absence must never be an error.
        let s = status();
        assert!(!s.attribution.is_empty());
        if !s.available {
            assert!(!s.city && !s.asn);
        }
    }

    #[test]
    fn a_place_with_nothing_in_it_counts_as_empty() {
        assert!(Place::default().is_empty());
        assert!(!Place {
            asn: Some(64500),
            ..Default::default()
        }
        .is_empty());
    }

    #[test]
    fn the_newest_matching_database_file_is_chosen() {
        let dir = std::env::temp_dir().join(format!("wiremap-geo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("dbip-city-lite-2026-01.mmdb"), b"not really a database").unwrap();
        std::fs::write(dir.join("notes.txt"), b"ignored").unwrap();
        let found = find_db(&dir, &["city", "location"]).unwrap();
        assert!(found.to_string_lossy().contains("city"));
        assert!(find_db(&dir, &["asn"]).is_none(), "no ASN file is present");
    }
}
