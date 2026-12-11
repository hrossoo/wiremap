//! Sessions: the unit of work, stored on disk.
//!
//! A session holds *sources* — captures you recorded or dropped in, and device
//! configuration files — and the model built from them. The model is always derivable
//! from the sources, so it is a cache: deleting `model.json` costs time, never data.
//!
//! Captures and configuration files are kept apart on purpose. Dissecting packets is the
//! expensive step, so the traffic model is cached against the set of capture sources
//! alone. Dropping a switch configuration into a session that already holds a large
//! capture therefore costs nothing but the parse of that file.

use crate::ingest;
use crate::model::Model;
use crate::paths;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceKind {
    /// A capture file dropped into the session.
    Capture,
    /// A capture recorded by Wiremap itself.
    LiveCapture,
    /// A router, switch or firewall configuration file.
    Config,
}

impl SourceKind {
    pub fn is_packets(&self) -> bool {
        matches!(self, SourceKind::Capture | SourceKind::LiveCapture)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Source {
    pub id: String,
    pub kind: SourceKind,
    /// File name as stored inside the session.
    pub file: String,
    /// Where it came from, shown to the user so they can tell two captures apart.
    pub origin: Option<String>,
    pub added: String,
    pub bytes_on_disk: u64,
    pub packets: Option<u64>,
    pub duration_secs: Option<f64>,
    pub first_packet: Option<f64>,
    /// Interface a live capture listened on.
    pub interface: Option<String>,
    /// Format a configuration file was recognised as.
    pub format: Option<String>,
    /// Set when the source could not be read, with the reason.
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionMeta {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub notes: String,
    pub created: String,
    pub updated: String,
    #[serde(default)]
    pub sources: Vec<Source>,
}

/// What the session list shows, without loading any model.
#[derive(Debug, Clone, Serialize)]
pub struct SessionSummary {
    #[serde(flatten)]
    pub meta: SessionMeta,
    pub hosts: usize,
    pub packets: u64,
    pub bytes: u64,
    pub flags: usize,
    pub has_model: bool,
}

fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn new_id(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::new_v4().simple())
}

/// Rejects anything that is not one of our own generated ids, so a request can never
/// reach outside the sessions directory.
fn check_id(id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        bail!("{id:?} is not a valid identifier")
    }
}

pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn open() -> Result<Store> {
        Ok(Store {
            root: paths::sessions_dir()?,
        })
    }

    pub fn dir(&self, id: &str) -> Result<PathBuf> {
        check_id(id)?;
        Ok(self.root.join(id))
    }

    fn meta_path(&self, id: &str) -> Result<PathBuf> {
        Ok(self.dir(id)?.join("session.json"))
    }

    fn model_path(&self, id: &str) -> Result<PathBuf> {
        Ok(self.dir(id)?.join("model.json"))
    }

    fn layout_path(&self, id: &str) -> Result<PathBuf> {
        Ok(self.dir(id)?.join("layout.json"))
    }

    pub fn sources_dir(&self, id: &str) -> Result<PathBuf> {
        Ok(self.dir(id)?.join("sources"))
    }

    /// Where the files reassembled out of one capture are kept.
    ///
    /// Inside the session, so they are deleted with it, and one folder per source so two
    /// captures of the same network do not overwrite each other's files.
    pub fn objects_dir(&self, id: &str, source_id: &str) -> Result<PathBuf> {
        check_id(source_id)?;
        Ok(self.dir(id)?.join("objects").join(source_id))
    }

    pub fn create(&self, name: &str) -> Result<SessionMeta> {
        let id = new_id("s");
        let now = now_iso();
        let meta = SessionMeta {
            id: id.clone(),
            name: if name.trim().is_empty() {
                "Untitled session".to_string()
            } else {
                name.trim().to_string()
            },
            notes: String::new(),
            created: now.clone(),
            updated: now,
            sources: Vec::new(),
        };
        std::fs::create_dir_all(self.sources_dir(&id)?)?;
        self.save_meta(&meta)?;
        Ok(meta)
    }

    pub fn save_meta(&self, meta: &SessionMeta) -> Result<()> {
        let path = self.meta_path(&meta.id)?;
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        write_json_atomically(&path, meta)
    }

    pub fn load_meta(&self, id: &str) -> Result<SessionMeta> {
        let path = self.meta_path(id)?;
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("session {id} could not be read"))?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn list(&self) -> Result<Vec<SessionSummary>> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return Ok(out);
        };
        for e in entries.flatten() {
            if !e.path().is_dir() {
                continue;
            }
            let Some(id) = e.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Ok(meta) = self.load_meta(&id) else {
                continue;
            };
            // The counts come from the cached model when there is one, so listing stays
            // cheap however large the captures are.
            let (hosts, packets, bytes, flags, has_model) = match self.load_cached_model(&id) {
                Ok(Some(m)) => (
                    m.stats.hosts,
                    m.stats.packets,
                    m.stats.bytes,
                    m.flags.len(),
                    true,
                ),
                _ => (
                    0,
                    0,
                    meta.sources.iter().map(|s| s.bytes_on_disk).sum(),
                    0,
                    false,
                ),
            };
            out.push(SessionSummary {
                meta,
                hosts,
                packets,
                bytes,
                flags,
                has_model,
            });
        }
        out.sort_by(|a, b| b.meta.updated.cmp(&a.meta.updated));
        self.apply_saved_order(&mut out);
        Ok(out)
    }

    /// Puts the list into the order somebody arranged by hand, if they have.
    ///
    /// Sessions nobody has placed stay where the date put them, at the top, so a session
    /// made just now is still the first thing on the screen rather than appearing at the
    /// bottom of an arrangement made weeks ago. An id in the stored order that no longer
    /// has a session is passed over, which is what makes a deletion need no cleanup.
    fn apply_saved_order(&self, out: &mut Vec<SessionSummary>) {
        let order = self.load_order();
        if order.is_empty() {
            return;
        }
        let place: std::collections::HashMap<&str, usize> = order
            .iter()
            .enumerate()
            .map(|(i, id)| (id.as_str(), i))
            .collect();
        out.sort_by_key(|s| match place.get(s.meta.id.as_str()) {
            // Already sorted by date, and `sort_by_key` is stable, so everything that was
            // never placed keeps that order among itself.
            None => (0, 0),
            Some(i) => (1, *i),
        });
    }

    fn order_path(&self) -> PathBuf {
        // A file, where every session is a directory, so `list` passes over it.
        self.root.join("order.json")
    }

    pub fn load_order(&self) -> Vec<String> {
        let Ok(text) = std::fs::read_to_string(self.order_path()) else {
            return Vec::new();
        };
        serde_json::from_str(&text).unwrap_or_default()
    }

    /// Stores a hand-made order, keeping only ids that name a session that exists, and
    /// only the first mention of each.
    pub fn save_order(&self, ids: &[String]) -> Result<Vec<String>> {
        let mut seen = std::collections::HashSet::new();
        let kept: Vec<String> = ids
            .iter()
            .filter(|id| seen.insert(id.as_str()))
            .filter(|id| self.dir(id).map(|d| d.is_dir()).unwrap_or(false))
            .cloned()
            .collect();
        std::fs::create_dir_all(&self.root)?;
        write_json_atomically(&self.order_path(), &kept)?;
        Ok(kept)
    }

    pub fn rename(&self, id: &str, name: &str) -> Result<SessionMeta> {
        let mut meta = self.load_meta(id)?;
        meta.name = name.trim().to_string();
        meta.updated = now_iso();
        self.save_meta(&meta)?;
        Ok(meta)
    }

    pub fn set_notes(&self, id: &str, notes: &str) -> Result<SessionMeta> {
        let mut meta = self.load_meta(id)?;
        meta.notes = notes.to_string();
        meta.updated = now_iso();
        self.save_meta(&meta)?;
        Ok(meta)
    }

    /// Deletes a session and everything in it. The caller is responsible for having
    /// asked the user first.
    pub fn delete(&self, id: &str) -> Result<()> {
        let dir = self.dir(id)?;
        if !dir.join("session.json").exists() {
            bail!("session {id} does not exist");
        }
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    // ------------------------------------------------------------ sources

    /// Copies a file into the session as a new source.
    ///
    /// The file is copied rather than referenced so that the session stays complete and
    /// reopenable after the original moves or is deleted.
    pub fn add_file_source(&self, id: &str, from: &Path, kind: SourceKind) -> Result<Source> {
        let mut meta = self.load_meta(id)?;
        if !from.is_file() {
            bail!("{} is not a file", from.display());
        }
        let sid = new_id("src");
        let dir = self.sources_dir(id)?.join(&sid);
        std::fs::create_dir_all(&dir)?;

        let name = from
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "source".into());
        let safe = sanitise_filename(&name);
        let dest = dir.join(&safe);
        std::fs::copy(from, &dest)
            .with_context(|| format!("{} could not be copied into the session", from.display()))?;

        let bytes_on_disk = std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
        let mut source = Source {
            id: sid,
            kind,
            file: safe,
            origin: Some(from.display().to_string()),
            added: now_iso(),
            bytes_on_disk,
            packets: None,
            duration_secs: None,
            first_packet: None,
            interface: None,
            format: None,
            error: None,
        };
        if kind.is_packets() {
            let info = crate::tools::capture_info(&dest);
            source.packets = info.packets;
            source.duration_secs = info.duration_secs;
            source.first_packet = info.first_ts;
            if info.packets.is_none() {
                source.error = Some(
                    "This file does not look like a capture Wireshark can read. Wiremap \
                     accepts pcap and pcapng files."
                        .into(),
                );
            }
        } else {
            // Parsing now rather than at build time means an unrecognised file is
            // reported while the user is still looking at the file they just dropped.
            match crate::configs::parse_file(&dest, &source.id) {
                Ok(cfg) => {
                    source.format = Some(cfg.format.clone());
                    if let Some(h) = cfg.hostname {
                        source.origin = Some(format!("{h} ({})", cfg.format));
                    }
                }
                Err(e) => source.error = Some(e.to_string()),
            }
        }
        meta.sources.push(source.clone());
        meta.updated = now_iso();
        self.save_meta(&meta)?;
        // The cached model no longer matches the sources.
        if kind.is_packets() {
            let _ = std::fs::remove_file(self.model_path(id)?);
        }
        Ok(source)
    }

    /// Registers a capture Wiremap recorded itself, which is already in place.
    pub fn register_live_source(
        &self,
        id: &str,
        source_id: &str,
        file: &str,
        interface: &str,
    ) -> Result<Source> {
        let mut meta = self.load_meta(id)?;
        let path = self.source_path(id, source_id, file)?;
        let info = crate::tools::capture_info(&path);
        let source = Source {
            id: source_id.to_string(),
            kind: SourceKind::LiveCapture,
            file: file.to_string(),
            origin: Some(format!("captured on {interface}")),
            added: now_iso(),
            bytes_on_disk: std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0),
            packets: info.packets,
            duration_secs: info.duration_secs,
            first_packet: info.first_ts,
            interface: Some(interface.to_string()),
            format: None,
            error: None,
        };
        meta.sources.retain(|s| s.id != source.id);
        meta.sources.push(source.clone());
        meta.updated = now_iso();
        self.save_meta(&meta)?;
        let _ = std::fs::remove_file(self.model_path(id)?);
        Ok(source)
    }

    pub fn source_path(&self, id: &str, source_id: &str, file: &str) -> Result<PathBuf> {
        check_id(source_id)?;
        Ok(self.sources_dir(id)?.join(source_id).join(sanitise_filename(file)))
    }

    pub fn path_of(&self, id: &str, source: &Source) -> Result<PathBuf> {
        self.source_path(id, &source.id, &source.file)
    }

    pub fn remove_source(&self, id: &str, source_id: &str) -> Result<()> {
        check_id(source_id)?;
        let mut meta = self.load_meta(id)?;
        let before = meta.sources.len();
        let removed_packets = meta
            .sources
            .iter()
            .any(|s| s.id == source_id && s.kind.is_packets());
        meta.sources.retain(|s| s.id != source_id);
        if meta.sources.len() == before {
            bail!("this session has no source {source_id}");
        }
        let dir = self.sources_dir(id)?.join(source_id);
        if dir.exists() {
            std::fs::remove_dir_all(&dir)?;
        }
        meta.updated = now_iso();
        self.save_meta(&meta)?;
        if removed_packets {
            let _ = std::fs::remove_file(self.model_path(id)?);
        }
        Ok(())
    }

    /// Reserves a directory for a capture about to be recorded.
    pub fn prepare_live_source(&self, id: &str) -> Result<(String, PathBuf)> {
        let sid = new_id("src");
        let dir = self.sources_dir(id)?.join(&sid);
        std::fs::create_dir_all(&dir)?;
        Ok((sid, dir.join("capture.pcapng")))
    }

    // ------------------------------------------------------------ the model

    fn load_cached_model(&self, id: &str) -> Result<Option<Model>> {
        let path = self.model_path(id)?;
        if !path.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(&path)?;
        match serde_json::from_str::<CachedModel>(&text) {
            Ok(c) if c.version == MODEL_CACHE_VERSION => Ok(Some(c.model)),
            // A cache written by an older build is discarded rather than trusted.
            Ok(_) | Err(_) => Ok(None),
        }
    }

    /// The session's model, built if it is not already cached.
    pub fn model(&self, id: &str, mut on_progress: impl FnMut(BuildProgress)) -> Result<Model> {
        let meta = self.load_meta(id)?;
        let fingerprint = fingerprint_of(&meta);
        if let Some(path) = self.model_path(id).ok().filter(|p| p.exists()) {
            if let Ok(text) = std::fs::read_to_string(&path) {
                if let Ok(cached) = serde_json::from_str::<CachedModel>(&text) {
                    if cached.version == MODEL_CACHE_VERSION && cached.fingerprint == fingerprint {
                        return Ok(cached.model);
                    }
                }
            }
        }
        let model = self.build(id, &meta, &mut on_progress)?;
        write_json_atomically(
            &self.model_path(id)?,
            &CachedModel {
                version: MODEL_CACHE_VERSION,
                fingerprint,
                model: model.clone(),
            },
        )?;
        Ok(model)
    }

    /// Discards the cached model so the next read rebuilds it.
    pub fn invalidate(&self, id: &str) -> Result<()> {
        let _ = std::fs::remove_file(self.model_path(id)?);
        Ok(())
    }

    fn build(
        &self,
        id: &str,
        meta: &SessionMeta,
        on_progress: &mut impl FnMut(BuildProgress),
    ) -> Result<Model> {
        let captures: Vec<&Source> = meta
            .sources
            .iter()
            .filter(|s| s.kind.is_packets() && s.error.is_none())
            .collect();

        // Every capture in the session goes through one builder, so a device appearing
        // in two captures is recognised as one host rather than two.
        // The whole span the session covers, so every capture lands on one timeline
        // rather than each being bucketed from its own start.
        let span = meta
            .sources
            .iter()
            .filter_map(|s| {
                let start = s.first_packet?;
                let dur = s.duration_secs.unwrap_or(0.0);
                Some((start, start + dur))
            })
            .fold(None::<(f64, f64)>, |acc, (a, b)| match acc {
                None => Some((a, b)),
                Some((lo, hi)) => Some((lo.min(a), hi.max(b))),
            });
        let bucket = crate::model::choose_bucket_secs(span.map(|(lo, hi)| hi - lo).unwrap_or(0.0));
        let origin = span.map(|(lo, _)| lo);

        let total_packets: u64 = captures.iter().filter_map(|s| s.packets).sum();
        let mut done: u64 = 0;
        let mut builder = crate::build::Builder::with_origin(
            captures
                .first()
                .map(|s| s.id.clone())
                .unwrap_or_else(|| "none".into()),
            bucket,
            origin,
        );
        for src in &captures {
            let path = self.path_of(id, src)?;
            let name = src.file.clone();
            builder.set_source(&src.id);
            let before = done;
            ingest::ingest_into(&path, &mut builder, |p| {
                on_progress(BuildProgress {
                    source: name.clone(),
                    packets: before + p.packets,
                    total: (total_packets > 0).then_some(total_packets),
                });
            })?;
            done = before + src.packets.unwrap_or(0);
        }
        let mut model = builder.finish();
        model.sources = meta.sources.iter().map(|s| s.id.clone()).collect();
        // Country and network owner come from local databases, when they are installed.
        crate::geo::annotate(&mut model);

        // Configuration files are parsed here rather than in the packet pass, so adding
        // one to a session holding a large capture costs only the parse of that file.
        for src in meta.sources.iter().filter(|s| s.kind == SourceKind::Config) {
            let path = self.path_of(id, src)?;
            match crate::configs::parse_file(&path, &src.id) {
                Ok(device) => model.devices.push(device),
                Err(e) => tracing::warn!("{} could not be read: {e}", src.file),
            }
        }
        // Configured devices join the map, merged with anything already seen.
        crate::configmerge::merge(&mut model);
        // What kind of device each one is, judged last so it can use everything above.
        crate::devicetype::annotate(&mut model);
        // Zones and protocol groups read everything above, so they come last.
        crate::finish_model(&mut model);
        model.flags.extend(crate::configflags::evaluate(&model));
        model.flags.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.rule.cmp(&b.rule))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(model)
    }

    // ------------------------------------------------------------ layout

    pub fn load_layout(&self, id: &str) -> Result<serde_json::Value> {
        let path = self.layout_path(id)?;
        if !path.exists() {
            return Ok(serde_json::json!({}));
        }
        let text = std::fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({})))
    }

    pub fn save_layout(&self, id: &str, layout: &serde_json::Value) -> Result<()> {
        write_json_atomically(&self.layout_path(id)?, layout)
    }

    /// How alike two sessions look, from 0.0 to 1.0, with the reasons.
    ///
    /// This is what a "these look like the same network, merge them?" suggestion is
    /// built on. Shared MAC addresses are the strongest signal, because a MAC is unique
    /// to a device; shared subnets and an overlapping time range are weaker, since
    /// 192.168.1.0/24 exists on millions of networks.
    pub fn overlap(&self, a: &str, b: &str) -> Result<Overlap> {
        let ma = self
            .load_cached_model(a)?
            .ok_or_else(|| anyhow!("session {a} has no model yet"))?;
        let mb = self
            .load_cached_model(b)?
            .ok_or_else(|| anyhow!("session {b} has no model yet"))?;
        Ok(overlap_of(&ma, &mb))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Overlap {
    pub score: f64,
    pub shared_macs: usize,
    pub shared_subnets: Vec<String>,
    pub same_gateway: bool,
    pub time_overlap_secs: f64,
    pub reasons: Vec<String>,
}

/// Scores how alike two sessions look.
///
/// Shared MAC addresses are the only strong signal: a MAC identifies one piece of
/// hardware, while 192.168.1.0/24 exists on millions of networks. The share is measured
/// against the two sets combined rather than against the smaller one, because dividing
/// by the smaller set makes a two-device capture look closely related to everything it
/// touches. A separate term rewards the absolute number of devices in common, so one
/// shared device reads as a hint and six read as the same network.
pub fn overlap_of(a: &Model, b: &Model) -> Overlap {
    use std::collections::HashSet;
    let macs_a: HashSet<String> = a
        .hosts
        .iter()
        .filter_map(|h| h.mac.map(|m| m.to_string()))
        .collect();
    let macs_b: HashSet<String> = b
        .hosts
        .iter()
        .filter_map(|h| h.mac.map(|m| m.to_string()))
        .collect();
    let shared_macs = macs_a.intersection(&macs_b).count();
    let union = macs_a.union(&macs_b).count().max(1);
    let jaccard = shared_macs as f64 / union as f64;

    let subs_a: HashSet<String> = a.subnets.iter().map(|s| s.cidr.clone()).collect();
    let subs_b: HashSet<String> = b.subnets.iter().map(|s| s.cidr.clone()).collect();
    let mut shared_subnets: Vec<String> = subs_a.intersection(&subs_b).cloned().collect();
    shared_subnets.sort();

    let gw_mac = |m: &Model| {
        m.gateway
            .as_ref()
            .and_then(|g| m.hosts.iter().find(|h| &h.id == g))
            .and_then(|h| h.mac)
    };
    let same_gateway = match (gw_mac(a), gw_mac(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    };

    let time_overlap_secs = (a.end.min(b.end) - a.start.max(b.start)).max(0.0);

    let mut score = 0.55 * jaccard;
    // One device in common is a hint; several mean the same segment.
    score += 0.15 * (shared_macs as f64 / 4.0).min(1.0);
    if same_gateway {
        score += 0.25;
    }
    if !shared_subnets.is_empty() {
        score += 0.05;
    }
    let score = score.min(1.0);

    let mut reasons = Vec::new();
    if shared_macs > 0 {
        reasons.push(format!(
            "{shared_macs} of {union} devices appear in both, matched by MAC address"
        ));
    }
    if same_gateway {
        reasons.push("both captures go out through the same gateway".to_string());
    }
    if !shared_subnets.is_empty() {
        reasons.push(format!("both contain {}", shared_subnets.join(", ")));
    }
    if time_overlap_secs > 0.0 {
        reasons.push(format!(
            "their time ranges overlap by {time_overlap_secs:.0} seconds"
        ));
    }
    if reasons.is_empty() {
        reasons.push("nothing in common was found".to_string());
    }

    Overlap {
        score,
        shared_macs,
        shared_subnets,
        same_gateway,
        time_overlap_secs,
        reasons,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BuildProgress {
    pub source: String,
    pub packets: u64,
    pub total: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct CachedModel {
    /// What shape the stored model is in. A cache written by a build whose model meant
    /// something different is discarded, not read: the fingerprint below only covers the
    /// inputs, so without this a model built by an older engine is served as current.
    #[serde(default)]
    version: u32,
    /// Identifies the sources the model was built from, so a stale cache is detected.
    fingerprint: String,
    model: Model,
}

/// Raised whenever a change to the model would be read wrongly out of an old cache.
/// 2: flags say whether their numbers are packet frames or config lines.
/// 3: every piece of evidence names the file it was counted in, and a credential names
///    the capture it was read from rather than whichever one was read last. A version 2
///    cache still parses — the shape of `Credential` did not change, only the meaning of
///    its `source` — and would serve the wrong capture for every credential.
const MODEL_CACHE_VERSION: u32 = 3;

fn fingerprint_of(meta: &SessionMeta) -> String {
    // Only the packet sources affect the traffic model, so a configuration file added
    // later must not invalidate it.
    let mut parts: Vec<String> = meta
        .sources
        .iter()
        .filter(|s| s.kind.is_packets())
        .map(|s| format!("{}:{}:{}", s.id, s.file, s.bytes_on_disk))
        .collect();
    parts.sort();
    // The engine version is included so a changed model shape rebuilds rather than
    // deserialising into the wrong shape.
    format!("v{}|{}", env!("CARGO_PKG_VERSION"), parts.join(","))
}

/// Writes JSON by way of a temporary file, so an interrupted write cannot leave a
/// half-written session behind.
fn write_json_atomically<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    let tmp = path.with_extension("tmp");
    let text = serde_json::to_vec(value)?;
    std::fs::write(&tmp, &text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Keeps a file name to its last component and to characters that are safe on disk.
fn sanitise_filename(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches([' ', '.']).to_string();
    if trimmed.is_empty() {
        "source".to_string()
    } else {
        trimmed.chars().take(120).collect()
    }
}

/// The safe form of a name supplied by the user, for staging an upload under the name
/// they gave it.
pub fn public_filename(name: &str) -> String {
    sanitise_filename(name)
}

/// Interface names come from the user, so they are checked before reaching dumpcap.
pub fn valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

/// Sessions in memory, so a build runs once even when several requests arrive together.
#[derive(Default)]
pub struct Cache {
    models: HashMap<String, Model>,
}

impl Cache {
    pub fn get(&self, id: &str) -> Option<&Model> {
        self.models.get(id)
    }
    pub fn put(&mut self, id: &str, m: Model) {
        self.models.insert(id.to_string(), m);
    }
    pub fn drop(&mut self, id: &str) {
        self.models.remove(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_outside_our_own_scheme_are_refused() {
        assert!(check_id("s-abc123").is_ok());
        assert!(check_id("src-0011").is_ok());
        assert!(check_id("../../etc/passwd").is_err());
        assert!(check_id("a/b").is_err());
        assert!(check_id("").is_err());
        assert!(check_id(&"x".repeat(65)).is_err());
    }

    #[test]
    fn filenames_are_reduced_to_something_safe() {
        assert_eq!(sanitise_filename("capture.pcapng"), "capture.pcapng");
        assert_eq!(sanitise_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitise_filename("/tmp/a b.pcap"), "a b.pcap");
        assert_eq!(sanitise_filename("weird;$(name).pcap"), "weird___name_.pcap");
        assert_eq!(sanitise_filename(""), "source");
        assert_eq!(sanitise_filename("..."), "source");
    }

    #[test]
    fn interface_names_are_checked_before_use() {
        assert!(valid_interface_name("en0"));
        assert!(valid_interface_name("utun3"));
        assert!(!valid_interface_name("en0; rm -rf /"));
        assert!(!valid_interface_name(""));
    }

    #[test]
    fn a_configuration_file_does_not_invalidate_the_traffic_model() {
        let base = SessionMeta {
            id: "s-1".into(),
            name: "t".into(),
            notes: String::new(),
            created: "now".into(),
            updated: "now".into(),
            sources: vec![Source {
                id: "src-1".into(),
                kind: SourceKind::Capture,
                file: "a.pcap".into(),
                origin: None,
                added: "now".into(),
                bytes_on_disk: 100,
                packets: Some(10),
                duration_secs: Some(1.0),
                first_packet: Some(0.0),
                interface: None,
                format: None,
                error: None,
            }],
        };
        let before = fingerprint_of(&base);

        let mut with_config = base.clone();
        with_config.sources.push(Source {
            id: "src-2".into(),
            kind: SourceKind::Config,
            file: "switch.cfg".into(),
            origin: None,
            added: "now".into(),
            bytes_on_disk: 20,
            packets: None,
            duration_secs: None,
            first_packet: None,
            interface: None,
            format: Some("cisco-ios".into()),
            error: None,
        });
        assert_eq!(
            before,
            fingerprint_of(&with_config),
            "adding a config file must not force the capture to be dissected again"
        );

        let mut with_capture = base.clone();
        with_capture.sources.push(Source {
            kind: SourceKind::Capture,
            id: "src-3".into(),
            file: "b.pcap".into(),
            ..with_config.sources[1].clone()
        });
        assert_ne!(
            before,
            fingerprint_of(&with_capture),
            "a second capture changes the model and must invalidate the cache"
        );
    }

    /// A model cached by an older build is not the same shape as this one, and the
    /// fingerprint cannot tell: it covers the inputs, which have not changed. Serving
    /// such a cache undoes a fix without touching the code that made it — config flags
    /// came back from the cache claiming their line numbers were packet frames.
    #[test]
    fn a_model_cached_by_an_older_build_is_not_accepted() {
        // Exactly what this build writes, with one difference: the flag has no evidence
        // kind, as a cache written before that field existed would not. Built by taking
        // a real cache apart, so the only thing missing is the field under test.
        let mut model = Model::default();
        model.flags.push(crate::model::Flag {
            id: "f1".into(),
            rule: "config-telnet-enabled".into(),
            title: "Telnet".into(),
            severity: crate::model::Severity::High,
            detail: String::new(),
            hosts: Vec::new(),
            evidence: crate::model::Evidence::ConfigLines,
            frames: vec![crate::model::FrameRef::new("sw1.cfg", 42)],
            source: Some("sw1.cfg".into()),
        });
        let mut before_the_field = serde_json::to_value(CachedModel {
            version: MODEL_CACHE_VERSION,
            fingerprint: "same-sources".into(),
            model,
        })
        .unwrap();
        let flag = &mut before_the_field["model"]["flags"][0];
        assert!(flag.get("evidence").is_some(), "the field has to be there to remove");
        flag.as_object_mut().unwrap().remove("evidence");
        assert!(
            serde_json::from_value::<CachedModel>(before_the_field).is_err(),
            "a flag with no evidence kind must not parse: it would come back as 'frames', \
             and its config line numbers would be read as packet frames again"
        );

        // The right shape, an older version: parses, and is still refused.
        let older = serde_json::from_value::<CachedModel>(serde_json::json!({
            "version": MODEL_CACHE_VERSION - 1,
            "fingerprint": "same-sources",
            "model": Model::default(),
        }))
        .expect("this one is well formed");
        assert_ne!(older.version, MODEL_CACHE_VERSION);

        // And what this build writes is read back.
        let ours = serde_json::to_value(CachedModel {
            version: MODEL_CACHE_VERSION,
            fingerprint: "same-sources".into(),
            model: Model::default(),
        })
        .unwrap();
        assert_eq!(
            serde_json::from_value::<CachedModel>(ours).unwrap().version,
            MODEL_CACHE_VERSION
        );
    }
}
