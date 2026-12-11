//! Where Wiremap keeps its data.

use anyhow::{anyhow, Result};
use std::path::PathBuf;

/// Root of Wiremap's own storage: sessions, the tshark profile, the geo database.
///
/// Overridable with `WIREMAP_DATA_DIR`, which is how tests get an isolated directory.
pub fn data_dir() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("WIREMAP_DATA_DIR") {
        if !custom.is_empty() {
            let p = PathBuf::from(custom);
            std::fs::create_dir_all(&p)?;
            return Ok(p);
        }
    }
    // On Linux the place for this is whatever XDG says, which is how a deployment puts
    // sessions on a mounted volume rather than in a home directory. macOS has its own
    // convention and no XDG_DATA_HOME to read.
    if !cfg!(target_os = "macos") {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                let p = PathBuf::from(xdg).join("wiremap");
                std::fs::create_dir_all(&p)?;
                return Ok(p);
            }
        }
    }
    let home = std::env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| anyhow!("HOME is not set, so Wiremap cannot find a place to store data"))?;
    let base = PathBuf::from(home);
    let dir = if cfg!(target_os = "macos") {
        base.join("Library/Application Support/Wiremap")
    } else {
        base.join(".local/share/wiremap")
    };
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn sessions_dir() -> Result<PathBuf> {
    let d = data_dir()?.join("sessions");
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

pub fn geo_dir() -> Result<PathBuf> {
    let d = data_dir()?.join("geo");
    std::fs::create_dir_all(&d)?;
    Ok(d)
}
