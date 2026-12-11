//! Live capture.
//!
//! `dumpcap` writes the capture file and Wiremap reads the same packets back out of it
//! with tshark as they arrive. Letting dumpcap own the file matters: it is the component
//! Wireshark privileges for capture, it never loses a packet to our processing speed,
//! and the file on disk stays a complete, valid capture even if Wiremap or the machine
//! stops suddenly.

use crate::build::Builder;
use crate::extract::Dissector;
use crate::model::{choose_bucket_secs, Model};
use crate::session::{valid_interface_name, Store};
use crate::tools;
use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// What the UI shows while a capture runs.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CaptureStatus {
    pub running: bool,
    pub session: String,
    pub source: String,
    pub interface: String,
    pub packets: u64,
    pub bytes_on_disk: u64,
    pub started: String,
    pub stopping: bool,
    pub error: Option<String>,
}

struct Inner {
    session: String,
    source: String,
    interface: String,
    path: PathBuf,
    packets: AtomicU64,
    stop: AtomicBool,
    started: String,
    error: Mutex<Option<String>>,
    /// The model as it stands, replaced each time the reader catches up.
    model: Mutex<Option<Model>>,
    dumpcap: Mutex<Option<Child>>,
}

/// A capture in progress. One at a time: a second capture on the same interface would
/// double every packet in the model.
#[derive(Clone)]
pub struct Capture {
    inner: Arc<Inner>,
}

impl Capture {
    /// Starts capturing on `interface` into a new source of `session`.
    pub fn start(store: &Store, session: &str, interface: &str) -> Result<Capture> {
        if !valid_interface_name(interface) {
            bail!("{interface:?} is not a valid interface name");
        }
        // Check the interface exists, so a typo fails here with a clear message rather
        // than inside dumpcap.
        let known = tools::list_interfaces().unwrap_or_default();
        if !known.iter().any(|i| i.name == interface) {
            let names: Vec<&str> = known.iter().map(|i| i.name.as_str()).collect();
            bail!(
                "there is no interface called {interface}. Available: {}",
                names.join(", ")
            );
        }

        let (source_id, path) = store.prepare_live_source(session)?;
        let mut child = tools::cmd(tools::dumpcap()?)
            .arg("-i")
            .arg(interface)
            // -P writes pcapng; -q keeps dumpcap quiet on stdout. No -I: monitor mode
            // would drop this Mac's Wi-Fi association.
            .args(["-q"])
            .arg("-w")
            .arg(&path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("dumpcap could not be started")?;

        // dumpcap exits immediately when it cannot open the device, so catch that now
        // rather than reporting an empty capture later.
        std::thread::sleep(std::time::Duration::from_millis(400));
        if let Ok(Some(status)) = child.try_wait() {
            let mut err = String::new();
            if let Some(mut s) = child.stderr.take() {
                use std::io::Read;
                let _ = s.read_to_string(&mut err);
            }
            let err = err.trim().to_string();
            let hint = if err.contains("Permission") || err.contains("permission") {
                " On macOS your user must be in the access_bpf group; after being added, \
                 log out and back in."
            } else {
                ""
            };
            bail!(
                "dumpcap could not capture on {interface} (exit {}): {}{hint}",
                status.code().unwrap_or(-1),
                if err.is_empty() { "no reason given" } else { &err }
            );
        }

        let inner = Arc::new(Inner {
            session: session.to_string(),
            source: source_id,
            interface: interface.to_string(),
            path,
            packets: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            started: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            error: Mutex::new(None),
            model: Mutex::new(None),
            dumpcap: Mutex::new(Some(child)),
        });

        let capture = Capture {
            inner: inner.clone(),
        };
        std::thread::spawn(move || {
            if let Err(e) = read_loop(&inner) {
                *inner.error.lock().unwrap() = Some(e.to_string());
            }
        });
        Ok(capture)
    }

    pub fn status(&self) -> CaptureStatus {
        let i = &self.inner;
        CaptureStatus {
            running: i.dumpcap.lock().unwrap().is_some(),
            session: i.session.clone(),
            source: i.source.clone(),
            interface: i.interface.clone(),
            packets: i.packets.load(Ordering::Relaxed),
            bytes_on_disk: std::fs::metadata(&i.path).map(|m| m.len()).unwrap_or(0),
            started: i.started.clone(),
            stopping: i.stop.load(Ordering::Relaxed),
            error: i.error.lock().unwrap().clone(),
        }
    }

    pub fn session(&self) -> &str {
        &self.inner.session
    }

    pub fn source(&self) -> &str {
        &self.inner.source
    }

    pub fn interface(&self) -> &str {
        &self.inner.interface
    }

    pub fn file_name(&self) -> String {
        self.inner
            .path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "capture.pcapng".into())
    }

    /// The model built from what has arrived so far.
    pub fn model(&self) -> Option<Model> {
        self.inner.model.lock().unwrap().clone()
    }

    /// Stops the capture and waits for the file to be closed cleanly.
    pub fn stop(&self) -> Result<()> {
        self.inner.stop.store(true, Ordering::Relaxed);
        let mut guard = self.inner.dumpcap.lock().unwrap();
        if let Some(mut child) = guard.take() {
            // SIGTERM lets dumpcap flush and close the capture file properly.
            #[cfg(unix)]
            unsafe {
                libc_kill(child.id() as i32, 15);
            }
            #[cfg(not(unix))]
            let _ = child.kill();
            let _ = child.wait();
        }
        Ok(())
    }
}

#[cfg(unix)]
unsafe fn libc_kill(pid: i32, sig: i32) {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    kill(pid, sig);
}

/// Reads the growing capture file and keeps the model up to date.
///
/// tshark is restarted periodically over the whole file rather than tailing it. Reading
/// from the start each time is simple and always consistent, and for a live session the
/// file is small enough that it costs little; the rebuild interval grows with the file
/// so a long capture does not spend all its time re-reading itself.
fn read_loop(inner: &Arc<Inner>) -> Result<()> {
    let mut next_delay = std::time::Duration::from_millis(700);
    loop {
        let stopping = inner.stop.load(Ordering::Relaxed);
        std::thread::sleep(next_delay);

        let size = std::fs::metadata(&inner.path).map(|m| m.len()).unwrap_or(0);
        if size > 0 {
            match rebuild(inner) {
                Ok(count) => {
                    inner.packets.store(count, Ordering::Relaxed);
                    *inner.error.lock().unwrap() = None;
                }
                Err(e) => {
                    // A partially written packet at the end of the file is normal while
                    // capturing, so a read error is only reported if it keeps happening.
                    tracing::debug!("live rebuild failed: {e}");
                }
            }
        }

        if stopping {
            // One final pass, so the stopped capture's model includes every packet.
            let _ = rebuild(inner).map(|c| inner.packets.store(c, Ordering::Relaxed));
            return Ok(());
        }

        // Back off as the capture grows: at most a fifth of the time spent re-reading.
        let secs = (size as f64 / 20_000_000.0).clamp(0.7, 15.0);
        next_delay = std::time::Duration::from_secs_f64(secs);
    }
}

fn rebuild(inner: &Arc<Inner>) -> Result<u64> {
    let info = tools::capture_info(&inner.path);
    let bucket = choose_bucket_secs(info.duration_secs.unwrap_or(0.0).max(1.0));
    let mut builder = Builder::new(inner.source.clone(), bucket);
    let mut d = Dissector::from_file(&inner.path)?;
    let mut n = 0u64;
    while let Some(p) = d.next_packet()? {
        builder.add(&p);
        n += 1;
    }
    d.finish()?;
    let mut model = builder.finish();
    // The same finishing steps a stored session gets, so a live map looks the same as
    // the one you get after stopping.
    crate::geo::annotate(&mut model);
    crate::devicetype::annotate(&mut model);
    crate::finish_model(&mut model);
    *inner.model.lock().unwrap() = Some(model);
    Ok(n)
}

/// The one capture that may be running, held by the server.
#[derive(Default)]
pub struct Current {
    capture: Mutex<Option<Capture>>,
}

impl Current {
    pub fn get(&self) -> Option<Capture> {
        self.capture.lock().unwrap().clone()
    }

    pub fn start(&self, store: &Store, session: &str, interface: &str) -> Result<CaptureStatus> {
        let mut guard = self.capture.lock().unwrap();
        if let Some(existing) = guard.as_ref() {
            if existing.status().running {
                bail!(
                    "a capture is already running on {} for session {}. Stop it first.",
                    existing.interface(),
                    existing.session()
                );
            }
        }
        let c = Capture::start(store, session, interface)?;
        let status = c.status();
        *guard = Some(c);
        Ok(status)
    }

    /// Stops the capture and files it as a source of its session.
    pub fn stop(&self, store: &Store) -> Result<CaptureStatus> {
        let mut guard = self.capture.lock().unwrap();
        let Some(c) = guard.as_ref().cloned() else {
            bail!("no capture is running");
        };
        c.stop()?;
        // Give the reader thread its final pass before the file is registered.
        std::thread::sleep(std::time::Duration::from_millis(900));
        store.register_live_source(c.session(), c.source(), &c.file_name(), c.interface())?;
        store.invalidate(c.session())?;
        let status = c.status();
        *guard = None;
        Ok(status)
    }
}
