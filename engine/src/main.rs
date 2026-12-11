use wiremap_engine::{api, extract, fixtures, ingest, model, tools, util};

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "wiremap-engine", about = "Wiremap network-map engine")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the engine and serve the interface.
    Serve {
        /// Port to listen on; a free one is chosen when this is left out.
        #[arg(short, long)]
        port: Option<u16>,
        /// Print the address as JSON, for a wrapper that starts the engine.
        #[arg(long)]
        json: bool,
        /// Address to listen on. The default is 127.0.0.1: this machine only, which is
        /// what the desktop app and local use want. Any other address makes TLS and a
        /// name and password compulsory, because captures would then cross a network.
        #[arg(long)]
        bind: Option<std::net::IpAddr>,
        /// PEM certificate chain to serve HTTPS with.
        #[arg(long, requires = "tls_key")]
        tls_cert: Option<PathBuf>,
        /// PEM private key for the certificate.
        #[arg(long, requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        /// Ask for a name and password even on this machine's own address, which
        /// everyone with an account on the machine shares.
        #[arg(long)]
        require_login: bool,
    },
    /// Set the name and password used when the engine is reached over a network.
    ///
    /// The password is read without being shown, hashed with Argon2id, and only the hash
    /// is written. It is never printed, logged, or passed as an argument.
    SetPassword {
        /// The user name. Asked for if it is left out.
        #[arg(long)]
        username: Option<String>,
    },
    /// Write a self-signed certificate and key, for a deployment with no certificate of
    /// its own. Browsers will warn about it, because nothing vouches for it.
    GenCert {
        /// The host name or address it will be reached at.
        #[arg(long, default_value = "localhost")]
        host: String,
        /// Where to write `wiremap.crt` and `wiremap.key`.
        #[arg(default_value = ".")]
        dir: PathBuf,
    },
    /// Report which Wireshark tools were found and whether capture is possible.
    Doctor,
    /// List capture interfaces.
    Interfaces,
    /// Write the deterministic test captures.
    GenFixtures {
        #[arg(default_value = "fixtures")]
        dir: PathBuf,
    },
    /// Read a capture and print the model it produces.
    Ingest {
        file: PathBuf,
        /// Print the whole model as JSON instead of a summary.
        #[arg(long)]
        json: bool,
    },
    /// Write a large synthetic capture, for measuring how the engine scales.
    GenStress {
        #[arg(default_value = "/tmp/wiremap-stress.pcap")]
        path: PathBuf,
        #[arg(long, default_value_t = 1200)]
        hosts: usize,
        #[arg(long, default_value_t = 4000)]
        external: usize,
        #[arg(long, default_value_t = 1_000_000)]
        packets: usize,
    },
    /// Dump dissected fields for a capture, for debugging the field list.
    Dissect {
        file: PathBuf,
        /// Only show these fields, by name.
        #[arg(short, long)]
        field: Vec<String>,
        #[arg(short, long, default_value_t = 20)]
        limit: usize,
    },
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "wiremap_engine=info".into()),
        )
        .init();

    let cmd = Cli::parse().cmd;
    if let Cmd::Serve { port, json, bind, tls_cert, tls_key, require_login } = cmd {
        return serve(port, json, bind, tls_cert, tls_key, require_login);
    }
    match cmd {
        Cmd::Serve { .. } => unreachable!("handled above"),
        Cmd::SetPassword { username } => set_password(username)?,
        Cmd::GenCert { host, dir } => gen_cert(&host, &dir)?,
        Cmd::Doctor => {
            let s = tools::status();
            println!("{}", serde_json::to_string_pretty(&s)?);
        }
        Cmd::Interfaces => {
            let ifaces = tools::list_interfaces()?;
            println!("{}", serde_json::to_string_pretty(&ifaces)?);
        }
        Cmd::GenFixtures { dir } => {
            for p in fixtures::generate_all(&dir)? {
                println!("wrote {p}");
            }
        }
        Cmd::Ingest { file, json } => {
            let source = file
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "capture".into());
            let model = ingest::ingest_file(&file, &source, |p| {
                if let Some(t) = p.total {
                    eprint!("\rreading {} of {t} packets", p.packets);
                } else {
                    eprint!("\rreading {} packets", p.packets);
                }
            })?;
            eprintln!();
            if json {
                println!("{}", serde_json::to_string_pretty(&model)?);
            } else {
                print_summary(&model);
            }
        }
        Cmd::GenStress {
            path,
            hosts,
            external,
            packets,
        } => {
            fixtures::stress(&path, hosts, external, packets)?;
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            println!("wrote {} ({})", path.display(), util::human_bytes(size));
        }
        Cmd::Dissect { file, field, limit } => {
            let info = tools::capture_info(&file);
            println!(
                "# packets={:?} duration={:?}s",
                info.packets, info.duration_secs
            );
            let wanted: Vec<usize> = if field.is_empty() {
                (0..extract::FIELDS.len()).collect()
            } else {
                field
                    .iter()
                    .filter_map(|name| extract::FIELDS.iter().position(|f| f == name))
                    .collect()
            };
            let mut d = extract::Dissector::from_file(&file)?;
            let mut n = 0;
            while let Some(p) = d.next_packet()? {
                n += 1;
                if n > limit {
                    continue;
                }
                let shown: Vec<String> = wanted
                    .iter()
                    .filter_map(|&i| p.get(i).map(|v| format!("{}={}", extract::FIELDS[i], v)))
                    .collect();
                println!("{}", shown.join("  "));
            }
            d.finish()?;
            println!("# {n} packets dissected");
        }
    }
    Ok(())
}

/// Reads a password without showing it, hashes it, and keeps only the hash.
fn set_password(username: Option<String>) -> Result<()> {
    let username = match username {
        Some(u) => u,
        None => {
            print!("User name: ");
            std::io::Write::flush(&mut std::io::stdout())?;
            let mut line = String::new();
            std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut line)?;
            line.trim().to_string()
        }
    };
    // Never an argument: `ps` shows those to everyone on the machine. At a terminal it
    // is read without being echoed and asked for twice. Without one — a container build,
    // a systemd unit being set up, an Ansible task — it is read from standard input,
    // because a deployment that cannot be set up without a terminal gets set up by
    // putting the password somewhere worse.
    use std::io::IsTerminal;
    let password = if std::io::stdin().is_terminal() {
        let first = rpassword::prompt_password("Password (at least 12 characters): ")?;
        let again = rpassword::prompt_password("Again: ")?;
        if first != again {
            anyhow::bail!("those did not match; nothing was changed");
        }
        first
    } else {
        let mut line = String::new();
        std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut line)?;
        let line = line.trim_end_matches(['\n', '\r']).to_string();
        if line.is_empty() {
            anyhow::bail!(
                "no password arrived on standard input.\n\n    \
                 printf '%s' \"$PASSWORD\" | wiremap-engine set-password --username you\n"
            );
        }
        line
    };
    let path = wiremap_engine::auth::Credentials::save(&username, &password)?;
    println!("Saved for {username}. Only an Argon2id hash is in {}.", path.display());
    println!("Anyone already signed in stays signed in until the engine is restarted.");
    Ok(())
}

/// Writes a certificate nothing vouches for, for a deployment that has none of its own.
fn gen_cert(host: &str, dir: &std::path::Path) -> Result<()> {
    let cert = rcgen::generate_simple_self_signed(vec![host.to_string()])
        .map_err(|e| anyhow::anyhow!("the certificate could not be made: {e}"))?;
    std::fs::create_dir_all(dir)?;
    let crt_path = dir.join("wiremap.crt");
    let key_path = dir.join("wiremap.key");
    std::fs::write(&crt_path, cert.cert.pem())?;
    std::fs::write(&key_path, cert.signing_key.serialize_pem())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    println!("Wrote {} and {}", crt_path.display(), key_path.display());
    println!(
        "\n  This certificate vouches for itself, so a browser will warn about it every\n           time. It makes the connection private; it does not prove the far end is yours.\n           Use a certificate from something your browsers already trust where you can."
    );
    Ok(())
}

/// Starts the HTTP server and runs until interrupted.
fn serve(
    port: Option<u16>,
    json: bool,
    bind: Option<std::net::IpAddr>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    require_login: bool,
) -> Result<()> {
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async move {
        let tls = match (tls_cert, tls_key) {
            (Some(cert), Some(key)) => Some(api::TlsFiles { cert, key }),
            _ => None,
        };
        let (running, handle) =
            api::serve_with(api::ServeConfig { port, bind, tls, require_login }).await?;
        let url = running.url();
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "url": url,
                    "port": running.addr.port(),
                    "token": running.token,
                })
            );
        } else {
            let status = tools::status();
            println!("Wiremap engine listening on {}", running.addr);
            println!("Open: {url}");
            match (&status.tshark, status.can_capture) {
                (None, _) => println!(
                    "\n  tshark was not found, so captures cannot be read. Install Wireshark."
                ),
                (Some(_), false) => println!(
                    "\n  Dropped captures will work. Live capture is unavailable: {}",
                    status
                        .capture_hint
                        .unwrap_or_else(|| "reason unknown".into())
                ),
                (Some(_), true) => {}
            }
        }
        handle.await.ok();
        Ok::<(), anyhow::Error>(())
    })
}

fn print_summary(m: &model::Model) {
    use util::human_bytes;
    println!(
        "{} packets, {}, {:.2}s, {} hosts ({} local, {} external), {} flows, {} links",
        m.stats.packets,
        human_bytes(m.stats.bytes),
        m.stats.duration_secs,
        m.stats.hosts,
        m.stats.local_hosts,
        m.stats.external_hosts,
        m.stats.flows,
        m.stats.links
    );
    if let Some(g) = &m.gateway {
        println!("gateway: {g}");
    }
    println!("\nsubnets:");
    for s in &m.subnets {
        println!(
            "  {} ({}){}",
            s.cidr,
            util::plural(s.host_ids.len() as u64, "host", "hosts"),
            if s.from_dhcp { " [from DHCP]" } else { " [inferred]" }
        );
    }
    println!("\nhosts:");
    for h in &m.hosts {
        let roles: Vec<String> = h.roles.iter().map(|r| format!("{r:?}")).collect();
        println!(
            "  {:<22} {:<16} {:<18} {:<24} {} {}",
            h.label,
            format!("{:?}", h.device_type),
            h.mac.map(|m| m.to_string()).unwrap_or_else(|| "-".into()),
            h.ips
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(","),
            roles.join("+"),
            if h.external { "(external)" } else { "" }
        );
        if let Some(why) = &h.device_type_reason {
            println!("      kind because: {why}");
        }
        if !h.names.is_empty() {
            println!(
                "      names: {}",
                h.names
                    .iter()
                    .map(|n| format!("{} ({:?})", n.name, n.source))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if !h.listening_ports.is_empty() {
            println!("      listening: {:?}", h.listening_ports);
        }
        if let Some(os) = &h.os_hint {
            println!("      os hint: {os} (ttl {:?})", h.ttl_hint);
        }
    }
    println!("\nlinks:");
    for l in &m.links {
        println!(
            "  {} -> {}  {} {} [{}]  path: {}",
            l.a,
            l.b,
            l.packets,
            human_bytes(l.bytes),
            l.apps.join(","),
            l.path.join(" -> ")
        );
    }
    println!("\ncredentials:");
    for c in &m.credentials {
        println!(
            "  {} {} -> {} user={:?} secret={} ({} chars) frame {}",
            c.protocol, c.from, c.to, c.username, c.secret_masked, c.secret_len, c.frame
        );
    }
    println!("\nflags:");
    for f in &m.flags {
        println!("  [{:?}] {} ({})", f.severity, f.title, f.rule);
        println!("      {}", f.detail);
        if !f.frames.is_empty() {
            println!("      frames: {:?}", f.frames);
        }
    }
    println!(
        "\ntimeline: {} buckets of {}s, {} app series",
        m.timeline.buckets,
        m.timeline.bucket_secs,
        m.timeline.by_app.len()
    );
    for s in m.timeline.by_app.iter().take(8) {
        let total: u64 = s.points.iter().map(|(_, v)| v).sum();
        println!("  {:<10} {}", s.key, human_bytes(total));
    }
}
