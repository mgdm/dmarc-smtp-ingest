//! DMARC SMTP Ingestion Service
//!
//! Receives DMARC report emails via SMTP with STARTTLS support and stores
//! raw messages in PostgreSQL.  Designed for systemd socket activation and
//! encrypted credential management.
//!
//! Lifecycle:
//!   1. Receive listener fd from systemd socket activation (or bind directly)
//!   2. Load TLS key from systemd credential (or filesystem)
//!   3. Open database connection pool
//!   4. Apply sandbox (Landlock + seccomp) — Linux with `systemd` feature only
//!   5. Notify systemd of readiness — `systemd` feature only
//!   6. Accept and handle SMTP connections
//!   7. Graceful shutdown on SIGTERM

// Re-use the modules declared in lib.rs.
use dmarc_smtp_ingest::config;
use dmarc_smtp_ingest::db;
use dmarc_smtp_ingest::smtp;
use dmarc_smtp_ingest::tls;

#[cfg(feature = "systemd")]
mod sandbox;

use anyhow::{Context, Result};
#[cfg(feature = "systemd")]
use anyhow::bail;
use clap::Parser;
#[cfg(feature = "systemd")]
use std::os::unix::io::FromRawFd;
use tokio::net::TcpListener;
use tracing_subscriber::{fmt, EnvFilter};

/// DMARC SMTP Ingestion Service
#[derive(Parser)]
#[command(name = "dmarc-smtp-ingest", version)]
struct Cli {
    /// Path to the configuration file.
    #[arg(short, long, default_value = "/etc/dmarc-ingest/config.toml")]
    config: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // ── Load configuration ──────────────────────────────────────────────
    let config_text = std::fs::read_to_string(&cli.config)
        .with_context(|| format!("read config file: {}", cli.config))?;
    let config: config::Config =
        toml::from_str(&config_text).context("parse config file")?;

    // ── Initialise logging ──────────────────────────────────────────────
    let log_level = std::env::var("DMARC_INGEST_LOG_LEVEL")
        .unwrap_or_else(|_| config.logging.level.clone());

    let env_filter =
        EnvFilter::try_new(&log_level).unwrap_or_else(|_| EnvFilter::new("info"));

    match config.logging.format.as_str() {
        "json" => {
            fmt()
                .json()
                .with_env_filter(env_filter)
                .with_target(true)
                .with_timer(fmt::time::UtcTime::rfc_3339())
                .init();
        }
        _ => {
            fmt()
                .with_env_filter(env_filter)
                .with_target(true)
                .init();
        }
    }

    tracing::info!(config_path = %cli.config, "starting DMARC SMTP ingestion service");

    // ════════════════════════════════════════════════════════════════════
    //  PHASE 1: Initialisation (privileged)
    // ════════════════════════════════════════════════════════════════════

    // 1a. Acquire the listener socket.
    //     With the `systemd` feature: try systemd socket activation first,
    //     then fall back to listenfd / direct bind.
    //     Without: bind directly for development.
    let listener = acquire_listener()
        .context("acquire listener socket")?;

    tracing::info!("listener socket acquired");

    // 1b. Load TLS configuration (cert from filesystem, key from credential).
    let tls_config = tls::build_tls_config(&config.tls)
        .context("build TLS configuration")?;

    tracing::info!("TLS configuration loaded");

    // 1c. Open the database connection pool.
    let db_pool = db::create_pool(&config.database)
        .await
        .context("create database connection pool")?;
    let db_store = db::PgEmailStore::new(db_pool);

    tracing::info!("database pool ready");

    // ════════════════════════════════════════════════════════════════════
    //  PHASE 2: Apply sandbox (Linux with systemd feature only)
    // ════════════════════════════════════════════════════════════════════
    //
    //  After this point:
    //    - No filesystem access (Landlock)
    //    - No new sockets, no connect(), no bind(), no exec (seccomp)
    //    - systemd unit provides additional outer containment

    #[cfg(feature = "systemd")]
    sandbox::apply_sandbox().context("apply sandbox")?;

    #[cfg(not(feature = "systemd"))]
    tracing::warn!("sandbox disabled (not built with systemd feature)");

    // ════════════════════════════════════════════════════════════════════
    //  Notify systemd: READY
    // ════════════════════════════════════════════════════════════════════

    #[cfg(feature = "systemd")]
    {
        let _ = sd_notify::notify(true, &[sd_notify::NotifyState::Ready]);
        tracing::info!("notified systemd: READY");
    }

    // ════════════════════════════════════════════════════════════════════
    //  PHASE 3: Run the SMTP server
    // ════════════════════════════════════════════════════════════════════

    // Set up graceful shutdown via SIGTERM / SIGINT.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // Spawn a task to listen for shutdown signals.
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("register SIGTERM handler");
            let sigint = tokio::signal::ctrl_c();

            tokio::select! {
                _ = sigterm.recv() => {
                    tracing::info!("received SIGTERM");
                }
                _ = sigint => {
                    tracing::info!("received SIGINT");
                }
            }
        }

        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c().await.expect("register Ctrl-C handler");
            tracing::info!("received SIGINT");
        }

        #[cfg(feature = "systemd")]
        {
            let _ = sd_notify::notify(true, &[sd_notify::NotifyState::Stopping]);
        }
        let _ = shutdown_tx.send(true);
    });

    // Run the accept loop.
    smtp::server::run(listener, &config, tls_config, db_store, shutdown_rx).await?;

    tracing::info!("DMARC SMTP ingestion service stopped");
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════
//  Listener acquisition
// ═══════════════════════════════════════════════════════════════════════

/// Acquire the listener socket.
///
/// With the `systemd` feature enabled, this tries systemd socket activation
/// first (LISTEN_FDS/LISTEN_PID), then the `listenfd` crate, then falls back
/// to binding directly.  Without the feature it binds directly for development.
fn acquire_listener() -> Result<TcpListener> {
    #[cfg(feature = "systemd")]
    {
        acquire_systemd_listener()
    }

    #[cfg(not(feature = "systemd"))]
    {
        acquire_dev_listener()
    }
}

/// Bind to a development port directly.
#[cfg(not(feature = "systemd"))]
fn acquire_dev_listener() -> Result<TcpListener> {
    let bind_addr = std::env::var("DMARC_INGEST_BIND")
        .unwrap_or_else(|_| "127.0.0.1:2525".into());

    tracing::info!(bind = %bind_addr, "binding listener for development");
    let std_listener = std::net::TcpListener::bind(&bind_addr)
        .with_context(|| format!("bind development listener on {}", bind_addr))?;
    std_listener
        .set_nonblocking(true)
        .context("set non-blocking")?;
    let listener =
        TcpListener::from_std(std_listener).context("convert to tokio listener")?;

    Ok(listener)
}

/// Acquire the listener socket passed by systemd via socket activation.
///
/// systemd sets:
///   - `LISTEN_PID` — PID of the process the fds are intended for
///   - `LISTEN_FDS` — number of fds passed (starting at fd 3)
///
/// We expect exactly one fd (the SMTP listener).  If the environment
/// variables are not set, we fall back to binding a socket directly
/// (useful for development/testing).
#[cfg(feature = "systemd")]
fn acquire_systemd_listener() -> Result<TcpListener> {
    // Check for systemd socket activation environment.
    let listen_fds = match std::env::var("LISTEN_FDS") {
        Ok(val) => val,
        Err(_) => {
            // Fallback for development: try listenfd crate.
            return acquire_listenfd_or_default();
        }
    };

    let listen_pid = std::env::var("LISTEN_PID").unwrap_or_default();

    // Verify the fds are for us.
    let our_pid = std::process::id().to_string();
    if !listen_pid.is_empty() && listen_pid != our_pid {
        bail!(
            "LISTEN_PID={} does not match our PID={}",
            listen_pid,
            our_pid
        );
    }

    let num_fds: usize = listen_fds
        .parse()
        .with_context(|| format!("parse LISTEN_FDS={}", listen_fds))?;

    if num_fds == 0 {
        bail!("LISTEN_FDS=0: no sockets passed by systemd");
    }

    if num_fds > 1 {
        tracing::warn!(
            listen_fds = num_fds,
            "multiple fds passed; using only the first (fd 3)"
        );
    }

    // fd 3 is the first passed socket (systemd convention).
    const SD_LISTEN_FDS_START: i32 = 3;

    // SAFETY: We trust that systemd has passed a valid, bound TCP socket
    // at fd 3.  We take ownership of the fd.
    let std_listener = unsafe { std::net::TcpListener::from_raw_fd(SD_LISTEN_FDS_START) };
    std_listener
        .set_nonblocking(true)
        .context("set listener to non-blocking")?;

    let listener = TcpListener::from_std(std_listener)
        .context("convert std TcpListener to tokio TcpListener")?;

    // Clear the env vars so child processes (if any) don't inherit them.
    std::env::remove_var("LISTEN_FDS");
    std::env::remove_var("LISTEN_PID");

    Ok(listener)
}

/// Fallback for development: use the `listenfd` crate or bind to 0.0.0.0:2525.
#[cfg(feature = "systemd")]
fn acquire_listenfd_or_default() -> Result<TcpListener> {
    // Try listenfd first (supports systemd-socket-activate and similar tools).
    let mut listenfd = listenfd::ListenFd::from_env();
    if let Some(std_listener) = listenfd
        .take_tcp_listener(0)
        .context("listenfd take_tcp_listener")?
    {
        std_listener
            .set_nonblocking(true)
            .context("set non-blocking")?;
        let listener = TcpListener::from_std(std_listener)
            .context("convert to tokio listener")?;
        tracing::info!("acquired listener from listenfd");
        return Ok(listener);
    }

    // Final fallback: bind to a development port.
    tracing::warn!(
        "no systemd socket activation detected; binding to 0.0.0.0:2525 for development"
    );
    let std_listener = std::net::TcpListener::bind("0.0.0.0:2525")
        .context("bind development listener on 0.0.0.0:2525")?;
    std_listener
        .set_nonblocking(true)
        .context("set non-blocking")?;
    let listener =
        TcpListener::from_std(std_listener).context("convert to tokio listener")?;

    Ok(listener)
}
