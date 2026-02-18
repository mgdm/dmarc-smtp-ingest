//! SMTP listener: accepts connections from a socket-activated fd and
//! dispatches them to per-connection session handlers.

use anyhow::Result;
use rustls::ServerConfig;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::config::Config;
use crate::db::EmailStore;
use crate::smtp::session::{self, SessionConfig};

/// Run the SMTP accept loop.
///
/// `listener` is the socket-activated TCP listener received from systemd.
/// This function runs until the provided `shutdown` signal resolves.
pub async fn run(
    listener: TcpListener,
    config: &Config,
    tls_config: Arc<ServerConfig>,
    db: Arc<dyn EmailStore>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let session_cfg = SessionConfig {
        hostname: gethostname(),
        max_message_size: config.smtp.max_message_size,
        max_invalid_commands: config.smtp.max_invalid_commands,
        connection_idle_timeout: std::time::Duration::from_secs(
            config.smtp.connection_idle_timeout_secs,
        ),
        data_timeout: std::time::Duration::from_secs(config.smtp.data_timeout_secs),
        tls_require: config.tls.require,
        recipients: Arc::new(config.smtp.recipients.clone()),
    };

    // Concurrency limiter.
    let semaphore = Arc::new(Semaphore::new(config.smtp.max_concurrent_connections));

    // Simple per-IP rate limiter state.
    let rate_limit = config.smtp.rate_limit_per_ip;
    let rate_state: Arc<tokio::sync::Mutex<HashMap<IpAddr, Vec<Instant>>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));

    tracing::info!(
        max_connections = config.smtp.max_concurrent_connections,
        rate_limit_per_ip = rate_limit,
        "SMTP server ready, accepting connections"
    );

    loop {
        tokio::select! {
            // Watch for shutdown signal.
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    tracing::info!("shutdown signal received, stopping accept loop");
                    break;
                }
            }

            // Accept a new connection.
            result = listener.accept() => {
                let (stream, peer) = match result {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        continue;
                    }
                };

                // ── Per-IP rate limiting ────────────────────────────────
                if rate_limit > 0 {
                    let ip = peer.ip();
                    let mut state = rate_state.lock().await;
                    let now = Instant::now();
                    let window = std::time::Duration::from_secs(1);

                    let timestamps = state.entry(ip).or_insert_with(Vec::new);
                    timestamps.retain(|t| now.duration_since(*t) < window);

                    if timestamps.len() >= rate_limit as usize {
                        tracing::warn!(%peer, "rate limit exceeded, dropping connection");
                        // Let the stream drop (closes the connection).
                        continue;
                    }
                    timestamps.push(now);
                }

                // ── Concurrency limiting ───────────────────────────────
                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        tracing::warn!(%peer, "max connections reached, rejecting");
                        // Try to send a 421 before closing.
                        use tokio::io::AsyncWriteExt;
                        let mut s = stream;
                        let _ = s.write_all(b"421 4.7.0 Too many connections, try later\r\n").await;
                        continue;
                    }
                };

                // ── Spawn session task ─────────────────────────────────
                let cfg = session_cfg.clone();
                let tls = tls_config.clone();
                let store = db.clone();

                tokio::spawn(async move {
                    session::handle_session(stream, peer, cfg, tls, store).await;
                    drop(permit); // release concurrency slot
                });
            }
        }
    }

    Ok(())
}

/// Get the system hostname for the SMTP banner.
fn gethostname() -> String {
    hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "localhost".to_string())
}
