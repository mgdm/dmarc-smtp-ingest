//! Helpers to spawn a test SMTP server on a random loopback port.

use dmarc_smtp_ingest::config::RecipientsConfig;
use dmarc_smtp_ingest::db::EmailStore;
use dmarc_smtp_ingest::smtp::session::{handle_session, SessionConfig};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// Configuration knobs for the test server.
pub struct TestServerConfig {
    pub allowed_addresses: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub max_message_size: usize,
    pub max_invalid_commands: usize,
    pub idle_timeout: Duration,
    pub data_timeout: Duration,
    pub tls_require: bool,
}

impl Default for TestServerConfig {
    fn default() -> Self {
        Self {
            allowed_addresses: vec!["rcpt@example.com".into()],
            allowed_domains: vec!["allowed.example".into()],
            max_message_size: 64 * 1024,
            max_invalid_commands: 3,
            idle_timeout: Duration::from_secs(5),
            data_timeout: Duration::from_secs(5),
            tls_require: false,
        }
    }
}

/// A running test SMTP server.
pub struct TestServer {
    pub addr: SocketAddr,
    /// Sending `true` shuts the accept loop down.
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    _handle: JoinHandle<()>,
}

impl TestServer {
    /// Bind on a random loopback port and start accepting connections.
    pub async fn start(cfg: TestServerConfig, db: Arc<dyn EmailStore>) -> Self {
        Self::start_with_tls(cfg, db, super::tls_fixture::server_tls_config()).await
    }

    pub async fn start_with_tls(
        cfg: TestServerConfig,
        db: Arc<dyn EmailStore>,
        tls_config: Arc<rustls::ServerConfig>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("get test listener addr");

        let session_cfg = SessionConfig {
            hostname: "test.local".into(),
            max_message_size: cfg.max_message_size,
            max_invalid_commands: cfg.max_invalid_commands,
            connection_idle_timeout: cfg.idle_timeout,
            data_timeout: cfg.data_timeout,
            tls_require: cfg.tls_require,
            recipients: Arc::new(RecipientsConfig {
                allowed_addresses: cfg.allowed_addresses,
                allowed_domains: cfg.allowed_domains,
            }),
        };

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() { break; }
                    }
                    result = listener.accept() => {
                        match result {
                            Ok((stream, peer)) => {
                                let sc = session_cfg.clone();
                                let tls = tls_config.clone();
                                let store = db.clone();
                                tokio::spawn(async move {
                                    handle_session(stream, peer, sc, tls, store).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        TestServer { addr, shutdown_tx, _handle: handle }
    }

    pub fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
    }
}
