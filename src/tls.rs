use anyhow::{bail, Context, Result};
use rustls::ServerConfig;
use rustls_pemfile::{certs, private_key};
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use zeroize::Zeroizing;

use crate::config::TlsConfig;
use crate::credentials;

/// Build a `rustls::ServerConfig` from the TLS configuration.
///
/// - Certificate chain: read from the filesystem (public data).
/// - Private key: read from the systemd credential.
/// - Key bytes are zeroed after parsing.
pub fn build_tls_config(config: &TlsConfig) -> Result<Arc<ServerConfig>> {
    // ── Load certificate chain from filesystem ──────────────────────────
    let cert_file =
        File::open(&config.cert_path).with_context(|| format!("open cert {}", config.cert_path))?;
    let mut cert_reader = BufReader::new(cert_file);
    let cert_chain: Vec<_> = certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .context("parse certificate chain")?;

    if cert_chain.is_empty() {
        bail!("certificate file {} contains no certificates", config.cert_path);
    }

    // ── Load private key from systemd credential ────────────────────────
    let key_bytes: Zeroizing<Vec<u8>> = credentials::load_credential(&config.key_credential)?;
    let mut key_reader = BufReader::new(key_bytes.as_slice());

    let key = private_key(&mut key_reader)
        .context("parse private key from credential")?
        .context("no private key found in credential")?;

    // key_bytes is Zeroizing and will be zeroed when dropped here.
    drop(key_bytes);

    // ── Build ServerConfig ──────────────────────────────────────────────
    let versions: &[&'static rustls::SupportedProtocolVersion] = match config.min_version.as_str() {
        "1.3" => &[&rustls::version::TLS13],
        "1.2" | "" => &[&rustls::version::TLS13, &rustls::version::TLS12],
        other => bail!("unsupported tls.min_version: {}", other),
    };

    let tls_config = ServerConfig::builder_with_protocol_versions(versions)
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .context("build TLS server config")?;

    tracing::info!(
        min_version = config.min_version.as_str(),
        cert_path = config.cert_path.as_str(),
        "TLS configuration loaded"
    );

    Ok(Arc::new(tls_config))
}
