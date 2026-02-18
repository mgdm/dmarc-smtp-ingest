//! Generates a self-signed TLS certificate+key pair for integration tests.
//!
//! The fixture is computed once per test process via `std::sync::OnceLock`.

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::OnceLock;

pub struct TlsFixture {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
}

static FIXTURE: OnceLock<TlsFixture> = OnceLock::new();

/// Install the rustls crypto provider and generate the TLS fixture once.
///
/// Must be called before constructing any rustls `ServerConfig` or
/// `ClientConfig`.  Safe to call multiple times.
pub fn init() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        // Install the `ring` provider explicitly, because the dev-dependency
        // pull in both `ring` and `aws-lc-rs` features and rustls cannot
        // auto-select when both are present.
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub fn get() -> &'static TlsFixture {
    init();
    FIXTURE.get_or_init(|| {
        let subject_alt_names = vec!["localhost".to_string()];
        let cert = rcgen::generate_simple_self_signed(subject_alt_names)
            .expect("generate self-signed cert");
        TlsFixture {
            cert_der: cert.cert.der().to_vec(),
            key_der: cert.key_pair.serialize_der(),
        }
    })
}

/// Build a rustls `ServerConfig` using the test certificate.
pub fn server_tls_config() -> std::sync::Arc<rustls::ServerConfig> {
    init();
    let fixture = get();
    let cert = CertificateDer::from(fixture.cert_der.clone());
    let key = PrivateKeyDer::try_from(fixture.key_der.clone())
        .expect("parse test private key");

    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("build test TLS ServerConfig");

    std::sync::Arc::new(config)
}

/// Build a rustls `ClientConfig` that trusts the test certificate.
pub fn client_tls_config() -> std::sync::Arc<rustls::ClientConfig> {
    let fixture = get();
    let cert = CertificateDer::from(fixture.cert_der.clone());

    let mut root_store = rustls::RootCertStore::empty();
    root_store.add(cert).expect("add test cert to root store");

    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    std::sync::Arc::new(config)
}
