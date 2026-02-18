//! In-memory EmailStore for integration tests.

use anyhow::Result;
use async_trait::async_trait;
use dmarc_smtp_ingest::db::EmailStore;
use dmarc_smtp_ingest::smtp::session::TlsInfo;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct StoredEmail {
    pub remote_addr: IpAddr,
    pub tls_version: Option<String>,
    pub tls_cipher: Option<String>,
    pub envelope_from: String,
    pub envelope_to: String,
    pub ehlo_domain: Option<String>,
    pub raw_message: Vec<u8>,
}

/// An in-memory implementation of [`EmailStore`].
pub struct FakeDb {
    inner: Mutex<Inner>,
}

struct Inner {
    emails: Vec<StoredEmail>,
    next_id: i64,
    /// When `Some(msg)`, the next insert returns an error with this message.
    fail_next: Option<String>,
}

impl FakeDb {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Inner {
                emails: Vec::new(),
                next_id: 1,
                fail_next: None,
            }),
        })
    }

    /// Return a snapshot of all stored emails.
    pub fn emails(&self) -> Vec<StoredEmail> {
        self.inner.lock().unwrap().emails.clone()
    }

    /// Make the next `insert_email` call return an error.
    pub fn fail_next_insert(&self, msg: impl Into<String>) {
        self.inner.lock().unwrap().fail_next = Some(msg.into());
    }
}

#[async_trait]
impl EmailStore for FakeDb {
    async fn insert_email(
        &self,
        remote_addr: IpAddr,
        tls_info: Option<&TlsInfo>,
        envelope_from: &str,
        envelope_to: &str,
        ehlo_domain: Option<&str>,
        raw_message: &[u8],
    ) -> Result<i64> {
        let mut inner = self.inner.lock().unwrap();

        if let Some(msg) = inner.fail_next.take() {
            return Err(anyhow::anyhow!(msg));
        }

        let id = inner.next_id;
        inner.next_id += 1;
        inner.emails.push(StoredEmail {
            remote_addr,
            tls_version: tls_info.map(|t| t.version.clone()),
            tls_cipher: tls_info.map(|t| t.cipher.clone()),
            envelope_from: envelope_from.to_string(),
            envelope_to: envelope_to.to_string(),
            ehlo_domain: ehlo_domain.map(String::from),
            raw_message: raw_message.to_vec(),
        });
        Ok(id)
    }
}
