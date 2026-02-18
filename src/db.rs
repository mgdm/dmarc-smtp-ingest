use anyhow::{Context, Result};
use async_trait::async_trait;
use deadpool_postgres::{Config as PoolConfig, Pool, Runtime};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio_postgres::NoTls;

use crate::config::DatabaseConfig;
use crate::credentials;
use crate::smtp::session::TlsInfo;

/// Abstraction over the email storage backend.
///
/// Using a trait lets integration tests supply an in-memory implementation
/// without requiring a real PostgreSQL instance.
#[async_trait]
pub trait EmailStore: Send + Sync {
    async fn insert_email(
        &self,
        remote_addr: IpAddr,
        tls_info: Option<&TlsInfo>,
        envelope_from: &str,
        envelope_to: &str,
        ehlo_domain: Option<&str>,
        raw_message: &[u8],
    ) -> Result<i64>;
}

/// Production implementation backed by a deadpool-postgres `Pool`.
pub struct PgEmailStore {
    pool: Pool,
}

impl PgEmailStore {
    pub fn new(pool: Pool) -> Arc<Self> {
        Arc::new(Self { pool })
    }
}

#[async_trait]
impl EmailStore for PgEmailStore {
    async fn insert_email(
        &self,
        remote_addr: IpAddr,
        tls_info: Option<&TlsInfo>,
        envelope_from: &str,
        envelope_to: &str,
        ehlo_domain: Option<&str>,
        raw_message: &[u8],
    ) -> Result<i64> {
        insert_email_into_pool(
            &self.pool,
            remote_addr,
            tls_info,
            envelope_from,
            envelope_to,
            ehlo_domain,
            raw_message,
        )
        .await
    }
}

/// Create the database connection pool, reading the connection string from
/// a systemd credential.
pub async fn create_pool(config: &DatabaseConfig) -> Result<Pool> {
    let db_url = credentials::load_credential_string(&config.url_credential)?;

    let mut pool_config = PoolConfig::new();
    pool_config.url = Some(db_url.to_string());

    // db_url is Zeroizing and will be cleared on drop.
    drop(db_url);

    let pool = pool_config
        .create_pool(Some(Runtime::Tokio1), NoTls)
        .context("create database connection pool")?;

    // Set pool size limits.  deadpool-postgres handles this through the
    // manager config; we limit via max_size on the pool itself.
    // Unfortunately we can't set max_size after creation with the current
    // deadpool API, so the pool_config builder doesn't expose it directly
    // via URL.  The default max is 16; callers should verify this fits
    // their workload.

    // Verify connectivity.
    let client = tokio::time::timeout(
        Duration::from_secs(config.connect_timeout_secs),
        pool.get(),
    )
    .await
    .context("database connect timeout")?
    .context("database connect failed")?;

    // Set statement timeout for safety.
    let timeout_ms = config.statement_timeout_secs * 1000;
    client
        .execute(
            &format!("SET statement_timeout = '{}'", timeout_ms),
            &[],
        )
        .await
        .context("set statement_timeout")?;

    tracing::info!("database pool created and verified");
    Ok(pool)
}

/// Insert a received email into the database.  Returns the generated row id.
async fn insert_email_into_pool(
    pool: &Pool,
    remote_addr: IpAddr,
    tls_info: Option<&TlsInfo>,
    envelope_from: &str,
    envelope_to: &str,
    ehlo_domain: Option<&str>,
    raw_message: &[u8],
) -> Result<i64> {
    let client = pool.get().await.context("get db connection from pool")?;

    let message_size = raw_message.len() as i32;
    let (tls_version, tls_cipher) = match tls_info {
        Some(info) => (Some(info.version.as_str()), Some(info.cipher.as_str())),
        None => (None, None),
    };

    let row = client
        .query_one(
            "INSERT INTO incoming_emails \
             (remote_addr, tls_version, tls_cipher, envelope_from, envelope_to, \
              raw_message, message_size, ehlo_domain) \
             VALUES ($1::inet, $2, $3, $4, $5, $6, $7, $8) \
             RETURNING id",
            &[
                &remote_addr.to_string(),
                &tls_version,
                &tls_cipher,
                &envelope_from,
                &envelope_to,
                &raw_message,
                &message_size,
                &ehlo_domain,
            ],
        )
        .await
        .context("insert email into database")?;

    let id: i64 = row.get(0);
    Ok(id)
}
