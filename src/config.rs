use serde::Deserialize;

/// Top-level configuration, loaded from TOML.
#[derive(Debug, Deserialize)]
pub struct Config {
    pub smtp: SmtpConfig,
    pub tls: TlsConfig,
    pub database: DatabaseConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
}

#[derive(Debug, Deserialize)]
pub struct SmtpConfig {
    /// Maximum message size in bytes (default 25 MiB).
    #[serde(default = "default_max_message_size")]
    pub max_message_size: usize,
    /// Maximum concurrent connections (default 100).
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent_connections: usize,
    /// Idle timeout in seconds (default 60).
    #[serde(default = "default_idle_timeout")]
    pub connection_idle_timeout_secs: u64,
    /// DATA phase timeout in seconds (default 300).
    #[serde(default = "default_data_timeout")]
    pub data_timeout_secs: u64,
    /// Max invalid commands before disconnect (default 3).
    #[serde(default = "default_max_invalid")]
    pub max_invalid_commands: usize,
    /// Per-IP rate limit: connections per second (default 10).
    #[serde(default = "default_rate_limit")]
    pub rate_limit_per_ip: u32,
    /// Recipient filtering.
    pub recipients: RecipientsConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RecipientsConfig {
    /// Exact email addresses accepted.
    #[serde(default)]
    pub allowed_addresses: Vec<String>,
    /// Domains accepted (any address @domain is accepted).
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct TlsConfig {
    /// Path to PEM certificate chain (public, read from filesystem).
    pub cert_path: String,
    /// Name of the systemd credential containing the PEM private key.
    #[serde(default = "default_key_credential")]
    pub key_credential: String,
    /// Minimum TLS version ("1.2" or "1.3").
    #[serde(default = "default_tls_min_version")]
    pub min_version: String,
    /// If true, reject connections that don't upgrade to TLS.
    #[serde(default)]
    pub require: bool,
}

#[derive(Debug, Deserialize)]
pub struct DatabaseConfig {
    /// Name of the systemd credential containing the PostgreSQL connection string.
    #[serde(default = "default_db_credential")]
    pub url_credential: String,
    /// Connection pool size.
    #[serde(default = "default_pool_size")]
    pub pool_size: usize,
    /// Connect timeout in seconds.
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout_secs: u64,
    /// Statement timeout in seconds.
    #[serde(default = "default_statement_timeout")]
    pub statement_timeout_secs: u64,
}

#[derive(Debug, Deserialize)]
pub struct LoggingConfig {
    /// Log level: trace, debug, info, warn, error.
    #[serde(default = "default_log_level")]
    pub level: String,
    /// Log format: json or pretty.
    #[serde(default = "default_log_format")]
    pub format: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            format: default_log_format(),
        }
    }
}

impl RecipientsConfig {
    /// Check whether a recipient address is accepted.
    pub fn is_allowed(&self, address: &str) -> bool {
        let addr_lower = address.to_lowercase();

        // Check exact addresses.
        if self
            .allowed_addresses
            .iter()
            .any(|a| a.to_lowercase() == addr_lower)
        {
            return true;
        }

        // Check domain.
        if let Some(domain) = addr_lower.split('@').nth(1) {
            if self
                .allowed_domains
                .iter()
                .any(|d| d.to_lowercase() == domain)
            {
                return true;
            }
        }

        false
    }
}

// ── Defaults ────────────────────────────────────────────────────────────

fn default_max_message_size() -> usize {
    25 * 1024 * 1024
}
fn default_max_concurrent() -> usize {
    100
}
fn default_idle_timeout() -> u64 {
    60
}
fn default_data_timeout() -> u64 {
    300
}
fn default_max_invalid() -> usize {
    3
}
fn default_rate_limit() -> u32 {
    10
}
fn default_key_credential() -> String {
    "tls-private-key".into()
}
fn default_tls_min_version() -> String {
    "1.2".into()
}
fn default_db_credential() -> String {
    "database-url".into()
}
fn default_pool_size() -> usize {
    20
}
fn default_connect_timeout() -> u64 {
    5
}
fn default_statement_timeout() -> u64 {
    10
}
fn default_log_level() -> String {
    "info".into()
}
fn default_log_format() -> String {
    "json".into()
}
