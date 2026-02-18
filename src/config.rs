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

// ── Tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn make_recipients(addresses: &[&str], domains: &[&str]) -> RecipientsConfig {
        RecipientsConfig {
            allowed_addresses: addresses.iter().map(|s| s.to_string()).collect(),
            allowed_domains: domains.iter().map(|s| s.to_string()).collect(),
        }
    }

    // ── RecipientsConfig::is_allowed ─────────────────────────────────────

    #[test]
    fn exact_address_match() {
        let r = make_recipients(&["dmarc@example.com"], &[]);
        assert!(r.is_allowed("dmarc@example.com"));
    }

    #[test]
    fn exact_address_match_case_insensitive() {
        let r = make_recipients(&["dmarc@example.com"], &[]);
        assert!(r.is_allowed("DMARC@EXAMPLE.COM"));
        assert!(r.is_allowed("Dmarc@Example.Com"));
    }

    #[test]
    fn domain_match() {
        let r = make_recipients(&[], &["dmarc.example.com"]);
        assert!(r.is_allowed("anything@dmarc.example.com"));
        assert!(r.is_allowed("reports@dmarc.example.com"));
    }

    #[test]
    fn domain_match_case_insensitive() {
        let r = make_recipients(&[], &["dmarc.example.com"]);
        assert!(r.is_allowed("R@DMARC.EXAMPLE.COM"));
    }

    #[test]
    fn subdomain_not_matched() {
        let r = make_recipients(&[], &["dmarc.example.com"]);
        assert!(!r.is_allowed("anything@sub.dmarc.example.com"));
    }

    #[test]
    fn address_not_in_either_list() {
        let r = make_recipients(&["good@example.com"], &["example.com"]);
        assert!(!r.is_allowed("evil@attacker.com"));
    }

    #[test]
    fn empty_lists() {
        let r = make_recipients(&[], &[]);
        assert!(!r.is_allowed("anything@example.com"));
    }

    #[test]
    fn address_without_at_sign() {
        let r = make_recipients(&[], &["example.com"]);
        assert!(!r.is_allowed("nodomain"));
    }

    #[test]
    fn match_via_domain_when_both_lists_populated() {
        let r = make_recipients(&["exact@example.com"], &["allowed.domain"]);
        assert!(r.is_allowed("x@allowed.domain"));
    }

    #[test]
    fn match_via_address_when_both_lists_populated() {
        let r = make_recipients(&["exact@example.com"], &["allowed.domain"]);
        assert!(r.is_allowed("exact@example.com"));
    }

    #[test]
    fn no_false_positive_on_address_prefix() {
        // "dmarc@example.com" in list should not match "xdmarc@example.com"
        let r = make_recipients(&["dmarc@example.com"], &[]);
        assert!(!r.is_allowed("xdmarc@example.com"));
    }

    // ── Config TOML parsing ──────────────────────────────────────────────

    #[test]
    fn parse_full_config() {
        let toml = r#"
[smtp]
max_message_size = 1048576
max_concurrent_connections = 50
connection_idle_timeout_secs = 30
data_timeout_secs = 120
max_invalid_commands = 5
rate_limit_per_ip = 5

[smtp.recipients]
allowed_addresses = ["reports@example.com"]
allowed_domains = ["dmarc.example.com"]

[tls]
cert_path = "/etc/cert.pem"
key_credential = "my-tls-key"
min_version = "1.3"
require = true

[database]
url_credential = "my-db-url"
pool_size = 10
connect_timeout_secs = 3
statement_timeout_secs = 7

[logging]
level = "debug"
format = "pretty"
"#;
        let config: Config = toml::from_str(toml).expect("config should parse");
        assert_eq!(config.smtp.max_message_size, 1048576);
        assert_eq!(config.smtp.max_concurrent_connections, 50);
        assert_eq!(config.smtp.connection_idle_timeout_secs, 30);
        assert_eq!(config.smtp.data_timeout_secs, 120);
        assert_eq!(config.smtp.max_invalid_commands, 5);
        assert_eq!(config.smtp.rate_limit_per_ip, 5);
        assert_eq!(config.smtp.recipients.allowed_addresses, vec!["reports@example.com"]);
        assert_eq!(config.smtp.recipients.allowed_domains, vec!["dmarc.example.com"]);
        assert_eq!(config.tls.cert_path, "/etc/cert.pem");
        assert_eq!(config.tls.key_credential, "my-tls-key");
        assert_eq!(config.tls.min_version, "1.3");
        assert!(config.tls.require);
        assert_eq!(config.database.url_credential, "my-db-url");
        assert_eq!(config.database.pool_size, 10);
        assert_eq!(config.database.connect_timeout_secs, 3);
        assert_eq!(config.database.statement_timeout_secs, 7);
        assert_eq!(config.logging.level, "debug");
        assert_eq!(config.logging.format, "pretty");
    }

    #[test]
    fn parse_minimal_config_uses_defaults() {
        let toml = r#"
[smtp.recipients]
allowed_addresses = ["r@example.com"]

[tls]
cert_path = "/etc/cert.pem"

[database]
"#;
        let config: Config = toml::from_str(toml).expect("minimal config should parse");
        assert_eq!(config.smtp.max_message_size, 25 * 1024 * 1024);
        assert_eq!(config.smtp.max_concurrent_connections, 100);
        assert_eq!(config.smtp.connection_idle_timeout_secs, 60);
        assert_eq!(config.smtp.data_timeout_secs, 300);
        assert_eq!(config.smtp.max_invalid_commands, 3);
        assert_eq!(config.smtp.rate_limit_per_ip, 10);
        assert_eq!(config.tls.key_credential, "tls-private-key");
        assert_eq!(config.tls.min_version, "1.2");
        assert!(!config.tls.require);
        assert_eq!(config.database.url_credential, "database-url");
        assert_eq!(config.database.pool_size, 20);
        assert_eq!(config.database.connect_timeout_secs, 5);
        assert_eq!(config.database.statement_timeout_secs, 10);
        assert_eq!(config.logging.level, "info");
        assert_eq!(config.logging.format, "json");
    }

    #[test]
    fn parse_config_with_empty_recipient_lists() {
        let toml = r#"
[smtp.recipients]

[tls]
cert_path = "/etc/cert.pem"

[database]
"#;
        let config: Config = toml::from_str(toml).expect("empty recipients should parse");
        assert!(config.smtp.recipients.allowed_addresses.is_empty());
        assert!(config.smtp.recipients.allowed_domains.is_empty());
    }
}
