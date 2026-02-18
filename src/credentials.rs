use anyhow::{Context, Result};
#[cfg(feature = "systemd")]
use std::path::PathBuf;
use zeroize::Zeroizing;

/// Read a credential by name.
///
/// With the `systemd` feature: looks up `$CREDENTIALS_DIRECTORY/<name>`.
/// Without: reads from the environment variable `DMARC_CRED_<NAME>` (upper-
/// cased, hyphens replaced with underscores), or from a file path given by
/// that variable.
///
/// The returned value is wrapped in `Zeroizing` so it is zeroed on drop.
pub fn load_credential(name: &str) -> Result<Zeroizing<Vec<u8>>> {
    #[cfg(feature = "systemd")]
    {
        load_systemd_credential(name)
    }

    #[cfg(not(feature = "systemd"))]
    {
        load_dev_credential(name)
    }
}

/// Load a credential and interpret it as a UTF-8 string, trimming whitespace.
pub fn load_credential_string(name: &str) -> Result<Zeroizing<String>> {
    let bytes = load_credential(name)?;
    let s = std::str::from_utf8(&bytes)
        .with_context(|| format!("credential '{}' is not valid UTF-8", name))?
        .trim()
        .to_string();
    Ok(Zeroizing::new(s))
}

// ── systemd credential loading ──────────────────────────────────────────

#[cfg(feature = "systemd")]
fn load_systemd_credential(name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let creds_dir = std::env::var("CREDENTIALS_DIRECTORY")
        .context("CREDENTIALS_DIRECTORY not set — is the service running under systemd with LoadCredential?")?;

    let path = PathBuf::from(&creds_dir).join(name);
    let data = std::fs::read(&path)
        .with_context(|| format!("failed to read credential '{}' from {}", name, path.display()))?;

    tracing::info!(credential = name, "loaded systemd credential");
    Ok(Zeroizing::new(data))
}

// ── Development credential loading ──────────────────────────────────────

/// Load a credential for development.
///
/// Looks for an environment variable `DMARC_CRED_<NAME>` (upper-cased,
/// hyphens replaced with underscores).  If the value looks like a file
/// path (starts with `/` or `./`), it reads the file.  Otherwise the
/// value itself is used as the credential.
#[cfg(not(feature = "systemd"))]
fn load_dev_credential(name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let env_name = format!("DMARC_CRED_{}", name.to_uppercase().replace('-', "_"));

    let value = std::env::var(&env_name)
        .with_context(|| format!(
            "credential '{}' not available: set ${} (value or file path)",
            name, env_name
        ))?;

    let data = if value.starts_with('/') || value.starts_with("./") {
        std::fs::read(&value)
            .with_context(|| format!("read credential '{}' from file {}", name, value))?
    } else {
        value.into_bytes()
    };

    tracing::info!(credential = name, source = %env_name, "loaded dev credential");
    Ok(Zeroizing::new(data))
}
