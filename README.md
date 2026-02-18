# dmarc-smtp-ingest

SMTP ingestion service for DMARC aggregate and forensic reports. Receives emails via SMTP, stores raw messages in PostgreSQL for downstream processing.

## Features

- **SMTP with STARTTLS** — full SMTP server supporting EHLO, STARTTLS, MAIL FROM, RCPT TO, DATA
- **systemd socket activation** — port 25 is bound by systemd, not the application; no `CAP_NET_BIND_SERVICE` needed
- **systemd encrypted credentials** — TLS private key and database connection string are delivered via `LoadCredentialEncrypted`, never stored as regular files
- **Defence-in-depth sandboxing** — Landlock (deny-all filesystem), seccomp-bpf (syscall denylist), and comprehensive systemd unit hardening
- **rustls** — pure-Rust TLS, no OpenSSL dependency
- **Commit-before-250** — SMTP `250 OK` is only sent after the PostgreSQL INSERT commits

## Building

```bash
# Standard build
cargo build --release

# Static build with musl (recommended for deployment)
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

The resulting binary is at `target/release/dmarc-smtp-ingest` (or `target/x86_64-unknown-linux-musl/release/dmarc-smtp-ingest` for the static build).

## Database Setup

```bash
# Create the database and user
sudo -u postgres createuser dmarc_ingest
sudo -u postgres createdb -O dmarc_ingest dmarc

# Apply the schema
psql -U dmarc_ingest -d dmarc -f migrations/001_create_incoming_emails.sql
```

## Deployment

### 1. Install the binary

```bash
sudo install -m 0755 target/release/dmarc-smtp-ingest /usr/local/bin/
```

### 2. Create configuration

```bash
sudo mkdir -p /etc/dmarc-ingest/credentials
sudo cp config.example.toml /etc/dmarc-ingest/config.toml
sudo cp /path/to/cert.pem /etc/dmarc-ingest/cert.pem
# Edit config.toml to set your recipient domains, TLS settings, etc.
```

### 3. Create encrypted credentials

```bash
# Encrypt the TLS private key
sudo systemd-creds encrypt \
    /path/to/private-key.pem \
    /etc/dmarc-ingest/credentials/tls-private-key.cred

# Encrypt the database connection string
echo -n "postgresql://dmarc_ingest:YOUR_PASSWORD@localhost:5432/dmarc" | \
    sudo systemd-creds encrypt - \
    /etc/dmarc-ingest/credentials/database-url.cred
```

### 4. Install systemd units

```bash
sudo cp systemd/dmarc-smtp-ingest.socket /etc/systemd/system/
sudo cp systemd/dmarc-smtp-ingest.service /etc/systemd/system/
sudo systemctl daemon-reload
```

### 5. Start

```bash
# Enable and start the socket (service starts on first connection)
sudo systemctl enable --now dmarc-smtp-ingest.socket

# Check status
sudo systemctl status dmarc-smtp-ingest.socket
sudo systemctl status dmarc-smtp-ingest.service

# View logs
sudo journalctl -u dmarc-smtp-ingest.service -f
```

## Development

For local development without systemd, the service falls back to binding `0.0.0.0:2525`:

```bash
# Set up credentials as plain files (development only)
export CREDENTIALS_DIRECTORY=/tmp/dmarc-creds
mkdir -p "$CREDENTIALS_DIRECTORY"
cp /path/to/private-key.pem "$CREDENTIALS_DIRECTORY/tls-private-key"
echo -n "postgresql://dmarc_ingest:password@localhost:5432/dmarc" > "$CREDENTIALS_DIRECTORY/database-url"

# Run (no sandbox in dev mode to avoid seccomp issues with debugger)
cargo run -- --config config.example.toml
```

### Testing with swaks

```bash
# Send a test email (plaintext)
swaks --to dmarc-reports@example.com \
      --from sender@example.org \
      --server localhost:2525 \
      --body "Test DMARC report"

# Send with STARTTLS
swaks --to dmarc-reports@example.com \
      --from sender@example.org \
      --server localhost:2525 \
      --tls-on-connect
```

## Security Model

The service uses a two-phase architecture:

| Phase | Network | Filesystem | Syscalls |
|---|---|---|---|
| **Init** | Receive listener fd, connect DB | Read config, cert, credentials | Unrestricted |
| **Operational** | Accept on listener, R/W existing fds | None | Strict denylist |

Three independent sandboxing layers are applied after initialisation:

1. **Landlock** — deny-all filesystem ruleset (no rules = no access)
2. **seccomp-bpf** — blocks `socket`, `connect`, `bind`, `execve`, `open`, `fork`, `ptrace`, and more
3. **systemd unit hardening** — `ProtectSystem=strict`, `CapabilityBoundingSet=` (empty), `MemoryDenyWriteExecute=yes`, etc.

## Project Structure

```
├── Cargo.toml
├── config.example.toml
├── migrations/
│   └── 001_create_incoming_emails.sql
├── systemd/
│   ├── dmarc-smtp-ingest.socket
│   └── dmarc-smtp-ingest.service
└── src/
    ├── main.rs           # Entry point, socket activation, lifecycle
    ├── config.rs         # Configuration types (TOML deserialization)
    ├── credentials.rs    # systemd credential loading ($CREDENTIALS_DIRECTORY)
    ├── db.rs             # PostgreSQL connection pool and INSERT
    ├── sandbox.rs        # Landlock + seccomp-bpf application
    ├── tls.rs            # rustls ServerConfig builder
    └── smtp/
        ├── mod.rs
        ├── server.rs     # Accept loop, concurrency/rate limiting
        └── session.rs    # Per-connection SMTP state machine
```

## License

MIT
