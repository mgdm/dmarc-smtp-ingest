# Test Specification: dmarc-smtp-ingest

## Overview

This document describes the planned unit tests, integration tests, and fuzz targets for the SMTP ingest service. The goal is to cover the core parsing and protocol logic with fast, hermetic unit tests; validate end-to-end SMTP behaviour with integration tests against a real (or mock) TCP socket; and harden the input parsers against adversarial input with fuzzing.

---

## 1. Unit Tests

These live in `#[cfg(test)]` modules inside each source file and require no external services.

### 1.1 `config.rs` — `RecipientsConfig::is_allowed`

| Test | Input | Expected |
|------|-------|----------|
| Exact address match | `dmarc@example.com` in `allowed_addresses` | `true` |
| Exact address match is case-insensitive | `DMARC@EXAMPLE.COM` vs `dmarc@example.com` | `true` |
| Domain match | `anything@dmarc.example.com` in `allowed_domains` | `true` |
| Domain match is case-insensitive | `R@DMARC.EXAMPLE.COM` vs `dmarc.example.com` | `true` |
| Subdomain not matched | `anything@sub.dmarc.example.com` | `false` |
| Address not in either list | `evil@attacker.com` | `false` |
| Empty lists | any address | `false` |
| Address without `@` | `nodomain` | `false` |
| Both lists populated, match via domain | `x@allowed.domain` | `true` |
| Both lists populated, match via address | explicit address | `true` |

### 1.2 `smtp/session.rs` — address parsing

These functions are currently private (`fn parse_mail_from`, `fn parse_rcpt_to`, `fn extract_address`, `fn strip_prefix_ci`). They should be made `pub(crate)` or tested via a test module inside the file.

**`parse_mail_from`**

| Test | Input | Expected |
|------|-------|----------|
| Standard angle-bracket form | `FROM:<sender@example.com>` | `Some("sender@example.com")` |
| Uppercase keyword | `FROM:<a@b.com>` | `Some("a@b.com")` |
| Mixed-case keyword | `from:<a@b.com>` | `Some("a@b.com")` |
| Null sender (bounce) | `FROM:<>` | `Some("")` |
| No angle brackets | `FROM:sender@example.com` | `Some("sender@example.com")` |
| Extra ESMTP parameters ignored | `FROM:<a@b.com> SIZE=1234` | `Some("a@b.com")` |
| Missing `FROM:` prefix | `sender@example.com` | `None` |
| Completely empty | `` | `None` |

**`parse_rcpt_to`**

| Test | Input | Expected |
|------|-------|----------|
| Standard angle-bracket form | `TO:<rcpt@example.com>` | `Some("rcpt@example.com")` |
| Mixed-case keyword | `to:<rcpt@example.com>` | `Some("rcpt@example.com")` |
| No angle brackets | `TO:rcpt@example.com` | `Some("rcpt@example.com")` |
| Missing `TO:` prefix | `rcpt@example.com` | `None` |

**`extract_address`**

| Test | Input | Expected |
|------|-------|----------|
| Angle-bracket, no spaces | `<a@b.com>` | `Some("a@b.com")` |
| Angle-bracket, leading spaces | `  <a@b.com>` | `Some("a@b.com")` |
| Unclosed bracket | `<a@b.com` | `None` |
| No bracket, plain address | `a@b.com` | `Some("a@b.com")` |
| Whitespace only | `   ` | `None` |
| Empty string | `` | `None` |

**`split_command`**

| Test | Input | Expected |
|------|-------|----------|
| Command with argument | `EHLO mail.example.com` | `("EHLO", "mail.example.com")` |
| Command only | `QUIT` | `("QUIT", "")` |
| Lowercase normalised to uppercase | `ehlo mail.example.com` | `("EHLO", "mail.example.com")` |
| Leading spaces in argument stripped | `MAIL  FROM:<a@b.com>` | `("MAIL", "FROM:<a@b.com>")` |

### 1.3 `smtp/session.rs` — `read_data` (dot-stuffing and size limit)

`read_data` takes a `BufReader` so it can be tested by passing a `std::io::Cursor`-backed reader wrapped in `tokio::io::BufReader`.

| Test | Input bytes | Expected |
|------|-------------|----------|
| Simple message, correct terminator | `"Hello\r\n.\r\n"` | `Ok(b"Hello\r\n")` |
| Dot-stuffed line (`..`) de-stuffed | `"..leading dot\r\n.\r\n"` | `Ok(b".leading dot\r\n")` |
| Multiple dot-stuffed lines | `"..a\r\n..b\r\n.\r\n"` | `Ok(b".a\r\n.b\r\n")` |
| Solitary `.` line terminates | `"body\r\n.\r\n"` | `Ok(b"body\r\n")` |
| Exceeds `max_size` | body > `max_size` before `.` | `Err(DataError::TooLarge)` |
| EOF before terminator | stream closes mid-body | `Err(DataError::Io(_))` |
| Timeout (use a very short `data_timeout` and a reader that blocks) | reader never yields | `Err(DataError::Timeout)` |
| Empty message | `".\r\n"` | `Ok(b"")` |

### 1.4 TOML config parsing

Test that `Config` deserialises correctly from TOML strings (no file I/O needed).

| Test | TOML | Expected |
|------|------|----------|
| Full config with all fields | `config.example.toml` contents | all fields parsed correctly |
| Defaults applied when optional fields absent | minimal TOML with only required fields | default values used |
| Invalid `min_version` value | `min_version = "1.0"` | parse succeeds (validation happens later) |

---

## 2. Integration Tests

These live in `tests/` and spin up an actual TCP listener on a random loopback port. They drive the SMTP server with a simple async TCP client (no TLS upgrade needed for the plaintext command path; a self-signed certificate will be generated for the TLS path).

### 2.1 Infrastructure helpers

- **`SmtpTestServer`** — builds a minimal `SessionConfig` and `TlsConfig`, binds a `TcpListener` on `127.0.0.1:0`, spawns `session::handle_session` for each accepted connection using a mock DB (see below), and returns the bound address.
- **`MockDb`** — replaces `db::insert_email` with an in-memory sink that records calls and returns sequential IDs. Can be injected by making the DB pool behind a trait or by using a test feature flag that replaces the pool with a channel-based fake.
- **`SmtpClient`** — thin async TCP client that reads SMTP response lines and writes commands. Helper methods: `read_greeting`, `send_line`, `read_response`, `send_ehlo`, `send_mail_from`, `send_rcpt_to`, `send_data`, `send_quit`.
- **Self-signed cert** — generated once with `rcgen` in a `once_cell::sync::Lazy` for TLS tests.

> **Note on DB abstraction**: The current code calls `db::insert_email` directly. The cleanest way to make this testable without a real Postgres is to extract a `trait EmailStore` and inject it. The integration tests can provide an in-memory implementation. If the trait refactor is out of scope, the integration tests that require a DB insert can use a real PostgreSQL instance via `docker-compose` in CI and skip otherwise (using `#[ignore]`).

### 2.2 Greeting and EHLO

| Test | Steps | Expected |
|------|-------|----------|
| Server sends 220 banner on connect | connect | `220 <hostname> ESMTP …` |
| EHLO accepted | `EHLO client.test` | multi-line 250 with SIZE, 8BITMIME, STARTTLS |
| EHLO resets transaction | MAIL FROM → EHLO → MAIL FROM | second MAIL FROM accepted (first was reset) |
| HELO accepted | `HELO client.test` | `250 <hostname> Hello client.test` |
| HELO resets transaction | same as above | same |
| EHLO with empty arg | `EHLO ` | 250 (server accepts; arg is empty string) |

### 2.3 MAIL FROM / RCPT TO sequencing

| Test | Steps | Expected |
|------|-------|----------|
| MAIL before EHLO rejected | MAIL FROM | `503 5.5.1 Send EHLO/HELO first` |
| RCPT before MAIL rejected | EHLO → RCPT TO | `503 5.5.1 Send MAIL FROM first` |
| Nested MAIL rejected | EHLO → MAIL → MAIL | `503 5.5.1 Nested MAIL command` |
| Second RCPT rejected | EHLO → MAIL → RCPT → RCPT | `452 4.5.3 Only one recipient accepted` |
| Valid MAIL + RCPT sequence | EHLO → MAIL FROM → RCPT TO | `250` for each |
| MAIL FROM with null sender | `MAIL FROM:<>` | `250 2.1.0 OK` |
| RCPT TO allowed address | RCPT TO with address in `allowed_addresses` | `250 2.1.5 OK` |
| RCPT TO allowed domain | RCPT TO with address `@allowed_domain` | `250 2.1.5 OK` |
| RCPT TO rejected address | RCPT TO with unlisted address | `550 5.1.1 Recipient not accepted` |
| DATA before RCPT rejected | EHLO → MAIL → DATA | `503 5.5.1 Send RCPT TO first` |

### 2.4 DATA command

| Test | Steps | Expected |
|------|-------|----------|
| Successful message accepted | full sequence → `.\r\n` | `250 2.0.0 OK, message <id> accepted` |
| RSET clears transaction | MAIL → RCPT → RSET → DATA | `503` (no RCPT) |
| Message too large | DATA body > `max_message_size` | `552 5.3.4 Message exceeds …` |
| Dot-unstuffing preserved in DB | DATA with `..` lines | stored body starts with single `.` |
| Multiple messages in one session | full sequence × 2 | both accepted with different IDs |
| DB error returns 4xx | DB fails on insert | `450 4.3.2 Temporary database error` |

### 2.5 TLS (STARTTLS)

These require the self-signed cert and a rustls client configured to trust it.

| Test | Steps | Expected |
|------|-------|----------|
| STARTTLS before EHLO rejected | STARTTLS | `503 5.5.1 Send EHLO first` |
| STARTTLS succeeds | EHLO → STARTTLS | `220 2.0.0 Ready to start TLS`, then TLS handshake succeeds |
| Post-TLS STARTTLS rejected | … → STARTTLS → (TLS) → STARTTLS | `503 5.5.1 TLS already active` |
| Post-TLS EHLO does not advertise STARTTLS | EHLO in TLS phase | 250 lines do not include `STARTTLS` |
| Full message delivered over TLS | EHLO → STARTTLS → EHLO → MAIL → RCPT → DATA | `250 2.0.0 OK …` |
| `tls_require = true`: MAIL before STARTTLS rejected | EHLO → MAIL (no TLS) | `530 5.7.0 Must issue STARTTLS first` |

### 2.6 Misc commands

| Test | Steps | Expected |
|------|-------|----------|
| NOOP always accepted | NOOP | `250 2.0.0 OK` |
| RSET always accepted | RSET | `250 2.0.0 OK` |
| QUIT closes connection | QUIT | `221 2.0.0 <hostname> closing connection`, server closes |
| VRFY rejected | VRFY user | `252 2.5.1 Cannot VRFY/EXPN` |
| EXPN rejected | EXPN list | `252 2.5.1 Cannot VRFY/EXPN` |

### 2.7 Abuse / limit enforcement

| Test | Steps | Expected |
|------|-------|----------|
| Too many invalid commands | send `max_invalid_commands` unknown commands | `421 4.7.0 Too many unrecognised commands, closing` |
| Too many commands without MAIL | 21+ NOOP commands without any MAIL | `421 4.7.0 Too many commands, closing` |
| Idle timeout | connect, send nothing for longer than `connection_idle_timeout` | `421 4.4.2 Idle timeout, closing` |
| DATA timeout | begin DATA, then stop sending for longer than `data_timeout` | `421 4.4.2 DATA timeout` |

### 2.8 Concurrency (server-level)

These tests interact with `smtp::server::run` rather than `session::handle_session` directly.

| Test | Steps | Expected |
|------|-------|----------|
| Connections beyond `max_concurrent_connections` are rejected | open N+1 simultaneous connections | (N+1)th connection receives `421 4.7.0 Too many connections` |
| Rate limit enforced per IP | open more than `rate_limit_per_ip` connections within 1 second from same IP | excess connections dropped |
| Graceful shutdown drains in-flight sessions | send shutdown signal while session in progress | server stops accepting; in-flight session completes |

---

## 3. Fuzz Targets

Fuzz targets live in `fuzz/fuzz_targets/` and use `cargo-fuzz` with `libFuzzer`. Run them with:

```
cargo fuzz run <target_name>
```

### 3.1 `fuzz_address_parsing`

Feed arbitrary bytes to `parse_mail_from` and `parse_rcpt_to`. Assert that neither function panics and that if they return `Some(addr)`, `addr` is valid UTF-8 and does not contain `>`.

```rust
// fuzz/fuzz_targets/fuzz_address_parsing.rs
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = dmarc_smtp_ingest::smtp::session::parse_mail_from(s);
        let _ = dmarc_smtp_ingest::smtp::session::parse_rcpt_to(s);
    }
});
```

### 3.2 `fuzz_split_command`

Feed arbitrary bytes to `split_command`. Assert no panic and that the returned command string is ASCII uppercase.

### 3.3 `fuzz_read_data`

Construct a `tokio::io::BufReader` from the fuzz input bytes and drive `read_data` with a fixed small `max_size` and a generous timeout. Assert that the function returns without panicking and that:
- `Ok(body)` implies `body.len() <= max_size`
- The function always terminates (no infinite loops on crafted input)

Because `read_data` is async, use `tokio::runtime::Builder::new_current_thread().build()` inside the fuzz target.

### 3.4 `fuzz_recipients_config`

Generate a random `RecipientsConfig` (arbitrary `allowed_addresses` and `allowed_domains` lists) and feed arbitrary strings as recipient addresses. Assert no panic.

### 3.5 `fuzz_toml_config`

Feed arbitrary bytes to the TOML deserialiser for `Config`. Assert no panic (only non-panic errors are acceptable).

---

## 4. Implementation Notes

### Making private functions testable

Several key functions (`parse_mail_from`, `parse_rcpt_to`, `extract_address`, `split_command`, `read_data`) are private to `smtp/session.rs`. Options:

1. **`pub(crate)` + inner test module** — the simplest change; add `#[cfg(test)] pub(crate)` to the functions and test them in a `mod tests { ... }` block inside the same file.
2. **Separate parsing module** — move the parsing helpers to `smtp/parse.rs` with `pub(crate)` visibility so they can be reached from `tests/`.

Option 1 is recommended for minimal diff.

### DB abstraction for integration tests

Extract a `trait EmailStore`:

```rust
#[async_trait::async_trait]
pub trait EmailStore: Send + Sync {
    async fn insert_email(&self, ...) -> anyhow::Result<i64>;
}
```

Provide a `PgEmailStore` wrapping the deadpool `Pool` for production, and an `InMemoryEmailStore` (backed by a `Mutex<Vec<...>>`) for tests.

### Test helpers crate

Consider a `tests/helpers/mod.rs` with:
- `spawn_server(cfg) -> (SocketAddr, JoinHandle<...>)` — starts server on `127.0.0.1:0`
- `SmtpClient::connect(addr) -> SmtpClient`
- `gen_self_signed_tls() -> (ServerConfig, ClientConfig)` — generates a self-signed cert+key pair with `rcgen` at test time

### CI

```yaml
# .github/workflows/test.yml (sketch)
- name: Unit tests
  run: cargo test

- name: Integration tests (with Postgres)
  run: docker compose up -d postgres && cargo test --test '*' -- --include-ignored

- name: Fuzz (short smoke run)
  run: cargo fuzz run fuzz_address_parsing -- -max_total_time=30
```

---

## 5. Coverage Goals

| Area | Target |
|------|--------|
| `config::RecipientsConfig::is_allowed` | 100% branch coverage |
| Address parsing helpers | 100% branch coverage |
| `read_data` (dot-stuffing, size, timeout) | 100% branch coverage |
| SMTP command state machine (unit) | all state transitions |
| SMTP session (integration) | happy path + all error responses |
| DB insert error path | mocked via `InMemoryEmailStore` |
| Rate limiting / concurrency limits | integration tests |
| Fuzz targets | no panics on arbitrary input |
