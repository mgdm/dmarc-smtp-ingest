//! Per-connection SMTP session state machine.
//!
//! Handles EHLO/HELO, STARTTLS, MAIL FROM, RCPT TO, DATA, RSET, NOOP, QUIT.
//! Stores accepted messages into PostgreSQL.

use anyhow::Result;
use deadpool_postgres::Pool;
use rustls::ServerConfig;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::config::RecipientsConfig;
use crate::db;

/// Metadata about the negotiated TLS session, stored with the email.
#[derive(Debug, Clone)]
pub struct TlsInfo {
    pub version: String,
    pub cipher: String,
}

/// Session-level configuration (extracted from the global config at startup).
#[derive(Clone)]
pub struct SessionConfig {
    pub hostname: String,
    pub max_message_size: usize,
    pub max_invalid_commands: usize,
    pub connection_idle_timeout: Duration,
    pub data_timeout: Duration,
    pub tls_require: bool,
    pub recipients: Arc<RecipientsConfig>,
}

/// Per-transaction state (reset after each message or RSET).
struct Transaction {
    mail_from: Option<String>,
    rcpt_to: Option<String>,
}

impl Transaction {
    fn new() -> Self {
        Self { mail_from: None, rcpt_to: None }
    }
    fn reset(&mut self) {
        self.mail_from = None;
        self.rcpt_to = None;
    }
}

// ═══════════════════════════════════════════════════════════════════════
//  Public entry point
// ═══════════════════════════════════════════════════════════════════════

/// Handle a complete SMTP session on an accepted TCP connection.
pub async fn handle_session(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    session_config: SessionConfig,
    tls_config: Arc<ServerConfig>,
    db_pool: Pool,
) {
    let conn_id = conn_id_short();
    tracing::info!(%conn_id, %peer, "connection accepted");

    let result = run_plaintext_phase(stream, peer, &session_config, &tls_config, &db_pool).await;

    if let Err(e) = &result {
        tracing::warn!(%conn_id, %peer, error = %e, "session ended with error");
    }
    tracing::info!(%conn_id, %peer, "connection closed");
}

// ═══════════════════════════════════════════════════════════════════════
//  Plaintext phase (pre-STARTTLS)
// ═══════════════════════════════════════════════════════════════════════

async fn run_plaintext_phase(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    cfg: &SessionConfig,
    tls_config: &Arc<ServerConfig>,
    db_pool: &Pool,
) -> Result<()> {
    // We borrow the TcpStream for async read/write.  If STARTTLS is
    // requested we need to hand ownership of the TcpStream to the TLS
    // acceptor, so we use a slightly different approach: we operate on
    // the stream directly via tokio::io::split for the plaintext phase.
    let (rd, wr) = tokio::io::split(stream);
    let mut reader = BufReader::new(rd);
    let mut writer = wr;

    send(&mut writer, &format!("220 {} ESMTP DMARC Ingest Service", cfg.hostname)).await?;

    let mut txn = Transaction::new();
    let mut ehlo_domain: Option<String> = None;
    let mut invalid_count: usize = 0;
    let mut command_count: usize = 0;

    loop {
        let line = match read_line_timeout(&mut reader, cfg.connection_idle_timeout).await {
            ReadResult::Line(l) => l,
            ReadResult::Eof => return Ok(()),
            ReadResult::Timeout => {
                send(&mut writer, "421 4.4.2 Idle timeout, closing").await.ok();
                return Ok(());
            }
            ReadResult::Error(e) => {
                tracing::debug!(error = %e, "read error");
                return Ok(());
            }
        };

        if line.is_empty() { continue; }
        command_count += 1;

        let (cmd, arg) = split_command(&line);

        match cmd.as_str() {
            "EHLO" => {
                ehlo_domain = Some(arg.to_string());
                txn.reset();
                send(&mut writer, &format!("250-{} Hello {}", cfg.hostname, arg)).await?;
                send(&mut writer, &format!("250-SIZE {}", cfg.max_message_size)).await?;
                send(&mut writer, "250-8BITMIME").await?;
                send(&mut writer, "250 STARTTLS").await?;
            }
            "HELO" => {
                ehlo_domain = Some(arg.to_string());
                txn.reset();
                send(&mut writer, &format!("250 {} Hello {}", cfg.hostname, arg)).await?;
            }

            "STARTTLS" => {
                if ehlo_domain.is_none() {
                    send(&mut writer, "503 5.5.1 Send EHLO first").await?;
                    continue;
                }
                send(&mut writer, "220 2.0.0 Ready to start TLS").await?;

                // Reunite the split halves to get the TcpStream back.
                let tcp_stream = reader.into_inner().unsplit(writer);

                let acceptor = TlsAcceptor::from(tls_config.clone());
                let tls_stream = match acceptor.accept(tcp_stream).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "TLS handshake failed");
                        return Ok(());
                    }
                };

                let (_, server_conn) = tls_stream.get_ref();
                let tls_info = TlsInfo {
                    version: server_conn
                        .protocol_version()
                        .map(|v| format!("{:?}", v))
                        .unwrap_or_else(|| "unknown".into()),
                    cipher: server_conn
                        .negotiated_cipher_suite()
                        .map(|c| format!("{:?}", c.suite()))
                        .unwrap_or_else(|| "unknown".into()),
                };

                tracing::info!(
                    tls_version = %tls_info.version,
                    tls_cipher = %tls_info.cipher,
                    "STARTTLS upgrade complete"
                );

                return run_tls_phase(tls_stream, peer, cfg, db_pool, &tls_info).await;
            }

            "MAIL" => {
                if ehlo_domain.is_none() {
                    send(&mut writer, "503 5.5.1 Send EHLO/HELO first").await?;
                    continue;
                }
                if cfg.tls_require {
                    send(&mut writer, "530 5.7.0 Must issue STARTTLS first").await?;
                    continue;
                }
                handle_mail(arg, &mut txn, &mut writer).await?;
            }
            "RCPT" => handle_rcpt(arg, &mut txn, &cfg.recipients, &mut writer).await?,
            "DATA" => {
                if txn.rcpt_to.is_none() {
                    send(&mut writer, "503 5.5.1 Send RCPT TO first").await?;
                    continue;
                }
                let done = handle_data(
                    &mut reader, &mut writer, &txn, ehlo_domain.as_deref(),
                    peer, None, cfg, db_pool,
                ).await?;
                txn.reset();
                if done { return Ok(()); }
            }
            "RSET" => { txn.reset(); send(&mut writer, "250 2.0.0 OK").await?; }
            "NOOP" => { send(&mut writer, "250 2.0.0 OK").await?; }
            "QUIT" => {
                send(&mut writer, &format!("221 2.0.0 {} closing connection", cfg.hostname)).await.ok();
                return Ok(());
            }
            "VRFY" | "EXPN" => {
                send(&mut writer, "252 2.5.1 Cannot VRFY/EXPN").await?;
            }
            _ => {
                invalid_count += 1;
                if invalid_count >= cfg.max_invalid_commands {
                    send(&mut writer, "421 4.7.0 Too many unrecognised commands, closing").await.ok();
                    return Ok(());
                }
                send(&mut writer, "502 5.5.1 Command not implemented").await?;
            }
        }

        if txn.mail_from.is_none() && command_count > 20 {
            send(&mut writer, "421 4.7.0 Too many commands, closing").await.ok();
            return Ok(());
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
//  TLS phase (post-STARTTLS)
// ═══════════════════════════════════════════════════════════════════════

async fn run_tls_phase(
    tls_stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    peer: SocketAddr,
    cfg: &SessionConfig,
    db_pool: &Pool,
    tls_info: &TlsInfo,
) -> Result<()> {
    let (rd, wr) = tokio::io::split(tls_stream);
    let mut reader = BufReader::new(rd);
    let mut writer = wr;

    let mut txn = Transaction::new();
    let mut ehlo_domain: Option<String> = None;
    let mut invalid_count: usize = 0;
    let mut command_count: usize = 0;

    loop {
        let line = match read_line_timeout(&mut reader, cfg.connection_idle_timeout).await {
            ReadResult::Line(l) => l,
            ReadResult::Eof => return Ok(()),
            ReadResult::Timeout => {
                send(&mut writer, "421 4.4.2 Idle timeout").await.ok();
                return Ok(());
            }
            ReadResult::Error(e) => {
                tracing::debug!(error = %e, "read error (TLS)");
                return Ok(());
            }
        };

        if line.is_empty() { continue; }
        command_count += 1;

        let (cmd, arg) = split_command(&line);

        match cmd.as_str() {
            "EHLO" => {
                ehlo_domain = Some(arg.to_string());
                txn.reset();
                send(&mut writer, &format!("250-{} Hello {}", cfg.hostname, arg)).await?;
                send(&mut writer, &format!("250-SIZE {}", cfg.max_message_size)).await?;
                send(&mut writer, "250 8BITMIME").await?;
                // STARTTLS not advertised — already active.
            }
            "HELO" => {
                ehlo_domain = Some(arg.to_string());
                txn.reset();
                send(&mut writer, &format!("250 {} Hello {}", cfg.hostname, arg)).await?;
            }
            "STARTTLS" => {
                send(&mut writer, "503 5.5.1 TLS already active").await?;
            }
            "MAIL" => {
                if ehlo_domain.is_none() {
                    send(&mut writer, "503 5.5.1 Send EHLO/HELO first").await?;
                    continue;
                }
                handle_mail(arg, &mut txn, &mut writer).await?;
            }
            "RCPT" => handle_rcpt(arg, &mut txn, &cfg.recipients, &mut writer).await?,
            "DATA" => {
                if txn.rcpt_to.is_none() {
                    send(&mut writer, "503 5.5.1 Send RCPT TO first").await?;
                    continue;
                }
                let done = handle_data(
                    &mut reader, &mut writer, &txn, ehlo_domain.as_deref(),
                    peer, Some(tls_info), cfg, db_pool,
                ).await?;
                txn.reset();
                if done { return Ok(()); }
            }
            "RSET" => { txn.reset(); send(&mut writer, "250 2.0.0 OK").await?; }
            "NOOP" => { send(&mut writer, "250 2.0.0 OK").await?; }
            "QUIT" => {
                send(&mut writer, &format!("221 2.0.0 {} closing connection", cfg.hostname)).await.ok();
                return Ok(());
            }
            "VRFY" | "EXPN" => {
                send(&mut writer, "252 2.5.1 Cannot VRFY/EXPN").await?;
            }
            _ => {
                invalid_count += 1;
                if invalid_count >= cfg.max_invalid_commands {
                    send(&mut writer, "421 4.7.0 Too many unrecognised commands").await.ok();
                    return Ok(());
                }
                send(&mut writer, "502 5.5.1 Command not implemented").await?;
            }
        }

        if txn.mail_from.is_none() && command_count > 20 {
            send(&mut writer, "421 4.7.0 Too many commands").await.ok();
            return Ok(());
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
//  Shared command handlers
// ═══════════════════════════════════════════════════════════════════════

async fn handle_mail<W: AsyncWrite + Unpin>(
    arg: &str,
    txn: &mut Transaction,
    writer: &mut W,
) -> Result<()> {
    if txn.mail_from.is_some() {
        send(writer, "503 5.5.1 Nested MAIL command").await?;
        return Ok(());
    }
    match parse_mail_from(arg) {
        Some(from) => {
            txn.mail_from = Some(from);
            send(writer, "250 2.1.0 OK").await?;
        }
        None => {
            send(writer, "501 5.5.4 Syntax error in MAIL FROM").await?;
        }
    }
    Ok(())
}

async fn handle_rcpt<W: AsyncWrite + Unpin>(
    arg: &str,
    txn: &mut Transaction,
    recipients: &RecipientsConfig,
    writer: &mut W,
) -> Result<()> {
    if txn.mail_from.is_none() {
        send(writer, "503 5.5.1 Send MAIL FROM first").await?;
        return Ok(());
    }
    if txn.rcpt_to.is_some() {
        send(writer, "452 4.5.3 Only one recipient accepted").await?;
        return Ok(());
    }
    match parse_rcpt_to(arg) {
        Some(to) => {
            if recipients.is_allowed(&to) {
                txn.rcpt_to = Some(to);
                send(writer, "250 2.1.5 OK").await?;
            } else {
                send(writer, "550 5.1.1 Recipient not accepted").await?;
            }
        }
        None => {
            send(writer, "501 5.5.4 Syntax error in RCPT TO").await?;
        }
    }
    Ok(())
}

/// Handle the DATA command.  Returns `true` if the session should end
/// (e.g. due to a timeout during data reception).
async fn handle_data<R, W>(
    reader: &mut R,
    writer: &mut W,
    txn: &Transaction,
    ehlo_domain: Option<&str>,
    peer: SocketAddr,
    tls_info: Option<&TlsInfo>,
    cfg: &SessionConfig,
    db_pool: &Pool,
) -> Result<bool>
where
    R: AsyncBufReadExt + Unpin,
    W: AsyncWrite + Unpin,
{
    send(writer, "354 Start mail input; end with <CRLF>.<CRLF>").await?;

    match read_data(reader, cfg.max_message_size, cfg.data_timeout).await {
        Ok(data) => {
            let from = txn.mail_from.as_deref().unwrap_or("");
            let to = txn.rcpt_to.as_deref().unwrap_or("");

            match db::insert_email(db_pool, peer.ip(), tls_info, from, to, ehlo_domain, &data).await {
                Ok(id) => {
                    tracing::info!(db_id = id, size = data.len(), from, to, "message stored");
                    send(writer, &format!("250 2.0.0 OK, message {} accepted", id)).await?;
                }
                Err(e) => {
                    tracing::error!(error = %e, "database insert failed");
                    send(writer, "450 4.3.2 Temporary database error, try again later").await?;
                }
            }
            Ok(false)
        }
        Err(DataError::TooLarge) => {
            send(writer, &format!("552 5.3.4 Message exceeds maximum size of {} bytes", cfg.max_message_size)).await?;
            Ok(false)
        }
        Err(DataError::Timeout) => {
            send(writer, "421 4.4.2 DATA timeout").await.ok();
            Ok(true) // end session
        }
        Err(DataError::Io(e)) => {
            tracing::debug!(error = %e, "DATA read I/O error");
            Ok(true) // end session
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════
//  I/O helpers
// ═══════════════════════════════════════════════════════════════════════

async fn send<W: AsyncWrite + Unpin>(writer: &mut W, msg: &str) -> Result<()> {
    writer.write_all(msg.as_bytes()).await?;
    writer.write_all(b"\r\n").await?;
    writer.flush().await?;
    Ok(())
}

enum ReadResult {
    Line(String),
    Eof,
    Timeout,
    Error(std::io::Error),
}

async fn read_line_timeout<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    dur: Duration,
) -> ReadResult {
    let mut buf = String::new();
    match timeout(dur, reader.read_line(&mut buf)).await {
        Ok(Ok(0)) => ReadResult::Eof,
        Ok(Ok(_)) => {
            let trimmed = buf.trim_end_matches('\n').trim_end_matches('\r').to_string();
            ReadResult::Line(trimmed)
        }
        Ok(Err(e)) => ReadResult::Error(e),
        Err(_) => ReadResult::Timeout,
    }
}

fn split_command(line: &str) -> (String, &str) {
    match line.find(' ') {
        Some(pos) => (line[..pos].to_uppercase(), line[pos + 1..].trim()),
        None => (line.to_uppercase(), ""),
    }
}

// ═══════════════════════════════════════════════════════════════════════
//  Address parsing
// ═══════════════════════════════════════════════════════════════════════

fn parse_mail_from(args: &str) -> Option<String> {
    let rest = strip_prefix_ci(args, "FROM:")?;
    extract_address(rest)
}

fn parse_rcpt_to(args: &str) -> Option<String> {
    let rest = strip_prefix_ci(args, "TO:")?;
    extract_address(rest)
}

/// Case-insensitive prefix strip.
fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn extract_address(s: &str) -> Option<String> {
    let s = s.trim();
    if s.starts_with('<') {
        let end = s.find('>')?;
        Some(s[1..end].trim().to_string())
    } else {
        let addr = s.split_whitespace().next()?.to_string();
        if addr.is_empty() { None } else { Some(addr) }
    }
}

// ═══════════════════════════════════════════════════════════════════════
//  DATA reading (RFC 5321 §4.5.2 dot-stuffing)
// ═══════════════════════════════════════════════════════════════════════

enum DataError {
    TooLarge,
    Timeout,
    Io(std::io::Error),
}

async fn read_data<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_size: usize,
    data_timeout: Duration,
) -> std::result::Result<Vec<u8>, DataError> {
    let mut body = Vec::with_capacity(8192);

    let result = timeout(data_timeout, async {
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => return Err(DataError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof, "closed during DATA",
                ))),
                Ok(_) => {}
                Err(e) => return Err(DataError::Io(e)),
            }

            let trimmed = line.trim_end_matches('\n').trim_end_matches('\r');
            if trimmed == "." {
                return Ok(());
            }

            let data_line = if line.starts_with("..") { &line[1..] } else { &line };

            if body.len() + data_line.len() > max_size {
                return Err(DataError::TooLarge);
            }
            body.extend_from_slice(data_line.as_bytes());
        }
    }).await;

    match result {
        Ok(Ok(())) => Ok(body),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(DataError::Timeout),
    }
}

// ═══════════════════════════════════════════════════════════════════════
//  Connection ID
// ═══════════════════════════════════════════════════════════════════════

fn conn_id_short() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CTR: AtomicU64 = AtomicU64::new(0);
    format!("{:08x}", CTR.fetch_add(1, Ordering::Relaxed))
}
