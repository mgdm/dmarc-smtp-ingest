//! Minimal async SMTP client for integration tests.

use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

pub struct SmtpClient {
    reader: BufReader<tokio::io::ReadHalf<TcpStream>>,
    writer: tokio::io::WriteHalf<TcpStream>,
}

impl SmtpClient {
    /// Connect to the server and return the client (without reading the banner).
    pub async fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).await.expect("connect to test server");
        let (rd, wr) = tokio::io::split(stream);
        SmtpClient {
            reader: BufReader::new(rd),
            writer: wr,
        }
    }

    /// Read all response lines for a single SMTP reply (handles multi-line).
    /// Returns the collected lines (without trailing CRLF).
    pub async fn read_response(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            self.reader
                .read_line(&mut line)
                .await
                .expect("read SMTP response line");
            let trimmed = line.trim_end_matches('\n').trim_end_matches('\r').to_string();
            let is_last = trimmed.len() >= 4 && trimmed.as_bytes()[3] == b' ';
            lines.push(trimmed);
            if is_last { break; }
        }
        lines
    }

    /// Read the response and return just the first line.
    pub async fn read_line(&mut self) -> String {
        self.read_response().await.into_iter().next().unwrap_or_default()
    }

    /// Send a raw line (CRLF appended automatically).
    pub async fn send_line(&mut self, line: &str) {
        self.writer
            .write_all(format!("{}\r\n", line).as_bytes())
            .await
            .expect("send SMTP line");
        self.writer.flush().await.expect("flush");
    }

    /// Send a command and return the first response line.
    pub async fn cmd(&mut self, line: &str) -> String {
        self.send_line(line).await;
        self.read_line().await
    }

    /// Read the banner (first line after connecting).
    pub async fn read_greeting(&mut self) -> String {
        self.read_line().await
    }

    /// Perform a full EHLO and return all response lines.
    pub async fn ehlo(&mut self, domain: &str) -> Vec<String> {
        self.send_line(&format!("EHLO {}", domain)).await;
        self.read_response().await
    }

    /// Send DATA body lines and the terminating ".".
    /// `body` is the raw message content; dot-stuffing is applied automatically.
    pub async fn send_data_body(&mut self, body: &str) -> String {
        for line in body.lines() {
            let stuffed = if line.starts_with('.') {
                format!(".{}", line)
            } else {
                line.to_string()
            };
            self.send_line(&stuffed).await;
        }
        self.send_line(".").await;
        self.read_line().await
    }

    /// Convenience: do a full EHLO → MAIL FROM → RCPT TO sequence.
    /// Returns `(mail_response, rcpt_response)`.
    pub async fn setup_transaction(
        &mut self,
        mail_from: &str,
        rcpt_to: &str,
    ) -> (String, String) {
        self.ehlo("client.test").await;
        let mail = self.cmd(&format!("MAIL FROM:<{}>", mail_from)).await;
        let rcpt = self.cmd(&format!("RCPT TO:<{}>", rcpt_to)).await;
        (mail, rcpt)
    }
}

/// A TLS-capable SMTP client for STARTTLS tests.
pub struct TlsSmtpClient {
    reader: BufReader<tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>>,
    writer: tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>,
}

impl TlsSmtpClient {
    /// Upgrade a plaintext `SmtpClient` to TLS after a STARTTLS exchange.
    ///
    /// The caller is responsible for having sent `STARTTLS` and read the
    /// `220` response before calling this.
    pub async fn upgrade(
        client: SmtpClient,
        tls_config: std::sync::Arc<rustls::ClientConfig>,
        server_name: &str,
    ) -> Self {
        // Reunite the split halves.
        let stream = client.reader.into_inner().unsplit(client.writer);
        let connector = tokio_rustls::TlsConnector::from(tls_config);
        let server_name = rustls::pki_types::ServerName::try_from(server_name.to_string())
            .expect("valid server name");
        let tls_stream = connector
            .connect(server_name, stream)
            .await
            .expect("TLS handshake");
        let (rd, wr) = tokio::io::split(tls_stream);
        TlsSmtpClient {
            reader: BufReader::new(rd),
            writer: wr,
        }
    }

    pub async fn read_response(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            self.reader
                .read_line(&mut line)
                .await
                .expect("read TLS SMTP response");
            let trimmed = line.trim_end_matches('\n').trim_end_matches('\r').to_string();
            let is_last = trimmed.len() >= 4 && trimmed.as_bytes()[3] == b' ';
            lines.push(trimmed);
            if is_last { break; }
        }
        lines
    }

    pub async fn read_line(&mut self) -> String {
        self.read_response().await.into_iter().next().unwrap_or_default()
    }

    pub async fn send_line(&mut self, line: &str) {
        self.writer
            .write_all(format!("{}\r\n", line).as_bytes())
            .await
            .expect("send TLS SMTP line");
        self.writer.flush().await.expect("flush TLS");
    }

    pub async fn cmd(&mut self, line: &str) -> String {
        self.send_line(line).await;
        self.read_line().await
    }

    pub async fn ehlo(&mut self, domain: &str) -> Vec<String> {
        self.send_line(&format!("EHLO {}", domain)).await;
        self.read_response().await
    }

    pub async fn send_data_body(&mut self, body: &str) -> String {
        for line in body.lines() {
            let stuffed = if line.starts_with('.') {
                format!(".{}", line)
            } else {
                line.to_string()
            };
            self.send_line(&stuffed).await;
        }
        self.send_line(".").await;
        self.read_line().await
    }
}
