//! Integration tests for the SMTP session state machine.
//!
//! Each test spins up a real TCP listener via `TestServer`, drives it with
//! `SmtpClient`, and inspects responses and the `FakeDb` contents.

mod helpers;

use helpers::fake_db::FakeDb;
use helpers::server::{TestServer, TestServerConfig};
use helpers::smtp_client::SmtpClient;

// ═══════════════════════════════════════════════════════════════════════
//  Helpers
// ═══════════════════════════════════════════════════════════════════════

fn starts_with_code(line: &str, code: &str) -> bool {
    line.starts_with(code)
}

// ═══════════════════════════════════════════════════════════════════════
//  Greeting and EHLO
// ═══════════════════════════════════════════════════════════════════════

#[tokio::test]
async fn server_sends_220_banner() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;

    let banner = c.read_greeting().await;
    assert!(starts_with_code(&banner, "220"), "expected 220, got: {}", banner);

    srv.shutdown();
}

#[tokio::test]
async fn ehlo_returns_250_capabilities() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;

    let lines = c.ehlo("client.test").await;
    assert!(lines.iter().any(|l| starts_with_code(l, "250")));
    assert!(lines.iter().any(|l| l.contains("SIZE")));
    assert!(lines.iter().any(|l| l.contains("STARTTLS")));
    assert!(lines.iter().any(|l| l.contains("8BITMIME")));

    srv.shutdown();
}

#[tokio::test]
async fn helo_returns_250() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;

    let resp = c.cmd("HELO client.test").await;
    assert!(starts_with_code(&resp, "250"), "expected 250, got: {}", resp);

    srv.shutdown();
}

#[tokio::test]
async fn ehlo_resets_transaction() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.ehlo("client.test").await;

    // Start a transaction.
    let r = c.cmd("MAIL FROM:<sender@example.org>").await;
    assert!(starts_with_code(&r, "250"));

    // Re-EHLO should reset — second MAIL FROM should be accepted.
    c.ehlo("client.test").await;
    let r2 = c.cmd("MAIL FROM:<sender@example.org>").await;
    assert!(starts_with_code(&r2, "250"), "expected 250 after re-EHLO, got: {}", r2);

    srv.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════
//  MAIL FROM / RCPT TO sequencing
// ═══════════════════════════════════════════════════════════════════════

#[tokio::test]
async fn mail_before_ehlo_rejected() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;

    let r = c.cmd("MAIL FROM:<sender@example.org>").await;
    assert!(starts_with_code(&r, "503"), "expected 503, got: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn rcpt_before_mail_rejected() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.ehlo("client.test").await;

    let r = c.cmd("RCPT TO:<rcpt@example.com>").await;
    assert!(starts_with_code(&r, "503"), "expected 503, got: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn nested_mail_rejected() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.ehlo("client.test").await;
    c.cmd("MAIL FROM:<sender@example.org>").await;

    let r = c.cmd("MAIL FROM:<sender2@example.org>").await;
    assert!(starts_with_code(&r, "503"), "expected 503 for nested MAIL, got: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn second_rcpt_rejected() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.ehlo("client.test").await;
    c.cmd("MAIL FROM:<sender@example.org>").await;
    c.cmd("RCPT TO:<rcpt@example.com>").await;

    let r = c.cmd("RCPT TO:<rcpt@example.com>").await;
    assert!(starts_with_code(&r, "452"), "expected 452 for second RCPT, got: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn valid_mail_and_rcpt_sequence_accepted() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;

    let (mail, rcpt) = c.setup_transaction("sender@example.org", "rcpt@example.com").await;
    assert!(starts_with_code(&mail, "250"), "MAIL: {}", mail);
    assert!(starts_with_code(&rcpt, "250"), "RCPT: {}", rcpt);

    srv.shutdown();
}

#[tokio::test]
async fn mail_from_null_sender_accepted() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.ehlo("client.test").await;

    let r = c.cmd("MAIL FROM:<>").await;
    assert!(starts_with_code(&r, "250"), "expected 250 for null sender, got: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn rcpt_to_allowed_exact_address() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.ehlo("client.test").await;
    c.cmd("MAIL FROM:<sender@example.org>").await;

    let r = c.cmd("RCPT TO:<rcpt@example.com>").await;
    assert!(starts_with_code(&r, "250"), "expected 250, got: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn rcpt_to_allowed_domain() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.ehlo("client.test").await;
    c.cmd("MAIL FROM:<sender@example.org>").await;

    // allowed_domains includes "allowed.example"
    let r = c.cmd("RCPT TO:<anything@allowed.example>").await;
    assert!(starts_with_code(&r, "250"), "expected 250 for allowed domain, got: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn rcpt_to_rejected_address() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.ehlo("client.test").await;
    c.cmd("MAIL FROM:<sender@example.org>").await;

    let r = c.cmd("RCPT TO:<evil@attacker.com>").await;
    assert!(starts_with_code(&r, "550"), "expected 550, got: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn data_before_rcpt_rejected() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.ehlo("client.test").await;
    c.cmd("MAIL FROM:<sender@example.org>").await;

    let r = c.cmd("DATA").await;
    assert!(starts_with_code(&r, "503"), "expected 503 for DATA without RCPT, got: {}", r);

    srv.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════
//  DATA command
// ═══════════════════════════════════════════════════════════════════════

#[tokio::test]
async fn successful_message_accepted_and_stored() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db.clone()).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.setup_transaction("sender@example.org", "rcpt@example.com").await;

    let r = c.cmd("DATA").await;
    assert!(starts_with_code(&r, "354"), "expected 354, got: {}", r);

    let result = c.send_data_body("Subject: test\r\n\r\nHello world").await;
    assert!(starts_with_code(&result, "250"), "expected 250, got: {}", result);

    let emails = db.emails();
    assert_eq!(emails.len(), 1);
    assert_eq!(emails[0].envelope_from, "sender@example.org");
    assert_eq!(emails[0].envelope_to, "rcpt@example.com");

    srv.shutdown();
}

#[tokio::test]
async fn rset_clears_transaction() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.ehlo("client.test").await;
    c.cmd("MAIL FROM:<sender@example.org>").await;
    c.cmd("RCPT TO:<rcpt@example.com>").await;

    let rset = c.cmd("RSET").await;
    assert!(starts_with_code(&rset, "250"), "RSET: {}", rset);

    // After RSET, DATA should be rejected (no RCPT).
    let r = c.cmd("DATA").await;
    assert!(starts_with_code(&r, "503"), "expected 503 after RSET, got: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn message_too_large_rejected() {
    let db = FakeDb::new();
    let cfg = TestServerConfig {
        max_message_size: 100,
        ..Default::default()
    };
    let srv = TestServer::start(cfg, db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.setup_transaction("sender@example.org", "rcpt@example.com").await;
    c.cmd("DATA").await;

    // Send a body that exceeds 100 bytes.
    let big_line = "X".repeat(200);
    let result = c.send_data_body(&big_line).await;
    assert!(starts_with_code(&result, "552"), "expected 552, got: {}", result);

    srv.shutdown();
}

#[tokio::test]
async fn dot_unstuffing_preserved_in_stored_body() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db.clone()).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.setup_transaction("sender@example.org", "rcpt@example.com").await;
    c.cmd("DATA").await;

    // Client dot-stuffs a line starting with '.' — the server must de-stuff it.
    // send_data_body prepends an extra '.' for lines starting with '.'.
    let result = c.send_data_body(".dotline").await;
    assert!(starts_with_code(&result, "250"), "expected 250, got: {}", result);

    let emails = db.emails();
    assert_eq!(emails.len(), 1);
    // Stored body should start with a single dot (de-stuffed).
    let body = std::str::from_utf8(&emails[0].raw_message).unwrap();
    assert!(body.starts_with('.'), "body should start with '.', got: {:?}", body);

    srv.shutdown();
}

#[tokio::test]
async fn multiple_messages_in_one_session() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db.clone()).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;

    for i in 0..3 {
        c.setup_transaction("sender@example.org", "rcpt@example.com").await;
        c.cmd("DATA").await;
        let result = c.send_data_body(&format!("Message {}", i)).await;
        assert!(starts_with_code(&result, "250"), "msg {}: {}", i, result);
    }

    assert_eq!(db.emails().len(), 3);

    srv.shutdown();
}

#[tokio::test]
async fn db_error_returns_4xx() {
    let db = FakeDb::new();
    db.fail_next_insert("simulated database error");

    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.setup_transaction("sender@example.org", "rcpt@example.com").await;
    c.cmd("DATA").await;

    let result = c.send_data_body("body").await;
    assert!(starts_with_code(&result, "450"), "expected 450, got: {}", result);

    srv.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════
//  TLS (STARTTLS)
// ═══════════════════════════════════════════════════════════════════════

#[tokio::test]
async fn starttls_before_ehlo_rejected() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;

    let r = c.cmd("STARTTLS").await;
    assert!(starts_with_code(&r, "503"), "expected 503, got: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn starttls_succeeds_and_full_message_delivered() {
    use helpers::smtp_client::TlsSmtpClient;

    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db.clone()).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.ehlo("client.test").await;

    let r = c.cmd("STARTTLS").await;
    assert!(starts_with_code(&r, "220"), "expected 220 for STARTTLS, got: {}", r);

    // Upgrade to TLS.
    let client_tls = helpers::tls_fixture::client_tls_config();
    let mut tls = TlsSmtpClient::upgrade(c, client_tls, "localhost").await;

    // Post-STARTTLS EHLO.
    let lines = tls.ehlo("client.test").await;
    assert!(lines.iter().any(|l| starts_with_code(l, "250")));
    // STARTTLS should NOT be advertised after upgrading.
    assert!(
        !lines.iter().any(|l| l.contains("STARTTLS")),
        "STARTTLS should not be in post-TLS EHLO capabilities"
    );

    tls.cmd("MAIL FROM:<sender@example.org>").await;
    tls.cmd("RCPT TO:<rcpt@example.com>").await;
    tls.cmd("DATA").await;
    let result = tls.send_data_body("TLS test body").await;
    assert!(starts_with_code(&result, "250"), "expected 250, got: {}", result);

    let emails = db.emails();
    assert_eq!(emails.len(), 1);
    assert!(emails[0].tls_version.is_some(), "TLS version should be recorded");
    assert!(emails[0].tls_cipher.is_some(), "TLS cipher should be recorded");

    srv.shutdown();
}

#[tokio::test]
async fn starttls_already_active_rejected() {
    use helpers::smtp_client::TlsSmtpClient;

    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.ehlo("client.test").await;
    c.cmd("STARTTLS").await;

    let client_tls = helpers::tls_fixture::client_tls_config();
    let mut tls = TlsSmtpClient::upgrade(c, client_tls, "localhost").await;
    tls.ehlo("client.test").await;

    let r = tls.cmd("STARTTLS").await;
    assert!(starts_with_code(&r, "503"), "expected 503, got: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn tls_require_rejects_mail_before_starttls() {
    let db = FakeDb::new();
    let cfg = TestServerConfig {
        tls_require: true,
        ..Default::default()
    };
    let srv = TestServer::start(cfg, db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.ehlo("client.test").await;

    let r = c.cmd("MAIL FROM:<sender@example.org>").await;
    assert!(starts_with_code(&r, "530"), "expected 530 for MAIL without TLS, got: {}", r);

    srv.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════
//  Misc commands
// ═══════════════════════════════════════════════════════════════════════

#[tokio::test]
async fn noop_always_accepted() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;

    let r = c.cmd("NOOP").await;
    assert!(starts_with_code(&r, "250"), "NOOP: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn quit_closes_connection() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;

    let r = c.cmd("QUIT").await;
    assert!(starts_with_code(&r, "221"), "QUIT: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn vrfy_rejected() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;

    let r = c.cmd("VRFY user").await;
    assert!(starts_with_code(&r, "252"), "VRFY: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn expn_rejected() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;

    let r = c.cmd("EXPN list").await;
    assert!(starts_with_code(&r, "252"), "EXPN: {}", r);

    srv.shutdown();
}

// ═══════════════════════════════════════════════════════════════════════
//  Abuse / limit enforcement
// ═══════════════════════════════════════════════════════════════════════

#[tokio::test]
async fn too_many_invalid_commands_disconnects() {
    let db = FakeDb::new();
    let cfg = TestServerConfig {
        max_invalid_commands: 3,
        ..Default::default()
    };
    let srv = TestServer::start(cfg, db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;

    // Send exactly max_invalid_commands unknown commands.
    for _ in 0..2 {
        let r = c.cmd("BOGUSCMD").await;
        assert!(starts_with_code(&r, "502"), "expected 502: {}", r);
    }
    // The third invalid command should trigger disconnect with 421.
    let r = c.cmd("BOGUSCMD").await;
    assert!(starts_with_code(&r, "421"), "expected 421 on third invalid cmd, got: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn too_many_commands_without_mail_disconnects() {
    let db = FakeDb::new();
    let srv = TestServer::start(TestServerConfig::default(), db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;
    c.ehlo("client.test").await;

    // Send > 20 commands without starting a MAIL transaction.
    // NOOP counts as a command; after 20 without MAIL the server closes.
    let mut got_421 = false;
    for _ in 0..25 {
        let r = c.cmd("NOOP").await;
        if starts_with_code(&r, "421") {
            got_421 = true;
            break;
        }
    }
    assert!(got_421, "expected 421 after too many commands");

    srv.shutdown();
}

#[tokio::test]
async fn idle_timeout_closes_connection() {
    use std::time::Duration;

    let db = FakeDb::new();
    let cfg = TestServerConfig {
        idle_timeout: Duration::from_millis(100),
        ..Default::default()
    };
    let srv = TestServer::start(cfg, db).await;
    let mut c = SmtpClient::connect(srv.addr).await;
    c.read_greeting().await;

    // Don't send anything — wait for idle timeout.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // The server should have sent a 421 and closed.
    let r = c.read_line().await;
    assert!(starts_with_code(&r, "421"), "expected 421 idle timeout, got: {}", r);

    srv.shutdown();
}

#[tokio::test]
async fn data_timeout_closes_session() {
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    let db = FakeDb::new();
    let cfg = TestServerConfig {
        data_timeout: Duration::from_millis(100),
        ..Default::default()
    };
    let srv = TestServer::start(cfg, db).await;

    // Use a raw TCP stream so we can write partial content and stall.
    let stream = TcpStream::connect(srv.addr).await.unwrap();
    use tokio::io::{AsyncBufReadExt, BufReader};
    let (rd, mut wr) = tokio::io::split(stream);
    let mut reader = BufReader::new(rd);

    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap(); // banner

    wr.write_all(b"EHLO client.test\r\n").await.unwrap();
    // Read multi-line EHLO response.
    loop {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        if line.as_bytes().get(3) == Some(&b' ') { break; }
    }

    wr.write_all(b"MAIL FROM:<sender@example.org>\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();

    wr.write_all(b"RCPT TO:<rcpt@example.com>\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();

    wr.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap(); // 354

    // Write start of body but never send the terminator — stall.
    wr.write_all(b"partial body\r\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Server should send 421 and close.
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(
        line.starts_with("421"),
        "expected 421 data timeout, got: {}",
        line.trim()
    );

    srv.shutdown();
}
