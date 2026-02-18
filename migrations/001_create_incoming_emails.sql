-- DMARC SMTP Ingestion — Database Schema
-- Apply with: psql -U dmarc_ingest -d dmarc -f migrations/001_create_incoming_emails.sql

CREATE TABLE IF NOT EXISTS incoming_emails (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    remote_addr     INET NOT NULL,
    tls_version     TEXT,
    tls_cipher      TEXT,
    envelope_from   TEXT NOT NULL,
    envelope_to     TEXT NOT NULL,
    raw_message     BYTEA NOT NULL,
    message_size    INTEGER NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',
    ehlo_domain     TEXT
);

CREATE INDEX IF NOT EXISTS idx_incoming_emails_status
    ON incoming_emails (status) WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_incoming_emails_received_at
    ON incoming_emails (received_at);
