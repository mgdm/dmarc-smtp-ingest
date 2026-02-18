//! Library interface for integration tests and fuzzing.
//!
//! The binary entry point is `main.rs`.  This file re-exports internal
//! modules at `pub` visibility so that `tests/` and `fuzz/` crates can
//! reach them without duplicating code.

pub mod config;
pub mod credentials;
pub mod db;
pub mod smtp;
pub mod tls;
