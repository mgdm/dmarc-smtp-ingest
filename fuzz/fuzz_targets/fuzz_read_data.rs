#![no_main]

use dmarc_smtp_ingest::smtp::session::{read_data, DataError};
use libfuzzer_sys::fuzz_target;
use std::time::Duration;
use tokio::io::BufReader;

fuzz_target!(|data: &[u8]| {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    rt.block_on(async {
        const MAX_SIZE: usize = 512;
        let cursor = std::io::Cursor::new(data.to_vec());
        let mut reader = BufReader::new(cursor);

        match read_data(&mut reader, MAX_SIZE, Duration::from_millis(50)).await {
            Ok(body) => {
                // Invariant: stored body must not exceed max_size.
                assert!(
                    body.len() <= MAX_SIZE,
                    "body.len()={} exceeds MAX_SIZE={}",
                    body.len(),
                    MAX_SIZE
                );
            }
            Err(DataError::TooLarge) => {}
            Err(DataError::Timeout) => {}
            Err(DataError::Io(_)) => {}
        }
    });
});
