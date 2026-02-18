#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    // Must not panic regardless of input.
    let _: Result<dmarc_smtp_ingest::config::Config, _> = toml::from_str(s);
});
