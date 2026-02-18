#![no_main]

use dmarc_smtp_ingest::smtp::session::{extract_address, parse_mail_from, parse_rcpt_to};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };

    // ── parse_mail_from / parse_rcpt_to: must not panic ──────────────────
    let _ = parse_mail_from(s);
    let _ = parse_rcpt_to(s);

    // ── extract_address invariants ────────────────────────────────────────
    if let Some(addr) = extract_address(s) {
        let trimmed = s.trim();

        if trimmed.starts_with('<') {
            // Angle-bracket path: address is the slice between '<' and the
            // first '>'.  It cannot itself contain '>'.
            assert!(
                !addr.contains('>'),
                "angle-bracket parse produced addr containing '>': {:?}",
                addr
            );
        } else {
            // Bare-word path: address is split_whitespace().next(), so it
            // must contain no whitespace.
            assert!(
                !addr.contains(char::is_whitespace),
                "bare-word parse produced addr containing whitespace: {:?}",
                addr
            );
        }

        // Common: result must be valid UTF-8 (guaranteed since it's a &str
        // subslice, but assert it survives a round-trip for good measure).
        assert!(std::str::from_utf8(addr.as_bytes()).is_ok());
    }
});
