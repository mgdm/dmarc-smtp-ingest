#![no_main]

use dmarc_smtp_ingest::smtp::session::split_command;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };

    let (cmd, arg) = split_command(s);

    // Invariant 1: must not panic (reaching here means it didn't).

    // Invariant 2: cmd is the uppercased form of the pre-space portion.
    // Since to_uppercase() is Unicode-aware we only assert that every
    // ASCII letter in cmd is uppercase — non-ASCII chars may remain as
    // their Unicode uppercase equivalent, which is fine because the SMTP
    // command matcher uses exact string comparison against ASCII keywords
    // and will simply not recognise them.
    for c in cmd.chars() {
        if c.is_ascii_alphabetic() {
            assert!(c.is_ascii_uppercase(),
                "ASCII letter in cmd is not uppercase: {:?} (full cmd: {:?})", c, cmd);
        }
    }

    // Invariant 3: if there was no space in the input, arg must be empty.
    if !s.contains(' ') {
        assert!(arg.is_empty(),
            "arg should be empty when input has no space, got: {:?}", arg);
    }

    // Invariant 4: arg contains no leading or trailing whitespace
    // (split_command calls .trim() on it).
    assert_eq!(arg, arg.trim(),
        "arg has leading/trailing whitespace: {:?}", arg);
});
