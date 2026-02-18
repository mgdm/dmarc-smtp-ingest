#![no_main]

use arbitrary::Arbitrary;
use dmarc_smtp_ingest::config::RecipientsConfig;
use libfuzzer_sys::fuzz_target;

/// Structured input: the fuzzer generates the config lists and the candidate
/// address independently, giving it full freedom to mutate each without
/// any byte-splitting heuristic that could panic on char boundaries.
#[derive(Arbitrary, Debug)]
struct Input {
    allowed_addresses: Vec<String>,
    allowed_domains: Vec<String>,
    candidate: String,
}

fuzz_target!(|input: Input| {
    let config = RecipientsConfig {
        allowed_addresses: input.allowed_addresses,
        allowed_domains: input.allowed_domains,
    };

    // Must not panic regardless of input.
    let result = config.is_allowed(&input.candidate);

    // Invariant: if the candidate exactly matches an entry in
    // allowed_addresses (case-insensitively), the result must be true.
    let addr_lower = input.candidate.to_lowercase();
    let in_addresses = config
        .allowed_addresses
        .iter()
        .any(|a| a.to_lowercase() == addr_lower);
    if in_addresses {
        assert!(result, "is_allowed returned false for address in allowed_addresses");
    }

    // Invariant: if the candidate's domain exactly matches an entry in
    // allowed_domains (case-insensitively), the result must be true.
    if let Some(domain) = addr_lower.split('@').nth(1) {
        let in_domains = config
            .allowed_domains
            .iter()
            .any(|d| d.to_lowercase() == domain);
        if in_domains {
            assert!(result, "is_allowed returned false for address in allowed_domains");
        }
    }
});
