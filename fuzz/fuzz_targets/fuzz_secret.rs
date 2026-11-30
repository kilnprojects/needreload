#![no_main]

use libfuzzer_sys::fuzz_target;
use needreload_domain::{DigestNeedle, RawInput, SecretNeedle, hmac_sha256_bytes};

fuzz_target!(|data: &[u8]| {
    if let Some((secret, haystack)) = data.split_first().map(|(_, rest)| {
        let split = rest.len() / 2;
        rest.split_at(split)
    }) {
        if let Ok(needle) = SecretNeedle::<RawInput>::from_cleartext(secret.to_vec()) {
            let _ = needle.matches_blob_or_line(haystack);
            let _ = needle.matches_value(haystack);
            let _ = needle.redacted_prefix_hex();
        }
        let _ = hmac_sha256_bytes(secret, haystack);
    }
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = DigestNeedle::parse_hex(s);
    }
});
