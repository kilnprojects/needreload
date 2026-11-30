#![no_main]

use libfuzzer_sys::fuzz_target;
use needreload_domain::DigestNeedle;
use needreload_tls::parse_cert_chain_bytes;

fuzz_target!(|data: &[u8]| {
    let _ = parse_cert_chain_bytes(data, "fuzz");
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = DigestNeedle::parse_hex(s);
    }
});
