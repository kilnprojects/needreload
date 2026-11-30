#![no_main]

use libfuzzer_sys::fuzz_target;
use needreload_linux::is_credential_or_tls_path;

fuzz_target!(|data: &[u8]| {
    if let Ok(path) = core::str::from_utf8(data) {
        let _ = is_credential_or_tls_path(path);
    }
});
