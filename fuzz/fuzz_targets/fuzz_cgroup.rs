#![no_main]

use libfuzzer_sys::fuzz_target;
use needreload_linux::resolve_runtime_from_cgroup;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = core::str::from_utf8(data) {
        let _ = resolve_runtime_from_cgroup(text);
    }
});
