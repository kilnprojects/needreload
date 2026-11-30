#![no_main]

use libfuzzer_sys::fuzz_target;
use needreload_linux::{parse_maps_bytes, parse_mountinfo_bytes};

fuzz_target!(|data: &[u8]| {
    let _ = parse_mountinfo_bytes(data);
    let _ = parse_maps_bytes(data);
});
