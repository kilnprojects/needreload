#![no_main]

use libfuzzer_sys::fuzz_target;
use needreload_linux::parse_proc_net_tcp;

fuzz_target!(|data: &[u8]| {
    let _ = parse_proc_net_tcp(data, false);
    let _ = parse_proc_net_tcp(data, true);
});
