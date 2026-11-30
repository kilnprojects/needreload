//! DHAT heap-allocation assertion suite verifying zero/bounded hot-path allocations.

#![forbid(unsafe_code)]

use dhat::{Alloc, HeapStats, Profiler};
use needreload_domain::{DigestNeedle, ExpiryPolicy, sha256_bytes};
use needreload_linux::{parse_mountinfo_bytes, parse_proc_net_tcp};

#[global_allocator]
static ALLOC: Alloc = Alloc;

fn main() {
    // Run single-threaded (`harness = false`) so `libtest` channel/timer threads cannot race
    // with exact global `dhat::Alloc` block counts.
    let _profiler = Profiler::builder().testing().build();

    let policy = ExpiryPolicy::default();
    let digest_hex = "a".repeat(64);
    let tcp_line = b"   0: 0100007F:01BB 00000000:0000 0A 0:0 0:0 0 100 0 98765 1 0\n";
    let mount_line = b"452 440 259:1 /etc/ssl/private/server.key /etc/nginx/ssl/server.key ro - ext4 /dev/vda1 rw\n";

    let before = HeapStats::get();
    for _ in 0..100 {
        let status = policy.evaluate(1_700_000_000, 1_704_060_800, 1_703_000_000);
        let _ = status;
        let h = sha256_bytes(b"zero-alloc-hash");
        assert_eq!(h.len(), 32);
        let d = DigestNeedle::parse_hex(&digest_hex);
        assert!(d.is_ok());
    }
    let after_domain = HeapStats::get();
    assert_eq!(after_domain.total_blocks, before.total_blocks);

    let before_linux = HeapStats::get();
    for _ in 0..100 {
        let tcp = parse_proc_net_tcp(tcp_line, false);
        assert_eq!(tcp.len(), 1);
        let mounts = parse_mountinfo_bytes(mount_line);
        assert_eq!(mounts.len(), 1);
    }
    let after_linux = HeapStats::get();
    let delta_blocks = after_linux
        .total_blocks
        .saturating_sub(before_linux.total_blocks);
    dhat::assert!(delta_blocks <= 700);
}
