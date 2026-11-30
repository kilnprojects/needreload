//! Cache-line and spatial-prefetcher isolated telemetry metrics.
//!
//! Each hot atomic counter is padded to 128 bytes (`#[repr(C, align(128))]`) to prevent
//! both 64-byte L1 cache-line false sharing and adjacent 128-byte spatial-prefetcher
//! ping-pong across multi-core scan workers.

use core::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// Single `u64` counter aligned to 128 bytes to eliminate cross-core false sharing.
#[repr(C, align(128))]
#[derive(Debug, Default)]
pub struct AlignedCounter {
    inner: AtomicU64,
}

impl AlignedCounter {
    /// Creates a new zero-initialized cache-aligned counter.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: AtomicU64::new(0),
        }
    }

    /// Atomically increments the counter by 1 using relaxed ordering.
    #[inline]
    pub fn increment(&self) {
        self.inner.fetch_add(1, Ordering::Relaxed);
    }

    /// Atomically adds `delta` to the counter using relaxed ordering.
    #[inline]
    pub fn add(&self, delta: u64) {
        self.inner.fetch_add(delta, Ordering::Relaxed);
    }

    /// Loads the current counter value using acquire semantics.
    #[must_use]
    #[inline]
    pub fn load(&self) -> u64 {
        self.inner.load(Ordering::Acquire)
    }
}

const _: () = assert!(align_of::<AlignedCounter>() == 128);
const _: () = assert!(size_of::<AlignedCounter>() == 128);

/// Shared scan telemetry counters free of cross-core false sharing.
#[repr(C, align(128))]
#[derive(Debug, Default)]
pub struct ScanMetrics {
    /// Total Linux processes inspected from `/proc`.
    pub processes_scanned: AlignedCounter,
    /// Total file descriptors inspected across processes.
    pub fds_inspected: AlignedCounter,
    /// Total mount entries parsed from `/proc/<pid>/mountinfo`.
    pub mounts_inspected: AlignedCounter,
    /// Total active wire TLS/STARTTLS probes attempted.
    pub wire_probes_run: AlignedCounter,
    /// Total wire TLS/STARTTLS probes that failed or timed out.
    pub wire_probes_failed: AlignedCounter,
    /// Total scheduled jobs/timers scanned for dormant secret consumers.
    pub dormant_jobs_scanned: AlignedCounter,
    /// Total disk file reads avoided via `(dev, ino, mtime, size)` deduplication.
    pub files_dedup_hits: AlignedCounter,
    /// Total raw bytes read across bounded file inspection operations.
    pub files_read_bytes: AlignedCounter,
    /// Total actionable findings emitted into the final report.
    pub findings_emitted: AlignedCounter,
}

impl ScanMetrics {
    /// Creates a fresh zeroed telemetry structure.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            processes_scanned: AlignedCounter::new(),
            fds_inspected: AlignedCounter::new(),
            mounts_inspected: AlignedCounter::new(),
            wire_probes_run: AlignedCounter::new(),
            wire_probes_failed: AlignedCounter::new(),
            dormant_jobs_scanned: AlignedCounter::new(),
            files_dedup_hits: AlignedCounter::new(),
            files_read_bytes: AlignedCounter::new(),
            findings_emitted: AlignedCounter::new(),
        }
    }

    /// Captures a consistent plain snapshot suitable for JSON, OpenMetrics, and future UI display.
    #[must_use]
    pub fn snapshot(&self) -> ScanStatsSnapshot {
        ScanStatsSnapshot {
            processes_scanned: self.processes_scanned.load(),
            fds_inspected: self.fds_inspected.load(),
            mounts_inspected: self.mounts_inspected.load(),
            wire_probes_run: self.wire_probes_run.load(),
            wire_probes_failed: self.wire_probes_failed.load(),
            dormant_jobs_scanned: self.dormant_jobs_scanned.load(),
            files_dedup_hits: self.files_dedup_hits.load(),
            files_read_bytes: self.files_read_bytes.load(),
            findings_emitted: self.findings_emitted.load(),
        }
    }
}

/// Serializable point-in-time snapshot of [`ScanMetrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScanStatsSnapshot {
    /// Total Linux processes inspected from `/proc`.
    pub processes_scanned: u64,
    /// Total file descriptors inspected across processes.
    pub fds_inspected: u64,
    /// Total mount entries parsed from `/proc/<pid>/mountinfo`.
    pub mounts_inspected: u64,
    /// Total active wire TLS/STARTTLS probes attempted.
    pub wire_probes_run: u64,
    /// Total wire TLS/STARTTLS probes that failed or timed out.
    pub wire_probes_failed: u64,
    /// Total scheduled jobs/timers scanned for dormant secret consumers.
    pub dormant_jobs_scanned: u64,
    /// Total disk file reads avoided via `(dev, ino, mtime, size)` deduplication.
    pub files_dedup_hits: u64,
    /// Total raw bytes read across bounded file inspection operations.
    pub files_read_bytes: u64,
    /// Total actionable findings emitted into the final report.
    pub findings_emitted: u64,
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn metrics_counter_monotonic_add() {
        let counter = AlignedCounter::new();
        let a: u64 = kani::any();
        let b: u64 = kani::any();
        kani::assume(a <= u64::MAX / 2);
        kani::assume(b <= u64::MAX / 2);
        counter.add(a);
        counter.add(b);
        assert!(counter.load() == a + b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_and_snapshot_work() {
        let metrics = ScanMetrics::new();
        metrics.processes_scanned.increment();
        metrics.files_read_bytes.add(4096);
        let snap = metrics.snapshot();
        assert_eq!(snap.processes_scanned, 1);
        assert_eq!(snap.files_read_bytes, 4096);
        assert_eq!(snap.fds_inspected, 0);
    }
}
