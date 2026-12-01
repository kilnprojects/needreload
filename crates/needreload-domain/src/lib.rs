//! Core zero-I/O, `#![no_std]`-compatible domain model for `needreload`.
//!
//! Defines strongly typed findings covering TLS reload drift, Linux inode pinning
//! (single-file bind mounts and Kubernetes `subPath`), `systemd` `EnvironmentFile`
//! divergence, encrypted-key PostgreSQL traps, worker file-descriptor exhaustion,
//! dormant scheduled consumers, and blinded zero-knowledge `safe-to-revoke` checks.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod error;
pub mod finding;
pub mod metric;
pub mod policy;
pub mod secret;

pub use error::{DomainError, DomainResult};
pub use finding::{
    CertIdentity, Finding, FindingKind, MountDriftEvidence, ObservedCertTelemetry,
    ObservedCrlTelemetry, ProcessContext, RemediationAction, ReportSummary, ScanReport, Severity,
    WireVsDiskEvidence, same_socket_lineage,
};
pub use metric::{AlignedCounter, ScanMetrics, ScanStatsSnapshot};
pub use policy::{CertExpiryStatus, ExpiryPolicy};
pub use secret::{
    DigestNeedle, MatchLocation, RawInput, SecretMaterialGuard, SecretNeedle, VerifiedDigest,
    hmac_sha256_bytes, sha256_bytes,
};
