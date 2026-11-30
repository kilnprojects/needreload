//! Thin application orchestration error (`size <= 48` bytes).

use needreload_domain::DomainError;
use needreload_linux::LinuxIoError;
use needreload_tls::TlsInspectError;
use thiserror::Error;

/// Convenience result alias for application use-cases.
pub type AppResult<T> = Result<T, AppError>;

/// Unified thin error across orchestration, validation, networking, and daemon serving.
#[derive(Debug, Error)]
pub enum AppError {
    /// Core domain validation or secret-bounds error.
    #[error("domain invariant violation: {0}")]
    Domain(#[from] DomainError),

    /// Linux procfs or filesystem inspection error.
    #[error("linux inspection error: {0}")]
    Linux(#[from] LinuxIoError),

    /// Certificate parsing, key matching, or wire TLS probe error.
    #[error("TLS inspection error: {0}")]
    Tls(#[from] TlsInspectError),

    /// Host I/O, socket binding, or JSON serialization error.
    #[error("runtime I/O failed: {detail}")]
    Io {
        /// Human-readable error context.
        detail: Box<str>,
    },

    /// User supplied conflicting or invalid CLI/config arguments.
    #[error("invalid configuration: {detail}")]
    InvalidConfig {
        /// Configuration error context.
        detail: Box<str>,
    },
}

const _: () = assert!(size_of::<AppError>() <= 48);
