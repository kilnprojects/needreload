//! Thin error type for TLS certificate parsing, key matching, and wire socket probes.

use thiserror::Error;

/// Convenience result alias for TLS inspection operations.
pub type TlsInspectResult<T> = Result<T, TlsInspectError>;

/// Errors arising from bounded disk certificate parsing, key inspection, or wire handshakes.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TlsInspectError {
    /// Failed to safely open or read file within I/O cap.
    #[error("failed reading TLS artifact {path}: {detail}")]
    IoFailed {
        /// Artifact path.
        path: Box<str>,
        /// Error detail.
        detail: Box<str>,
    },

    /// Certificate or key payload was empty, corrupted, or exceeded read bounds.
    #[error("invalid PEM/DER certificate payload in {origin}: {detail}")]
    InvalidCertificate {
        /// File path or remote endpoint.
        origin: Box<str>,
        /// Parse error message.
        detail: Box<str>,
    },

    /// Private key payload could not be parsed (or requires passphrase).
    #[error("unusable private key {path}: {detail}")]
    InvalidPrivateKey {
        /// Key file path.
        path: Box<str>,
        /// Parse failure detail.
        detail: Box<str>,
    },

    /// Wire probe failed connecting or completing TLS/STARTTLS negotiation within timeout.
    #[error("wire TLS probe failed for {endpoint}: {detail}")]
    WireProbeFailed {
        /// Socket address queried.
        endpoint: Box<str>,
        /// Failure cause.
        detail: Box<str>,
    },
}

const _: () = assert!(size_of::<TlsInspectError>() <= 48);
