//! Thin domain errors keeping enum size `<= 48` bytes for stack & register efficiency.

use alloc::boxed::Box;

use thiserror::Error;

/// Convenience result alias for domain operations.
pub type DomainResult<T> = Result<T, DomainError>;

/// Errors produced by pure domain validation, policy checks, and blinded digest parsing.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    /// Provided SHA-256 hex digest did not contain exactly 64 valid hexadecimal characters.
    #[error("invalid SHA-256 digest length: expected 64 hex chars, got {len}")]
    InvalidDigestLength {
        /// Actual byte length supplied by the caller.
        len: usize,
    },

    /// Provided SHA-256 hex digest contained a non-hexadecimal byte.
    #[error("invalid hexadecimal character at byte offset {offset}")]
    InvalidHexByte {
        /// Zero-based byte offset where invalid hex was encountered.
        offset: usize,
    },

    /// Input secret exceeded the bounded stack/heap scan cap or was empty.
    #[error("secret input length {len} outside permitted bounds (1..={max})")]
    SecretBoundsViolation {
        /// Actual input length in bytes.
        len: usize,
        /// Maximum permitted input byte length.
        max: usize,
    },

    /// Expiry policy parameters violate monotonicity or valid range constraints.
    #[error("invalid certificate expiry policy: {reason}")]
    InvalidPolicy {
        /// Human-readable reason boxed to keep `DomainError` thin on the stack.
        reason: Box<str>,
    },
}

const _: () = assert!(size_of::<DomainError>() <= 48);
