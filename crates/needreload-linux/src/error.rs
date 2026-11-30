//! Thin error type for Linux procfs and filesystem inspection (`size <= 48` bytes).

use thiserror::Error;

/// Convenience result alias for Linux inspection operations.
pub type LinuxIoResult<T> = Result<T, LinuxIoError>;

/// Errors returned by Linux procfs, mountinfo, net, systemd, and cron scanners.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LinuxIoError {
    /// Failed to open target file cleanly with `O_NOFOLLOW`.
    #[error("failed to open {path} (errno {errno})")]
    OpenFailed {
        /// Path attempted.
        path: Box<str>,
        /// OS errno returned by kernel.
        errno: i32,
    },

    /// Failed reading target descriptor within safe byte bounds.
    #[error("failed reading {path}: {detail}")]
    ReadFailed {
        /// Path attempted.
        path: Box<str>,
        /// Error detail.
        detail: Box<str>,
    },

    /// File exceeded hard safety read cap to prevent node OOM pressure.
    #[error("file {path} exceeded safety read limit of {max_bytes} bytes")]
    FileTooLarge {
        /// Path inspected.
        path: Box<str>,
        /// Byte limit enforced.
        max_bytes: usize,
    },

    /// Malformed procfs line encountered; detailed parsing diagnostics boxed.
    #[error("malformed procfs line in {proc_file}: {line_preview}")]
    MalformedProcLine {
        /// Proc file name (`/proc/net/tcp`, `mountinfo`, etc.).
        proc_file: &'static str,
        /// Sanitized line preview.
        line_preview: Box<str>,
    },
}

const _: () = assert!(size_of::<LinuxIoError>() <= 48);
