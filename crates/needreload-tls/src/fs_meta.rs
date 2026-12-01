//! Cross-platform file metadata & bounded file reader (`rustix` on Unix, safe `std::fs` on
//! Windows) keeping `needreload-tls` 100% portable without `unsafe`.

#[cfg(not(unix))]
use std::time::UNIX_EPOCH;
use std::{fs, io::Read as _, path::Path};

use zeroize::Zeroizing;

use crate::error::{TlsInspectError, TlsInspectResult};

/// Uniform cross-OS file attributes used for inode deduplication and mode/mtime audits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsFileMeta {
    /// Filesystem device identifier (`0` on Windows).
    pub dev: u64,
    /// File inode or file-size surrogate on Windows.
    pub ino: u64,
    /// Modification timestamp seconds since UNIX epoch.
    pub mtime_secs: i64,
    /// Modification sub-second nanoseconds.
    pub mtime_nsec: i64,
    /// File byte size.
    pub size: u64,
    /// POSIX permission bits (`0o7777` masked).
    pub mode: u32,
    /// Owner UID (`0` on non-Unix).
    pub uid: u32,
    /// Owner GID (`0` on non-Unix).
    pub gid: u32,
}

/// Extracts uniform metadata cleanly across Linux, macOS, and Windows.
#[must_use]
pub fn extract_tls_meta(meta: &fs::Metadata) -> TlsFileMeta {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        TlsFileMeta {
            dev: meta.dev(),
            ino: meta.ino(),
            mtime_secs: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            size: meta.len(),
            mode: meta.mode() & 0o7777,
            uid: meta.uid(),
            gid: meta.gid(),
        }
    }
    #[cfg(not(unix))]
    {
        let (mtime_secs, mtime_nsec) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or((0, 0), |d| {
                (
                    i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                    i64::from(d.subsec_nanos()),
                )
            });
        let mode = if meta.permissions().readonly() {
            0o400
        } else {
            0o600
        };
        TlsFileMeta {
            dev: 0,
            ino: meta.len(),
            mtime_secs,
            mtime_nsec,
            size: meta.len(),
            mode,
            uid: 0,
            gid: 0,
        }
    }
}

/// Safely opens and reads at most `max_bytes` into `Zeroizing<Vec<u8>>` across Unix & Windows.
///
/// # Errors
/// Returns [`TlsInspectError::IoFailed`] if the path is not a regular file, cannot be read, or
/// exceeds `max_bytes`.
pub fn read_bounded_tls_file(
    path: &Path,
    max_bytes: usize,
) -> TlsInspectResult<Zeroizing<Vec<u8>>> {
    let mut file = open_tls_readonly(path)?;
    let cap_hint = match file.metadata() {
        Ok(meta) => {
            let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
            if meta.is_file() && meta.len() > max_u64 {
                return Err(TlsInspectError::IoFailed {
                    path: path.display().to_string().into_boxed_str(),
                    detail: format!("exceeded max read cap of {max_bytes} bytes").into_boxed_str(),
                });
            }
            if meta.len() > 0 {
                usize::try_from(meta.len())
                    .unwrap_or(max_bytes)
                    .min(max_bytes)
                    .saturating_add(1)
            } else {
                max_bytes.min(1024)
            }
        },
        Err(_) => max_bytes.min(1024),
    };
    let mut buf = Zeroizing::new(Vec::with_capacity(cap_hint));
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.by_ref()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| TlsInspectError::IoFailed {
            path: path.display().to_string().into_boxed_str(),
            detail: err.to_string().into_boxed_str(),
        })?;
    if buf.len() > max_bytes {
        return Err(TlsInspectError::IoFailed {
            path: path.display().to_string().into_boxed_str(),
            detail: format!("exceeded max read cap of {max_bytes} bytes").into_boxed_str(),
        });
    }
    Ok(buf)
}

fn open_tls_readonly(path: &Path) -> TlsInspectResult<fs::File> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, open};
        let fd = open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).map_err(|err| {
            TlsInspectError::IoFailed {
                path: path.display().to_string().into_boxed_str(),
                detail: format!("open errno {}", err.raw_os_error()).into_boxed_str(),
            }
        })?;
        Ok(fs::File::from(fd))
    }
    #[cfg(not(unix))]
    {
        fs::File::open(path).map_err(|err| TlsInspectError::IoFailed {
            path: path.display().to_string().into_boxed_str(),
            detail: err.to_string().into_boxed_str(),
        })
    }
}
