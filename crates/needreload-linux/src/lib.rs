//! Safe, zero-copy Linux `/proc`, `mountinfo`, `net/tcp`, `systemd`, and `cron` inspector.
//!
//! Hardened against CVE-2024-48990 style privilege-escalation bugs:
//! - Strictly `#![forbid(unsafe_code)]`.
//! - Never executes target interpreters, hooks, or external binaries.
//! - Uses `O_NOFOLLOW` via `rustix` when opening untrusted configuration/env files.
//! - Enforces hard per-file read caps to guarantee bounded memory under node pressure.

#![forbid(unsafe_code)]

pub mod container;
pub mod cron;
pub mod environ;
pub mod error;
pub mod mountinfo;
pub mod os_runtime;
pub mod proc_fd;
pub mod proc_maps;
pub mod proc_net;

use std::{io::Read as _, path::Path};

pub use container::{
    CgroupRuntime, HostProcessSnapshot, ProcessStartMap, inspect_process_context,
    read_nofile_limit, read_proc_boot_time_millis, read_proc_boot_time_secs,
    resolve_runtime_from_cgroup, ticks_to_unix_millis, ticks_to_unix_secs,
};
pub use cron::{DormantJobEntry, scan_scheduled_jobs};
pub use environ::{
    DriftedEnvFile, EnvDigestMap, ProcEnvironSummary, SystemdUnitEnvSpec,
    compare_process_env_against_files, hash_env_file_bounded, read_proc_environ_digests,
    read_proc_environ_summary, scan_systemd_unit_specs, scan_systemd_unit_specs_for,
    scan_unit_for_secret,
};
pub use error::{LinuxIoError, LinuxIoResult};
pub use mountinfo::{BindMountEntry, check_mount_drift, parse_mountinfo_bytes};
pub use os_runtime::{
    FileMetaFields, NativeOsProcess, discover_native_nonlinux_processes, extract_file_meta,
    file_mtime_millis, parse_macos_lsof_f_output, parse_windows_netstat_and_tasklist,
};
pub use proc_fd::{
    FdInspection, OpenFdSnapshot, OpenSecretFd, inspect_pid_fds, is_credential_or_tls_path,
    is_system_ca_bundle_path,
};
pub use proc_maps::{MappedDeletedArtifact, parse_maps_bytes, scan_pid_maps};
pub use proc_net::{
    ListeningSocket, ProcessNetSummary, TcpSocketEntry, TcpState, parse_proc_net_tcp,
    summarize_process_sockets,
};
#[cfg(unix)]
use rustix::fs::{Mode, OFlags, open};
use zeroize::Zeroizing;

/// Returns the current process effective UID via `rustix` on Unix (or `0` on non-Unix).
#[must_use]
pub fn current_euid() -> u32 {
    #[cfg(unix)]
    {
        rustix::process::geteuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Safely opens a regular file without following trailing symlinks (`O_NOFOLLOW` on Unix;
/// `symlink_metadata` reparse-point rejection on Windows) and reads at most `max_bytes`.
///
/// # Errors
/// Returns [`LinuxIoError`] if opening or reading fails, or if the file exceeds `max_bytes`.
pub fn read_bounded_nofollow(path: &Path, max_bytes: usize) -> LinuxIoResult<Zeroizing<Vec<u8>>> {
    #[cfg(unix)]
    {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = open(path, flags, Mode::empty()).map_err(|err| LinuxIoError::OpenFailed {
            path: path.display().to_string().into_boxed_str(),
            errno: err.raw_os_error(),
        })?;
        read_bounded_file(std::fs::File::from(fd), path, max_bytes)
    }
    #[cfg(not(unix))]
    {
        let sym_meta = std::fs::symlink_metadata(path).map_err(|err| LinuxIoError::OpenFailed {
            path: path.display().to_string().into_boxed_str(),
            errno: err.raw_os_error().unwrap_or(-1),
        })?;
        if sym_meta.file_type().is_symlink() {
            return Err(LinuxIoError::OpenFailed {
                path: path.display().to_string().into_boxed_str(),
                errno: -1,
            });
        }
        let f = std::fs::File::open(path).map_err(|err| LinuxIoError::OpenFailed {
            path: path.display().to_string().into_boxed_str(),
            errno: err.raw_os_error().unwrap_or(-1),
        })?;
        read_bounded_file_with_hint(f, path, max_bytes, Some(sym_meta.len()))
    }
}

/// Safely reads a regular file bounded to `max_bytes`, following system symlinks.
///
/// Supports enabled `/etc/systemd/system/*.service -> /usr/lib/systemd/system/...` units while
/// skipping device/special nodes such as masked `/dev/null` units.
///
/// # Errors
/// Returns [`LinuxIoError`] when the target is not a regular file, cannot be opened, or exceeds
/// `max_bytes`.
pub fn read_bounded_following(path: &Path, max_bytes: usize) -> LinuxIoResult<Zeroizing<Vec<u8>>> {
    let meta = std::fs::metadata(path).map_err(|err| LinuxIoError::OpenFailed {
        path: path.display().to_string().into_boxed_str(),
        errno: err.raw_os_error().unwrap_or(-1),
    })?;
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if !meta.is_file() || meta.len() > max_u64 {
        return Err(LinuxIoError::FileTooLarge {
            path: path.display().to_string().into_boxed_str(),
            max_bytes,
        });
    }
    #[cfg(unix)]
    {
        let fd = open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).map_err(|err| {
            LinuxIoError::OpenFailed {
                path: path.display().to_string().into_boxed_str(),
                errno: err.raw_os_error(),
            }
        })?;
        read_bounded_file_with_hint(std::fs::File::from(fd), path, max_bytes, Some(meta.len()))
    }
    #[cfg(not(unix))]
    {
        let f = std::fs::File::open(path).map_err(|err| LinuxIoError::OpenFailed {
            path: path.display().to_string().into_boxed_str(),
            errno: err.raw_os_error().unwrap_or(-1),
        })?;
        read_bounded_file_with_hint(f, path, max_bytes, Some(meta.len()))
    }
}

/// Opens a regular file descriptor target (such as `/proc/<pid>/fd/<n>`, where the kernel entry is
/// itself a magic symlink) bounded strictly to `max_bytes`, avoiding reading special/device nodes.
///
/// # Errors
/// Returns [`LinuxIoError`] if the path is not a regular file, cannot be opened, or exceeds
/// `max_bytes`.
pub fn read_bounded_proc_fd(path: &Path, max_bytes: usize) -> LinuxIoResult<Zeroizing<Vec<u8>>> {
    let meta = std::fs::metadata(path).map_err(|err| LinuxIoError::OpenFailed {
        path: path.display().to_string().into_boxed_str(),
        errno: err.raw_os_error().unwrap_or(-1),
    })?;
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if !meta.is_file() || meta.len() > max_u64 {
        return Err(LinuxIoError::FileTooLarge {
            path: path.display().to_string().into_boxed_str(),
            max_bytes,
        });
    }
    #[cfg(unix)]
    {
        let fd = open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).map_err(|err| {
            LinuxIoError::OpenFailed {
                path: path.display().to_string().into_boxed_str(),
                errno: err.raw_os_error(),
            }
        })?;
        read_bounded_file_with_hint(std::fs::File::from(fd), path, max_bytes, Some(meta.len()))
    }
    #[cfg(not(unix))]
    {
        let f = std::fs::File::open(path).map_err(|err| LinuxIoError::OpenFailed {
            path: path.display().to_string().into_boxed_str(),
            errno: err.raw_os_error().unwrap_or(-1),
        })?;
        read_bounded_file_with_hint(f, path, max_bytes, Some(meta.len()))
    }
}

#[cfg(unix)]
fn read_bounded_file(
    file: std::fs::File,
    path: &Path,
    max_bytes: usize,
) -> LinuxIoResult<Zeroizing<Vec<u8>>> {
    read_bounded_file_with_hint(file, path, max_bytes, None)
}

fn compute_read_capacity(
    file: &std::fs::File,
    path: &Path,
    max_bytes: usize,
    hint_len: Option<u64>,
) -> LinuxIoResult<usize> {
    let cap_from_len = |len: u64| -> usize {
        if len > 0 {
            usize::try_from(len)
                .unwrap_or(max_bytes)
                .min(max_bytes)
                .saturating_add(1)
        } else {
            max_bytes.min(512)
        }
    };
    if let Some(len) = hint_len {
        return Ok(cap_from_len(len));
    }
    let Ok(meta) = file.metadata() else {
        return Ok(max_bytes.min(512));
    };
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.is_file() && meta.len() > max_u64 {
        return Err(LinuxIoError::FileTooLarge {
            path: path.display().to_string().into_boxed_str(),
            max_bytes,
        });
    }
    Ok(cap_from_len(meta.len()))
}

fn read_bounded_file_with_hint(
    mut file: std::fs::File,
    path: &Path,
    max_bytes: usize,
    hint_len: Option<u64>,
) -> LinuxIoResult<Zeroizing<Vec<u8>>> {
    let cap_hint = compute_read_capacity(&file, path, max_bytes, hint_len)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(cap_hint));
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.by_ref()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| LinuxIoError::ReadFailed {
            path: path.display().to_string().into_boxed_str(),
            detail: err.to_string().into_boxed_str(),
        })?;
    if buf.len() > max_bytes {
        return Err(LinuxIoError::FileTooLarge {
            path: path.display().to_string().into_boxed_str(),
            max_bytes,
        });
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn read_bounded_helpers_respect_caps_and_symlinks() -> Result<(), Box<dyn core::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let real_file = tmp.path().join("target.conf");
        std::fs::write(&real_file, b"EnvironmentFile=/etc/app.env\n")?;
        let unit_link = tmp.path().join("svc.service");
        symlink(&real_file, &unit_link)?;

        if read_bounded_nofollow(&unit_link, 1024).is_ok() {
            return Err("O_NOFOLLOW should reject symlinks".into());
        }
        let followed = read_bounded_following(&unit_link, 1024)?;
        if !followed.starts_with(b"EnvironmentFile=") {
            return Err("read_bounded_following failed reading symlink target".into());
        }
        let proc_fd = read_bounded_proc_fd(&unit_link, 1024)?;
        if proc_fd.as_slice() != followed.as_slice() {
            return Err("read_bounded_proc_fd mismatch".into());
        }
        if read_bounded_nofollow(&real_file, 8).is_ok() {
            return Err("max_bytes cap must reject oversized files".into());
        }
        if read_bounded_following(Path::new("/dev/null"), 1024).is_ok() {
            return Err("read_bounded_following must skip non-regular /dev/null".into());
        }
        Ok(())
    }
}
