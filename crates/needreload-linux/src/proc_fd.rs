//! Safe `/proc/<pid>/fd` inspector separating deleted/stale credential FDs, socket inodes,
//! and total FD counts for `RLIMIT_NOFILE` exhaustion telemetry.

use std::{fs, os::unix::fs::MetadataExt as _, path::Path};

use needreload_domain::ScanMetrics;

const DELETED_SUFFIX: &str = " (deleted)";
const SOCKET_PREFIX: &str = "socket:[";

/// Open credential, private key, keystore, or secret file descriptor tracked in a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSecretFd {
    /// Numeric descriptor inside process.
    pub fd: i32,
    /// Path on filesystem (trimmed of `" (deleted)"`).
    pub path: String,
    /// Kernel-reported open inode (`stat` on `/proc/<pid>/fd/<n>`).
    pub open_inode: u64,
    /// `true` if descriptor target ended in `" (deleted)"`.
    pub is_deleted: bool,
    /// Current inode residing at `path` on disk inside the namespace, if still present.
    pub current_disk_inode: Option<u64>,
    /// Modification time of the open inode in whole UNIX seconds.
    pub open_mtime_secs: i64,
    /// Modification time of the current disk target in UNIX seconds, if present.
    pub disk_mtime_secs: Option<i64>,
}

/// Complete FD inspection result for one Linux process.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpenFdSnapshot {
    /// Total valid FD entries present in `/proc/<pid>/fd`.
    pub total_open_fds: u64,
    /// Kernel socket inodes referenced (`socket:[inode]`).
    pub socket_inodes: Vec<u64>,
    /// Open descriptors referring to certificates, private keys, keystores, or `.env`/secrets.
    pub secret_fds: Vec<OpenSecretFd>,
    /// Number of FDs skipped due to permission errors or TOCTOU race (`ENOENT`).
    pub unreadable_fds: u64,
}

/// High-level helper grouping an inspected process PID with its FD snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdInspection {
    /// Target PID.
    pub pid: u32,
    /// Snapshot captured from `/proc/<pid>/fd`.
    pub snapshot: OpenFdSnapshot,
}

/// Returns `true` when `path` matches known TLS certificates, private keys, JVM/PKCS keystores,
/// kubeconfigs, cloud credentials, or `.env` files while excluding noise (`.so`, logs, fonts).
///
/// Zero heap allocations (`O(n)` ASCII case-insensitive slice matching).
#[must_use]
pub fn is_credential_or_tls_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.starts_with(b"/dev/") || bytes.starts_with(b"/proc/") || bytes.starts_with(b"/sys/") {
        return false;
    }
    let ext_ignored = Path::new(path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("so") || ext.eq_ignore_ascii_case("log"));
    if ext_ignored || contains_ignore_ascii_case(bytes, b".so.") || is_system_ca_bundle(bytes) {
        return false;
    }
    has_sensitive_extension(bytes) || has_sensitive_segment(bytes)
}

#[inline]
fn is_system_ca_bundle(bytes: &[u8]) -> bool {
    const TRUST_STORES: &[&[u8]] = &[
        b"/ca-certificates.crt",
        b"/ca-bundle.crt",
        b"/ca-bundle.trust.crt",
        b"/tls-ca-bundle.pem",
    ];
    TRUST_STORES
        .iter()
        .any(|suffix| ends_with_ignore_ascii_case(bytes, suffix))
}

#[inline]
fn has_sensitive_extension(bytes: &[u8]) -> bool {
    const EXTS: &[&[u8]] = &[
        b".pem",
        b".crt",
        b".cer",
        b".der",
        b".key",
        b".p12",
        b".pfx",
        b".jks",
        b".keystore",
        b".truststore",
        b".jceks",
        b".env",
        b".kdbx",
        b".jwt",
    ];
    EXTS.iter()
        .any(|ext| ends_with_ignore_ascii_case(bytes, ext))
        || contains_ignore_ascii_case(bytes, b"/.env.")
        || ends_with_ignore_ascii_case(bytes, b"/.netrc")
}

#[inline]
fn has_sensitive_segment(bytes: &[u8]) -> bool {
    const SEGMENTS: &[&[u8]] = &[
        b"kubeconfig",
        b"/.kube/config",
        b"/tls.crt",
        b"/tls.key",
        b"/ca.crt",
        b"/ca.pem",
        b"/fullchain.pem",
        b"/privkey.pem",
        b"/chain.pem",
        b"/cert.pem",
        b"/etc/letsencrypt/",
        b"/etc/ssl/private/",
        b"/etc/kubernetes/pki/",
        b"/var/lib/kubelet/pki/",
        b"/vault/secrets/",
        b"/run/credentials/",
        b"/run/secrets/",
        b"service-account",
        b"serviceaccount/",
        b"/var/run/secrets/",
        b"secrets.json",
        b"credentials.json",
    ];
    SEGMENTS
        .iter()
        .any(|seg| contains_ignore_ascii_case(bytes, seg))
}

#[inline]
fn ends_with_ignore_ascii_case(haystack: &[u8], suffix: &[u8]) -> bool {
    let Some(start) = haystack.len().checked_sub(suffix.len()) else {
        return false;
    };
    haystack
        .get(start..)
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

#[inline]
fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|win| win.eq_ignore_ascii_case(needle))
}

/// Inspects `/proc/<pid>/fd` (or a test fixture directory) cleanly without panicking on races.
#[must_use]
pub fn inspect_pid_fds(pid: u32, proc_base: &Path, metrics: &ScanMetrics) -> OpenFdSnapshot {
    let mut snapshot = OpenFdSnapshot::default();
    let pid_dir = proc_base.join(pid.to_string());
    let fd_dir = pid_dir.join("fd");
    let root_dir = pid_dir.join("root");

    let Ok(entries) = fs::read_dir(&fd_dir) else {
        return snapshot;
    };

    for entry in entries.flatten() {
        snapshot.total_open_fds = snapshot.total_open_fds.saturating_add(1);
        metrics.fds_inspected.increment();

        let fd_path = entry.path();
        let Ok(raw_fd_name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(fd_num) = raw_fd_name.parse::<i32>() else {
            continue;
        };

        let Ok(link_target) = fs::read_link(&fd_path) else {
            snapshot.unreadable_fds = snapshot.unreadable_fds.saturating_add(1);
            continue;
        };
        let target_str = link_target.to_string_lossy();

        if let Some(sock_ino) = parse_socket_inode(&target_str) {
            snapshot.socket_inodes.push(sock_ino);
            continue;
        }

        if let Some(secret_fd) = classify_fd_target(fd_num, &target_str, &fd_path, &root_dir) {
            snapshot.secret_fds.push(secret_fd);
        }
    }

    snapshot
}

fn classify_fd_target(
    fd_num: i32,
    raw_target: &str,
    proc_fd_path: &Path,
    proc_root_dir: &Path,
) -> Option<OpenSecretFd> {
    let (clean_path, is_deleted) = raw_target
        .strip_suffix(DELETED_SUFFIX)
        .map_or((raw_target, false), |stripped| (stripped, true));

    if !is_credential_or_tls_path(clean_path) {
        return None;
    }

    let open_meta = fs::metadata(proc_fd_path).ok()?;
    let open_inode = open_meta.ino();
    let open_mtime_secs = open_meta.mtime();

    let disk_probe = resolve_disk_target(clean_path, proc_root_dir);
    let (current_disk_inode, disk_mtime_secs) = disk_probe
        .as_ref()
        .and_then(|p| fs::metadata(p).ok())
        .map_or((None, None), |m| (Some(m.ino()), Some(m.mtime())));

    Some(OpenSecretFd {
        fd: fd_num,
        path: String::from(clean_path),
        open_inode,
        is_deleted,
        current_disk_inode,
        open_mtime_secs,
        disk_mtime_secs,
    })
}

fn resolve_disk_target(clean_path: &str, proc_root_dir: &Path) -> Option<std::path::PathBuf> {
    let rel = clean_path.strip_prefix('/')?;
    if proc_root_dir.exists() {
        Some(proc_root_dir.join(rel))
    } else {
        Some(std::path::PathBuf::from(clean_path))
    }
}

#[inline]
fn parse_socket_inode(target: &str) -> Option<u64> {
    let inner = target.strip_prefix(SOCKET_PREFIX)?.strip_suffix(']')?;
    inner.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_tls_and_ignores_shared_libraries() {
        assert!(is_credential_or_tls_path(
            "/etc/letsencrypt/live/api/fullchain.pem"
        ));
        assert!(is_credential_or_tls_path("/app/secrets/tls.key"));
        assert!(is_credential_or_tls_path("/etc/app/.env.production"));
        assert!(is_credential_or_tls_path(
            "/var/run/secrets/kubernetes.io/serviceaccount/token"
        ));
        assert!(is_credential_or_tls_path(
            "/run/credentials/api.service/db_password"
        ));
        assert!(is_credential_or_tls_path("/run/secrets/api_signing_key"));
        assert!(is_credential_or_tls_path(
            "/etc/kubernetes/pki/apiserver.crt"
        ));
        assert!(!is_credential_or_tls_path(
            "/etc/ssl/certs/ca-certificates.crt"
        ));
        assert!(!is_credential_or_tls_path(
            "/etc/pki/tls/certs/ca-bundle.crt"
        ));
        assert!(!is_credential_or_tls_path(
            "/usr/lib/x86_64-linux-gnu/libssl.so.3"
        ));
        assert!(!is_credential_or_tls_path("/dev/null"));
    }

    #[test]
    fn parses_kernel_socket_inode() {
        assert_eq!(parse_socket_inode("socket:[991122]"), Some(991_122));
        assert_eq!(parse_socket_inode("/etc/ssl/cert.pem"), None);
    }
}
