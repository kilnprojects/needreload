//! Safe `/proc/<pid>/fd` inspector separating deleted/stale credential FDs, socket inodes,
//! and total FD counts for `RLIMIT_NOFILE` exhaustion telemetry.

use std::{fs, path::Path};

use needreload_domain::ScanMetrics;

use crate::os_runtime::extract_file_meta;

const DELETED_SUFFIX: &str = " (deleted)";
const SOCKET_PREFIX: &[u8] = b"socket:[";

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
    if bytes.is_empty()
        || bytes.starts_with(b"/dev/")
        || bytes.starts_with(b"/proc/")
        || bytes.starts_with(b"/sys/")
        || bytes.starts_with(b"pipe:[")
        || bytes.starts_with(b"anon_inode:")
        || bytes.starts_with(b"socket:[")
        || bytes.starts_with(b"/memfd:")
    {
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
pub(crate) fn is_system_ca_bundle(bytes: &[u8]) -> bool {
    const TRUST_STORES: &[&[u8]] = &[
        b"/ca-certificates.crt",
        b"/ca-bundle.crt",
        b"/ca-bundle.trust.crt",
        b"/tls-ca-bundle.pem",
        b"/cacerts",
    ];
    TRUST_STORES
        .iter()
        .any(|suffix| ends_with_ignore_ascii_case(bytes, suffix))
}

/// Returns `true` when `path` is a system-wide consolidated CA bundle (`ca-certificates.crt`,
/// `ca-bundle.crt`, JVM `cacerts`, etc.) that should not be audited as a server leaf certificate.
#[inline]
#[must_use]
pub fn is_system_ca_bundle_path(path: &str) -> bool {
    is_system_ca_bundle(path.as_bytes())
}

#[inline]
fn has_sensitive_extension(bytes: &[u8]) -> bool {
    let Some(&last) = bytes.last() else {
        return false;
    };
    let suffixes: &[&[u8]] = match last.to_ascii_lowercase() {
        b'm' => &[b".pem"],
        b't' => &[b".crt", b".jwt", b".ticket"],
        b'r' => &[b".cer", b".der"],
        b'y' => &[b".key"],
        b'2' => &[b".p12"],
        b'x' => &[b".pfx", b".kdbx"],
        b's' => &[b".jks", b".jceks", b"/.pgpass"],
        b'l' => &[b".crl"],
        b'b' => &[b"-cert.pub"],
        b'e' => &[b".keystore", b".truststore"],
        b'v' => &[b".env"],
        b'c' => &[b"/.netrc"],
        b'n' => &[
            b"/secrets.json",
            b"/credentials.json",
            b"/acme.json",
            b"/auth.json",
            b"/.docker/config.json",
            b"/.vault-token",
        ],
        b'g' => &[b"/.kube/config", b"/kubeconfig"],
        _ => &[],
    };
    suffixes
        .iter()
        .any(|ext| ends_with_ignore_ascii_case(bytes, ext))
        || contains_ignore_ascii_case(bytes, b"/.env.")
}

#[inline]
fn has_sensitive_segment(bytes: &[u8]) -> bool {
    const SEGMENTS: &[&[u8]] = &[
        b"kubeconfig",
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
        b"session_ticket",
        b"ticket.key",
        b"tls-ticket",
        b"client-ca",
        b"trusted-user-ca",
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
    let Some(&first) = needle.first() else {
        return false;
    };
    let needle_len = needle.len();
    if haystack.len() < needle_len {
        return false;
    }
    let lo = first.to_ascii_lowercase();
    let hi = first.to_ascii_uppercase();
    let search_limit = haystack.len().saturating_sub(needle_len).saturating_add(1);
    let mut offset = 0_usize;
    while let Some(hay_slice) = haystack.get(offset..search_limit) {
        let Some(rel) = memchr::memchr2(lo, hi, hay_slice) else {
            return false;
        };
        let start = offset.saturating_add(rel);
        let end = start.saturating_add(needle_len);
        if haystack
            .get(start..end)
            .is_some_and(|win| win.eq_ignore_ascii_case(needle))
        {
            return true;
        }
        offset = start.saturating_add(1);
    }
    false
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
    let mut fd_path_buf = fd_dir;

    for entry in entries.flatten() {
        snapshot.total_open_fds = snapshot.total_open_fds.saturating_add(1);
        metrics.fds_inspected.increment();

        let raw_name = entry.file_name();
        let name_str = raw_name.to_string_lossy();
        let Some(fd_num) = parse_ascii_i32(name_str.as_bytes()) else {
            continue;
        };

        fd_path_buf.push(&raw_name);
        let link_res = fs::read_link(&fd_path_buf);
        if let Ok(link_target) = link_res {
            let target_str = link_target.to_string_lossy();
            let raw_bytes = target_str.as_bytes();
            if let Some(sock_ino) = parse_socket_inode_bytes(raw_bytes) {
                snapshot.socket_inodes.push(sock_ino);
            } else if !raw_bytes.starts_with(b"pipe:[")
                && !raw_bytes.starts_with(b"anon_inode:")
                && !raw_bytes.starts_with(b"/memfd:")
                && let Some(secret_fd) =
                    classify_link_target(fd_num, &link_target, &fd_path_buf, &root_dir)
            {
                snapshot.secret_fds.push(secret_fd);
            }
        } else {
            snapshot.unreadable_fds = snapshot.unreadable_fds.saturating_add(1);
        }
        let _ = fd_path_buf.pop();
    }

    snapshot
}

#[inline]
fn classify_link_target(
    fd_num: i32,
    link_target: &Path,
    proc_fd_path: &Path,
    proc_root_dir: &Path,
) -> Option<OpenSecretFd> {
    if let Some(valid) = link_target.to_str() {
        return classify_fd_target(fd_num, valid, proc_fd_path, proc_root_dir);
    }
    let lossy = link_target.to_string_lossy();
    classify_fd_target(fd_num, &lossy, proc_fd_path, proc_root_dir)
}

#[inline]
fn parse_ascii_i32(bytes: &[u8]) -> Option<i32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0_i32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val
            .checked_mul(10)?
            .checked_add(i32::from(b.saturating_sub(b'0')))?;
    }
    Some(val)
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
    let open_fields = extract_file_meta(&open_meta);
    let open_inode = open_fields.ino;
    let open_mtime_secs = open_fields.mtime_secs;

    let disk_probe = resolve_disk_target(clean_path, proc_root_dir);
    let (mut current_disk_inode, mut disk_mtime_secs) = disk_probe
        .as_ref()
        .and_then(|p| fs::metadata(p).ok())
        .map_or((None, None), |m| {
            let df = extract_file_meta(&m);
            (Some(df.ino), Some(df.mtime_secs))
        });

    if !is_deleted
        && current_disk_inode == Some(open_inode)
        && let Some(live_target) = resolve_certbot_live_target(clean_path, proc_root_dir)
        && let Ok(live_meta) = fs::metadata(&live_target)
    {
        let live_df = extract_file_meta(&live_meta);
        if live_df.ino != open_inode {
            current_disk_inode = Some(live_df.ino);
            disk_mtime_secs = Some(live_df.mtime_secs);
        }
    }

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

/// Resolves Certbot `.../archive/<domain>/<stem><digits>.<ext>` targets back to their active
/// companion symlink `.../live/<domain>/<stem>.<ext>` so kernel-resolved FD targets still detect
/// symlink rotation (`NR002`).
fn resolve_certbot_live_target(
    clean_path: &str,
    proc_root_dir: &Path,
) -> Option<std::path::PathBuf> {
    let (prefix, rest) = clean_path.rsplit_once("/archive/")?;
    let (subdir, filename) = match rest.rsplit_once('/') {
        Some((dir, file)) if !dir.is_empty() && !dir.contains("..") => (Some(dir), file),
        None => (None, rest),
        _ => return None,
    };
    let (base, ext) = filename.rsplit_once('.')?;
    let stem = base.trim_end_matches(|ch: char| ch.is_ascii_digit());
    if stem.is_empty() || stem.len() == base.len() {
        return None;
    }
    let live_path = subdir.map_or_else(
        || format!("{prefix}/live/{stem}.{ext}"),
        |dir| format!("{prefix}/live/{dir}/{stem}.{ext}"),
    );
    resolve_disk_target(&live_path, proc_root_dir)
}

#[inline]
fn parse_socket_inode_bytes(target: &[u8]) -> Option<u64> {
    let inner = target.strip_prefix(SOCKET_PREFIX)?.strip_suffix(b"]")?;
    if inner.is_empty() {
        return None;
    }
    let mut val = 0_u64;
    for &b in inner {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val
            .checked_mul(10)?
            .checked_add(u64::from(b.saturating_sub(b'0')))?;
    }
    Some(val)
}

#[cfg(test)]
#[inline]
fn parse_socket_inode(target: &str) -> Option<u64> {
    parse_socket_inode_bytes(target.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_tls_and_ignores_shared_libraries() {
        const CASES: &[(&str, bool)] = &[
            ("/etc/letsencrypt/live/api/fullchain.pem", true),
            ("/app/secrets/tls.key", true),
            ("/etc/app/.env.production", true),
            ("/var/run/secrets/kubernetes.io/serviceaccount/token", true),
            ("/run/credentials/api.service/db_password", true),
            ("/run/secrets/api_signing_key", true),
            ("/etc/kubernetes/pki/apiserver.crt", true),
            ("/etc/traefik/acme.json", true),
            ("/root/.codex/auth.json", true),
            ("/home/postgres/.pgpass", true),
            ("/root/.docker/config.json", true),
            ("/home/vault/.vault-token", true),
            ("/srv/app/secrets/keystore.jceks", true),
            ("/etc/nginx/ssl/mtls.crl", true),
            ("/etc/nginx/ssl/ticket.key", true),
            ("/etc/nginx/stek/session.ticket", true),
            ("/etc/ssh/ssh_host_ed25519_key-cert.pub", true),
            ("/etc/ssh/trusted-user-ca-keys.pem", true),
            ("/etc/ssl/certs/ca-certificates.crt", false),
            ("/etc/pki/tls/certs/ca-bundle.crt", false),
            ("/usr/lib/x86_64-linux-gnu/libssl.so.3", false),
            ("/dev/null", false),
            ("pipe:[12345]", false),
            ("anon_inode:[eventfd]", false),
            ("/memfd:jit-cache", false),
        ];
        for &(path, expected) in CASES {
            assert_eq!(is_credential_or_tls_path(path), expected, "{path}");
        }
    }

    #[test]
    fn parses_kernel_socket_inode() {
        assert_eq!(parse_socket_inode("socket:[991122]"), Some(991_122));
        assert_eq!(parse_socket_inode("/etc/ssl/cert.pem"), None);
    }

    #[test]
    fn detects_certbot_live_symlink_rotation_from_archive_fd()
    -> Result<(), Box<dyn core::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let arch = tmp.path().join("letsencrypt/archive/api.local");
        let live = tmp.path().join("letsencrypt/live/api.local");
        fs::create_dir_all(&arch)?;
        fs::create_dir_all(&live)?;

        let v1 = arch.join("fullchain1.pem");
        let v2 = arch.join("fullchain2.pem");
        fs::write(&v1, b"CERT_V1")?;
        fs::write(&v2, b"CERT_V2")?;
        std::os::unix::fs::symlink(&v2, live.join("fullchain.pem"))?;

        let proc_root = tmp.path().join("proc");
        let fd_dir = proc_root.join("777/fd");
        fs::create_dir_all(&fd_dir)?;
        std::os::unix::fs::symlink(&v1, fd_dir.join("3"))?;

        let metrics = ScanMetrics::new();
        let snap = inspect_pid_fds(777, &proc_root, &metrics);
        let fd = snap
            .secret_fds
            .first()
            .ok_or("expected open archive cert fd")?;
        if fd.current_disk_inode == Some(fd.open_inode) {
            return Err("expected NR002 stale archive inode vs live symlink".into());
        }
        Ok(())
    }
}
