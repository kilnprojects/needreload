//! Zero-copy `/proc/<pid>/mountinfo` parser and Docker bind-mount / Kubernetes `subPath`
//! frozen-inode detector.
//!
//! Solves `moby/moby#15793` and `kubernetes/kubernetes#50345`: detects single-file bind mounts
//! whose mounted inode diverged from the current host file or rotated `..data` Secret symlink,
//! where `SIGHUP` is provably insufficient and full container recreation/restart is required.

use std::{fs, path::Path};

use memchr::memchr;
use needreload_domain::MountDriftEvidence;

use crate::{os_runtime::extract_file_meta, proc_fd::is_credential_or_tls_path};

/// Parsed single-file or secret/TLS mount entry from `/proc/<pid>/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindMountEntry {
    /// Path relative to the root of the source filesystem (field 4 in `mountinfo`).
    pub source_root: String,
    /// Mount point inside the process's mount namespace (field 5 in `mountinfo`).
    pub mount_point: String,
    /// Kernel filesystem type after separator `-` (`ext4`, `overlay`, `tmpfs`, etc.).
    pub fs_type: String,
    /// Underlying block device or host source string.
    pub mount_source: String,
}

/// Parses raw `/proc/<pid>/mountinfo` bytes into bind-mount candidates referencing certificates,
/// keys, env files, or Kubernetes atomic-writer (`..YYYY_` / `kubernetes.io~`) secret mounts.
#[must_use]
pub fn parse_mountinfo_bytes(bytes: &[u8]) -> Vec<BindMountEntry> {
    let mut entries = Vec::new();
    let mut start = 0_usize;

    while let Some(rel_nl) = memchr(b'\n', bytes.get(start..).unwrap_or(&[])) {
        let end = start.saturating_add(rel_nl);
        if let Some(line) = bytes.get(start..end)
            && let Some(parsed) = parse_mountinfo_line(line)
        {
            entries.push(parsed);
        }
        start = end.saturating_add(1);
    }

    if let Some(tail) = bytes.get(start..)
        && !tail.is_empty()
        && let Some(parsed) = parse_mountinfo_line(tail)
    {
        entries.push(parsed);
    }

    entries
}

fn parse_mountinfo_line(line: &[u8]) -> Option<BindMountEntry> {
    let text = core::str::from_utf8(line).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut cols = trimmed.split(' ');
    let _mount_id = cols.next()?;
    let _parent_id = cols.next()?;
    let _dev_major_minor = cols.next()?;
    let root_raw = cols.next()?;
    let mount_point_raw = cols.next()?;
    let _mount_opts = cols.next()?;

    // Advance past variable-count optional tagged fields until exact "-" separator.
    loop {
        match cols.next() {
            Some("-") => break,
            Some(_) => {},
            None => return None,
        }
    }

    let fs_type_raw = cols.next()?;
    let mount_source_raw = cols.next()?;

    let source_root = unescape_mount_field(root_raw);
    let mount_point = unescape_mount_field(mount_point_raw);

    let interesting_root =
        is_k8s_atomic_path(&source_root) || is_credential_or_tls_path(&source_root);
    let interesting_target = is_credential_or_tls_path(&mount_point);

    // Whole-directory mounts keep root == "/" unless pointing at a host subdir/file.
    let single_file_hint = source_root != "/" && (interesting_root || interesting_target);
    if !single_file_hint {
        return None;
    }

    Some(BindMountEntry {
        source_root,
        mount_point,
        fs_type: String::from(fs_type_raw),
        mount_source: unescape_mount_field(mount_source_raw),
    })
}

/// Checks whether a parsed bind mount exhibits Kubernetes `subPath` `..data` timestamp lag
/// OR host-vs-container inode divergence (e.g., after `certbot` / `mv` / `vim` atomic rename).
#[must_use]
pub fn check_mount_drift(
    entry: &BindMountEntry,
    proc_root_prefix: &Path,
    host_fs_prefix: &Path,
) -> Option<MountDriftEvidence> {
    let is_k8s_subpath = is_k8s_atomic_path(&entry.source_root);
    let trimmed_target = entry.mount_point.trim_start_matches('/');
    let container_path = proc_root_prefix.join(trimmed_target);

    let container_meta = fs::metadata(&container_path).ok()?;
    if !container_meta.is_file() {
        return None;
    }
    let container_fields = extract_file_meta(&container_meta);
    let mounted_inode = container_fields.ino;

    // Case 1: Kubernetes subPath mount pointing into `.../..2026_11_.../file` while sibling
    // `..data` symlink already moved to a newer timestamp directory!
    if is_k8s_subpath
        && let Some(stale) = detect_k8s_subpath_drift(entry, mounted_inode, host_fs_prefix)
    {
        return Some(stale);
    }

    // Case 2: Host path matches `host_fs_prefix / source_root` directly (host bind mount).
    let trimmed_source = entry.source_root.trim_start_matches('/');
    let host_path = host_fs_prefix.join(trimmed_source);
    let Ok(host_meta) = fs::metadata(&host_path) else {
        // Host source vanished or unlinked (`nlink == 0` / deleted host file while container mount
        // remains!).
        if is_k8s_subpath || entry.fs_type == "tmpfs" || container_fields.nlink == 0 {
            return Some(MountDriftEvidence {
                container_target_path: entry.mount_point.clone(),
                mount_source_root: entry.source_root.clone(),
                mounted_inode,
                host_current_inode: None,
                is_k8s_subpath,
            });
        }
        return None;
    };

    let host_ino = extract_file_meta(&host_meta).ino;
    if host_ino != mounted_inode {
        return Some(MountDriftEvidence {
            container_target_path: entry.mount_point.clone(),
            mount_source_root: entry.source_root.clone(),
            mounted_inode,
            host_current_inode: Some(host_ino),
            is_k8s_subpath,
        });
    }

    None
}

fn detect_k8s_subpath_drift(
    entry: &BindMountEntry,
    mounted_inode: u64,
    host_fs_prefix: &Path,
) -> Option<MountDriftEvidence> {
    let trimmed_source = entry.source_root.trim_start_matches('/');
    let host_file_in_ts = host_fs_prefix.join(trimmed_source);
    let ts_dir = host_file_in_ts.parent()?;
    let file_name = host_file_in_ts.file_name()?;
    let volume_root = ts_dir.parent()?;
    let current_via_data = volume_root.join("..data").join(file_name);

    let current_meta = fs::metadata(&current_via_data).ok()?;
    let current_ino = extract_file_meta(&current_meta).ino;
    if current_ino != mounted_inode {
        return Some(MountDriftEvidence {
            container_target_path: entry.mount_point.clone(),
            mount_source_root: entry.source_root.clone(),
            mounted_inode,
            host_current_inode: Some(current_ino),
            is_k8s_subpath: true,
        });
    }
    None
}

#[inline]
fn is_k8s_atomic_path(path: &str) -> bool {
    path.contains("/..20")
        || path.contains("kubernetes.io~secret")
        || path.contains("kubernetes.io~configmap")
}

/// Unescapes kernel octal escapes (`\040`, `\011`, `\012`, `\134`) in `mountinfo` paths.
fn unescape_mount_field(raw: &str) -> String {
    if !raw.contains('\\') {
        return String::from(raw);
    }
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'\\'
            && let Some(oct_slice) = bytes.get(i.saturating_add(1)..i.saturating_add(4))
            && let Ok(oct_str) = core::str::from_utf8(oct_slice)
            && let Ok(val) = u8::from_str_radix(oct_str, 8)
        {
            out.push(char::from(val));
            i = i.saturating_add(4);
            continue;
        }
        out.push(char::from(b));
        i = i.saturating_add(1);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn detects_k8s_subpath_frozen_inode_when_data_symlink_rotates()
    -> Result<(), Box<dyn core::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let fake_host = tmp.path().join("host");
        let vol = fake_host.join("var/lib/kubelet/pods/pod1/volumes/kubernetes.io~secret/tls");
        let ts1 = vol.join("..2026_11_01_00_00_00.111");
        let ts2 = vol.join("..2026_11_30_00_00_00.222");
        fs::create_dir_all(&ts1)?;
        fs::create_dir_all(&ts2)?;

        let old_cert = ts1.join("tls.crt");
        let new_cert = ts2.join("tls.crt");
        fs::write(&old_cert, b"OLD_CERT")?;
        fs::write(&new_cert, b"NEW_CERT")?;
        symlink(&ts2, vol.join("..data"))?;

        // Container sees `tls.crt` pinned at old_cert (via simulated `/proc/<pid>/root`).
        let proc_root = tmp.path().join("proc_root");
        fs::create_dir_all(proc_root.join("etc/ssl"))?;
        fs::hard_link(&old_cert, proc_root.join("etc/ssl/tls.crt"))?;

        let mountinfo_line = b"452 440 259:1 /var/lib/kubelet/pods/pod1/volumes/kubernetes.io~secret/tls/..2026_11_01_00_00_00.111/tls.crt /etc/ssl/tls.crt ro,nosuid - tmpfs tmpfs rw\n";
        let entries = parse_mountinfo_bytes(mountinfo_line);
        if entries.len() != 1 {
            return Err("expected 1 mount entry".into());
        }

        let entry = entries.first().ok_or("missing mount entry")?;
        let drift = check_mount_drift(entry, &proc_root, &fake_host);
        let evidence = drift.ok_or("expected subPath drift to be detected")?;
        if !evidence.is_k8s_subpath {
            return Err("expected is_k8s_subpath == true".into());
        }
        if evidence.host_current_inode == Some(evidence.mounted_inode) {
            return Err("expected host_current_inode != mounted_inode".into());
        }
        Ok(())
    }

    #[test]
    fn detects_docker_bind_mount_drift_and_octal_escapes() -> Result<(), Box<dyn core::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let fake_host = tmp.path().join("host");
        let proc_root = tmp.path().join("proc_root");
        fs::create_dir_all(fake_host.join("etc/my dir"))?;
        fs::create_dir_all(proc_root.join("app/my dir"))?;

        let host_file = fake_host.join("etc/my dir/api.env");
        let container_file = proc_root.join("app/my dir/api.env");
        fs::write(&host_file, b"V=1\n")?;
        fs::write(&container_file, b"V=0\n")?;

        let mountinfo_line =
            b"120 1 8:1 /etc/my\\040dir/api.env /app/my\\040dir/api.env rw - ext4 /dev/sda1 rw";
        let entries = parse_mountinfo_bytes(mountinfo_line);
        let entry = entries.first().ok_or("expected escaped mount entry")?;
        if entry.source_root != "/etc/my dir/api.env" {
            return Err("octal \\040 space unescape failed".into());
        }

        let drift = check_mount_drift(entry, &proc_root, &fake_host)
            .ok_or("expected docker bind mount inode drift")?;
        if drift.is_k8s_subpath {
            return Err("docker bind mount wrongly marked as k8s subpath".into());
        }

        fs::remove_file(&host_file)?;
        let deleted_line =
            b"121 1 0:9 /etc/my\\040dir/api.env /app/my\\040dir/api.env rw - tmpfs tmpfs rw\n";
        let del_entries = parse_mountinfo_bytes(deleted_line);
        let del_entry = del_entries.first().ok_or("expected tmpfs entry")?;
        if check_mount_drift(del_entry, &proc_root, &fake_host).is_none() {
            return Err("expected drift when host file vanished on tmpfs".into());
        }
        Ok(())
    }
}
