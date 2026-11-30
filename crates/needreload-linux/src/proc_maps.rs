//! Zero-copy `/proc/<pid>/maps` parser catching memory-mapped unlinked keystores, PKCS#12
//! bundles, PEM files, and environment blobs while ignoring binary/shared-library noise.

use std::{fs, path::Path};

use memchr::memchr;

use crate::proc_fd::is_credential_or_tls_path;

/// Bounded safety read limit (4 MiB) when scanning `/proc/<pid>/maps`.
const MAX_MAPS_BYTES: usize = 4 * 1024 * 1024;
const DELETED_SUFFIX: &str = " (deleted)";

/// A deleted/unlinked credential or certificate artifact pinned via `mmap()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedDeletedArtifact {
    /// Original mapped filesystem path (without `" (deleted)"`).
    pub path: String,
    /// File inode recorded in `/proc/<pid>/maps`.
    pub inode: u64,
}

/// Scans `/proc/<pid>/maps` for memory-mapped deleted credential/TLS artifacts.
#[must_use]
pub fn scan_pid_maps(pid: u32, proc_base: &Path) -> Vec<MappedDeletedArtifact> {
    let maps_path = proc_base.join(pid.to_string()).join("maps");
    let Ok(bytes) = crate::read_bounded_nofollow(&maps_path, MAX_MAPS_BYTES) else {
        // Fallback when procfs reports size/O_NOFOLLOW quirks in virtual FS on older kernels.
        let Ok(fallback) = fs::read(&maps_path) else {
            return Vec::new();
        };
        return parse_maps_bytes(&fallback);
    };
    parse_maps_bytes(&bytes)
}

/// Pure slice parser for `/proc/<pid>/maps`, reusable by fuzz targets and unit tests.
#[must_use]
pub fn parse_maps_bytes(bytes: &[u8]) -> Vec<MappedDeletedArtifact> {
    let mut found = Vec::new();
    let mut seen_inodes = Vec::new();
    let mut start = 0_usize;

    while let Some(rel_nl) = memchr(b'\n', bytes.get(start..).unwrap_or(&[])) {
        let end = start.saturating_add(rel_nl);
        if let Some(line) = bytes.get(start..end)
            && let Some(item) = parse_map_line(line)
            && !seen_inodes.contains(&item.inode)
        {
            seen_inodes.push(item.inode);
            found.push(item);
        }
        start = end.saturating_add(1);
    }

    if let Some(tail) = bytes.get(start..)
        && !tail.is_empty()
        && let Some(item) = parse_map_line(tail)
        && !seen_inodes.contains(&item.inode)
    {
        found.push(item);
    }

    found
}

fn parse_map_line(line: &[u8]) -> Option<MappedDeletedArtifact> {
    let text = core::str::from_utf8(line).ok()?.trim();
    if !text.ends_with(DELETED_SUFFIX) {
        return None;
    }

    let mut cols = text.split_ascii_whitespace();
    let _addr = cols.next()?;
    let _perms = cols.next()?;
    let _offset = cols.next()?;
    let _dev = cols.next()?;
    let inode_str = cols.next()?;
    let inode = inode_str.parse::<u64>().ok()?;
    if inode == 0 {
        return None;
    }

    let path_start = text.find('/')?;
    let raw_path = text.get(path_start..)?;
    let clean = raw_path.strip_suffix(DELETED_SUFFIX)?;
    if !is_credential_or_tls_path(clean) {
        return None;
    }

    Some(MappedDeletedArtifact {
        path: String::from(clean),
        inode,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_so_libs_and_keeps_deleted_keystore_mmap() {
        let maps = b"7f9a0000-7f9a1000 r--p 00000000 fd:01 12345 /usr/lib/libssl.so.3 (deleted)\n\
7f9b0000-7f9b4000 r--p 00000000 fd:01 99887 /etc/kafka/tls/keystore.jks (deleted)\n\
7f9b4000-7f9b8000 r--p 00004000 fd:01 99887 /etc/kafka/tls/keystore.jks (deleted)\n";
        let res = parse_maps_bytes(maps);
        assert_eq!(res.len(), 1);
        assert_eq!(res.first().map(|r| r.inode), Some(99_887));
        assert_eq!(
            res.first().map(|r| r.path.as_str()),
            Some("/etc/kafka/tls/keystore.jks")
        );
    }
}
