//! Cross-OS file metadata abstraction plus native macOS (`lsof`/`launchd`) and Windows
//! (`netstat`/`tasklist`) runtime process, open-credential, and socket discovery.

#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::process::Command;
#[cfg(not(unix))]
use std::time::UNIX_EPOCH;
use std::{collections::HashMap, fs, net::SocketAddr};

use crate::proc_fd::is_credential_or_tls_path;

/// Uniform file metadata extracted cleanly across Linux, macOS, BSD, and Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMetaFields {
    /// Filesystem device ID (`0` on platforms without POSIX device IDs).
    pub dev: u64,
    /// Inode / file index (`0` on platforms without POSIX inodes).
    pub ino: u64,
    /// Modification timestamp seconds since UNIX epoch.
    pub mtime_secs: i64,
    /// Modification sub-second nanoseconds.
    pub mtime_nsec: i64,
    /// Byte length on disk.
    pub size: u64,
    /// POSIX permission bits (`mode & 0o7777`), or `0o600`/`0o400` mapped on Windows NTFS.
    pub mode: u32,
    /// Owner UID (`0` on non-Unix).
    pub uid: u32,
    /// Owner GID (`0` on non-Unix).
    pub gid: u32,
    /// Hard link count (`1` when unavailable).
    pub nlink: u64,
}

/// Extracts [`FileMetaFields`] cleanly from `std::fs::Metadata` on any target OS.
#[must_use]
pub fn extract_file_meta(meta: &fs::Metadata) -> FileMetaFields {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        FileMetaFields {
            dev: meta.dev(),
            ino: meta.ino(),
            mtime_secs: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            size: meta.len(),
            mode: meta.mode() & 0o7777,
            uid: meta.uid(),
            gid: meta.gid(),
            nlink: meta.nlink(),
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
        FileMetaFields {
            dev: 0,
            ino: meta.len(),
            mtime_secs,
            mtime_nsec,
            size: meta.len(),
            mode,
            uid: 0,
            gid: 0,
            nlink: 1,
        }
    }
}

/// Converts [`FileMetaFields`] modification timestamp to signed UNIX milliseconds cleanly.
#[must_use]
pub const fn file_mtime_millis(fields: &FileMetaFields) -> i64 {
    let sub_ms = fields.mtime_nsec.div_euclid(1_000_000);
    fields
        .mtime_secs
        .saturating_mul(1_000)
        .saturating_add(sub_ms)
}

/// Process, open credential/cert file, deleted-FD, and listening-socket snapshot discovered via
/// native macOS (`lsof`) or Windows (`netstat` + `tasklist`) adapters when `/proc` does not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeOsProcess {
    /// OS process identifier.
    pub pid: u32,
    /// Parent process identifier (`0` if unavailable).
    pub ppid: u32,
    /// Short executable / command name.
    pub comm: String,
    /// Open credential/certificate files detected (`path`, `is_unlinked_deleted`).
    pub open_files: Vec<(String, bool)>,
    /// Local TCP listening endpoints owned by this PID.
    pub listening_addrs: Vec<SocketAddr>,
}

/// Runs native process + listening socket discovery on macOS and Windows hosts cleanly without
/// shell execution; returns empty on Linux (which inspects `/proc` directly at sub-millisecond speed).
#[must_use]
#[cfg_attr(
    not(any(target_os = "macos", target_os = "windows")),
    expect(
        clippy::missing_const_for_fn,
        reason = "uses process::Command on macOS and Windows"
    )
)]
pub fn discover_native_nonlinux_processes() -> Vec<NativeOsProcess> {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("/usr/sbin/lsof")
            .args(["-nP", "-Fpcfn"])
            .output()
            && out.status.success()
        {
            return parse_macos_lsof_f_output(&out.stdout);
        }
        return Vec::new();
    }
    #[cfg(target_os = "windows")]
    {
        let netstat = Command::new("netstat")
            .args(["-ano", "-p", "TCP"])
            .output()
            .map(|o| o.stdout)
            .unwrap_or_default();
        let tasklist = Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .output()
            .map(|o| o.stdout)
            .unwrap_or_default();
        return parse_windows_netstat_and_tasklist(&netstat, &tasklist);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

/// Parses bounded `lsof -nP -F...` output cleanly (used natively on macOS and unit-tested on Linux).
#[must_use]
pub fn parse_macos_lsof_f_output(raw: &[u8]) -> Vec<NativeOsProcess> {
    let Ok(text) = core::str::from_utf8(raw) else {
        return Vec::new();
    };
    let mut processes: Vec<NativeOsProcess> = Vec::new();
    let mut current: Option<NativeOsProcess> = None;

    for line in text.lines() {
        if let Some(pid_str) = line.strip_prefix('p') {
            if let Some(prev) = current.take() {
                processes.push(prev);
            }
            if let Ok(pid) = pid_str.trim().parse::<u32>() {
                current = Some(NativeOsProcess {
                    pid,
                    ppid: 0,
                    comm: String::new(),
                    open_files: Vec::new(),
                    listening_addrs: Vec::new(),
                });
            }
            continue;
        }
        let Some(proc_ref) = current.as_mut() else {
            continue;
        };
        apply_lsof_field_line(line, proc_ref);
    }
    if let Some(last) = current {
        processes.push(last);
    }
    processes
}

fn apply_lsof_field_line(line: &str, proc_ref: &mut NativeOsProcess) {
    if let Some(cmd) = line.strip_prefix('c') {
        proc_ref.comm = String::from(cmd.trim());
    } else if let Some(ppid_str) = line.strip_prefix('R')
        && let Ok(ppid) = ppid_str.trim().parse::<u32>()
    {
        proc_ref.ppid = ppid;
    } else if let Some(name_raw) = line.strip_prefix('n') {
        let name = name_raw.trim();
        if let Some(sock) = parse_lsof_listen_addr(name) {
            if !proc_ref.listening_addrs.contains(&sock) {
                proc_ref.listening_addrs.push(sock);
            }
            return;
        }
        let (clean, deleted) = name
            .strip_suffix(" (deleted)")
            .map_or((name, false), |s| (s, true));
        if clean.starts_with('/') && is_credential_or_tls_path(clean) {
            proc_ref.open_files.push((String::from(clean), deleted));
        }
    }
}

fn parse_lsof_listen_addr(name: &str) -> Option<SocketAddr> {
    let endpoint = name.strip_suffix(" (LISTEN)").unwrap_or(name);
    if endpoint.contains("->") {
        return None;
    }
    let normalized = endpoint.replacen("*:", "127.0.0.1:", 1);
    normalized.parse::<SocketAddr>().ok()
}

/// Parses Windows `netstat -ano -p TCP` + `tasklist /FO CSV /NH` output into [`NativeOsProcess`].
#[must_use]
pub fn parse_windows_netstat_and_tasklist(
    netstat_raw: &[u8],
    tasklist_raw: &[u8],
) -> Vec<NativeOsProcess> {
    let mut names_by_pid: HashMap<u32, String> = HashMap::new();
    if let Ok(tl_text) = core::str::from_utf8(tasklist_raw) {
        for line in tl_text.lines() {
            if let Some((pid, img)) = parse_windows_csv_line(line) {
                names_by_pid.insert(pid, img);
            }
        }
    }

    let mut map: HashMap<u32, NativeOsProcess> = HashMap::new();
    if let Ok(ns_text) = core::str::from_utf8(netstat_raw) {
        for line in ns_text.lines() {
            let cols: Vec<&str> = line.split_ascii_whitespace().collect();
            if cols.len() < 5 || !cols.first().is_some_and(|p| p.eq_ignore_ascii_case("TCP")) {
                continue;
            }
            if !cols
                .get(3)
                .is_some_and(|st| st.eq_ignore_ascii_case("LISTENING"))
            {
                continue;
            }
            let Some(local_raw) = cols.get(1) else {
                continue;
            };
            let normalized = local_raw
                .replacen("0.0.0.0:", "127.0.0.1:", 1)
                .replacen("[::]:", "[::1]:", 1);
            let Ok(addr) = normalized.parse::<SocketAddr>() else {
                continue;
            };
            let Some(pid) = cols.get(4).and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let entry = map.entry(pid).or_insert_with(|| NativeOsProcess {
                pid,
                ppid: 0,
                comm: names_by_pid
                    .get(&pid)
                    .cloned()
                    .unwrap_or_else(|| String::from("windows_proc")),
                open_files: Vec::new(),
                listening_addrs: Vec::new(),
            });
            if !entry.listening_addrs.contains(&addr) {
                entry.listening_addrs.push(addr);
            }
        }
    }
    map.into_values().collect()
}

fn parse_windows_csv_line(line: &str) -> Option<(u32, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split("\",\"");
    let img = parts.next()?.trim_matches('"').trim();
    let pid_raw = parts.next()?.trim_matches('"').trim();
    let pid = pid_raw.parse::<u32>().ok()?;
    Some((pid, String::from(img)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_lsof_and_windows_netstat_fixtures_cleanly()
    -> Result<(), Box<dyn core::error::Error>> {
        let mac_lsof = b"p412\ncnginx\nR1\nn*:443 (LISTEN)\nn/etc/ssl/site.pem (deleted)\n";
        let mac = parse_macos_lsof_f_output(mac_lsof);
        let first = mac.first().ok_or("expected parsed macOS nginx")?;
        if first.pid != 412
            || first.comm != "nginx"
            || first.listening_addrs.first().map(SocketAddr::port) != Some(443)
            || !first
                .open_files
                .iter()
                .any(|(p, del)| p == "/etc/ssl/site.pem" && *del)
        {
            return Err("unexpected macOS lsof parse".into());
        }

        let win_tl = b"\"nginx.exe\",\"2400\",\"Services\",\"0\",\"12,400 K\"\n";
        let win_ns =
            b"  TCP    0.0.0.0:443            0.0.0.0:0              LISTENING       2400\r\n";
        let win = parse_windows_netstat_and_tasklist(win_ns, win_tl);
        let w = win.first().ok_or("expected parsed Windows listener")?;
        if w.pid != 2400
            || w.comm != "nginx.exe"
            || w.listening_addrs.first().map(SocketAddr::port) != Some(443)
        {
            return Err("unexpected Windows netstat/tasklist parse".into());
        }
        Ok(())
    }
}
