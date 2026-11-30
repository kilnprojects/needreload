//! Zero-copy `/proc/net/tcp` and `/proc/net/tcp6` socket table parser.
//!
//! Decodes kernel little-endian hex IPv4 and word-swapped IPv6 addresses cleanly into
//! typed `SocketAddr` instances mapped to socket inodes.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use memchr::memchr;

/// Linux kernel TCP state values relevant for reload & connection-pool staleness checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TcpState {
    /// `01`: Active established connection (connection pool candidate).
    Established,
    /// `0A`: Listening socket waiting for inbound TLS/DB handshakes.
    Listen,
    /// Any other transient socket state (`SYN_SENT`, `TIME_WAIT`, etc.).
    Other(u8),
}

impl TcpState {
    #[inline]
    #[must_use]
    const fn from_hex_byte(code: u8) -> Self {
        match code {
            0x01 => Self::Established,
            0x0A => Self::Listen,
            other => Self::Other(other),
        }
    }
}

/// Single parsed entry from `/proc/net/tcp` or `/proc/net/tcp6`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpSocketEntry {
    /// Bound local endpoint address and port.
    pub local_addr: SocketAddr,
    /// Remote peer address and port (`0.0.0.0:0` for listening sockets).
    pub remote_addr: SocketAddr,
    /// Kernel socket state.
    pub state: TcpState,
    /// Kernel socket inode matched against `socket:[inode]` inside `/proc/<pid>/fd`.
    pub inode: u64,
}

/// Decodes a `/proc/net/tcp` (IPv4) or `/proc/net/tcp6` (IPv6) buffer without panicking on
/// malformed or concurrent snapshot lines.
#[must_use]
pub fn parse_proc_net_tcp(bytes: &[u8], is_v6: bool) -> Vec<TcpSocketEntry> {
    let mut entries = Vec::new();
    let mut start = 0_usize;

    while let Some(rel_nl) = memchr(b'\n', bytes.get(start..).unwrap_or(&[])) {
        let end = start.saturating_add(rel_nl);
        if let Some(line) = bytes.get(start..end)
            && let Some(parsed) = parse_tcp_line(line, is_v6)
        {
            entries.push(parsed);
        }
        start = end.saturating_add(1);
    }

    if let Some(tail) = bytes.get(start..)
        && !tail.is_empty()
        && let Some(parsed) = parse_tcp_line(tail, is_v6)
    {
        entries.push(parsed);
    }

    entries
}

/// Listening socket mapped to an owning PID via `/proc/<pid>/fd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeningSocket {
    /// Bound address & port.
    pub addr: SocketAddr,
    /// Socket inode.
    pub inode: u64,
}

/// Per-PID network summary produced from correlating socket inodes against `/proc/net/tcp{,6}`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcessNetSummary {
    /// Listening local sockets owned by this process.
    pub listening: Vec<ListeningSocket>,
    /// Number of non-loopback or remote active `ESTABLISHED` connections held by this PID.
    pub established_connections: usize,
}

/// Correlates a process's open socket inodes with the kernel socket inode lookup map.
#[must_use]
pub fn summarize_process_sockets<S: std::hash::BuildHasher>(
    socket_inodes: &[u64],
    inode_index: &HashMap<u64, TcpSocketEntry, S>,
) -> ProcessNetSummary {
    let mut summary = ProcessNetSummary::default();
    for &ino in socket_inodes {
        if let Some(sock) = inode_index.get(&ino) {
            match sock.state {
                TcpState::Listen => {
                    summary.listening.push(ListeningSocket {
                        addr: sock.local_addr,
                        inode: sock.inode,
                    });
                },
                TcpState::Established => {
                    summary.established_connections =
                        summary.established_connections.saturating_add(1);
                },
                TcpState::Other(_) => {},
            }
        }
    }
    summary
}

fn parse_tcp_line(line: &[u8], is_v6: bool) -> Option<TcpSocketEntry> {
    let text = core::str::from_utf8(line).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.starts_with("sl") {
        return None;
    }

    let mut cols = trimmed.split_ascii_whitespace();
    let _slot = cols.next()?;
    let local_col = cols.next()?;
    let remote_col = cols.next()?;
    let state_col = cols.next()?;
    let _tx_rx = cols.next()?;
    let _tr_tm = cols.next()?;
    let _retrnsmt = cols.next()?;
    let _uid = cols.next()?;
    let _timeout = cols.next()?;
    let inode_col = cols.next()?;

    let local_addr = parse_hex_socket(local_col, is_v6)?;
    let remote_addr = parse_hex_socket(remote_col, is_v6)?;
    let state_byte = u8::from_str_radix(state_col, 16).ok()?;
    let inode = inode_col.parse::<u64>().ok()?;
    if inode == 0 {
        return None;
    }

    Some(TcpSocketEntry {
        local_addr,
        remote_addr,
        state: TcpState::from_hex_byte(state_byte),
        inode,
    })
}

fn parse_hex_socket(col: &str, is_v6: bool) -> Option<SocketAddr> {
    let (ip_hex, port_hex) = col.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if is_v6 {
        parse_proc_ipv6_hex(ip_hex)?
    } else {
        parse_proc_ipv4_hex(ip_hex)?
    };
    Some(SocketAddr::new(ip, port))
}

#[inline]
fn parse_proc_ipv4_hex(ip_hex: &str) -> Option<IpAddr> {
    if ip_hex.len() != 8 {
        return None;
    }
    // Linux `/proc/net/tcp` formats IPv4 addresses as native-endian 32-bit hex words.
    let word = u32::from_str_radix(ip_hex, 16).ok()?;
    Some(IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes())))
}

#[inline]
fn parse_proc_ipv6_hex(ip_hex: &str) -> Option<IpAddr> {
    if ip_hex.len() != 32 {
        return None;
    }
    let mut octets = [0_u8; 16];
    for idx in 0..4_usize {
        let start = idx.saturating_mul(8);
        let end = start.saturating_add(8);
        let chunk = ip_hex.get(start..end)?;
        let word = u32::from_str_radix(chunk, 16).ok()?;
        let word_bytes = word.to_ne_bytes();
        let dst_start = idx.saturating_mul(4);
        let dst_end = dst_start.saturating_add(4);
        let dst = octets.get_mut(dst_start..dst_end)?;
        dst.copy_from_slice(&word_bytes);
    }
    Some(IpAddr::V6(Ipv6Addr::from(octets)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_linux_proc_net_tcp4_and_tcp6() {
        let sample_v4 = b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   100        0 98765 1 00000000 100 0 0 10 0\n";
        let entries = parse_proc_net_tcp(sample_v4, false);
        assert_eq!(entries.len(), 1);
        let first = entries.first();
        assert_eq!(first.map(|e| e.state), Some(TcpState::Listen));
        assert_eq!(first.map(|e| e.inode), Some(98_765));
        #[cfg(target_endian = "little")]
        assert_eq!(
            first.map(|e| e.local_addr.to_string()),
            Some(String::from("127.0.0.1:443"))
        );

        let sample_v6 = b"  0: 00000000000000000000000001000000:1538 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 5511\n";
        let entries_v6 = parse_proc_net_tcp(sample_v6, true);
        assert_eq!(entries_v6.len(), 1);
        #[cfg(target_endian = "little")]
        assert_eq!(
            entries_v6.first().map(|e| e.local_addr.to_string()),
            Some(String::from("[::1]:5432"))
        );
    }
}
