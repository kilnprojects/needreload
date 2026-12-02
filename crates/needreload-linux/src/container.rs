//! Linux process attribution, container ID extraction, `RLIMIT_NOFILE` parsing, and
//! worker split-brain draining detection (for Nginx/HAProxy multi-generation reloads).

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use memchr::memchr;
use needreload_domain::ProcessContext;

const MAX_META_BYTES: usize = 32 * 1024;

/// Lightweight process startup metadata used to detect draining older workers sharing a `PPID`
/// and read-and-close daemon drift (`NR020`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostProcessSnapshot {
    /// Process context enriched from `/proc/<pid>`.
    pub ctx: ProcessContext,
    /// Process start time in kernel clock ticks since boot (`/proc/<pid>/stat` field 22).
    pub start_time_ticks: u64,
    /// TLS certificates, keys, keystores, ACME stores, or JWT files extracted from
    /// `/proc/<pid>/cmdline`.
    pub cli_artifact_paths: Vec<PathBuf>,
    /// Explicit CA truststore paths configured via `/proc/<pid>/cmdline` (e.g.
    /// `-Djavax.net.ssl.trustStore=`).
    pub cli_truststore_paths: Vec<PathBuf>,
}

/// Grouping table keyed by `(ppid, comm)` -> `(pid, start_time_ticks, shutting_down)` for
/// worker split-brain detection.
pub type ProcessStartMap = BTreeMap<(u32, String), Vec<(u32, u64, bool)>>;

/// Container runtime, container ID, and `systemd` unit extracted from `/proc/<pid>/cgroup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupRuntime {
    /// Runtime kind (`docker`, `containerd`, `crio`, `podman`, or `host`).
    pub runtime_kind: String,
    /// Short 12-hex container ID if running inside a container cgroup.
    pub container_id: Option<String>,
    /// Systemd `.service` unit name if assigned to a systemd slice.
    pub systemd_unit: Option<String>,
}

/// Reads Linux kernel boot timestamp (`btime <unix_secs>`) once per scan from `<proc_base>/stat`.
#[must_use]
pub fn read_proc_boot_time_secs(proc_base: &Path) -> Option<i64> {
    let raw = crate::read_bounded_nofollow(&proc_base.join("stat"), 64 * 1024).ok()?;
    parse_proc_stat_btime(&raw)
}

/// Returns `(boot_unix_ms, subsecond_accurate)` for accurate post-boot drift (`NR020`).
///
/// On real Linux `/proc`, computes `SystemTime::now() - /proc/uptime` (~10 ms precision) to
/// avoid `/proc/stat` `btime` 1-second floor lag. Falls back cleanly to `btime * 1000` on synthetic
/// test fixtures (`subsecond_accurate = false`).
#[must_use]
pub fn read_proc_boot_time_millis(proc_base: &Path) -> Option<(i64, bool)> {
    if proc_base == Path::new("/proc")
        && let Ok(uptime_raw) = crate::read_bounded_nofollow(&proc_base.join("uptime"), 256)
        && let Some(uptime_ms) = parse_proc_uptime_millis(&uptime_raw)
        && let Ok(now_dur) = SystemTime::now().duration_since(UNIX_EPOCH)
    {
        let now_ms = i64::try_from(now_dur.as_millis()).ok()?;
        return Some((now_ms.saturating_sub(uptime_ms), true));
    }
    read_proc_boot_time_secs(proc_base).map(|btime| (btime.saturating_mul(1_000), false))
}

#[inline]
fn parse_proc_uptime_millis(bytes: &[u8]) -> Option<i64> {
    let text = core::str::from_utf8(bytes).ok()?;
    let first = text.split_ascii_whitespace().next()?;
    let (secs_str, frac_str) = first.split_once('.').unwrap_or((first, "0"));
    let secs = secs_str.parse::<i64>().ok()?;
    let tens_ms = frac_str
        .as_bytes()
        .first()
        .copied()
        .filter(u8::is_ascii_digit)
        .map_or(0_i64, |b| {
            i64::from(b.saturating_sub(b'0')).saturating_mul(100)
        });
    let ones_ms = frac_str
        .as_bytes()
        .get(1)
        .copied()
        .filter(u8::is_ascii_digit)
        .map_or(0_i64, |b| {
            i64::from(b.saturating_sub(b'0')).saturating_mul(10)
        });
    Some(
        secs.saturating_mul(1_000)
            .saturating_add(tens_ms)
            .saturating_add(ones_ms),
    )
}

#[inline]
fn parse_proc_stat_btime(bytes: &[u8]) -> Option<i64> {
    let text = core::str::from_utf8(bytes).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            return rest.trim().parse::<i64>().ok();
        }
    }
    None
}

/// Converts kernel clock ticks since boot (`/proc/<pid>/stat` field 22) to UNIX milliseconds
/// (`10 ms` resolution on standard `USER_HZ=100` Linux hosts).
#[must_use]
pub fn ticks_to_unix_millis(boot_time_ms: i64, start_ticks: u64) -> i64 {
    #[cfg(unix)]
    let hz = rustix::param::clock_ticks_per_second().max(1);
    #[cfg(not(unix))]
    let hz = 100_u64;
    let millis = start_ticks
        .checked_mul(1_000)
        .and_then(|m| m.checked_div(hz))
        .unwrap_or_else(|| {
            start_ticks
                .checked_div(hz)
                .unwrap_or(0)
                .saturating_mul(1_000)
        });
    boot_time_ms.saturating_add(i64::try_from(millis).unwrap_or(i64::MAX))
}

/// Converts kernel clock ticks since boot (`/proc/<pid>/stat` field 22) to UNIX seconds.
#[must_use]
pub fn ticks_to_unix_secs(boot_time_unix: i64, start_ticks: u64) -> i64 {
    ticks_to_unix_millis(boot_time_unix.saturating_mul(1_000), start_ticks).div_euclid(1_000)
}

/// Builds a sanitized [`ProcessContext`] and start tick for a single `/proc/<pid>` entry, reusing
/// one path buffer cleanly across metadata reads.
#[must_use]
pub fn inspect_process_context(
    pid: u32,
    proc_base: &Path,
    open_fds: u64,
) -> Option<HostProcessSnapshot> {
    let mut path_buf = proc_base.join(pid.to_string());
    path_buf.push("status");
    let status_res = crate::read_bounded_nofollow(&path_buf, MAX_META_BYTES);
    let _ = path_buf.pop();
    let status_bytes = status_res.ok()?;
    let (effective_user, group_id, parent_pid) = parse_status_ids(&status_bytes)?;

    path_buf.push("stat");
    let stat_res = crate::read_bounded_nofollow(&path_buf, MAX_META_BYTES);
    let _ = path_buf.pop();
    let stat_bytes = stat_res.ok()?;
    let start_time_ticks = parse_stat_starttime(&stat_bytes).unwrap_or(0);

    path_buf.push("comm");
    let comm = read_trimmed_line(&path_buf, 128).unwrap_or_default();
    let _ = path_buf.pop();

    path_buf.push("cwd");
    let pid_cwd = std::fs::read_link(&path_buf).ok();
    let _ = path_buf.pop();

    path_buf.push("cmdline");
    let cmd = read_cmdline_info(&path_buf, pid_cwd.as_deref());
    let _ = path_buf.pop();

    path_buf.push("cgroup");
    let cgroup_raw = read_trimmed_line(&path_buf, MAX_META_BYTES).unwrap_or_default();
    let _ = path_buf.pop();
    let cg = resolve_runtime_from_cgroup(&cgroup_raw);

    path_buf.push("limits");
    let nofile_usage = read_nofile_limit(&path_buf).map(|soft| (open_fds, soft));
    let _ = path_buf.pop();

    Some(HostProcessSnapshot {
        ctx: ProcessContext {
            pid,
            ppid: parent_pid,
            uid: effective_user,
            gid: group_id,
            comm,
            cmdline_preview: cmd.preview,
            systemd_unit: cg.systemd_unit,
            container_id: cg.container_id,
            runtime_kind: cg.runtime_kind,
            nofile_usage,
        },
        start_time_ticks,
        cli_artifact_paths: cmd.artifacts,
        cli_truststore_paths: cmd.truststores,
    })
}

/// Parses `Max open files` soft limit from `/proc/<pid>/limits` cleanly without panics.
#[must_use]
pub fn read_nofile_limit(limits_path: &Path) -> Option<u64> {
    let raw = crate::read_bounded_nofollow(limits_path, MAX_META_BYTES).ok()?;
    let text = core::str::from_utf8(&raw).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Max open files") {
            let mut nums = rest.split_ascii_whitespace();
            let soft_str = nums.next()?;
            if soft_str.eq_ignore_ascii_case("unlimited") {
                return Some(u64::MAX);
            }
            return soft_str.parse::<u64>().ok();
        }
    }
    None
}

/// Resolves container runtime (`docker`, `containerd`, `crio`, `podman`, `host`), container ID,
/// and `systemd` `.service` unit from `/proc/<pid>/cgroup` contents.
#[must_use]
pub fn resolve_runtime_from_cgroup(cgroup_text: &str) -> CgroupRuntime {
    let mut systemd_unit = None;
    let mut container_id = None;
    let mut runtime = String::from("host");

    for line in cgroup_text.lines() {
        let Some((_id, rest)) = line.split_once(':') else {
            continue;
        };
        let path_part = rest.split_once(':').map_or(rest, |(_, p)| p).trim();

        if systemd_unit.is_none()
            && let Some(unit) = extract_systemd_unit(path_part)
        {
            systemd_unit = Some(unit);
        }

        if container_id.is_none()
            && let Some((rt, cid)) = extract_container_id(path_part)
        {
            runtime = String::from(rt);
            container_id = Some(cid);
        }
    }

    CgroupRuntime {
        runtime_kind: runtime,
        container_id,
        systemd_unit,
    }
}

fn extract_systemd_unit(path: &str) -> Option<String> {
    for segment in path.rsplit('/') {
        if segment.ends_with(".service")
            && !segment.starts_with("user@")
            && !segment.starts_with("session-")
        {
            return Some(String::from(segment));
        }
    }
    None
}

fn extract_container_id(path: &str) -> Option<(&'static str, String)> {
    let markers: &[(&str, &str)] = &[
        ("cri-containerd-", "containerd"),
        ("containerd-", "containerd"),
        ("docker-", "docker"),
        ("crio-", "crio"),
        ("libpod-", "podman"),
    ];
    for segment in path.rsplit('/') {
        for &(prefix, runtime_name) in markers {
            if let Some(after) = segment.strip_prefix(prefix) {
                let clean = after.trim_end_matches(".scope");
                if clean.len() >= 12 {
                    let short = clean.get(..12).unwrap_or(clean);
                    return Some((runtime_name, String::from(short)));
                }
            }
        }
        if segment.len() == 64 && segment.bytes().all(|b| b.is_ascii_hexdigit()) {
            let rt = if path.contains("docker") {
                "docker"
            } else {
                "containerd"
            };
            let short = segment.get(..12).unwrap_or(segment);
            return Some((rt, String::from(short)));
        }
    }
    None
}

fn parse_status_ids(bytes: &[u8]) -> Option<(u32, u32, u32)> {
    let text = core::str::from_utf8(bytes).ok()?;
    let mut eff_uid = None;
    let mut group_id = None;
    let mut parent_pid = None;

    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            parent_pid = rest.trim().parse::<u32>().ok();
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            let mut cols = rest.split_ascii_whitespace();
            let _real = cols.next();
            eff_uid = cols.next().and_then(|s| s.parse::<u32>().ok());
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            let mut cols = rest.split_ascii_whitespace();
            let _real = cols.next();
            group_id = cols.next().and_then(|s| s.parse::<u32>().ok());
        }
    }

    Some((eff_uid?, group_id?, parent_pid.unwrap_or(0)))
}

fn parse_stat_starttime(bytes: &[u8]) -> Option<u64> {
    let text = core::str::from_utf8(bytes).ok()?;
    // Handle process comms containing spaces/parentheses cleanly via last ')'.
    let rparen = text.rfind(')')?;
    let after = text.get(rparen.saturating_add(1)..)?;
    // Field 3 (`state`) is index 0 after `)`; field 22 (`starttime`) is index 19 after `)`.
    after.split_ascii_whitespace().nth(19)?.parse::<u64>().ok()
}

fn read_trimmed_line(path: &Path, cap: usize) -> Option<String> {
    let bytes = crate::read_bounded_nofollow(path, cap).ok()?;
    let s = core::str::from_utf8(&bytes).ok()?;
    Some(String::from(s.trim()))
}

#[derive(Default)]
struct CmdlineInfo {
    preview: String,
    artifacts: Vec<PathBuf>,
    truststores: Vec<PathBuf>,
}

fn read_cmdline_info(path: &Path, pid_cwd: Option<&Path>) -> CmdlineInfo {
    let Ok(bytes) = crate::read_bounded_nofollow(path, 4096) else {
        return CmdlineInfo::default();
    };
    let scan_paths = memchr(b'/', &bytes).is_some() || memchr(b'.', &bytes).is_some();
    let mut info = CmdlineInfo::default();

    for (idx, part) in bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .enumerate()
    {
        if scan_paths {
            collect_cli_artifact_from_arg(
                part,
                pid_cwd,
                &mut info.artifacts,
                &mut info.truststores,
            );
        }
        if idx < 6 {
            append_sanitized_cmdline_arg(idx, part, &mut info.preview);
        } else if idx == 6 {
            info.preview.push_str(" ...");
            if !scan_paths {
                break;
            }
        }
    }
    info
}

fn append_sanitized_cmdline_arg(idx: usize, part: &[u8], out: &mut String) {
    if idx > 0 {
        out.push(' ');
    }
    if let Ok(token) = core::str::from_utf8(part) {
        if let Some((flag, _secret)) = token.split_once('=')
            && is_secret_flag(flag)
        {
            out.push_str(flag);
            out.push_str("=<REDACTED>");
        } else {
            out.push_str(token);
        }
        return;
    }
    let lossy = String::from_utf8_lossy(part);
    out.push_str(&lossy);
}

fn collect_cli_artifact_from_arg(
    part: &[u8],
    pid_cwd: Option<&Path>,
    artifacts: &mut Vec<PathBuf>,
    truststores: &mut Vec<PathBuf>,
) {
    let Ok(raw_token) = core::str::from_utf8(part) else {
        return;
    };
    let (flag_part, candidate_raw) = raw_token
        .split_once('=')
        .map_or(("", raw_token), |(lhs, rhs)| (lhs, rhs));
    let candidate = candidate_raw.trim_matches('"').trim_matches('\'');
    if candidate.is_empty()
        || candidate.starts_with("/dev/")
        || candidate.starts_with("/proc/")
        || candidate.starts_with("/sys/")
    {
        return;
    }
    let resolved = if candidate.starts_with('/') {
        PathBuf::from(candidate)
    } else if !candidate.contains(char::is_whitespace)
        && let Some(cwd) = pid_cwd
    {
        cwd.join(candidate)
    } else {
        return;
    };
    let resolved_str = resolved.to_string_lossy();
    if is_cli_truststore_target(flag_part, &resolved_str) {
        if !truststores.contains(&resolved) {
            truststores.push(resolved);
        }
        return;
    }
    if is_cli_tls_or_secret_artifact(&resolved_str) && !artifacts.contains(&resolved) {
        artifacts.push(resolved);
    }
}

#[inline]
fn is_cli_truststore_target(flag: &str, path: &str) -> bool {
    if crate::proc_fd::is_system_ca_bundle_path(path) {
        return true;
    }
    flag.eq_ignore_ascii_case("-Djavax.net.ssl.trustStore")
        || flag.eq_ignore_ascii_case("--cacert")
        || flag.eq_ignore_ascii_case("--cafile")
        || flag.eq_ignore_ascii_case("--ssl-ca")
}

#[inline]
fn is_cli_tls_or_secret_artifact(path: &str) -> bool {
    const EXTS: &[&str] = &[
        "pem",
        "crt",
        "cer",
        "der",
        "key",
        "crl",
        "ticket",
        "p12",
        "pfx",
        "jks",
        "jceks",
        "keystore",
        "truststore",
        "jwt",
    ];
    let ext_match = Path::new(path)
        .extension()
        .is_some_and(|ext| EXTS.iter().any(|cand| ext.eq_ignore_ascii_case(cand)));
    if ext_match {
        return true;
    }
    let bytes = path.as_bytes();
    ends_with_ci(bytes, b"-cert.pub")
        || ends_with_ci(bytes, b"/acme.json")
        || ends_with_ci(bytes, b"/serviceaccount/token")
}

#[inline]
fn ends_with_ci(haystack: &[u8], suffix: &[u8]) -> bool {
    haystack
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| haystack.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

#[inline]
fn is_secret_flag(flag: &str) -> bool {
    let lower = flag.to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("apikey")
        || lower.contains("api-key")
        || lower.contains("auth")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_cgroup_runtimes_and_stat_starttime() {
        let cg1 = resolve_runtime_from_cgroup(
            "0::/system.slice/docker-abcdef1234567890fedcba9876543210.scope\n",
        );
        assert_eq!(cg1.runtime_kind, "docker");
        assert_eq!(cg1.container_id.as_deref(), Some("abcdef123456"));
        assert!(cg1.systemd_unit.is_none());

        let cg2 = resolve_runtime_from_cgroup("0::/system.slice/nginx.service\n");
        assert_eq!(cg2.runtime_kind, "host");
        assert!(cg2.container_id.is_none());
        assert_eq!(cg2.systemd_unit.as_deref(), Some("nginx.service"));

        let stat = b"1234 (nginx: worker) S 100 1234 1234 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 987654 0 0 0\n";
        assert_eq!(parse_stat_starttime(stat), Some(987_654));
        assert_eq!(
            parse_proc_stat_btime(b"cpu  1 2 3\nbtime 1700000000\n"),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_proc_uptime_millis(b"12406.32 84836.81\n"),
            Some(12_406_320)
        );
        assert!(ticks_to_unix_secs(1_700_000_000, 500) >= 1_700_000_000);
    }

    #[test]
    fn extracts_cli_tls_paths_while_redacting_secret_flags()
    -> Result<(), Box<dyn core::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let cmd = tmp.path().join("cmdline");
        std::fs::write(
            &cmd,
            b"/usr/bin/app\0--token=secret123\0--a=1\0--b=2\0--c=3\0--d=4\0--tls-cert=/etc/caddy/site.pem\0--crl\0/etc/ssl/mtls.crl\0--certificatesresolvers.le.acme.storage=/etc/traefik/acme.json\0-Djavax.net.ssl.keyStore=/etc/kafka/server.jks\0-Djavax.net.ssl.trustStore=/etc/ssl/certs/java/cacerts\0",
        )?;
        let cmd_info = read_cmdline_info(&cmd, None);
        if !cmd_info.preview.contains("--token=<REDACTED>")
            || cmd_info.preview.contains("secret123")
            || !cmd_info
                .artifacts
                .contains(&PathBuf::from("/etc/caddy/site.pem"))
            || !cmd_info
                .artifacts
                .contains(&PathBuf::from("/etc/ssl/mtls.crl"))
            || !cmd_info
                .artifacts
                .contains(&PathBuf::from("/etc/traefik/acme.json"))
            || !cmd_info
                .artifacts
                .contains(&PathBuf::from("/etc/kafka/server.jks"))
            || !cmd_info
                .truststores
                .contains(&PathBuf::from("/etc/ssl/certs/java/cacerts"))
        {
            return Err("cmdline artifact extraction or redaction failed".into());
        }

        let rel_cmd = tmp.path().join("rel_cmdline");
        std::fs::write(&rel_cmd, b"python3\0server.py\0vault.pem\0")?;
        let rel_info = read_cmdline_info(&rel_cmd, Some(tmp.path()));
        if !rel_info.artifacts.contains(&tmp.path().join("vault.pem")) {
            return Err("expected relative cmdline artifact resolved via cwd".into());
        }
        Ok(())
    }
}
