//! Linux process attribution, container ID extraction, `RLIMIT_NOFILE` parsing, and
//! worker split-brain draining detection (for Nginx/HAProxy multi-generation reloads).

use std::{collections::BTreeMap, path::Path};

use needreload_domain::ProcessContext;

const MAX_META_BYTES: usize = 32 * 1024;

/// Lightweight process startup metadata used to detect draining older workers sharing a `PPID`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostProcessSnapshot {
    /// Process context enriched from `/proc/<pid>`.
    pub ctx: ProcessContext,
    /// Process start time in kernel clock ticks since boot (`/proc/<pid>/stat` field 22).
    pub start_time_ticks: u64,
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

/// Builds a sanitized [`ProcessContext`] and start tick for a single `/proc/<pid>` entry.
#[must_use]
pub fn inspect_process_context(
    pid: u32,
    proc_base: &Path,
    open_fds: u64,
) -> Option<HostProcessSnapshot> {
    let pid_dir = proc_base.join(pid.to_string());
    let status_bytes =
        crate::read_bounded_nofollow(&pid_dir.join("status"), MAX_META_BYTES).ok()?;
    let (effective_user, group_id, parent_pid) = parse_status_ids(&status_bytes)?;

    let stat_bytes = crate::read_bounded_nofollow(&pid_dir.join("stat"), MAX_META_BYTES).ok()?;
    let start_time_ticks = parse_stat_starttime(&stat_bytes).unwrap_or(0);

    let comm = read_trimmed_line(&pid_dir.join("comm"), 128).unwrap_or_default();
    let cmdline_preview = read_sanitized_cmdline(&pid_dir.join("cmdline"));

    let cgroup_raw = read_trimmed_line(&pid_dir.join("cgroup"), MAX_META_BYTES).unwrap_or_default();
    let cg = resolve_runtime_from_cgroup(&cgroup_raw);

    let nofile_usage = read_nofile_limit(&pid_dir.join("limits")).map(|soft| (open_fds, soft));

    Some(HostProcessSnapshot {
        ctx: ProcessContext {
            pid,
            ppid: parent_pid,
            uid: effective_user,
            gid: group_id,
            comm,
            cmdline_preview,
            systemd_unit: cg.systemd_unit,
            container_id: cg.container_id,
            runtime_kind: cg.runtime_kind,
            nofile_usage,
        },
        start_time_ticks,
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

fn read_sanitized_cmdline(path: &Path) -> String {
    let Ok(bytes) = crate::read_bounded_nofollow(path, 2048) else {
        return String::new();
    };
    let mut out = String::new();
    for (idx, part) in bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .enumerate()
    {
        if idx >= 6 {
            out.push_str(" ...");
            break;
        }
        if idx > 0 {
            out.push(' ');
        }
        let token = String::from_utf8_lossy(part);
        // Never leak secret flag values (`--token=XYZ`, `--password=XYZ`) into telemetry.
        if let Some((flag, _secret)) = token.split_once('=')
            && is_secret_flag(flag)
        {
            out.push_str(flag);
            out.push_str("=<REDACTED>");
        } else {
            out.push_str(&token);
        }
    }
    out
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
    }
}
