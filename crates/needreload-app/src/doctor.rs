//! Host kernel & capability self-diagnostics (`needreload doctor`) eliminating silent skips.

use std::{fs, path::Path};

use needreload_linux::read_nofile_limit;
use serde::{Deserialize, Serialize};

/// Effective kernel capabilities required for cross-user `/proc/<pid>/{fd,environ}` inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityFlags {
    /// True if `CAP_DAC_READ_SEARCH` (bit 2) is effective.
    pub cap_dac_read_search: bool,
    /// True if `CAP_SYS_PTRACE` (bit 19) is effective.
    pub cap_sys_ptrace: bool,
}

/// Process namespace visibility context detected on the current host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamespaceScope {
    /// Native host Linux OS outside container isolation.
    Host,
    /// Inside container, sharing host PID namespace (`--pid=host`).
    ContainerHostPid,
    /// Inside isolated container PID namespace (host PIDs not visible without `--pid=host`).
    ContainerIsolatedPid,
}

/// Diagnostic status of host permissions, kernel capabilities, and namespace visibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Effective UID (`0` = full root visibility).
    pub euid: u32,
    /// Capability bits inspected from `/proc/self/status`.
    pub capabilities: CapabilityFlags,
    /// Container/PID namespace visibility scope.
    pub scope: NamespaceScope,
    /// Current process soft `RLIMIT_NOFILE`.
    pub self_nofile_limit: Option<u64>,
    /// Actionable guidance if privileges limit cross-UID inspection.
    pub recommendations: Vec<String>,
}

/// Inspects current runtime capabilities and procfs visibility without elevating privileges.
#[must_use]
pub fn run_doctor(proc_root: &Path) -> DoctorReport {
    let euid = needreload_linux::current_euid();
    let cap_eff = read_cap_eff(&proc_root.join("self/status")).unwrap_or(0);
    let capabilities = CapabilityFlags {
        cap_dac_read_search: (cap_eff & (1_u64 << 2)) != 0,
        cap_sys_ptrace: (cap_eff & (1_u64 << 19)) != 0,
    };

    let inside_container =
        Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();
    let pid1_comm = fs::read_to_string(proc_root.join("1/comm"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    let scope = if !inside_container {
        NamespaceScope::Host
    } else if pid1_comm == "systemd" {
        NamespaceScope::ContainerHostPid
    } else {
        NamespaceScope::ContainerIsolatedPid
    };

    let self_nofile_limit = read_nofile_limit(&proc_root.join("self/limits"));
    let mut recommendations = Vec::new();

    if cfg!(target_os = "linux") || proc_root.exists() {
        if euid != 0 && (!capabilities.cap_dac_read_search || !capabilities.cap_sys_ptrace) {
            recommendations.push(String::from(
                "Running unprivileged without CAP_DAC_READ_SEARCH + CAP_SYS_PTRACE: cross-user /proc/<pid>/fd and /proc/<pid>/environ cannot be inspected. Grant capabilities or run under systemd/DaemonSet root: sudo setcap cap_dac_read_search,cap_sys_ptrace+ep $(which needreload)",
            ));
        }
        if scope == NamespaceScope::ContainerIsolatedPid {
            recommendations.push(String::from(
                "Running inside isolated PID namespace: start container with --pid=host --net=host and -v /proc:/host/proc:ro (and set --proc-root /host/proc) to audit host workloads.",
            ));
        }
    } else if cfg!(target_os = "macos") {
        recommendations.push(String::from(
            "macOS runtime mode: using /usr/sbin/lsof for open cert/key FD & listening TLS socket discovery (run with sudo for cross-user daemons).",
        ));
    } else if cfg!(target_os = "windows") {
        recommendations.push(String::from(
            "Windows runtime mode: using native netstat/tasklist TCP listener discovery plus disk/keystore/K8s API audits.",
        ));
    }

    DoctorReport {
        euid,
        capabilities,
        scope,
        self_nofile_limit,
        recommendations,
    }
}

fn read_cap_eff(status_path: &Path) -> Option<u64> {
    let text = fs::read_to_string(status_path).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            return u64::from_str_radix(rest.trim(), 16).ok();
        }
    }
    None
}
