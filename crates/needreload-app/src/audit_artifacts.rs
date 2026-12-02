//! Dedicated disk & read-and-close auditors for TLS session ticket keys (`NR017`),
//! X.509 CRLs (`NR018`), OpenSSH certificates (`NR019`), and post-boot disk drift (`NR020`).

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

use needreload_domain::{
    CertExpiryStatus, Finding, FindingKind, ProcessContext, RemediationAction, Severity,
};
use needreload_linux::{extract_file_meta, file_mtime_millis, ticks_to_unix_millis};
use needreload_tls::{inspect_crl_file, inspect_session_ticket_key_file, inspect_ssh_cert_file};

use crate::{config::ScanConfig, telemetry::TelemetryCollector};

/// Grace window when computing post-boot disk mutation drift (`NR020`/`NR021`):
/// `50 ms` when boot timestamp came from `/proc/uptime` (~10 ms precision),
/// `1000 ms` fallback when only integer-second `/proc/stat btime` is available.
pub(crate) const fn boot_drift_grace_ms(subsecond_accurate: bool) -> i64 {
    if subsecond_accurate { 50 } else { 1_000 }
}

/// Tracked read-and-close or open credential artifact tied to a live process boot timestamp.
#[derive(Debug, Clone)]
pub(crate) struct ProcBootArtifact {
    pub ctx: ProcessContext,
    pub start_ticks: u64,
    pub path: PathBuf,
    pub detail: &'static str,
}

/// Audits X.509 Certificate Revocation Lists (`*.crl`) for expiration (`NR018`) and records
/// CRL freshness telemetry.
pub(crate) fn audit_crl_files(
    crl_paths: &BTreeSet<PathBuf>,
    now_unix: i64,
    telemetry: &mut TelemetryCollector,
    findings: &mut Vec<Finding>,
) {
    for path in crl_paths {
        let Ok(crl) = inspect_crl_file(path) else {
            continue;
        };
        let path_str = path.display().to_string();
        telemetry.record_crl(&path_str, &crl, now_unix);
        if let Some(next_update) = crl.next_update_unix {
            let delta = next_update.saturating_sub(now_unix);
            if delta <= 0 {
                findings.push(Finding {
                    rule_id: Cow::Borrowed("NR018"),
                    severity: Severity::Critical,
                    summary: format!(
                        "X.509 CRL {path_str} EXPIRED ({}s overdue) — mTLS clients may be locked out!",
                        delta.abs()
                    ),
                    details: FindingKind::StaleCrlOrTruststore {
                        path: path_str.clone(),
                        seconds_delta: delta,
                        issuer: crl.issuer,
                        detail: String::from("crl_expired"),
                    },
                    process: None,
                    remediation: RemediationAction::FixArtifactBeforeReload {
                        hint: Box::from(format!(
                            "Publish fresh CRL to {path_str} and reload mTLS daemon cleanly."
                        )),
                    },
                });
            } else if delta <= 86_400 {
                findings.push(Finding {
                    rule_id: Cow::Borrowed("NR018"),
                    severity: Severity::High,
                    summary: format!("X.509 CRL {path_str} expires in {delta}s (< 24h)"),
                    details: FindingKind::StaleCrlOrTruststore {
                        path: path_str,
                        seconds_delta: delta,
                        issuer: crl.issuer,
                        detail: String::from("crl_expiring_soon"),
                    },
                    process: None,
                    remediation: RemediationAction::RenewCertificate {
                        hint: Box::from("Refresh CRL before nextUpdate triggers mTLS outage."),
                    },
                });
            }
        } else {
            let age = now_unix.saturating_sub(crl.this_update_unix);
            findings.push(Finding {
                rule_id: Cow::Borrowed("NR018"),
                severity: Severity::Medium,
                summary: format!("X.509 CRL {path_str} omits nextUpdate (thisUpdate age={age}s)"),
                details: FindingKind::StaleCrlOrTruststore {
                    path: path_str,
                    seconds_delta: age,
                    issuer: crl.issuer,
                    detail: String::from("crl_missing_next_update"),
                },
                process: None,
                remediation: RemediationAction::FixArtifactBeforeReload {
                    hint: Box::from("Ensure CA publishes CRL with explicit nextUpdate."),
                },
            });
        }
    }
}

/// Audits TLS session ticket encryption keys (`STEK`) for unsafe permissions, invalid RFC 5077
/// framing, or overdue Forward Secrecy rotation (`NR017`).
pub(crate) fn audit_ticket_key_files(
    ticket_paths: &BTreeSet<PathBuf>,
    max_age_secs: u64,
    now_unix: i64,
    findings: &mut Vec<Finding>,
) {
    for path in ticket_paths {
        let Ok(summary) = inspect_session_ticket_key_file(path) else {
            continue;
        };
        let path_str = path.display().to_string();
        let age_secs =
            u64::try_from(now_unix.saturating_sub(summary.mtime_secs).max(0)).unwrap_or(0);

        if (summary.mode & 0o077) != 0 {
            findings.push(Finding {
                rule_id: Cow::Borrowed("NR017"),
                severity: Severity::Critical,
                summary: format!(
                    "TLS session ticket key {path_str} has unsafe permissions ({:#o}) — past TLS traffic decryptable!",
                    summary.mode
                ),
                details: FindingKind::StaleSessionTicketKey {
                    path: path_str.clone(),
                    age_secs,
                    mode: summary.mode,
                    detail: String::from("unsafe_permissions"),
                },
                process: None,
                remediation: RemediationAction::FixArtifactBeforeReload {
                    hint: Box::from(format!("Restrict and rotate STEK: chmod 0600 {path_str}")),
                },
            });
        }
        if !summary.is_valid_format {
            findings.push(Finding {
                rule_id: Cow::Borrowed("NR017"),
                severity: Severity::High,
                summary: format!(
                    "TLS session ticket key {path_str} has unexpected length ({} bytes; expected 48/80-byte multiples)",
                    summary.byte_len
                ),
                details: FindingKind::StaleSessionTicketKey {
                    path: path_str,
                    age_secs,
                    mode: summary.mode,
                    detail: String::from("invalid_key_length"),
                },
                process: None,
                remediation: RemediationAction::FixArtifactBeforeReload {
                    hint: Box::from("Regenerate 48- or 80-byte RFC 5077 ticket key before reload."),
                },
            });
        } else if max_age_secs > 0 && age_secs > max_age_secs {
            findings.push(Finding {
                rule_id: Cow::Borrowed("NR017"),
                severity: Severity::Medium,
                summary: format!(
                    "TLS session ticket key {path_str} unrotated for {}h (Forward Secrecy window exceeded)",
                    age_secs / 3_600
                ),
                details: FindingKind::StaleSessionTicketKey {
                    path: path_str,
                    age_secs,
                    mode: summary.mode,
                    detail: String::from("stale_forward_secrecy"),
                },
                process: None,
                remediation: RemediationAction::ReloadProcess {
                    hint: Box::from("Rotate STEK material across proxies and reload workers."),
                },
            });
        }
    }
}

/// Discovers OpenSSH certificates (`*-cert.pub`) and `trusted-user-ca-keys.pem`, flagging expiry
/// (`NR019`) and returning observed SSH files for post-boot `sshd` drift correlation (`NR020`).
pub(crate) fn audit_ssh_certificates(
    cfg: &ScanConfig,
    extra_ssh_paths: &BTreeSet<PathBuf>,
    now_unix: i64,
    findings: &mut Vec<Finding>,
) -> Vec<PathBuf> {
    let mut ssh_cert_files: BTreeSet<PathBuf> = extra_ssh_paths.clone();
    let mut ssh_reload_watch: Vec<PathBuf> = Vec::new();

    for dir in &cfg.ssh_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if is_ssh_cert_path(&p.to_string_lossy()) {
                ssh_cert_files.insert(p);
            } else if p.file_name().and_then(|n| n.to_str()) == Some("trusted-user-ca-keys.pem") {
                ssh_reload_watch.push(p);
            }
        }
    }

    for cert_path in &ssh_cert_files {
        ssh_reload_watch.push(cert_path.clone());
        let Ok(cert) = inspect_ssh_cert_file(cert_path) else {
            continue;
        };
        let path_str = cert_path.display().to_string();
        let status =
            cfg.expiry_policy
                .evaluate(cert.valid_after_unix, cert.valid_before_unix, now_unix);
        if let Some(alert) = map_ssh_expiry_status(status) {
            findings.push(Finding {
                rule_id: Cow::Borrowed("NR019"),
                severity: alert.severity,
                summary: format!(
                    "OpenSSH cert {path_str} (key_id={}) status={} (delta={}s)",
                    cert.key_id, alert.detail, alert.seconds_delta
                ),
                details: FindingKind::SshCertificateAlert {
                    path: path_str,
                    key_id: cert.key_id,
                    seconds_delta: alert.seconds_delta,
                    detail: String::from(alert.detail),
                },
                process: None,
                remediation: RemediationAction::RenewCertificate {
                    hint: Box::from("Re-sign OpenSSH host/user certificate and reload sshd."),
                },
            });
        }
    }
    ssh_reload_watch
}

struct SshAlertMeta {
    severity: Severity,
    detail: &'static str,
    seconds_delta: i64,
}

fn map_ssh_expiry_status(status: CertExpiryStatus) -> Option<SshAlertMeta> {
    match status {
        CertExpiryStatus::Expired { overdue_secs } => Some(SshAlertMeta {
            severity: Severity::Critical,
            detail: "expired",
            seconds_delta: 0_i64.saturating_sub(i64::try_from(overdue_secs).unwrap_or(i64::MAX)),
        }),
        CertExpiryStatus::NotYetValid { starts_in_secs } => Some(SshAlertMeta {
            severity: Severity::Critical,
            detail: "not_yet_valid",
            seconds_delta: i64::try_from(starts_in_secs).unwrap_or(i64::MAX),
        }),
        CertExpiryStatus::CriticalExpiry { remaining_secs, .. } => Some(SshAlertMeta {
            severity: Severity::High,
            detail: "critical_window",
            seconds_delta: i64::try_from(remaining_secs).unwrap_or(i64::MAX),
        }),
        CertExpiryStatus::WarnExpiry { remaining_secs, .. } => Some(SshAlertMeta {
            severity: Severity::Medium,
            detail: "warn_window",
            seconds_delta: i64::try_from(remaining_secs).unwrap_or(i64::MAX),
        }),
        CertExpiryStatus::Healthy { .. } => None,
    }
}

/// Shared inputs for evaluating read-and-close post-boot disk mutation drift (`NR020`).
pub(crate) struct BootDriftContext<'a> {
    pub proc_boot_timing: Option<(i64, bool)>,
    pub boot_artifacts: &'a [ProcBootArtifact],
    pub ssh_watch_paths: &'a [PathBuf],
    pub sshd_procs: &'a [(ProcessContext, u64)],
    pub latest_child_tick_by_ppid: &'a HashMap<u32, u64>,
    pub verified_wire_paths: &'a HashSet<PathBuf>,
    pub fd_drifted_keys: &'a HashSet<(u32, String)>,
}

/// Detects read-and-close daemons (`Caddy`, `Go`, `Vault`, `sshd`, `Postgres`, etc.) whose
/// on-disk certificate, key, CRL, or SSH artifact was updated AFTER the process (and any newer
/// child workers) started (`NR020`).
pub(crate) fn audit_post_boot_disk_drift(dctx: &BootDriftContext<'_>, findings: &mut Vec<Finding>) {
    let Some((boot_ms, subsecond_accurate)) = dctx.proc_boot_timing else {
        return;
    };
    let mut emitted: HashSet<(u32, PathBuf)> = HashSet::new();

    for art in dctx.boot_artifacts {
        eval_candidate(
            ArtifactCandidate {
                boot_ms,
                subsecond_accurate,
                ctx: &art.ctx,
                start_ticks: art.start_ticks,
                path: &art.path,
                detail: art.detail,
            },
            dctx,
            &mut emitted,
            findings,
        );
    }

    for (ctx, start_ticks) in dctx.sshd_procs {
        for ssh_path in dctx.ssh_watch_paths {
            eval_candidate(
                ArtifactCandidate {
                    boot_ms,
                    subsecond_accurate,
                    ctx,
                    start_ticks: *start_ticks,
                    path: ssh_path,
                    detail: "ssh_host_cert",
                },
                dctx,
                &mut emitted,
                findings,
            );
        }
    }
}

#[derive(Clone, Copy)]
struct ArtifactCandidate<'a> {
    boot_ms: i64,
    subsecond_accurate: bool,
    ctx: &'a ProcessContext,
    start_ticks: u64,
    path: &'a Path,
    detail: &'static str,
}

fn eval_candidate(
    cand: ArtifactCandidate<'_>,
    dctx: &BootDriftContext<'_>,
    emitted: &mut HashSet<(u32, PathBuf)>,
    findings: &mut Vec<Finding>,
) {
    if dctx.verified_wire_paths.contains(cand.path)
        || !emitted.insert((cand.ctx.pid, cand.path.to_path_buf()))
    {
        return;
    }
    let path_str = cand.path.display().to_string();
    if dctx
        .fd_drifted_keys
        .contains(&(cand.ctx.pid, path_str.clone()))
    {
        return;
    }
    let Ok(meta) = fs::metadata(cand.path) else {
        return;
    };
    if !meta.is_file() {
        return;
    }
    let latest_tick = cand.start_ticks.max(
        dctx.latest_child_tick_by_ppid
            .get(&cand.ctx.pid)
            .copied()
            .unwrap_or(0),
    );
    let proc_started_ms = ticks_to_unix_millis(cand.boot_ms, latest_tick);
    let proc_started = proc_started_ms.div_euclid(1_000);
    let mf = extract_file_meta(&meta);
    let mtime = mf.mtime_secs;
    let mtime_ms = file_mtime_millis(&mf);
    if mtime_ms <= proc_started_ms.saturating_add(boot_drift_grace_ms(cand.subsecond_accurate)) {
        return;
    }
    findings.push(Finding {
        rule_id: Cow::Borrowed("NR020"),
        severity: Severity::High,
        summary: format!(
            "PID {} ({}) booted at {proc_started} before on-disk artifact {path_str} updated at {mtime} ({})",
            cand.ctx.pid, cand.ctx.comm, cand.detail
        ),
        details: FindingKind::DiskArtifactMutatedAfterBoot {
            path: path_str,
            process_started_unix: proc_started,
            file_mtime_secs: mtime,
            detail: String::from(cand.detail),
        },
        process: Some(cand.ctx.clone()),
        remediation: RemediationAction::ReloadProcess {
            hint: Box::from(format!(
                "Reload/restart PID {} ({}) so it ingests updated disk artifact.",
                cand.ctx.pid, cand.ctx.comm
            )),
        },
    });
}

#[inline]
pub(crate) fn is_crl_path(p: &str) -> bool {
    Path::new(p)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("crl"))
}

#[inline]
pub(crate) fn is_ticket_key_path(p: &str) -> bool {
    let path = Path::new(p);
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("ticket"))
    {
        return true;
    }
    let Some(lower_name) = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
    else {
        return false;
    };
    if lower_name.contains("session_ticket")
        || lower_name.contains("ticket.key")
        || lower_name.contains("tls-ticket")
    {
        return true;
    }
    let ext_lower = path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase);
    let doc_or_code = matches!(
        ext_lower.as_deref(),
        Some(
            "rs" | "md"
                | "txt"
                | "json"
                | "yml"
                | "yaml"
                | "toml"
                | "c"
                | "h"
                | "py"
                | "go"
                | "js"
                | "ts"
                | "html"
                | "sh"
        )
    );
    !doc_or_code && lower_name.contains("stek")
}

#[inline]
pub(crate) fn is_ssh_cert_path(p: &str) -> bool {
    let bytes = p.as_bytes();
    bytes
        .len()
        .checked_sub(9)
        .and_then(|start| bytes.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(b"-cert.pub"))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> std::io::Result<Self> {
            let p =
                std::env::temp_dir().join(format!("needreload-app-{tag}-{}", std::process::id()));
            drop(fs::remove_dir_all(&p));
            fs::create_dir_all(&p)?;
            Ok(Self(p))
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }

    fn sample_process(pid: u32, comm: &str) -> ProcessContext {
        ProcessContext {
            pid,
            ppid: 1,
            uid: 0,
            gid: 0,
            comm: String::from(comm),
            cmdline_preview: String::from(comm),
            systemd_unit: None,
            container_id: None,
            runtime_kind: String::from("host"),
            nofile_usage: None,
        }
    }

    #[test]
    fn audits_ticket_keys_and_post_boot_drift_without_false_positives()
    -> Result<(), Box<dyn core::error::Error>> {
        let tmp = TestDir::new("artifacts")?;
        let stek = tmp.0.join("ticket.key");
        fs::write(&stek, [0x11_u8; 80])?;
        #[cfg(unix)]
        fs::set_permissions(&stek, fs::Permissions::from_mode(0o644))?;

        let mut ticket_set = BTreeSet::new();
        ticket_set.insert(stek.clone());
        let future_now = extract_file_meta(&fs::metadata(&stek)?)
            .mtime_secs
            .saturating_add(10 * 86_400);
        let mut findings = Vec::new();
        audit_ticket_key_files(&ticket_set, 7 * 86_400, future_now, &mut findings);
        if cfg!(unix)
            && (findings.len() != 2 || findings.iter().any(|f| f.rule_id.as_ref() != "NR017"))
        {
            return Err("expected 2 NR017 ticket key findings".into());
        }

        let live_cert = tmp.0.join("api.pem");
        fs::write(&live_cert, b"CERT")?;
        let file_mtime = extract_file_meta(&fs::metadata(&live_cert)?).mtime_secs;
        let older_boot_unix = file_mtime.saturating_sub(600);

        let art = ProcBootArtifact {
            ctx: sample_process(50, "caddy"),
            start_ticks: 100,
            path: live_cert,
            detail: "cmdline",
        };
        let empty_map = HashMap::new();
        let empty_set = HashSet::new();
        let empty_keys = HashSet::new();
        let mut drift_findings = Vec::new();
        audit_post_boot_disk_drift(
            &BootDriftContext {
                proc_boot_timing: Some((older_boot_unix.saturating_mul(1_000), false)),
                boot_artifacts: core::slice::from_ref(&art),
                ssh_watch_paths: &[],
                sshd_procs: &[],
                latest_child_tick_by_ppid: &empty_map,
                verified_wire_paths: &empty_set,
                fd_drifted_keys: &empty_keys,
            },
            &mut drift_findings,
        );
        if drift_findings.len() != 1
            || drift_findings.first().map(|f| f.rule_id.as_ref()) != Some("NR020")
        {
            return Err("expected NR020 finding for stale read-and-close daemon".into());
        }

        let mut latest_children = HashMap::new();
        latest_children.insert(50, 100_000_u64);
        let mut suppressed = Vec::new();
        audit_post_boot_disk_drift(
            &BootDriftContext {
                proc_boot_timing: Some((older_boot_unix.saturating_mul(1_000), false)),
                boot_artifacts: &[art],
                ssh_watch_paths: &[],
                sshd_procs: &[],
                latest_child_tick_by_ppid: &latest_children,
                verified_wire_paths: &empty_set,
                fd_drifted_keys: &empty_keys,
            },
            &mut suppressed,
        );
        if !suppressed.is_empty() {
            return Err("expected child reload worker generation to suppress NR020".into());
        }
        Ok(())
    }

    #[test]
    fn detects_200ms_and_1200ms_post_boot_drift_precisely()
    -> Result<(), Box<dyn core::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let vault_cert = tmp.path().join("fast_vault.pem");
        fs::write(&vault_cert, b"NEW_CERT")?;
        let meta_fields = extract_file_meta(&fs::metadata(&vault_cert)?);
        let modified_ms = file_mtime_millis(&meta_fields);
        let empty_map = HashMap::new();
        let empty_set = HashSet::new();
        let empty_keys = HashSet::new();

        for (delta_ms, subsecond_accurate) in [(1_200_i64, false), (200_i64, true)] {
            let start_ms = modified_ms.saturating_sub(delta_ms);
            let boot_ms = start_ms.saturating_sub(500);
            let rem_ticks = u64::try_from(
                start_ms
                    .saturating_sub(boot_ms)
                    .checked_div(10)
                    .unwrap_or(0),
            )
            .unwrap_or(0);
            let vault_art = ProcBootArtifact {
                ctx: sample_process(51, "vault-agent"),
                start_ticks: rem_ticks,
                path: vault_cert.clone(),
                detail: "cmdline",
            };
            let mut findings = Vec::new();
            audit_post_boot_disk_drift(
                &BootDriftContext {
                    proc_boot_timing: Some((boot_ms, subsecond_accurate)),
                    boot_artifacts: &[vault_art],
                    ssh_watch_paths: &[],
                    sshd_procs: &[],
                    latest_child_tick_by_ppid: &empty_map,
                    verified_wire_paths: &empty_set,
                    fd_drifted_keys: &empty_keys,
                },
                &mut findings,
            );
            if findings.len() != 1 || findings.first().map(|f| f.rule_id.as_ref()) != Some("NR020")
            {
                return Err(format!("expected NR020 on {delta_ms}ms post-boot mutation").into());
            }
        }
        if is_ticket_key_path("/repo/src/stek_notes.md")
            || !is_ticket_key_path("/etc/tls/ticket.key")
        {
            return Err("ticket key matcher misclassified doc vs real ticket key".into());
        }
        Ok(())
    }

    fn tlv_der(tag: u8, inner: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, u8::try_from(inner.len()).unwrap_or(0)];
        out.extend_from_slice(inner);
        out
    }

    fn minimal_expired_der_crl() -> Vec<u8> {
        let oid = [
            0x06_u8, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
        ];
        let sig_alg = tlv_der(0x30, &oid);
        let atv = tlv_der(
            0x30,
            &[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x02, b'c', b'a'],
        );
        let issuer = tlv_der(0x30, &tlv_der(0x31, &atv));
        let mut tbs_inner = Vec::new();
        tbs_inner.extend_from_slice(&sig_alg);
        tbs_inner.extend_from_slice(&issuer);
        tbs_inner.extend_from_slice(&tlv_der(0x18, b"20230101000000Z"));
        tbs_inner.extend_from_slice(&tlv_der(0x18, b"20240101000000Z"));
        let mut crl_inner = tlv_der(0x30, &tbs_inner);
        crl_inner.extend_from_slice(&sig_alg);
        crl_inner.extend_from_slice(&[0x03, 0x02, 0x00, 0x01]);
        tlv_der(0x30, &crl_inner)
    }

    fn minimal_openssh_host_cert_line() -> String {
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut raw = Vec::new();
        let push_s = |buf: &mut Vec<u8>, data: &[u8]| {
            buf.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_be_bytes());
            buf.extend_from_slice(data);
        };
        push_s(&mut raw, b"ssh-ed25519-cert-v01@openssh.com");
        push_s(&mut raw, b"nonce123");
        push_s(&mut raw, &[0_u8; 32]);
        raw.extend_from_slice(&1_u64.to_be_bytes());
        raw.extend_from_slice(&2_u32.to_be_bytes());
        push_s(&mut raw, b"node-01");
        push_s(&mut raw, &[]);
        raw.extend_from_slice(&1_700_000_000_u64.to_be_bytes());
        raw.extend_from_slice(&1_700_086_400_u64.to_be_bytes());
        let mut encoded = String::new();
        for chunk in raw.chunks(3) {
            let b0 = u32::from(chunk.first().copied().unwrap_or(0));
            let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
            let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
            let n = (b0 << 16) | (b1 << 8) | b2;
            let ch = |sh: u32| {
                let i = usize::try_from((n >> sh) & 0x3f).unwrap_or(0);
                char::from(B64.get(i).copied().unwrap_or(b'A'))
            };
            encoded.push(ch(18));
            encoded.push(ch(12));
            encoded.push(if chunk.len() > 1 { ch(6) } else { '=' });
            encoded.push(if chunk.len() > 2 { ch(0) } else { '=' });
        }
        format!("ssh-ed25519-cert-v01@openssh.com {encoded} host\n")
    }

    #[test]
    fn audits_expired_crl_and_ssh_cert_statuses() -> Result<(), Box<dyn core::error::Error>> {
        let tmp = TestDir::new("crl-ssh")?;
        let crl_path = tmp.0.join("edge.crl");
        fs::write(&crl_path, minimal_expired_der_crl())?;
        let ssh_cert = tmp.0.join("ssh_host_ed25519_key-cert.pub");
        fs::write(&ssh_cert, minimal_openssh_host_cert_line())?;

        let mut crl_set = BTreeSet::new();
        crl_set.insert(crl_path);
        let mut findings = Vec::new();
        let cfg = ScanConfig {
            ssh_dirs: vec![tmp.0.clone()],
            ..ScanConfig::default()
        };
        let mut telemetry = TelemetryCollector::default();
        audit_crl_files(&crl_set, 1_800_000_000, &mut telemetry, &mut findings);
        let watched = audit_ssh_certificates(&cfg, &BTreeSet::new(), 1_800_000_000, &mut findings);
        if watched.is_empty()
            || !findings.iter().any(|f| f.rule_id.as_ref() == "NR018")
            || !findings.iter().any(|f| f.rule_id.as_ref() == "NR019")
        {
            return Err("expected NR018 CRL and NR019 SSH cert findings".into());
        }
        if map_ssh_expiry_status(CertExpiryStatus::Expired { overdue_secs: 5 }).is_none()
            || map_ssh_expiry_status(CertExpiryStatus::NotYetValid { starts_in_secs: 5 }).is_none()
            || map_ssh_expiry_status(CertExpiryStatus::CriticalExpiry {
                remaining_secs: 5,
                remaining_permille: 10,
            })
            .is_none()
            || map_ssh_expiry_status(CertExpiryStatus::WarnExpiry {
                remaining_secs: 5,
                remaining_permille: 100,
            })
            .is_none()
            || map_ssh_expiry_status(CertExpiryStatus::Healthy {
                remaining_secs: 5,
                remaining_permille: 900,
            })
            .is_some()
        {
            return Err("unexpected map_ssh_expiry_status mapping".into());
        }
        Ok(())
    }
}
