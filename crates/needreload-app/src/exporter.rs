//! SARIF v2.1.0 and OpenMetrics / Prometheus text exporters for `ScanReport`.

use std::{borrow::Cow, collections::BTreeMap, fmt::Write as _};

use needreload_domain::{ScanReport, Severity};
use serde_json::{Value, json};

use crate::error::{AppError, AppResult};

type RuleSeverityCounts = BTreeMap<(Cow<'static, str>, &'static str), usize>;

/// Renders a [`ScanReport`] as a GitHub Code Scanning / SARIF v2.1.0 JSON document.
///
/// # Errors
/// Returns [`AppError::Io`] if JSON serialization fails.
pub fn render_sarif_json(report: &ScanReport) -> AppResult<String> {
    let mut rules_seen: BTreeMap<Cow<'static, str>, &'static str> = BTreeMap::new();
    let mut results = Vec::with_capacity(report.findings.len());

    for finding in &report.findings {
        rules_seen
            .entry(finding.rule_id.clone())
            .or_insert_with(|| finding.severity.sarif_level());

        let uri = extract_artifact_uri(finding);
        let pid_prop = finding.process.as_ref().map_or(0, |p| p.pid);

        results.push(json!({
            "ruleId": finding.rule_id.as_ref(),
            "level": finding.severity.sarif_level(),
            "message": { "text": finding.summary },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri }
                }
            }],
            "properties": {
                "severity": finding.severity.as_str(),
                "pid": pid_prop,
                "host": report.host,
            }
        }));
    }

    let rules: Vec<Value> = rules_seen
        .into_iter()
        .map(|(id, level)| {
            let desc = rule_description(id.as_ref());
            json!({
                "id": id.as_ref(),
                "name": id.as_ref(),
                "shortDescription": { "text": desc },
                "defaultConfiguration": { "level": level }
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "needreload",
                    "informationUri": "https://github.com/kilnprojects/needreload",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules
                }
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&sarif).map_err(|err| AppError::Io {
        detail: err.to_string().into_boxed_str(),
    })
}

/// Renders Prometheus / OpenMetrics exposition text from a [`ScanReport`].
///
/// # Errors
/// Returns [`AppError::Io`] if string buffer formatting fails.
pub fn render_openmetrics(report: &ScanReport) -> AppResult<String> {
    let mut out = String::with_capacity(2048);

    fmt_line(
        &mut out,
        format_args!("# HELP needreload_up Readiness indicator (1 = operational)."),
    )?;
    fmt_line(&mut out, format_args!("# TYPE needreload_up gauge"))?;
    fmt_line(&mut out, format_args!("needreload_up 1"))?;

    append_severity_metrics(&mut out, report)?;
    append_rule_metrics(&mut out, report)?;
    append_scan_stat_metrics(&mut out, report)?;

    Ok(out)
}

fn append_severity_metrics(out: &mut String, report: &ScanReport) -> AppResult<()> {
    fmt_line(
        out,
        format_args!("# HELP needreload_findings_by_severity Active findings grouped by severity."),
    )?;
    fmt_line(
        out,
        format_args!("# TYPE needreload_findings_by_severity gauge"),
    )?;
    let pairs = [
        (Severity::Critical, report.summary.critical),
        (Severity::High, report.summary.high),
        (Severity::Medium, report.summary.medium),
        (Severity::Low, report.summary.low),
        (Severity::Info, report.summary.info),
    ];
    for (sev, count) in pairs {
        fmt_line(
            out,
            format_args!(
                "needreload_findings_by_severity{{severity=\"{}\"}} {count}",
                sev.as_str()
            ),
        )?;
    }
    Ok(())
}

fn append_rule_metrics(out: &mut String, report: &ScanReport) -> AppResult<()> {
    fmt_line(
        out,
        format_args!("# HELP needreload_findings_by_rule Active findings grouped by rule ID."),
    )?;
    fmt_line(
        out,
        format_args!("# TYPE needreload_findings_by_rule gauge"),
    )?;
    let mut by_rule: RuleSeverityCounts = BTreeMap::new();
    for f in &report.findings {
        let key = (f.rule_id.clone(), f.severity.as_str());
        let slot = by_rule.entry(key).or_insert(0);
        *slot = slot.saturating_add(1);
    }
    for ((rule, sev), count) in by_rule {
        fmt_line(
            out,
            format_args!(
                "needreload_findings_by_rule{{rule=\"{}\",severity=\"{sev}\"}} {count}",
                rule.as_ref()
            ),
        )?;
    }
    Ok(())
}

fn append_scan_stat_metrics(out: &mut String, report: &ScanReport) -> AppResult<()> {
    fmt_line(
        out,
        format_args!("# HELP needreload_scan_duration_ms Last scan wall-clock latency in ms."),
    )?;
    fmt_line(
        out,
        format_args!("# TYPE needreload_scan_duration_ms gauge"),
    )?;
    fmt_line(
        out,
        format_args!("needreload_scan_duration_ms {}", report.duration_ms),
    )?;
    fmt_line(
        out,
        format_args!("# HELP needreload_processes_scanned Total Linux processes scanned."),
    )?;
    fmt_line(
        out,
        format_args!("# TYPE needreload_processes_scanned gauge"),
    )?;
    fmt_line(
        out,
        format_args!(
            "needreload_processes_scanned {}",
            report.stats.processes_scanned
        ),
    )?;
    fmt_line(
        out,
        format_args!(
            "# HELP needreload_files_dedup_hits Disk file reads skipped via (dev,ino,mtime,size) cache."
        ),
    )?;
    fmt_line(
        out,
        format_args!("# TYPE needreload_files_dedup_hits gauge"),
    )?;
    fmt_line(
        out,
        format_args!(
            "needreload_files_dedup_hits {}",
            report.stats.files_dedup_hits
        ),
    )?;
    Ok(())
}

#[inline]
fn fmt_line(out: &mut String, args: core::fmt::Arguments<'_>) -> AppResult<()> {
    out.write_fmt(args).map_err(|err| AppError::Io {
        detail: err.to_string().into_boxed_str(),
    })?;
    out.push('\n');
    Ok(())
}

fn extract_artifact_uri(finding: &needreload_domain::Finding) -> &str {
    use needreload_domain::FindingKind;
    match &finding.details {
        FindingKind::DeletedFileDescriptor { path, .. }
        | FindingKind::StaleInodeOnDisk { path, .. }
        | FindingKind::InvalidKeyPermissions { path, .. }
        | FindingKind::StaleSessionTicketKey { path, .. }
        | FindingKind::StaleCrlOrTruststore { path, .. }
        | FindingKind::SshCertificateAlert { path, .. }
        | FindingKind::DiskArtifactMutatedAfterBoot { path, .. }
        | FindingKind::ProjectedTokenOrLeaseAlert { path, .. }
        | FindingKind::TruststoreAnchorDesync {
            anchor_path: path, ..
        } => path.as_str(),
        FindingKind::ContainerBindMountFreeze(ev) => ev.container_target_path.as_str(),
        FindingKind::WireDiskCertMismatch(ev) => ev.disk_path.as_str(),
        FindingKind::PartialRotationMismatch { cert_path, .. } => cert_path.as_str(),
        FindingKind::EncryptedKeyReloadTrap { key_path } => key_path.as_str(),
        FindingKind::IncompleteCertChain { target, .. }
        | FindingKind::CertificateLifecycleAlert { target, .. } => target.as_str(),
        FindingKind::StaleOcspStaple { endpoint, .. }
        | FindingKind::OrphanedSocketListenerConflict { endpoint, .. } => endpoint.as_str(),
        FindingKind::WorkerNofileExhaustion { .. } | FindingKind::StaleDrainingWorkers { .. } => {
            "/proc"
        },
        FindingKind::EnvironmentFileDrift { env_file, .. } => env_file.as_str(),
        FindingKind::ConnectionPoolStaleRisk { secret_path, .. } => secret_path.as_str(),
        FindingKind::DormantScheduledConsumer {
            schedule_source, ..
        } => schedule_source.as_str(),
        FindingKind::RevokedSecretInUse { location, .. } => location.as_str(),
    }
}

fn rule_description(rule_id: &str) -> &'static str {
    match rule_id {
        "NR001" => {
            "Process holds unlinked (deleted) certificate, key, or credential file descriptor/mmap"
        },
        "NR002" => "Process holds open file descriptor pointing to stale inode vs disk",
        "NR003" => "Container bind mount or Kubernetes subPath pinned to frozen host inode",
        "NR004" => {
            "Live wire TLS certificate differs from on-disk certificate (unreloaded in memory)"
        },
        "NR005" => {
            "Certificate leaf public key does not match private key SPKI (split-rotation mismatch)"
        },
        "NR006" => "Passphrase-protected private key blocks silent daemon reload (PostgreSQL trap)",
        "NR007" => "Non-self-signed certificate lacks intermediate CA chain",
        "NR008" => "Private key has insecure POSIX permissions or unreadable UID",
        "NR009" => "Open file descriptors near RLIMIT_NOFILE soft cap (silent reload failure risk)",
        "NR010" => {
            "Multiple worker generations alive concurrently (draining workers serving stale TLS)"
        },
        "NR011" => "systemd EnvironmentFile diverged from immutable running process environ",
        "NR012" => {
            "Long-lived TCP connection pools established before credential/cert modification"
        },
        "NR013" => "Dormant cron or systemd.timer consumer references rotated/sensitive artifact",
        "NR014" => {
            "Compromised/rotated secret digest still active in live process, file, or cron job"
        },
        "NR015" => "Certificate expired, not yet valid, or inside SC-081v3 critical/warning window",
        "NR016" => "TLS listener staples expired, soon-expiring, revoked, or stale OCSP response",
        "NR017" => {
            "TLS session ticket key (STEK) is over-permissive, malformed, or stale (PFS risk)"
        },
        "NR018" => "X.509 CRL or mTLS truststore has expired or is expiring soon",
        "NR019" => "OpenSSH host or user certificate expired, not yet valid, or near expiry",
        "NR020" => {
            "Read-and-close daemon booted before on-disk cert/key/CRL/SSH artifact was updated"
        },
        "NR021" => {
            "Uncompiled CA anchor or post-boot truststore update not reloaded by running process"
        },
        "NR022" => {
            "Disjoint listener masters hold different socket inodes on the same IP:port (orphan / SO_REUSEPORT conflict)"
        },
        "NR023" => {
            "Mounted JWT or Kubernetes projected ServiceAccount token is expired or nearing hard expiry"
        },
        _ => "needreload finding",
    }
}

#[cfg(test)]
mod tests {
    use needreload_domain::{
        CertIdentity, Finding, FindingKind, MountDriftEvidence, RemediationAction,
        ScanStatsSnapshot, WireVsDiskEvidence,
    };

    use super::*;

    fn sample_cert_id() -> CertIdentity {
        CertIdentity {
            subject: String::from("CN=test"),
            issuer: String::from("CN=ca"),
            serial_hex: String::from("01"),
            sha256_der_hex: String::from("aa"),
            spki_sha256_hex: String::from("bb"),
            not_before_unix: 0,
            not_after_unix: 100,
            chain_len: 1,
            sans: Vec::new(),
        }
    }

    #[test]
    fn renders_sarif_and_openmetrics_across_all_rules() -> AppResult<()> {
        let report = ScanReport::build(
            String::from("qa-host"),
            1_700_000_000,
            12,
            ScanStatsSnapshot::default(),
            sample_all_rule_findings(),
        );
        let sarif = render_sarif_json(&report)?;
        let metrics = render_openmetrics(&report)?;
        if !sarif.contains("\"NR015\"")
            || !sarif.contains("\"NR016\"")
            || !sarif.contains("\"NR020\"")
            || !sarif.contains("needreload finding")
            || !metrics.contains("needreload_findings_by_rule")
        {
            return Err(AppError::Io {
                detail: Box::from("exporter output missing expected SARIF or OpenMetrics entries"),
            });
        }
        Ok(())
    }

    fn sample_all_rule_findings() -> Vec<Finding> {
        let mut items = sample_tls_rule_kinds();
        items.extend(sample_process_and_secret_rule_kinds());
        items.extend(sample_extended_rule_kinds());
        items.extend(sample_infra_rule_kinds());
        items
            .into_iter()
            .map(|(rule, details)| Finding {
                rule_id: Cow::Borrowed(rule),
                severity: Severity::High,
                summary: format!("summary {rule}"),
                details,
                process: None,
                remediation: RemediationAction::ReloadProcess {
                    hint: Box::from("reload"),
                },
            })
            .collect()
    }

    fn sample_tls_rule_kinds() -> Vec<(&'static str, FindingKind)> {
        vec![
            (
                "NR001",
                FindingKind::DeletedFileDescriptor {
                    path: String::from("/a.pem"),
                    fd: 3,
                    inode: 9,
                },
            ),
            (
                "NR002",
                FindingKind::StaleInodeOnDisk {
                    path: String::from("/b.pem"),
                    open_inode: 1,
                    disk_inode: 2,
                },
            ),
            (
                "NR003",
                FindingKind::ContainerBindMountFreeze(MountDriftEvidence {
                    container_target_path: String::from("/tls.crt"),
                    mount_source_root: String::from("/..2026/tls.crt"),
                    mounted_inode: 1,
                    host_current_inode: Some(2),
                    is_k8s_subpath: true,
                }),
            ),
            (
                "NR004",
                FindingKind::WireDiskCertMismatch(Box::new(WireVsDiskEvidence {
                    endpoint: String::from("127.0.0.1:443"),
                    protocol: String::from("tls"),
                    alpn: None,
                    disk_path: String::from("/disk.pem"),
                    wire_cert: sample_cert_id(),
                    disk_cert: sample_cert_id(),
                })),
            ),
            (
                "NR005",
                FindingKind::PartialRotationMismatch {
                    cert_path: String::from("/c.pem"),
                    key_path: String::from("/c.key"),
                    detail: String::from("spki"),
                },
            ),
            (
                "NR006",
                FindingKind::EncryptedKeyReloadTrap {
                    key_path: String::from("/enc.key"),
                },
            ),
            (
                "NR007",
                FindingKind::IncompleteCertChain {
                    target: String::from("/chain.pem"),
                    chain_len: 1,
                },
            ),
            (
                "NR008",
                FindingKind::InvalidKeyPermissions {
                    path: String::from("/k.key"),
                    mode: 0o644,
                    detail: String::from("bad"),
                },
            ),
        ]
    }

    fn sample_process_and_secret_rule_kinds() -> Vec<(&'static str, FindingKind)> {
        vec![
            (
                "NR009",
                FindingKind::WorkerNofileExhaustion {
                    open_fds: 90,
                    soft_limit: 100,
                },
            ),
            (
                "NR010",
                FindingKind::StaleDrainingWorkers {
                    master_pid: 10,
                    stale_worker_pids: vec![11],
                },
            ),
            (
                "NR011",
                FindingKind::EnvironmentFileDrift {
                    unit: String::from("app.service"),
                    env_file: String::from("/app.env"),
                    drifted_keys: vec![String::from("K")],
                },
            ),
            (
                "NR012",
                FindingKind::ConnectionPoolStaleRisk {
                    secret_path: String::from("/app.env"),
                    established_sockets: 2,
                },
            ),
            (
                "NR013",
                FindingKind::DormantScheduledConsumer {
                    schedule_source: String::from("/etc/cron.d/job"),
                    referenced_artifact: String::from("/app.env"),
                },
            ),
            (
                "NR014",
                FindingKind::RevokedSecretInUse {
                    digest_prefix: String::from("0123456789abcdef"),
                    location: String::from("proc:1:env:K"),
                },
            ),
        ]
    }

    fn sample_extended_rule_kinds() -> Vec<(&'static str, FindingKind)> {
        vec![
            (
                "NR015",
                FindingKind::CertificateLifecycleAlert {
                    target: String::from("/exp.pem"),
                    seconds_delta: -5,
                    remaining_permille: 0,
                    subject: String::from("CN=exp"),
                },
            ),
            (
                "NR016",
                FindingKind::StaleOcspStaple {
                    endpoint: String::from("127.0.0.1:443"),
                    this_update_unix: 100,
                    next_update_unix: Some(200),
                    seconds_delta: -50,
                },
            ),
            (
                "NR017",
                FindingKind::StaleSessionTicketKey {
                    path: String::from("/etc/nginx/ticket.key"),
                    age_secs: 900_000,
                    mode: 0o600,
                    detail: String::from("stale_forward_secrecy"),
                },
            ),
            (
                "NR018",
                FindingKind::StaleCrlOrTruststore {
                    path: String::from("/etc/ssl/mtls.crl"),
                    seconds_delta: -10,
                    issuer: String::from("CN=ca"),
                    detail: String::from("crl_expired"),
                },
            ),
            (
                "NR019",
                FindingKind::SshCertificateAlert {
                    path: String::from("/etc/ssh/ssh_host_ed25519_key-cert.pub"),
                    key_id: String::from("node-1"),
                    seconds_delta: -5,
                    detail: String::from("expired"),
                },
            ),
            (
                "NR020",
                FindingKind::DiskArtifactMutatedAfterBoot {
                    path: String::from("/etc/ssl/live.pem"),
                    process_started_unix: 100,
                    file_mtime_secs: 200,
                    detail: String::from("cmdline"),
                },
            ),
        ]
    }

    fn sample_infra_rule_kinds() -> Vec<(&'static str, FindingKind)> {
        vec![
            (
                "NR021",
                FindingKind::TruststoreAnchorDesync {
                    bundle_path: String::from("/etc/ssl/certs/ca-certificates.crt"),
                    anchor_path: String::from("/usr/local/share/ca-certificates/corp.crt"),
                    detail: String::from("anchor_newer_than_compiled_bundle"),
                },
            ),
            (
                "NR022",
                FindingKind::OrphanedSocketListenerConflict {
                    endpoint: String::from("0.0.0.0:443"),
                    pids: vec![101, 202],
                    inodes: vec![1111, 2222],
                },
            ),
            (
                "NR023",
                FindingKind::ProjectedTokenOrLeaseAlert {
                    path: String::from("/var/run/secrets/kubernetes.io/serviceaccount/token"),
                    seconds_delta: -60,
                    issuer: String::from("https://kubernetes.default.svc"),
                    detail: String::from("expired"),
                },
            ),
            (
                "NR999",
                FindingKind::EncryptedKeyReloadTrap {
                    key_path: String::from("/other.key"),
                },
            ),
        ]
    }
}
