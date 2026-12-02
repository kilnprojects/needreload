//! Pre-reload / pre-`SIGHUP` cryptographic safety gate.
//!
//! Validates certificate + private key SPKI pairing, CA signature lineage, chain completeness,
//! mtime skew (partial rotation trap), POSIX permissions, and PostgreSQL/Redis encrypted-key
//! traps *before* sending a reload signal.

use std::{borrow::Cow, fs, path::Path};

use jiff::Timestamp;
use needreload_domain::{
    CertExpiryStatus, ExpiryPolicy, Finding, FindingKind, RemediationAction, ScanMetrics,
    ScanReport, Severity,
};
use needreload_tls::{
    KeyInspectionSummary, ParsedCertBundle, inspect_pem_or_der_file, read_bounded_cert_chain_ders,
    verify_cert_and_key_pair,
};
use x509_parser::prelude::*;

use crate::{
    config::{PreflightConfig, ServiceMode},
    error::{AppError, AppResult},
};

const MTIME_SKEW_SECS: u64 = 120;

/// Extracted fields for building a certificate expiry finding cleanly.
pub(crate) struct ExpiryAlertFields {
    pub severity: Severity,
    pub seconds_delta: i64,
    pub remaining_permille: u16,
    pub label: &'static str,
}

/// Runs pre-reload validation checks on a `(cert, key, optional ca)` tuple.
///
/// # Errors
/// Returns [`AppError`] if target certificate/key files cannot be opened or parsed.
pub fn run_preflight(cfg: &PreflightConfig, host: &str) -> AppResult<ScanReport> {
    let start = std::time::Instant::now();
    let metrics = ScanMetrics::new();
    let now_unix = Timestamp::now().as_second();

    let (cert_bundle, key_summary, spki_matches) =
        verify_cert_and_key_pair(&cfg.cert_path, &cfg.key_path, &metrics)?;

    let mut findings = Vec::new();
    let cert_str = cfg.cert_path.display().to_string();
    let key_str = cfg.key_path.display().to_string();

    evaluate_key_cert_pair(cfg, &cert_bundle, &key_summary, spki_matches, &mut findings);
    check_chain_completeness(&cert_bundle, &cert_str, cfg.service_mode, &mut findings);
    check_key_permissions(
        cfg,
        &key_str,
        key_summary.mode,
        key_summary.owner_uid,
        &mut findings,
    );
    check_expiry(
        cfg.expiry_policy,
        &cert_bundle,
        &cert_str,
        now_unix,
        &mut findings,
    );

    if let Some(ca_path) = &cfg.ca_path {
        verify_against_ca(&cfg.cert_path, ca_path, &metrics, &mut findings)?;
    }

    metrics
        .findings_emitted
        .add(u64::try_from(findings.len()).unwrap_or(u64::MAX));
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(ScanReport::build(
        String::from(host),
        now_unix,
        elapsed_ms,
        metrics.snapshot(),
        findings,
    ))
}

fn evaluate_key_cert_pair(
    cfg: &PreflightConfig,
    cert_bundle: &ParsedCertBundle,
    key_summary: &KeyInspectionSummary,
    spki_matches: bool,
    findings: &mut Vec<Finding>,
) {
    let cert_str = cfg.cert_path.display().to_string();
    let key_str = cfg.key_path.display().to_string();
    if key_summary.is_encrypted {
        findings.push(encrypted_key_finding(&key_str, cfg.service_mode));
        return;
    }
    if !spki_matches {
        findings.push(Finding {
            rule_id: Cow::Borrowed("NR005"),
            severity: Severity::Critical,
            summary: format!(
                "Private key {key_str} does NOT match public key of {cert_str} - reload will abort TLS!"
            ),
            details: FindingKind::PartialRotationMismatch {
                cert_path: cert_str,
                key_path: key_str,
                detail: String::from("spki_mismatch"),
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from(
                    "Do NOT reload! Complete certificate + key write atomically before signaling daemon.",
                ),
            },
        });
        return;
    }
    if cert_bundle.mtime_secs.abs_diff(key_summary.mtime_secs) > MTIME_SKEW_SECS {
        findings.push(Finding {
            rule_id: Cow::Borrowed("NR005"),
            severity: Severity::Medium,
            summary: format!(
                "Certificate and key mtimes differ by >{MTIME_SKEW_SECS}s (SPKI matches; verify intended key reuse vs partial write)"
            ),
            details: FindingKind::PartialRotationMismatch {
                cert_path: cert_str,
                key_path: key_str,
                detail: String::from("mtime_skew"),
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from("Confirm both cert and key files belong to the same renewal batch."),
            },
        });
    }
}

fn check_chain_completeness(
    cert_bundle: &ParsedCertBundle,
    cert_str: &str,
    mode: ServiceMode,
    findings: &mut Vec<Finding>,
) {
    if !cert_bundle.incomplete_chain {
        return;
    }
    findings.push(Finding {
        rule_id: Cow::Borrowed("NR007"),
        severity: chain_severity(mode),
        summary: format!(
            "Non-self-signed certificate {cert_str} lacks intermediate CA certs (chain_len=1)"
        ),
        details: FindingKind::IncompleteCertChain {
            target: String::from(cert_str),
            chain_len: cert_bundle.leaf.chain_len,
        },
        process: None,
        remediation: RemediationAction::FixArtifactBeforeReload {
            hint: Box::from(
                "Concatenate intermediate CA certificates into fullchain PEM before reload (fixes Redis #7303 & HAProxy/Nginx mobile client failures).",
            ),
        },
    });
}

/// Formats an `NR015` expiry budget suffix consistently across `scan`, `preflight`, and
/// `verify-wire`.
pub(crate) fn format_expiry_budget(alert: &ExpiryAlertFields) -> String {
    format!(
        "{} (remaining={}s, life={} permille)",
        alert.label, alert.seconds_delta, alert.remaining_permille
    )
}

fn encrypted_key_finding(key_str: &str, mode: ServiceMode) -> Finding {
    let (severity, msg) = match mode {
        ServiceMode::Postgresql => (
            Severity::Critical,
            format!(
                "Encrypted private key {key_str} will silently block PostgreSQL pg_reload_conf() unless ssl_passphrase_command_supports_reload = on"
            ),
        ),
        _ => (
            Severity::High,
            format!(
                "Encrypted private key {key_str} prevents non-interactive reload in most daemons (Nginx/Redis/Envoy/HAProxy)"
            ),
        ),
    };
    Finding {
        rule_id: Cow::Borrowed("NR006"),
        severity,
        summary: msg,
        details: FindingKind::EncryptedKeyReloadTrap {
            key_path: String::from(key_str),
        },
        process: None,
        remediation: RemediationAction::FixArtifactBeforeReload {
            hint: Box::from(
                "For PostgreSQL set ssl_passphrase_command_supports_reload = on; otherwise deploy unencrypted mode-0600 key for unattended reloads.",
            ),
        },
    }
}

const fn chain_severity(mode: ServiceMode) -> Severity {
    match mode {
        ServiceMode::Redis | ServiceMode::Kafka | ServiceMode::Haproxy => Severity::High,
        _ => Severity::Medium,
    }
}

fn check_key_permissions(
    cfg: &PreflightConfig,
    key_str: &str,
    mode: u32,
    owner_uid: u32,
    findings: &mut Vec<Finding>,
) {
    if mode & 0o077 != 0 {
        let sev = match cfg.service_mode {
            ServiceMode::Postgresql => Severity::Critical,
            _ => Severity::High,
        };
        findings.push(Finding {
            rule_id: Cow::Borrowed("NR008"),
            severity: sev,
            summary: format!(
                "Private key {key_str} has excessive permissions ({mode:#o}); PostgreSQL/daemons reject group/world readable keys"
            ),
            details: FindingKind::InvalidKeyPermissions {
                path: String::from(key_str),
                mode,
                detail: String::from("group_or_world_accessible"),
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from(format!("Run: chmod 0600 {key_str}")),
            },
        });
    }

    if let Some(expected_uid) = cfg.expected_owner_uid
        && owner_uid != expected_uid
        && (mode & 0o044 == 0)
    {
        findings.push(Finding {
            rule_id: Cow::Borrowed("NR008"),
            severity: Severity::Critical,
            summary: format!(
                "Private key {key_str} owned by UID {owner_uid} (mode {mode:#o}) is unreadable by worker UID {expected_uid}"
            ),
            details: FindingKind::InvalidKeyPermissions {
                path: String::from(key_str),
                mode,
                detail: format!("uid_mismatch_expected_{expected_uid}"),
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from(format!(
                    "Run: chown {expected_uid} {key_str} && chmod 0600 {key_str}"
                )),
            },
        });
    }
}

fn check_expiry(
    policy: ExpiryPolicy,
    bundle: &ParsedCertBundle,
    cert_str: &str,
    now_unix: i64,
    findings: &mut Vec<Finding>,
) {
    let status = policy.evaluate(
        bundle.leaf.not_before_unix,
        bundle.leaf.not_after_unix,
        now_unix,
    );
    if let Some(alert) = expiry_to_finding_fields(status) {
        findings.push(Finding {
            rule_id: Cow::Borrowed("NR015"),
            severity: alert.severity,
            summary: format!("Certificate {cert_str} {}", format_expiry_budget(&alert)),
            details: FindingKind::CertificateLifecycleAlert {
                target: String::from(cert_str),
                seconds_delta: alert.seconds_delta,
                remaining_permille: alert.remaining_permille,
                subject: bundle.leaf.subject.clone(),
            },
            process: None,
            remediation: RemediationAction::RenewCertificate {
                hint: Box::from("Renew or replace certificate immediately."),
            },
        });
    }
}

pub(crate) fn expiry_to_finding_fields(status: CertExpiryStatus) -> Option<ExpiryAlertFields> {
    match status {
        CertExpiryStatus::Expired { overdue_secs } => {
            let neg = i64::try_from(overdue_secs)
                .unwrap_or(i64::MAX)
                .saturating_neg();
            Some(ExpiryAlertFields {
                severity: Severity::Critical,
                seconds_delta: neg,
                remaining_permille: 0,
                label: "is EXPIRED",
            })
        },
        CertExpiryStatus::NotYetValid { starts_in_secs } => {
            let secs = i64::try_from(starts_in_secs).unwrap_or(i64::MAX);
            Some(ExpiryAlertFields {
                severity: Severity::Critical,
                seconds_delta: secs,
                remaining_permille: 1000,
                label: "is NOT YET VALID",
            })
        },
        CertExpiryStatus::CriticalExpiry {
            remaining_secs,
            remaining_permille,
        } => {
            let secs = i64::try_from(remaining_secs).unwrap_or(i64::MAX);
            Some(ExpiryAlertFields {
                severity: Severity::High,
                seconds_delta: secs,
                remaining_permille,
                label: "is inside CRITICAL renewal window",
            })
        },
        CertExpiryStatus::WarnExpiry {
            remaining_secs,
            remaining_permille,
        } => {
            let secs = i64::try_from(remaining_secs).unwrap_or(i64::MAX);
            Some(ExpiryAlertFields {
                severity: Severity::Medium,
                seconds_delta: secs,
                remaining_permille,
                label: "is inside SC-081v3 warning window",
            })
        },
        CertExpiryStatus::Healthy { .. } => None,
    }
}

fn verify_against_ca(
    cert_path: &Path,
    ca_path: &Path,
    metrics: &ScanMetrics,
    findings: &mut Vec<Finding>,
) -> AppResult<()> {
    let ca_meta = fs::metadata(ca_path).map_err(|err| AppError::Io {
        detail: format!("CA stat failed: {err}").into_boxed_str(),
    })?;
    let ca_bundle = inspect_pem_or_der_file(ca_path, &ca_meta, metrics)?;
    let cert_ders = read_bounded_cert_chain_ders(cert_path)?;
    let ca_ders = read_bounded_cert_chain_ders(ca_path)?;
    let ca_first = ca_ders.first().ok_or_else(|| AppError::Io {
        detail: Box::from("empty CA certificate list"),
    })?;
    let (_, ca_x509) = X509Certificate::from_der(ca_first).map_err(|err| AppError::Io {
        detail: format!("CA X509 parse failed: {err}").into_boxed_str(),
    })?;

    if !chain_verifies_against_ca(&cert_ders, ca_x509.public_key())? {
        let cert_str = cert_path.display().to_string();
        findings.push(Finding {
            rule_id: Cow::Borrowed("NR005"),
            severity: Severity::Critical,
            summary: format!(
                "Certificate {cert_str} signature FAILED verification against CA {} ({})",
                ca_path.display(),
                ca_bundle.leaf.subject
            ),
            details: FindingKind::PartialRotationMismatch {
                cert_path: cert_str,
                key_path: ca_path.display().to_string(),
                detail: String::from("ca_signature_verification_failed"),
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from(
                    "Ensure certificate matches active trust anchor / CA rotation bundle.",
                ),
            },
        });
    }
    Ok(())
}

fn chain_verifies_against_ca(
    cert_ders: &[Vec<u8>],
    ca_pubkey: &SubjectPublicKeyInfo<'_>,
) -> AppResult<bool> {
    let parsed: Vec<X509Certificate<'_>> = cert_ders
        .iter()
        .map(|der| {
            X509Certificate::from_der(der)
                .map(|(_, x509)| x509)
                .map_err(|err| AppError::Io {
                    detail: format!("chain X509 parse failed: {err}").into_boxed_str(),
                })
        })
        .collect::<AppResult<Vec<_>>>()?;
    let Some(leaf) = parsed.first() else {
        return Ok(false);
    };
    if leaf.verify_signature(Some(ca_pubkey)).is_ok() {
        return Ok(true);
    }
    let links_ok = parsed
        .windows(2)
        .all(|pair| match (pair.first(), pair.get(1)) {
            (Some(child), Some(parent)) => {
                child.verify_signature(Some(parent.public_key())).is_ok()
            },
            _ => false,
        });
    let anchor_ok = parsed
        .last()
        .is_some_and(|top| top.verify_signature(Some(ca_pubkey)).is_ok());
    Ok(links_ok && anchor_ok)
}
