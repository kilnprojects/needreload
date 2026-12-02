//! Bounded per-certificate/per-CRL telemetry collection, Kubernetes `kubeconfig`/YAML
//! auditors (`NR024`), and opt-in wire CRL CDP verification (`NR018`).

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, HashSet},
    path::{Path, PathBuf},
};

use needreload_domain::{
    CertIdentity, Finding, FindingKind, ObservedCertTelemetry, ObservedCrlTelemetry,
    RemediationAction, Severity,
};
use needreload_tls::{
    CdpRevocationOutcome, CrlInspectionSummary, KubeCertEntry, inspect_kube_artifact,
};

use crate::{
    audit_infra::append_intermediate_expiry_finding,
    config::ScanConfig,
    preflight::{expiry_to_finding_fields, format_expiry_budget},
};

const MAX_OBSERVED_CERTS: usize = 4096;
const MAX_OBSERVED_CRLS: usize = 512;

/// Deduplicated collector bounding Prometheus/JSON certificate and CRL series cardinality.
#[derive(Debug, Default)]
pub(crate) struct TelemetryCollector {
    certs: Vec<ObservedCertTelemetry>,
    crls: Vec<ObservedCrlTelemetry>,
    seen_certs: HashSet<(String, String)>,
    seen_crls: HashSet<String>,
}

impl TelemetryCollector {
    /// Records one certificate observation if below cardinality budget.
    pub(crate) fn record_cert(
        &mut self,
        source_kind: &str,
        target: &str,
        cert: &CertIdentity,
        now_unix: i64,
    ) {
        if self.certs.len() >= MAX_OBSERVED_CERTS {
            return;
        }
        let key = (String::from(target), cert.sha256_der_hex.clone());
        if !self.seen_certs.insert(key) {
            return;
        }
        self.certs.push(ObservedCertTelemetry {
            source_kind: String::from(source_kind),
            target: String::from(target),
            subject: cert.subject.clone(),
            issuer: cert.issuer.clone(),
            serial_hex: cert.serial_hex.clone(),
            sha256_der_hex: cert.sha256_der_hex.clone(),
            not_before_unix: cert.not_before_unix,
            not_after_unix: cert.not_after_unix,
            remaining_secs: cert.not_after_unix.saturating_sub(now_unix),
        });
    }

    /// Records one X.509 CRL freshness observation if below cardinality budget.
    pub(crate) fn record_crl(&mut self, path: &str, crl: &CrlInspectionSummary, now_unix: i64) {
        if self.crls.len() >= MAX_OBSERVED_CRLS {
            return;
        }
        if !self.seen_crls.insert(String::from(path)) {
            return;
        }
        self.crls.push(ObservedCrlTelemetry {
            path: String::from(path),
            issuer: crl.issuer.clone(),
            this_update_unix: crl.this_update_unix,
            next_update_unix: crl.next_update_unix,
            stale_in_secs: crl.next_update_unix.map(|nu| nu.saturating_sub(now_unix)),
            revoked_count: crl.revoked_count,
        });
    }

    /// Records one live HTTP CDP outcome into CRL observability series.
    pub(crate) fn record_cdp_outcome(&mut self, cdp: &CdpRevocationOutcome, now_unix: i64) {
        if self.crls.len() >= MAX_OBSERVED_CRLS || cdp.error.is_some() {
            return;
        }
        if !self.seen_crls.insert(cdp.url.clone()) {
            return;
        }
        self.crls.push(ObservedCrlTelemetry {
            path: cdp.url.clone(),
            issuer: cdp.issuer.clone(),
            this_update_unix: cdp.this_update_unix,
            next_update_unix: cdp.next_update_unix,
            stale_in_secs: cdp.next_update_unix.map(|nu| nu.saturating_sub(now_unix)),
            revoked_count: cdp.revoked_count,
        });
    }

    /// Consumes collector into deterministic `(certs, crls)` vectors.
    pub(crate) fn finish(self) -> (Vec<ObservedCertTelemetry>, Vec<ObservedCrlTelemetry>) {
        (self.certs, self.crls)
    }
}

/// Discovers standard Kubernetes host config paths without failing when absent.
pub(crate) fn collect_standard_kube_paths(cfg: &ScanConfig, dest: &mut BTreeSet<PathBuf>) {
    for explicit in &cfg.kube_paths {
        if explicit.is_file() {
            dest.insert(explicit.clone());
        }
    }
    if !cfg.audit_kubeconfigs || cfg.proc_root != Path::new("/proc") {
        return;
    }
    for sys_conf in [
        "/etc/kubernetes/admin.conf",
        "/etc/kubernetes/super-admin.conf",
        "/etc/kubernetes/kubelet.conf",
        "/etc/kubernetes/controller-manager.conf",
        "/etc/kubernetes/scheduler.conf",
    ] {
        let p = PathBuf::from(sys_conf);
        if p.is_file() {
            dest.insert(p);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let user_kube = PathBuf::from(home).join(".kube/config");
        if user_kube.is_file() {
            dest.insert(user_kube);
        }
    }
    if let Ok(kc_env) = std::env::var("KUBECONFIG") {
        for segment in std::env::split_paths(&kc_env) {
            if segment.is_file() {
                dest.insert(segment);
            }
        }
    }
}

/// Audits Kubernetes `kubeconfig` and YAML manifests (`caBundle`, `tls.crt`, `ca.crt`),
/// recording cert telemetry and emitting `NR007`, `NR015`, and `NR024` findings.
pub(crate) fn audit_kube_files(
    kube_paths: &BTreeSet<PathBuf>,
    cfg: &ScanConfig,
    now_unix: i64,
    san_identities: &mut HashMap<String, (PathBuf, CertIdentity)>,
    telemetry: &mut TelemetryCollector,
    findings: &mut Vec<Finding>,
) {
    for path in kube_paths {
        let Ok(summary) = inspect_kube_artifact(path) else {
            continue;
        };
        let path_str = path.display().to_string();
        for issue in summary.issues {
            findings.push(Finding {
                rule_id: Cow::Borrowed("NR024"),
                severity: Severity::High,
                summary: issue.message,
                details: FindingKind::KubeEmbeddedCertAlert {
                    path: path_str.clone(),
                    field_key: issue.field_key,
                    detail: issue.detail,
                },
                process: None,
                remediation: RemediationAction::FixArtifactBeforeReload {
                    hint: Box::from(format!(
                        "Repair corrupted embedded certificate/reference in {path_str}."
                    )),
                },
            });
        }
        for entry in &summary.entries {
            audit_single_kube_entry(
                path,
                &path_str,
                entry,
                cfg,
                now_unix,
                san_identities,
                telemetry,
                findings,
            );
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal per-entry audit helper avoids cloning full config structures"
)]
fn audit_single_kube_entry(
    path: &Path,
    path_str: &str,
    entry: &KubeCertEntry,
    cfg: &ScanConfig,
    now_unix: i64,
    san_identities: &mut HashMap<String, (PathBuf, CertIdentity)>,
    telemetry: &mut TelemetryCollector,
    findings: &mut Vec<Finding>,
) {
    let label = format!("{path_str}#{}", entry.field_key);
    telemetry.record_cert(
        entry.category.as_source_kind(),
        &label,
        &entry.leaf,
        now_unix,
    );
    for san in &entry.leaf.sans {
        san_identities
            .entry(san.to_ascii_lowercase())
            .or_insert_with(|| (path.to_path_buf(), entry.leaf.clone()));
    }
    if entry.incomplete_chain && entry.leaf.subject != entry.leaf.issuer {
        findings.push(Finding {
            rule_id: Cow::Borrowed("NR007"),
            severity: Severity::Medium,
            summary: format!(
                "Kubernetes artifact {label} lacks intermediate CA chain (chain_len=1)"
            ),
            details: FindingKind::IncompleteCertChain {
                target: label.clone(),
                chain_len: entry.leaf.chain_len,
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from("Append intermediate CA chain into embedded PEM bundle."),
            },
        });
    }
    let status = cfg.expiry_policy.evaluate(
        entry.leaf.not_before_unix,
        entry.leaf.not_after_unix,
        now_unix,
    );
    if let Some(alert) = expiry_to_finding_fields(status) {
        findings.push(Finding {
            rule_id: Cow::Borrowed("NR015"),
            severity: alert.severity,
            summary: format!(
                "Kubernetes cert {label} {}",
                format_expiry_budget(&alert)
            ),
            details: FindingKind::CertificateLifecycleAlert {
                target: label.clone(),
                seconds_delta: alert.seconds_delta,
                remaining_permille: alert.remaining_permille,
                subject: entry.leaf.subject.clone(),
            },
            process: None,
            remediation: RemediationAction::RenewCertificate {
                hint: Box::from(
                    "Rotate expiring kubeconfig/Webhook CA or Secret certificate and reload control plane consumers.",
                ),
            },
        });
    }
    append_intermediate_expiry_finding(
        &label,
        entry.earliest_intermediate.as_ref(),
        cfg.expiry_policy,
        now_unix,
        findings,
    );
}

/// Evaluates opt-in live CRL Distribution Point outcomes (`verify-wire --check-cdp`).
pub(crate) fn append_cdp_revocation_findings(
    endpoint_label: &str,
    outcomes: &[CdpRevocationOutcome],
    now_unix: i64,
    telemetry: &mut TelemetryCollector,
    findings: &mut Vec<Finding>,
) {
    for cdp in outcomes {
        telemetry.record_cdp_outcome(cdp, now_unix);
        if cdp.cert_revoked {
            findings.push(Finding {
                rule_id: Cow::Borrowed("NR018"),
                severity: Severity::Critical,
                summary: format!(
                    "Certificate on {endpoint_label} is REVOKED according to live CRL CDP {}",
                    cdp.url
                ),
                details: FindingKind::StaleCrlOrTruststore {
                    path: cdp.url.clone(),
                    seconds_delta: 0,
                    issuer: cdp.issuer.clone(),
                    detail: String::from("cdp_cert_revoked"),
                },
                process: None,
                remediation: RemediationAction::RenewCertificate {
                    hint: Box::from("Replace revoked certificate immediately and reload listener."),
                },
            });
            continue;
        }
        if let Some(err) = &cdp.error {
            findings.push(Finding {
                rule_id: Cow::Borrowed("NR018"),
                severity: Severity::Medium,
                summary: format!(
                    "CRL CDP {} check failed for {endpoint_label}: {err}",
                    cdp.url
                ),
                details: FindingKind::StaleCrlOrTruststore {
                    path: cdp.url.clone(),
                    seconds_delta: 0,
                    issuer: cdp.issuer.clone(),
                    detail: String::from("cdp_fetch_failed"),
                },
                process: None,
                remediation: RemediationAction::FixArtifactBeforeReload {
                    hint: Box::from("Verify outbound CRL Distribution Point HTTP reachability."),
                },
            });
            continue;
        }
        if let Some(next_upd) = cdp.next_update_unix {
            let delta = next_upd.saturating_sub(now_unix);
            if delta <= 0 {
                findings.push(Finding {
                    rule_id: Cow::Borrowed("NR018"),
                    severity: Severity::High,
                    summary: format!(
                        "Live CRL CDP {} is EXPIRED ({}s overdue)",
                        cdp.url,
                        delta.abs()
                    ),
                    details: FindingKind::StaleCrlOrTruststore {
                        path: cdp.url.clone(),
                        seconds_delta: delta,
                        issuer: cdp.issuer.clone(),
                        detail: String::from("cdp_crl_expired"),
                    },
                    process: None,
                    remediation: RemediationAction::FixArtifactBeforeReload {
                        hint: Box::from("CA CRL Distribution Point has passed nextUpdate."),
                    },
                });
            }
        }
    }
}
