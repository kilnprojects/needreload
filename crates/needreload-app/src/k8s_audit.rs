//! Live Kubernetes REST API cluster auditor (`--k8s-api`).
//!
//! Inspects paginated `Secrets` (`tls.crt` + `tls.key` SPKI match, `ca.crt`, embedded `PKCS#12`/
//! `JKS`/`JCEKS` keystores using sibling password entries + CLI `--keystore-pass*`), `ConfigMaps`
//! (PEM/DER roots and `CRL`s), and cluster-wide `MutatingWebhookConfiguration` /
//! `ValidatingWebhookConfiguration` / `APIService` / `CRD` `caBundle`s in bounded memory without
//! persisting Secrets to disk.

use std::borrow::Cow;

use needreload_domain::{CertIdentity, Finding, FindingKind, RemediationAction, Severity};
use needreload_tls::{
    K8sCaBundleItem, K8sClusterSnapshot, K8sConfigMapItem, K8sSecretItem,
    KeystoreInspectionSummary, decode_base64_lines, fetch_k8s_cluster_snapshot, inspect_crl_bytes,
    inspect_keystore_bytes, parse_cert_bundle_bytes, resolve_k8s_connection,
    spki_hex_from_key_bytes,
};
use zeroize::Zeroizing;

use crate::{
    audit_infra::append_intermediate_expiry_finding, config::ScanConfig,
    preflight::expiry_to_finding_fields, telemetry::TelemetryCollector,
};

struct AuditSink<'a> {
    cfg: &'a ScanConfig,
    now_unix: i64,
    telemetry: &'a mut TelemetryCollector,
    findings: &'a mut Vec<Finding>,
}

/// Audits live Kubernetes cluster Secrets, `ConfigMaps`, Webhooks, `APIServices`, and `CRDs`
/// over TLS when `--k8s-api` is enabled.
pub(crate) async fn audit_live_k8s_cluster(
    cfg: &ScanConfig,
    now_unix: i64,
    telemetry: &mut TelemetryCollector,
    findings: &mut Vec<Finding>,
) {
    if !cfg.k8s_api {
        return;
    }

    let conn = match resolve_k8s_connection(cfg.k8s_kubeconfig.as_deref()) {
        Ok(c) => c,
        Err(err) => {
            push_k8s_error(
                findings,
                Severity::High,
                "kubeconfig_or_incluster",
                "k8s_api_connect",
                format!("Kubernetes API credentials unavailable for --k8s-api: {err}"),
            );
            return;
        },
    };

    let req_timeout = cfg.probe_timeout.max(std::time::Duration::from_secs(5));
    let snapshot = match fetch_k8s_cluster_snapshot(&conn, &cfg.k8s_namespaces, req_timeout).await {
        Ok(s) => s,
        Err(err) => {
            push_k8s_error(
                findings,
                Severity::High,
                &conn.server_url,
                "k8s_api_fetch",
                format!("Kubernetes API cluster snapshot failed: {err}"),
            );
            return;
        },
    };

    let mut sink = AuditSink {
        cfg,
        now_unix,
        telemetry,
        findings,
    };
    process_snapshot(&snapshot, &mut sink);
}

fn process_snapshot(snapshot: &K8sClusterSnapshot, sink: &mut AuditSink<'_>) {
    for (resource, reason) in &snapshot.resource_errors {
        let sev = if reason.contains("403") {
            Severity::Medium
        } else {
            Severity::Low
        };
        push_k8s_error(
            sink.findings,
            sev,
            &snapshot.server_url,
            resource,
            format!("Kubernetes API read warning on {resource}: {reason}"),
        );
    }

    for secret in &snapshot.secrets {
        audit_secret(secret, sink);
    }
    for cm in &snapshot.configmaps {
        audit_configmap(cm, sink);
    }
    for bundle in &snapshot.ca_bundles {
        audit_ca_bundle(bundle, sink);
    }
}

fn audit_secret(secret: &K8sSecretItem, sink: &mut AuditSink<'_>) {
    let sibling_passwords = collect_secret_passwords(secret, &sink.cfg.keystore_passwords);
    let key_spki = extract_secret_key_spki(secret);

    for (key, b64) in &secret.data_b64 {
        let Some(decoded_vec) = decode_base64_lines(b64.as_bytes()) else {
            continue;
        };
        let raw = Zeroizing::new(decoded_vec);
        let label = format!("k8s://{}/secret/{}#{key}", secret.namespace, secret.name);

        if looks_like_keystore_key(key) {
            audit_k8s_keystore(&label, &raw, &sibling_passwords, sink);
            continue;
        }

        if looks_like_crl_key(key) || raw.windows(16).any(|w| w == b"BEGIN X509 CRL--") {
            audit_k8s_crl_bytes(&label, "k8s_secret_crl", &raw, sink);
            continue;
        }

        if is_cert_field_key(key) || raw.windows(17).any(|w| w == b"BEGIN CERTIFICATE") {
            audit_k8s_cert_bytes(
                "k8s_secret",
                &label,
                &raw,
                is_leaf_key(key).then_some(key_spki.as_ref()).flatten(),
                &format!("secret/{} tls.key", secret.name),
                sink,
            );
        }
    }
}

fn audit_k8s_keystore(
    label: &str,
    raw: &[u8],
    passwords: &[Zeroizing<String>],
    sink: &mut AuditSink<'_>,
) {
    let Ok(summary) = inspect_keystore_bytes(raw, passwords, 0o600, 0, label) else {
        return;
    };
    record_k8s_keystore_summary(label, &summary, sink);
}

fn record_k8s_keystore_summary(
    label: &str,
    summary: &KeystoreInspectionSummary,
    sink: &mut AuditSink<'_>,
) {
    if summary.locked_by_password && summary.entries.is_empty() {
        push_k8s_error(
            sink.findings,
            Severity::Medium,
            label,
            "keystore_locked",
            format!(
                "Kubernetes keystore {label} is password-encrypted (pass --keystore-pass-file)"
            ),
        );
    }
    for entry in &summary.entries {
        let entry_label = format!("{label}[{}]", entry.alias);
        sink.telemetry
            .record_cert("k8s_secret", &entry_label, &entry.leaf, sink.now_unix);
        emit_cert_lifecycle_and_chain(
            &entry_label,
            &entry.leaf,
            entry.incomplete_chain,
            entry.earliest_intermediate.as_ref(),
            sink,
        );
    }
}

fn audit_configmap(cm: &K8sConfigMapItem, sink: &mut AuditSink<'_>) {
    for (key, text) in &cm.data {
        let label = format!("k8s://{}/configmap/{}#{key}", cm.namespace, cm.name);
        if text.contains("BEGIN X509 CRL") || looks_like_crl_key(key) {
            audit_k8s_crl_bytes(&label, "k8s_configmap", text.as_bytes(), sink);
        } else if text.contains("BEGIN CERTIFICATE") || is_cert_field_key(key) {
            audit_k8s_cert_bytes("k8s_configmap", &label, text.as_bytes(), None, "", sink);
        }
    }
    for (key, b64) in &cm.binary_data_b64 {
        let Some(raw) = decode_base64_lines(b64.as_bytes()) else {
            continue;
        };
        let label = format!("k8s://{}/configmap/{}#{key}", cm.namespace, cm.name);
        if looks_like_crl_key(key) {
            audit_k8s_crl_bytes(&label, "k8s_configmap", &raw, sink);
        } else if is_cert_field_key(key) || raw.windows(17).any(|w| w == b"BEGIN CERTIFICATE") {
            audit_k8s_cert_bytes("k8s_configmap", &label, &raw, None, "", sink);
        }
    }
}

fn audit_ca_bundle(bundle: &K8sCaBundleItem, sink: &mut AuditSink<'_>) {
    let source_kind = match bundle.kind.as_str() {
        "mutating_webhook" | "validating_webhook" => "k8s_webhook",
        "apiservice" => "k8s_apiservice",
        _ => "k8s_crd",
    };
    let label = format!(
        "k8s://{}/{}#{}",
        bundle.kind, bundle.resource_name, bundle.field_key
    );
    audit_k8s_cert_bytes(source_kind, &label, &bundle.ca_bytes, None, "", sink);
}

fn audit_k8s_cert_bytes(
    source_kind: &str,
    label: &str,
    raw: &[u8],
    expected_key_spki: Option<&String>,
    key_label: &str,
    sink: &mut AuditSink<'_>,
) {
    let Ok(parsed) = parse_cert_bundle_bytes(raw, label) else {
        push_k8s_error(
            sink.findings,
            Severity::High,
            label,
            source_kind,
            format!("Kubernetes embedded certificate {label} failed X.509 parsing"),
        );
        return;
    };
    sink.telemetry
        .record_cert(source_kind, label, &parsed.leaf, sink.now_unix);

    if let Some(key_spki) = expected_key_spki
        && key_spki != &parsed.leaf.spki_sha256_hex
    {
        sink.findings.push(Finding {
            rule_id: Cow::Borrowed("NR005"),
            severity: Severity::Critical,
            summary: format!(
                "Kubernetes Secret {label} leaf certificate public key does not match {key_label}"
            ),
            details: FindingKind::PartialRotationMismatch {
                cert_path: String::from(label),
                key_path: String::from(key_label),
                detail: String::from("k8s_secret_spki_mismatch"),
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from(
                    "Re-issue matching cert+key into Secret before controller rollout.",
                ),
            },
        });
    }

    emit_cert_lifecycle_and_chain(
        label,
        &parsed.leaf,
        parsed.incomplete_chain,
        parsed.earliest_intermediate.as_ref(),
        sink,
    );
}

fn emit_cert_lifecycle_and_chain(
    label: &str,
    leaf: &CertIdentity,
    incomplete_chain: bool,
    earliest_intermediate: Option<&needreload_tls::ChainMemberExpiry>,
    sink: &mut AuditSink<'_>,
) {
    if incomplete_chain && leaf.subject != leaf.issuer {
        sink.findings.push(Finding {
            rule_id: Cow::Borrowed("NR007"),
            severity: Severity::Medium,
            summary: format!("Kubernetes certificate {label} lacks intermediate CA chain"),
            details: FindingKind::IncompleteCertChain {
                target: String::from(label),
                chain_len: leaf.chain_len,
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from(
                    "Include intermediate CA chain inside Secret/ConfigMap PEM bundle.",
                ),
            },
        });
    }

    let status =
        sink.cfg
            .expiry_policy
            .evaluate(leaf.not_before_unix, leaf.not_after_unix, sink.now_unix);
    if let Some(alert) = expiry_to_finding_fields(status) {
        sink.findings.push(Finding {
            rule_id: Cow::Borrowed("NR015"),
            severity: alert.severity,
            summary: format!(
                "Kubernetes cert {label} {} (life={} permille)",
                alert.label, alert.remaining_permille
            ),
            details: FindingKind::CertificateLifecycleAlert {
                target: String::from(label),
                seconds_delta: alert.seconds_delta,
                remaining_permille: alert.remaining_permille,
                subject: leaf.subject.clone(),
            },
            process: None,
            remediation: RemediationAction::RenewCertificate {
                hint: Box::from("Rotate Kubernetes Secret/Webhook certificate and restart pods."),
            },
        });
    }

    append_intermediate_expiry_finding(
        label,
        earliest_intermediate,
        sink.cfg.expiry_policy,
        sink.now_unix,
        sink.findings,
    );
}

fn audit_k8s_crl_bytes(label: &str, kind_detail: &str, raw: &[u8], sink: &mut AuditSink<'_>) {
    let Ok(crl) = inspect_crl_bytes(raw, label, 0) else {
        return;
    };
    sink.telemetry.record_crl(label, &crl, sink.now_unix);
    if let Some(next_upd) = crl.next_update_unix {
        let delta = next_upd.saturating_sub(sink.now_unix);
        if delta <= 0 {
            sink.findings.push(Finding {
                rule_id: Cow::Borrowed("NR018"),
                severity: Severity::High,
                summary: format!(
                    "Kubernetes CRL {label} has EXPIRED ({}s overdue)",
                    delta.abs()
                ),
                details: FindingKind::StaleCrlOrTruststore {
                    path: String::from(label),
                    seconds_delta: delta,
                    issuer: crl.issuer,
                    detail: String::from(kind_detail),
                },
                process: None,
                remediation: RemediationAction::FixArtifactBeforeReload {
                    hint: Box::from("Publish fresh CRL into Kubernetes ConfigMap/Secret."),
                },
            });
        }
    }
}

fn extract_secret_key_spki(secret: &K8sSecretItem) -> Option<String> {
    for key_field in ["tls.key", "key.pem", "private.key", "server.key"] {
        if let Some(b64) = secret.data_b64.get(key_field)
            && let Some(raw_vec) = decode_base64_lines(b64.as_bytes())
        {
            let raw = Zeroizing::new(raw_vec);
            if let Ok(Some(spki)) = spki_hex_from_key_bytes(&raw, key_field) {
                return Some(spki);
            }
        }
    }
    None
}

fn collect_secret_passwords(
    secret: &K8sSecretItem,
    extra: &[Zeroizing<String>],
) -> Vec<Zeroizing<String>> {
    let mut passwords: Vec<Zeroizing<String>> = extra.to_vec();
    for (key, b64) in &secret.data_b64 {
        let lower = key.to_ascii_lowercase();
        if (lower.contains("pass") || lower == "pin")
            && let Some(raw_bytes) = decode_base64_lines(b64.as_bytes())
            && let Ok(text) = String::from_utf8(raw_bytes)
        {
            passwords.push(Zeroizing::new(text.trim().to_owned()));
        }
    }
    passwords
}

fn looks_like_keystore_key(key: &str) -> bool {
    std::path::Path::new(key).extension().is_some_and(|e| {
        e.eq_ignore_ascii_case("p12")
            || e.eq_ignore_ascii_case("pfx")
            || e.eq_ignore_ascii_case("jks")
            || e.eq_ignore_ascii_case("jceks")
            || e.eq_ignore_ascii_case("keystore")
    })
}

fn looks_like_crl_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("crl")
        || std::path::Path::new(key)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("crl"))
}

const fn is_leaf_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("tls.crt")
        || key.eq_ignore_ascii_case("cert.pem")
        || key.eq_ignore_ascii_case("server.crt")
        || key.eq_ignore_ascii_case("leaf.crt")
}

fn is_cert_field_key(key: &str) -> bool {
    std::path::Path::new(key).extension().is_some_and(|e| {
        e.eq_ignore_ascii_case("crt")
            || e.eq_ignore_ascii_case("pem")
            || e.eq_ignore_ascii_case("cer")
    })
}

fn push_k8s_error(
    findings: &mut Vec<Finding>,
    severity: Severity,
    path: &str,
    field_key: &str,
    summary: String,
) {
    findings.push(Finding {
        rule_id: Cow::Borrowed("NR024"),
        severity,
        summary,
        details: FindingKind::KubeEmbeddedCertAlert {
            path: String::from(path),
            field_key: String::from(field_key),
            detail: String::from("k8s_live_api"),
        },
        process: None,
        remediation: RemediationAction::FixArtifactBeforeReload {
            hint: Box::from(
                "Inspect Kubernetes RBAC, kubeconfig credentials, and resource certificates.",
            ),
        },
    });
}
