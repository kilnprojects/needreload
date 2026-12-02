//! Auditors for keystores, Traefik, intermediates, truststores, listeners, and JWTs.
//!
//! Covers Java keystores (`JKS`/`JCEKS`), `PKCS#12`, Traefik `acme.json`, intermediate CA chain
//! expiry, truststore anchor desync (`NR021`), disjoint socket listener conflicts (`NR022`), and
//! projected JWT/`ServiceAccount` token leases (`NR023`).

use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, HashSet},
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use needreload_domain::{
    CertIdentity, Finding, FindingKind, ProcessContext, RemediationAction, Severity,
    same_socket_lineage,
};
use needreload_linux::{extract_file_meta, file_mtime_millis, ticks_to_unix_millis};
use needreload_tls::{
    AcmeCertEntry, AcmeKeyStatus, ChainMemberExpiry, KeystoreCertEntry, inspect_jwt_token_file,
    inspect_keystore_file, inspect_traefik_acme_json,
};

use crate::{
    audit_artifacts::boot_drift_grace_ms,
    config::ScanConfig,
    preflight::{expiry_to_finding_fields, format_expiry_budget},
    telemetry::TelemetryCollector,
};

const TRUSTSTORE_ANCHOR_GRACE_SECS: i64 = 2;
const JWT_EXPIRING_SOON_SECS: i64 = 300;

/// Mapping from lowercase SAN DNS/IP string to source file path and leaf cert identity.
pub(crate) type SanIdentityMap = HashMap<String, (PathBuf, CertIdentity)>;

/// Map from listening endpoint to `(socket_inode, ProcessContext)` holders.
pub(crate) type ListenerHoldersMap = HashMap<SocketAddr, Vec<(u64, ProcessContext)>>;

struct StoreAuditCtx<'a> {
    path: &'a Path,
    path_str: &'a str,
    cfg: &'a ScanConfig,
    now_unix: i64,
}

/// Recorded truststore file override held in a live process environment or cmdline.
#[derive(Debug, Clone)]
pub(crate) struct ProcTruststoreRef {
    pub ctx: ProcessContext,
    pub start_ticks: u64,
    pub path: PathBuf,
    pub source: &'static str,
}

/// Emits `NR015` when a non-root intermediate CA inside `2..=16` chain certs is expired or near
/// expiry.
pub(crate) fn append_intermediate_expiry_finding(
    target_label: &str,
    intermediate: Option<&ChainMemberExpiry>,
    policy: needreload_domain::ExpiryPolicy,
    now_unix: i64,
    findings: &mut Vec<Finding>,
) {
    let Some(ca) = intermediate else {
        return;
    };
    let status = policy.evaluate(ca.not_before_unix, ca.not_after_unix, now_unix);
    let Some(alert) = expiry_to_finding_fields(status) else {
        return;
    };
    findings.push(Finding {
        rule_id: Cow::Borrowed("NR015"),
        severity: alert.severity,
        summary: format!(
            "Intermediate CA [chain#{}] {} on {} {} (subject: {})",
            ca.chain_index,
            ca.subject,
            target_label,
            format_expiry_budget(&alert),
            ca.subject,
        ),
        details: FindingKind::CertificateLifecycleAlert {
            target: String::from(target_label),
            seconds_delta: alert.seconds_delta,
            remaining_permille: alert.remaining_permille,
            subject: format!("[intermediate#{}] {}", ca.chain_index, ca.subject),
        },
        process: None,
        remediation: RemediationAction::RenewCertificate {
            hint: Box::from(
                "Rotate expiring intermediate CA chain bundle and reload services cleanly.",
            ),
        },
    });
}

/// Audits `.jks`, `.jceks`, `.keystore`, `.truststore`, `.p12`, and `.pfx` archives.
pub(crate) fn audit_keystore_files(
    keystore_paths: &BTreeSet<PathBuf>,
    cfg: &ScanConfig,
    now_unix: i64,
    san_identities: &mut HashMap<String, (PathBuf, CertIdentity)>,
    telemetry: &mut TelemetryCollector,
    findings: &mut Vec<Finding>,
) {
    for path in keystore_paths {
        let Ok(summary) = inspect_keystore_file(path, &cfg.keystore_passwords) else {
            continue;
        };
        let path_str = path.display().to_string();
        if summary.contains_private_keys && (summary.mode & 0o077) != 0 {
            findings.push(Finding {
                rule_id: Cow::Borrowed("NR008"),
                severity: Severity::High,
                summary: format!(
                    "Keystore with private keys {path_str} has over-permissive mode {:04o}",
                    summary.mode
                ),
                details: FindingKind::InvalidKeyPermissions {
                    path: path_str.clone(),
                    mode: summary.mode,
                    detail: String::from("keystore_over_permissive"),
                },
                process: None,
                remediation: RemediationAction::FixArtifactBeforeReload {
                    hint: Box::from(format!(
                        "Restrict keystore permissions: chmod 0600 {path_str}"
                    )),
                },
            });
        }
        if summary.locked_by_password && summary.entries.is_empty() {
            continue;
        }
        let sctx = StoreAuditCtx {
            path,
            path_str: &path_str,
            cfg,
            now_unix,
        };
        for entry in &summary.entries {
            let label = format!("{}#{}", sctx.path_str, entry.alias);
            telemetry.record_cert("keystore", &label, &entry.leaf, sctx.now_unix);
            audit_single_keystore_entry(&sctx, entry, san_identities, findings);
        }
    }
}

fn audit_single_keystore_entry(
    sctx: &StoreAuditCtx<'_>,
    entry: &KeystoreCertEntry,
    san_identities: &mut SanIdentityMap,
    findings: &mut Vec<Finding>,
) {
    let label = format!("{}#{}", sctx.path_str, entry.alias);
    for san in &entry.leaf.sans {
        san_identities
            .entry(san.to_ascii_lowercase())
            .or_insert_with(|| (sctx.path.to_path_buf(), entry.leaf.clone()));
    }
    if entry.incomplete_chain && entry.leaf.subject != entry.leaf.issuer {
        findings.push(Finding {
            rule_id: Cow::Borrowed("NR007"),
            severity: Severity::High,
            summary: format!("Keystore entry {label} lacks intermediate CA chain (chain_len=1)"),
            details: FindingKind::IncompleteCertChain {
                target: label.clone(),
                chain_len: entry.leaf.chain_len,
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from(
                    "Import intermediate CA certificate chain into the keystore before reload.",
                ),
            },
        });
    }
    let status = sctx.cfg.expiry_policy.evaluate(
        entry.leaf.not_before_unix,
        entry.leaf.not_after_unix,
        sctx.now_unix,
    );
    if let Some(alert) = expiry_to_finding_fields(status) {
        findings.push(Finding {
            rule_id: Cow::Borrowed("NR015"),
            severity: alert.severity,
            summary: format!("Keystore entry {label} {}", format_expiry_budget(&alert)),
            details: FindingKind::CertificateLifecycleAlert {
                target: label.clone(),
                seconds_delta: alert.seconds_delta,
                remaining_permille: alert.remaining_permille,
                subject: entry.leaf.subject.clone(),
            },
            process: None,
            remediation: RemediationAction::RenewCertificate {
                hint: Box::from("Renew keystore certificate and perform rolling daemon restart."),
            },
        });
    }
    append_intermediate_expiry_finding(
        &label,
        entry.earliest_intermediate.as_ref(),
        sctx.cfg.expiry_policy,
        sctx.now_unix,
        findings,
    );
}

/// Audits Traefik `acme.json` certificate stores.
pub(crate) fn audit_acme_json_files(
    acme_paths: &BTreeSet<PathBuf>,
    cfg: &ScanConfig,
    now_unix: i64,
    san_identities: &mut SanIdentityMap,
    telemetry: &mut TelemetryCollector,
    findings: &mut Vec<Finding>,
) {
    for path in acme_paths {
        let Ok(summary) = inspect_traefik_acme_json(path) else {
            continue;
        };
        let path_str = path.display().to_string();
        if (summary.mode & 0o077) != 0 {
            findings.push(Finding {
                rule_id: Cow::Borrowed("NR008"),
                severity: Severity::High,
                summary: format!(
                    "Traefik {path_str} has insecure permissions {:04o} (Traefik requires 0600)",
                    summary.mode
                ),
                details: FindingKind::InvalidKeyPermissions {
                    path: path_str.clone(),
                    mode: summary.mode,
                    detail: String::from("traefik_acme_over_permissive"),
                },
                process: None,
                remediation: RemediationAction::FixArtifactBeforeReload {
                    hint: Box::from(format!("Run: chmod 0600 {path_str}")),
                },
            });
        }
        let sctx = StoreAuditCtx {
            path,
            path_str: &path_str,
            cfg,
            now_unix,
        };
        for entry in &summary.entries {
            let label = format!("{}:{}:{}", sctx.path_str, entry.resolver, entry.domain);
            telemetry.record_cert("acme_json", &label, &entry.leaf, sctx.now_unix);
            audit_single_acme_entry(&sctx, entry, san_identities, findings);
        }
    }
}

fn audit_single_acme_entry(
    sctx: &StoreAuditCtx<'_>,
    entry: &AcmeCertEntry,
    san_identities: &mut SanIdentityMap,
    findings: &mut Vec<Finding>,
) {
    let label = format!("{}:{}:{}", sctx.path_str, entry.resolver, entry.domain);
    for san in &entry.leaf.sans {
        san_identities
            .entry(san.to_ascii_lowercase())
            .or_insert_with(|| (sctx.path.to_path_buf(), entry.leaf.clone()));
    }
    if let Some((severity, summary, detail, hint)) = match entry.key_status {
        AcmeKeyStatus::SpkiMismatch => Some((
            Severity::Critical,
            format!(
                "Traefik ACME entry {label} private key SPKI does NOT match certificate public key"
            ),
            "spki_mismatch",
            "Do NOT reload! Restore matching certificate/key pair in acme.json.",
        )),
        AcmeKeyStatus::MissingOrMalformed => Some((
            Severity::High,
            format!("Traefik ACME entry {label} has empty or invalid private key"),
            "missing_or_invalid_acme_key",
            "Restore matching private key or trigger clean ACME re-issuance.",
        )),
        AcmeKeyStatus::Valid => None,
    } {
        findings.push(Finding {
            rule_id: Cow::Borrowed("NR005"),
            severity,
            summary,
            details: FindingKind::PartialRotationMismatch {
                cert_path: label.clone(),
                key_path: String::from(sctx.path_str),
                detail: String::from(detail),
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from(hint),
            },
        });
    }
    let status = sctx.cfg.expiry_policy.evaluate(
        entry.leaf.not_before_unix,
        entry.leaf.not_after_unix,
        sctx.now_unix,
    );
    if let Some(alert) = expiry_to_finding_fields(status) {
        findings.push(Finding {
            rule_id: Cow::Borrowed("NR015"),
            severity: alert.severity,
            summary: format!("Traefik ACME cert {label} {}", format_expiry_budget(&alert)),
            details: FindingKind::CertificateLifecycleAlert {
                target: label.clone(),
                seconds_delta: alert.seconds_delta,
                remaining_permille: alert.remaining_permille,
                subject: entry.leaf.subject.clone(),
            },
            process: None,
            remediation: RemediationAction::RenewCertificate {
                hint: Box::from("Check ACME renewal logs and reload Traefik after renewal."),
            },
        });
    }
    append_intermediate_expiry_finding(
        &label,
        entry.earliest_intermediate.as_ref(),
        sctx.cfg.expiry_policy,
        sctx.now_unix,
        findings,
    );
}

/// Audits mounted `.jwt` and Kubernetes projected `serviceaccount/token` files (`NR023`).
pub(crate) fn audit_jwt_token_files(
    jwt_paths: &BTreeSet<PathBuf>,
    now_unix: i64,
    findings: &mut Vec<Finding>,
) {
    for path in jwt_paths {
        let Ok(jwt) = inspect_jwt_token_file(path) else {
            continue;
        };
        let Some(exp) = jwt.exp_unix else {
            continue;
        };
        let delta = exp.saturating_sub(now_unix);
        let path_str = path.display().to_string();
        if delta <= 0 {
            findings.push(Finding {
                rule_id: Cow::Borrowed("NR023"),
                severity: Severity::Critical,
                summary: format!(
                    "Projected token/JWT {path_str} EXPIRED ({}s overdue, iss={})",
                    delta.abs(),
                    jwt.issuer
                ),
                details: FindingKind::ProjectedTokenOrLeaseAlert {
                    path: path_str,
                    seconds_delta: delta,
                    issuer: jwt.issuer,
                    detail: String::from("expired"),
                },
                process: None,
                remediation: RemediationAction::RestartProcessOrRecreateContainer {
                    hint: Box::from(
                        "Ensure kubelet/Secret driver rotates projected token and restart process to reload claims.",
                    ),
                },
            });
        } else if delta <= JWT_EXPIRING_SOON_SECS {
            findings.push(Finding {
                rule_id: Cow::Borrowed("NR023"),
                severity: Severity::High,
                summary: format!(
                    "Projected token/JWT {path_str} expires in {delta}s (< 5m, iss={})",
                    jwt.issuer
                ),
                details: FindingKind::ProjectedTokenOrLeaseAlert {
                    path: path_str,
                    seconds_delta: delta,
                    issuer: jwt.issuer,
                    detail: String::from("expiring_soon"),
                },
                process: None,
                remediation: RemediationAction::ReloadProcess {
                    hint: Box::from("Verify token projection refresh and daemon lease renewal."),
                },
            });
        }
    }
}

/// Audits system CA anchor compilation desync (`NR021`) and post-boot process truststore updates.
pub(crate) fn audit_truststore_desync(
    cfg: &ScanConfig,
    boot_timing: Option<(i64, bool)>,
    proc_truststores: &[ProcTruststoreRef],
    findings: &mut Vec<Finding>,
) {
    if cfg.check_truststore_anchors && cfg.proc_root == Path::new("/proc") {
        check_anchor_dir_vs_bundle(
            Path::new("/usr/local/share/ca-certificates"),
            Path::new("/etc/ssl/certs/ca-certificates.crt"),
            "update-ca-certificates",
            findings,
        );
        check_anchor_dir_vs_bundle(
            Path::new("/etc/pki/ca-trust/source/anchors"),
            Path::new("/etc/pki/tls/certs/ca-bundle.crt"),
            "update-ca-trust extract",
            findings,
        );
    }

    let Some((boot_ms, subsecond_accurate)) = boot_timing else {
        return;
    };
    let grace_ms = boot_drift_grace_ms(subsecond_accurate);
    let mut emitted: HashSet<(u32, PathBuf)> = HashSet::new();
    for item in proc_truststores {
        if !emitted.insert((item.ctx.pid, item.path.clone())) {
            continue;
        }
        let Ok(meta) = fs::metadata(&item.path) else {
            continue;
        };
        let proc_start_ms = ticks_to_unix_millis(boot_ms, item.start_ticks);
        let proc_start_unix = proc_start_ms.div_euclid(1_000);
        let mf = extract_file_meta(&meta);
        let file_mtime = mf.mtime_secs;
        let file_mtime_ms = file_mtime_millis(&mf);
        if file_mtime_ms > proc_start_ms.saturating_add(grace_ms) {
            let path_str = item.path.display().to_string();
            findings.push(Finding {
                rule_id: Cow::Borrowed("NR021"),
                severity: Severity::High,
                summary: format!(
                    "PID {} ({}) started at {}s before custom truststore {} was updated ({}s, via {})",
                    item.ctx.pid, item.ctx.comm, proc_start_unix, path_str, file_mtime, item.source
                ),
                details: FindingKind::TruststoreAnchorDesync {
                    bundle_path: path_str.clone(),
                    anchor_path: path_str,
                    detail: format!("proc_truststore_mutated_after_boot_{}", item.source),
                },
                process: Some(item.ctx.clone()),
                remediation: RemediationAction::RestartProcessOrRecreateContainer {
                    hint: Box::from("Restart process so runtime truststore bundle reloads updated CA roots."),
                },
            });
        }
    }
}

pub(crate) fn check_anchor_dir_vs_bundle(
    anchor_dir: &Path,
    bundle_path: &Path,
    refresh_cmd: &'static str,
    findings: &mut Vec<Finding>,
) {
    let Ok(bundle_meta) = fs::metadata(bundle_path) else {
        return;
    };
    let bundle_mtime = extract_file_meta(&bundle_meta).mtime_secs;
    let Ok(entries) = fs::read_dir(anchor_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::metadata(&p) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let ext_ok = p.extension().is_some_and(|e| {
            e.eq_ignore_ascii_case("crt")
                || e.eq_ignore_ascii_case("pem")
                || e.eq_ignore_ascii_case("cer")
        });
        if ext_ok
            && extract_file_meta(&meta).mtime_secs
                > bundle_mtime.saturating_add(TRUSTSTORE_ANCHOR_GRACE_SECS)
        {
            let bundle_str = bundle_path.display().to_string();
            let anchor_str = p.display().to_string();
            findings.push(Finding {
                rule_id: Cow::Borrowed("NR021"),
                severity: Severity::High,
                summary: format!(
                    "CA anchor {anchor_str} is newer than compiled truststore {bundle_str} — run `{refresh_cmd}`"
                ),
                details: FindingKind::TruststoreAnchorDesync {
                    bundle_path: bundle_str,
                    anchor_path: anchor_str,
                    detail: String::from("anchor_newer_than_compiled_bundle"),
                },
                process: None,
                remediation: RemediationAction::FixArtifactBeforeReload {
                    hint: Box::from(format!("Run `{refresh_cmd}` and restart daemons verifying outbound TLS.")),
                },
            });
        }
    }
}

/// Detects disjoint listener masters holding distinct socket inodes on the exact same `ip:port`
/// (`NR022`).
pub(crate) fn audit_socket_listener_conflicts(
    listeners: &ListenerHoldersMap,
    findings: &mut Vec<Finding>,
) {
    for (endpoint, holders) in listeners {
        if holders.len() < 2 {
            continue;
        }
        let Some((base_ino, base_ctx)) = holders.first() else {
            continue;
        };
        let has_disjoint_conflict = holders
            .iter()
            .skip(1)
            .any(|(ino, ctx)| *ino != *base_ino && !same_socket_lineage(base_ctx, ctx));
        if !has_disjoint_conflict {
            continue;
        }
        let mut pids = Vec::new();
        let mut inodes = Vec::new();
        for (ino, ctx) in holders {
            if !pids.contains(&ctx.pid) {
                pids.push(ctx.pid);
            }
            if !inodes.contains(ino) {
                inodes.push(*ino);
            }
        }
        findings.push(Finding {
            rule_id: Cow::Borrowed("NR022"),
            severity: Severity::High,
            summary: format!(
                "Disjoint processes {pids:?} hold distinct listening socket inodes {inodes:?} on {endpoint} (orphan master or SO_REUSEPORT split-brain)"
            ),
            details: FindingKind::OrphanedSocketListenerConflict {
                endpoint: endpoint.to_string(),
                pids,
                inodes,
            },
            process: Some(base_ctx.clone()),
            remediation: RemediationAction::RestartProcessOrRecreateContainer {
                hint: Box::from(
                    "Terminate orphaned listener PID holding old TLS certificate so only the active master accepts connections.",
                ),
            },
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctx(pid: u32, parent_pid: u32, comm: &str) -> ProcessContext {
        ProcessContext {
            pid,
            ppid: parent_pid,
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
    fn socket_conflict_ignores_siblings_and_systemd_fd_sharing_and_flags_orphans() {
        let ep: SocketAddr = "0.0.0.0:8443"
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 8443)));
        let mut listeners = HashMap::new();
        // Same lineage siblings sharing SO_REUSEPORT distinct inodes -> 0 findings!
        listeners.insert(
            ep,
            vec![
                (1001, test_ctx(101, 100, "envoy")),
                (1002, test_ctx(102, 100, "envoy")),
            ],
        );
        let mut findings = Vec::new();
        audit_socket_listener_conflicts(&listeners, &mut findings);
        assert_eq!(findings.len(), 0);

        // Same inode via systemd socket activation -> 0 findings!
        listeners.insert(
            ep,
            vec![
                (2001, test_ctx(1, 0, "systemd")),
                (2001, test_ctx(300, 1, "caddy")),
            ],
        );
        audit_socket_listener_conflicts(&listeners, &mut findings);
        assert_eq!(findings.len(), 0);

        // Disjoint orphan masters with different inodes on same port -> NR022!
        listeners.insert(
            ep,
            vec![
                (3001, test_ctx(400, 1, "nginx")),
                (3002, test_ctx(500, 1, "nginx")),
            ],
        );
        audit_socket_listener_conflicts(&listeners, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings.first().map(|f| f.rule_id.as_ref()), Some("NR022"));
    }

    #[test]
    fn truststore_anchor_desync_fires_when_anchor_newer_than_bundle()
    -> Result<(), Box<dyn core::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let anchors = tmp.path().join("anchors");
        fs::create_dir_all(&anchors)?;
        let bundle = tmp.path().join("ca-certificates.crt");
        fs::write(&bundle, b"old bundle")?;

        let anchor = anchors.join("corp-root.crt");
        let past = std::time::SystemTime::now()
            .checked_sub(std::time::Duration::from_secs(120))
            .unwrap_or_else(std::time::SystemTime::now);
        fs::File::open(&bundle)?.set_modified(past)?;
        fs::write(&anchor, b"new root")?;

        let mut findings = Vec::new();
        check_anchor_dir_vs_bundle(&anchors, &bundle, "update-ca-certificates", &mut findings);
        if findings.len() != 1 || findings.first().map(|f| f.rule_id.as_ref()) != Some("NR021") {
            return Err("expected single NR021 finding".into());
        }
        Ok(())
    }
}
