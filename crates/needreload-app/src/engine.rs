//! Bounded concurrent orchestration engine correlating `/proc`, `mountinfo`, `net/tcp`,
//! `systemd` `EnvironmentFile=`, disk X.509 metadata caches, and live wire TLS/STARTTLS probes.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use jiff::Timestamp;
use needreload_domain::{
    CertIdentity, Finding, FindingKind, ProcessContext, RemediationAction, ScanMetrics, ScanReport,
    Severity, WireVsDiskEvidence,
};
use needreload_linux::{
    OpenSecretFd, ProcessStartMap, TcpSocketEntry, check_mount_drift,
    compare_process_env_against_files, discover_native_nonlinux_processes, extract_file_meta,
    inspect_pid_fds, inspect_process_context, is_system_ca_bundle_path, parse_mountinfo_bytes,
    parse_proc_net_tcp, read_bounded_nofollow, read_proc_boot_time_millis,
    read_proc_environ_summary, scan_pid_maps, scan_scheduled_jobs, scan_systemd_unit_specs_for,
    summarize_process_sockets,
};
use needreload_tls::{
    DiskCertCache, WireProtocol, check_leaf_cdp_revocation, inspect_private_key_file,
    is_kube_artifact_path, probe_endpoint_with_auth, san_matches_hostname,
    verify_chain_against_system_trust,
};
use tokio::{sync::Semaphore, task::JoinSet};

use crate::{
    audit_artifacts::{
        BootDriftContext, ProcBootArtifact, audit_crl_files, audit_post_boot_disk_drift,
        audit_ssh_certificates, audit_ticket_key_files, is_crl_path, is_ssh_cert_path,
        is_ticket_key_path,
    },
    audit_infra::{
        ListenerHoldersMap, ProcTruststoreRef, SanIdentityMap, append_intermediate_expiry_finding,
        audit_acme_json_files, audit_jwt_token_files, audit_keystore_files,
        audit_socket_listener_conflicts, audit_truststore_desync,
    },
    config::{ScanConfig, VerifyWireOptions, WireTargetSpec},
    error::{AppError, AppResult},
    k8s_audit::audit_live_k8s_cluster,
    preflight::{expiry_to_finding_fields, format_expiry_budget},
    telemetry::{
        TelemetryCollector, append_cdp_revocation_findings, audit_kube_files,
        collect_standard_kube_paths,
    },
};

const WORKER_DRIFT_TICKS_THRESHOLD: u64 = 100;
const NOFILE_WARN_PCT: u128 = 85;

#[derive(Clone)]
struct CandidateWireCheck {
    target: WireTargetSpec,
    process: Option<ProcessContext>,
    strict_tls_expected: bool,
    allow_multi_sni: bool,
}

fn validate_explicit_scan_paths(cfg: &ScanConfig) -> AppResult<()> {
    for path in cfg.extra_cert_paths.iter().chain(&cfg.kube_paths) {
        if let Err(err) = fs::metadata(path) {
            return Err(AppError::Io {
                detail: Box::from(format!(
                    "explicit scan path {} is inaccessible: {err}",
                    path.display()
                )),
            });
        }
    }
    for target in &cfg.extra_wire_targets {
        if let Some(expected_cert) = &target.expected_cert_path
            && let Err(err) = fs::metadata(expected_cert)
        {
            return Err(AppError::Io {
                detail: Box::from(format!(
                    "wire target {} cert path {} is inaccessible: {err}",
                    target.addr,
                    expected_cert.display()
                )),
            });
        }
    }
    Ok(())
}

fn queue_explicit_wire_targets(cfg: &ScanConfig, acc: &mut ProcScanAccumulator) {
    for target in &cfg.extra_wire_targets {
        let _ = acc.seen_wire_addrs.insert(target.addr);
        let allow_multi_sni = target.sni.is_none()
            && target.expected_cert_path.is_none()
            && matches!(target.protocol, WireProtocol::Auto | WireProtocol::RawTls)
            && !matches!(
                target.addr.port(),
                25 | 143 | 389 | 587 | 3306 | 5432 | 5433
            );
        acc.wire_candidates.push(CandidateWireCheck {
            target: target.clone(),
            process: None,
            strict_tls_expected: true,
            allow_multi_sni,
        });
    }
}

/// Executes a full zero-blindspot scan across Linux processes, container mounts, `systemd`
/// environment files, dormant cron/timer jobs, and live wire TLS listeners.
///
/// # Errors
/// Returns [`crate::AppError`] only on unrecoverable configuration failures.
pub async fn run_scan(cfg: &ScanConfig, host: &str) -> AppResult<ScanReport> {
    validate_explicit_scan_paths(cfg)?;
    let start = std::time::Instant::now();
    let metrics = Arc::new(ScanMetrics::new());
    let now_unix = Timestamp::now().as_second();
    let cache = Arc::new(DiskCertCache::new());

    let socket_index = build_socket_inode_index(&cfg.proc_root);
    let proc_boot_timing = read_proc_boot_time_millis(&cfg.proc_root);
    let mut acc = ProcScanAccumulator::default();
    queue_explicit_wire_targets(cfg, &mut acc);

    scan_proc_tree(cfg, &socket_index, &metrics, &mut acc);
    scan_native_nonlinux_processes_into_acc(cfg, &metrics, &mut acc);
    let (san_to_disk, ssh_watch) =
        audit_host_and_proc_artifacts(cfg, &cache, now_unix, proc_boot_timing, &metrics, &mut acc)
            .await;
    audit_live_k8s_cluster(cfg, now_unix, &mut acc.telemetry, &mut acc.findings).await;

    expand_multi_sni_candidates(
        &mut acc.wire_candidates,
        &san_to_disk,
        &acc.san_identities,
        cfg.max_sni_probes_per_listener,
    );

    let (wire_findings, verified_wire_paths, wire_certs) = run_wire_probes(
        acc.wire_candidates,
        cfg,
        &cache,
        Arc::new(WireSanLookup {
            disk: san_to_disk,
            identities: acc.san_identities,
        }),
        now_unix,
        &metrics,
    )
    .await;
    for (endpoint_label, wire_cert) in wire_certs {
        acc.telemetry
            .record_cert("wire", &endpoint_label, &wire_cert, now_unix);
    }
    acc.findings.extend(wire_findings);
    audit_post_boot_disk_drift(
        &BootDriftContext {
            proc_boot_timing,
            boot_artifacts: &acc.boot_artifacts,
            ssh_watch_paths: &ssh_watch,
            sshd_procs: &acc.sshd_procs,
            latest_child_tick_by_ppid: &acc.latest_child_tick_by_ppid,
            verified_wire_paths: &verified_wire_paths,
            fd_drifted_keys: &acc.fd_drifted_keys,
        },
        &mut acc.findings,
    );

    if cfg.include_dormant_jobs {
        audit_dormant_jobs(cfg, &cache, now_unix, &metrics, &mut acc.findings).await;
    }

    metrics
        .findings_emitted
        .add(u64::try_from(acc.findings.len()).unwrap_or(u64::MAX));
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let (observed_certs, observed_crls) = acc.telemetry.finish();

    Ok(ScanReport::build(
        String::from(host),
        now_unix,
        elapsed_ms,
        metrics.snapshot(),
        acc.findings,
    )
    .with_telemetry(observed_certs, observed_crls))
}

async fn audit_host_and_proc_artifacts(
    cfg: &ScanConfig,
    cache: &DiskCertCache,
    now_unix: i64,
    boot_timing: Option<(i64, bool)>,
    metrics: &ScanMetrics,
    acc: &mut ProcScanAccumulator,
) -> (HashMap<String, PathBuf>, Vec<PathBuf>) {
    audit_observed_systemd_units(cfg, acc);
    collect_extra_artifact_paths(&cfg.extra_cert_paths, acc);
    collect_standard_kube_paths(cfg, &mut acc.kube_paths);
    let (san_to_disk, disk_certs) = audit_cert_files(
        &acc.cert_paths,
        cache,
        cfg,
        now_unix,
        metrics,
        &mut acc.findings,
    )
    .await;
    for (path_str, leaf) in disk_certs {
        acc.telemetry
            .record_cert("disk_pem", &path_str, &leaf, now_unix);
    }
    audit_key_files(
        &acc.key_paths,
        &acc.non_root_key_holders,
        &acc.pid_uids,
        &mut acc.findings,
    );
    audit_keystore_files(
        &acc.keystore_paths,
        cfg,
        now_unix,
        &mut acc.san_identities,
        &mut acc.telemetry,
        &mut acc.findings,
    );
    audit_acme_json_files(
        &acc.acme_paths,
        cfg,
        now_unix,
        &mut acc.san_identities,
        &mut acc.telemetry,
        &mut acc.findings,
    );
    audit_kube_files(
        &acc.kube_paths,
        cfg,
        now_unix,
        &mut acc.san_identities,
        &mut acc.telemetry,
        &mut acc.findings,
    );
    audit_jwt_token_files(&acc.jwt_paths, now_unix, &mut acc.findings);
    audit_truststore_desync(cfg, boot_timing, &acc.proc_truststores, &mut acc.findings);
    audit_socket_listener_conflicts(&acc.listening_holders, &mut acc.findings);
    audit_crl_files(
        &acc.crl_paths,
        now_unix,
        &mut acc.telemetry,
        &mut acc.findings,
    );
    audit_ticket_key_files(
        &acc.ticket_paths,
        cfg.ticket_key_max_age_secs,
        now_unix,
        &mut acc.findings,
    );
    let ssh_watch = audit_ssh_certificates(cfg, &acc.ssh_cert_paths, now_unix, &mut acc.findings);
    detect_draining_workers(
        &acc.start_map,
        &acc.tls_groups,
        &acc.tls_pids,
        &mut acc.findings,
    );
    (san_to_disk, ssh_watch)
}

/// Executes a targeted Disk-vs-Wire comparison for `needreload verify-wire`.
///
/// # Errors
/// Returns [`crate::AppError`] if the wire probe or disk certificate parsing fails.
pub async fn run_verify_wire(
    target: &WireTargetSpec,
    host: &str,
    timeout: Duration,
) -> AppResult<ScanReport> {
    Box::pin(run_verify_wire_checked(target, host, timeout, false)).await
}

/// Executes a targeted Disk-vs-Wire comparison with optional live HTTP CRL CDP revocation checks
/// (`--check-cdp`) and attaches OpenMetrics observability series.
///
/// # Errors
/// Returns [`crate::AppError`] if the wire probe or disk certificate parsing fails.
pub async fn run_verify_wire_checked(
    target: &WireTargetSpec,
    host: &str,
    timeout: Duration,
    check_cdp: bool,
) -> AppResult<ScanReport> {
    Box::pin(run_verify_wire_with_options(
        target,
        host,
        timeout,
        check_cdp,
        VerifyWireOptions::default(),
    ))
    .await
}

/// Executes a targeted Disk-vs-Wire comparison with configurable
/// [`needreload_domain::ExpiryPolicy`] thresholds, optional OS trust store verification
/// (`--system-trust`), and optional live HTTP CRL CDP checks.
///
/// # Errors
/// Returns [`crate::AppError`] if the wire probe or disk certificate parsing fails.
pub async fn run_verify_wire_with_options(
    target: &WireTargetSpec,
    host: &str,
    timeout: Duration,
    check_cdp: bool,
    opts: VerifyWireOptions,
) -> AppResult<ScanReport> {
    let start = std::time::Instant::now();
    let metrics = ScanMetrics::new();
    let now_unix = Timestamp::now().as_second();
    let cache = DiskCertCache::new();
    let mut telemetry = TelemetryCollector::default();

    metrics.wire_probes_run.increment();
    let wire = match probe_endpoint_with_auth(
        target.addr,
        target.sni.as_deref(),
        target.protocol,
        target.client_auth.as_ref(),
        timeout,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            metrics.wire_probes_failed.increment();
            return Err(err.into());
        },
    };

    let endpoint_label = wire.endpoint.to_string();
    telemetry.record_cert("wire", &endpoint_label, &wire.cert, now_unix);

    let mut findings = Vec::new();
    if let Some(cert_path) = &target.expected_cert_path {
        let disk = cache.load_or_parse(cert_path, &metrics).await?;
        let path_str = cert_path.display().to_string();
        telemetry.record_cert("disk_pem", &path_str, &disk.leaf, now_unix);
        if wire.cert.sha256_der_hex != disk.leaf.sha256_der_hex {
            findings.push(build_wire_mismatch_finding(
                &wire, &disk.leaf, &path_str, None,
            ));
        }
    }

    if wire.incomplete_chain {
        append_wire_incomplete_chain_finding(&wire, &endpoint_label, &mut findings);
    }

    append_wire_hostname_mismatch_finding(target, &wire, &endpoint_label, &mut findings);
    if opts.system_trust {
        append_system_trust_finding(target, &wire, &endpoint_label, &mut findings);
    }

    append_wire_expiry_and_ocsp_findings(&wire, opts.expiry_policy, now_unix, None, &mut findings);

    if check_cdp && !wire.leaf_der.is_empty() {
        let cdp_outcomes = Box::pin(check_leaf_cdp_revocation(&wire.leaf_der, timeout)).await;
        append_cdp_revocation_findings(
            &endpoint_label,
            &cdp_outcomes,
            now_unix,
            &mut telemetry,
            &mut findings,
        );
    }

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let (observed_certs, observed_crls) = telemetry.finish();
    Ok(ScanReport::build(
        String::from(host),
        now_unix,
        elapsed_ms,
        metrics.snapshot(),
        findings,
    )
    .with_telemetry(observed_certs, observed_crls))
}

fn append_wire_incomplete_chain_finding(
    wire: &needreload_tls::WireProbeOutcome,
    endpoint_label: &str,
    findings: &mut Vec<Finding>,
) {
    findings.push(Finding {
        rule_id: std::borrow::Cow::Borrowed("NR007"),
        severity: Severity::Medium,
        summary: format!(
            "Live endpoint {} serves leaf without intermediate CA chain",
            wire.endpoint
        ),
        details: FindingKind::IncompleteCertChain {
            target: String::from(endpoint_label),
            chain_len: wire.cert.chain_len,
        },
        process: None,
        remediation: RemediationAction::FixArtifactBeforeReload {
            hint: Box::from("Serve full certificate chain including intermediate CA certificates."),
        },
    });
}

fn append_system_trust_finding(
    target: &WireTargetSpec,
    wire: &needreload_tls::WireProbeOutcome,
    endpoint_label: &str,
    findings: &mut Vec<Finding>,
) {
    let Err(reason) =
        verify_chain_against_system_trust(&wire.chain, target.addr, target.sni.as_deref())
    else {
        return;
    };
    findings.push(Finding {
        rule_id: std::borrow::Cow::Borrowed("NR005"),
        severity: Severity::Critical,
        summary: format!(
            "Live endpoint {} failed system CA trust verification: {reason}",
            wire.endpoint
        ),
        details: FindingKind::PartialRotationMismatch {
            cert_path: String::from(endpoint_label),
            key_path: String::from("system_ca_bundle"),
            detail: format!("system_trust_failed: {reason}"),
        },
        process: None,
        remediation: RemediationAction::FixArtifactBeforeReload {
            hint: Box::from(
                "Ensure live certificate chain links to a trusted root CA and matches target SAN.",
            ),
        },
    });
}

fn append_wire_hostname_mismatch_finding(
    target: &WireTargetSpec,
    wire: &needreload_tls::WireProbeOutcome,
    endpoint_label: &str,
    findings: &mut Vec<Finding>,
) {
    let Some(sni) = target.sni.as_deref() else {
        return;
    };
    if sni.parse::<std::net::IpAddr>().is_ok() || san_matches_hostname(&wire.cert, sni) {
        return;
    }
    findings.push(Finding {
        rule_id: std::borrow::Cow::Borrowed("NR004"),
        severity: Severity::High,
        summary: format!(
            "Live endpoint {} certificate SANs {:?} do not match expected hostname '{}'",
            wire.endpoint, wire.cert.sans, sni
        ),
        details: FindingKind::WireDiskCertMismatch(Box::new(WireVsDiskEvidence {
            endpoint: String::from(endpoint_label),
            protocol: String::from(wire.protocol),
            alpn: wire.alpn.clone(),
            disk_path: format!("sni:{sni}"),
            wire_cert: wire.cert.clone(),
            disk_cert: wire.cert.clone(),
        })),
        process: None,
        remediation: RemediationAction::ReloadProcess {
            hint: Box::from(format!(
                "Verify SNI virtual-host certificate served for '{sni}' on {}.",
                wire.endpoint
            )),
        },
    });
}

fn build_socket_inode_index(proc_root: &Path) -> HashMap<u64, TcpSocketEntry> {
    let mut index = HashMap::new();
    for (name, is_v6) in [("net/tcp", false), ("net/tcp6", true)] {
        if let Ok(bytes) = fs::read(proc_root.join(name)) {
            for entry in parse_proc_net_tcp(&bytes, is_v6) {
                index.insert(entry.inode, entry);
            }
        }
    }
    index
}

struct PendingSystemdPidCheck {
    ctx: ProcessContext,
    established_connections: usize,
    secret_fds: Vec<OpenSecretFd>,
    unit_name: String,
    preloaded_env: Option<needreload_linux::EnvDigestMap>,
}

#[derive(Default)]
struct ProcScanAccumulator {
    findings: Vec<Finding>,
    start_map: ProcessStartMap,
    tls_groups: HashSet<(u32, String)>,
    tls_pids: HashSet<u32>,
    cert_paths: BTreeSet<PathBuf>,
    key_paths: BTreeSet<PathBuf>,
    keystore_paths: BTreeSet<PathBuf>,
    acme_paths: BTreeSet<PathBuf>,
    kube_paths: BTreeSet<PathBuf>,
    jwt_paths: BTreeSet<PathBuf>,
    wire_candidates: Vec<CandidateWireCheck>,
    pid_uids: HashMap<u32, u32>,
    observed_units: HashSet<String>,
    pending_unit_checks: Vec<PendingSystemdPidCheck>,
    non_root_key_holders: BTreeMap<PathBuf, Vec<ProcessContext>>,
    crl_paths: BTreeSet<PathBuf>,
    ticket_paths: BTreeSet<PathBuf>,
    ssh_cert_paths: BTreeSet<PathBuf>,
    boot_artifacts: Vec<ProcBootArtifact>,
    proc_truststores: Vec<ProcTruststoreRef>,
    sshd_procs: Vec<(ProcessContext, u64)>,
    latest_child_tick_by_ppid: HashMap<u32, u64>,
    fd_drifted_keys: HashSet<(u32, String)>,
    seen_wire_addrs: HashSet<SocketAddr>,
    listening_holders: ListenerHoldersMap,
    san_identities: SanIdentityMap,
    telemetry: TelemetryCollector,
}

fn scan_proc_tree(
    cfg: &ScanConfig,
    socket_index: &HashMap<u64, TcpSocketEntry>,
    metrics: &ScanMetrics,
    acc: &mut ProcScanAccumulator,
) {
    let Ok(entries) = fs::read_dir(&cfg.proc_root) else {
        return;
    };
    let self_pid = std::process::id();

    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        metrics.processes_scanned.increment();
        inspect_single_pid(pid, cfg, socket_index, metrics, acc);
    }
}

fn scan_native_nonlinux_processes_into_acc(
    cfg: &ScanConfig,
    metrics: &ScanMetrics,
    acc: &mut ProcScanAccumulator,
) {
    if cfg.proc_root.exists() {
        return;
    }
    for proc_info in discover_native_nonlinux_processes() {
        metrics.processes_scanned.increment();
        let ctx = ProcessContext {
            pid: proc_info.pid,
            ppid: proc_info.ppid,
            uid: 0,
            gid: 0,
            comm: proc_info.comm.clone(),
            cmdline_preview: proc_info.comm,
            systemd_unit: None,
            container_id: None,
            runtime_kind: String::from("host_native"),
            nofile_usage: None,
        };
        let mut first_cert: Option<PathBuf> = None;
        for (path_str, deleted) in &proc_info.open_files {
            if *deleted {
                acc.findings.push(Finding {
                    rule_id: std::borrow::Cow::Borrowed("NR001"),
                    severity: Severity::High,
                    summary: format!(
                        "PID {} ({}) holds unlinked deleted artifact {}",
                        ctx.pid, ctx.comm, path_str
                    ),
                    details: FindingKind::DeletedFileDescriptor {
                        path: path_str.clone(),
                        fd: -1,
                        inode: 0,
                    },
                    process: Some(ctx.clone()),
                    remediation: RemediationAction::RestartProcessOrRecreateContainer {
                        hint: Box::from("Reload daemon to release deleted file descriptor."),
                    },
                });
                continue;
            }
            let p = PathBuf::from(path_str);
            if first_cert.is_none() && is_cert_extension(path_str) {
                first_cert = Some(p.clone());
            }
            route_artifact_path(&p, path_str, &ctx, acc);
        }
        if cfg.probe_local_listeners {
            for addr in proc_info.listening_addrs {
                if (first_cert.is_some() || is_standard_tls_port(addr.port()))
                    && acc.seen_wire_addrs.insert(addr)
                {
                    acc.wire_candidates.push(CandidateWireCheck {
                        target: WireTargetSpec {
                            addr,
                            sni: None,
                            expected_cert_path: first_cert.clone(),
                            protocol: WireProtocol::Auto,
                            client_auth: None,
                        },
                        process: Some(ctx.clone()),
                        strict_tls_expected: first_cert.is_some()
                            && is_standard_tls_port(addr.port()),
                        allow_multi_sni: false,
                    });
                }
            }
        }
    }
}

fn inspect_single_pid(
    pid: u32,
    cfg: &ScanConfig,
    socket_index: &HashMap<u64, TcpSocketEntry>,
    metrics: &ScanMetrics,
    acc: &mut ProcScanAccumulator,
) {
    let mut fd_snap = inspect_pid_fds(pid, &cfg.proc_root, metrics);
    let Some(proc_snap) = inspect_process_context(pid, &cfg.proc_root, fd_snap.total_open_fds)
    else {
        return;
    };
    let ctx = proc_snap.ctx;
    acc.pid_uids.insert(ctx.pid, ctx.uid);
    if ctx.ppid > 2 {
        acc.latest_child_tick_by_ppid
            .entry(ctx.ppid)
            .and_modify(|max_tick| *max_tick = (*max_tick).max(proc_snap.start_time_ticks))
            .or_insert(proc_snap.start_time_ticks);
    }
    if ctx.comm == "sshd" {
        acc.sshd_procs
            .push((ctx.clone(), proc_snap.start_time_ticks));
    }
    record_worker_generation(&ctx, proc_snap.start_time_ticks, &mut acc.start_map);
    check_nofile_headroom(&ctx, &mut acc.findings);

    if !proc_snap.cli_artifact_paths.is_empty() {
        record_cli_artifacts(
            &proc_snap.cli_artifact_paths,
            &ctx,
            proc_snap.start_time_ticks,
            acc,
        );
        check_cmdline_symlink_rotation(
            &proc_snap.cli_artifact_paths,
            &fd_snap.secret_fds,
            &ctx,
            acc,
        );
    }
    for trust_path in proc_snap.cli_truststore_paths {
        acc.proc_truststores.push(ProcTruststoreRef {
            ctx: ctx.clone(),
            start_ticks: proc_snap.start_time_ticks,
            path: trust_path,
            source: "cmdline",
        });
    }

    inspect_pid_mounts(pid, cfg, &ctx, metrics, &mut acc.findings);
    inspect_pid_deleted_mmaps(pid, &cfg.proc_root, &ctx, &mut acc.findings);
    let est_conns = inspect_pid_secret_fds(
        &fd_snap,
        &ctx,
        proc_snap.start_time_ticks,
        cfg.probe_local_listeners,
        socket_index,
        acc,
    );
    let preloaded_env = if ctx.systemd_unit.is_some() || !fd_snap.socket_inodes.is_empty() {
        read_proc_environ_summary(ctx.pid, &cfg.proc_root).map(|summary| {
            for trust_path in summary.truststore_paths {
                acc.proc_truststores.push(ProcTruststoreRef {
                    ctx: ctx.clone(),
                    start_ticks: proc_snap.start_time_ticks,
                    path: trust_path,
                    source: "environ",
                });
            }
            summary.digests
        })
    } else {
        None
    };
    if let Some(unit_name) = ctx.systemd_unit.clone() {
        acc.observed_units.insert(unit_name.clone());
        acc.pending_unit_checks.push(PendingSystemdPidCheck {
            ctx,
            established_connections: est_conns,
            secret_fds: core::mem::take(&mut fd_snap.secret_fds),
            unit_name,
            preloaded_env,
        });
    }
}

fn check_cmdline_symlink_rotation(
    cli_paths: &[PathBuf],
    secret_fds: &[OpenSecretFd],
    ctx: &ProcessContext,
    acc: &mut ProcScanAccumulator,
) {
    if secret_fds.is_empty() {
        return;
    }
    let open_inodes: HashSet<u64> = secret_fds.iter().map(|s| s.open_inode).collect();
    let mut flagged: HashSet<u64> = HashSet::new();

    for cmd_path in cli_paths {
        let Ok(sym_meta) = fs::symlink_metadata(cmd_path) else {
            continue;
        };
        if !sym_meta.file_type().is_symlink() {
            continue;
        }
        let Ok(target_meta) = fs::metadata(cmd_path) else {
            continue;
        };
        let target_mf = extract_file_meta(&target_meta);
        if open_inodes.contains(&target_mf.ino) || !flagged.insert(target_mf.ino) {
            continue;
        }
        let cmd_str = cmd_path.to_string_lossy();
        let Some(stale_fd) = secret_fds.iter().find(|sfd| {
            !sfd.is_deleted
                && sfd.current_disk_inode == Some(sfd.open_inode)
                && same_artifact_category(&cmd_str, &sfd.path)
                && target_mf.mtime_secs >= sfd.open_mtime_secs
        }) else {
            continue;
        };
        acc.fd_drifted_keys.insert((ctx.pid, stale_fd.path.clone()));
        acc.findings.push(Finding {
            rule_id: std::borrow::Cow::Borrowed("NR002"),
            severity: Severity::Critical,
            summary: format!(
                "PID {} ({}) holds stale inode {} ({}) while symlink {} now targets inode {}",
                ctx.pid, ctx.comm, stale_fd.open_inode, stale_fd.path, cmd_str, target_mf.ino
            ),
            details: FindingKind::StaleInodeOnDisk {
                path: cmd_str.into_owned(),
                open_inode: stale_fd.open_inode,
                disk_inode: target_mf.ino,
            },
            process: Some(ctx.clone()),
            remediation: RemediationAction::ReloadProcess {
                hint: Box::from(format!(
                    "Reload/restart PID {} ({}) so it follows updated symlink {}",
                    ctx.pid,
                    ctx.comm,
                    cmd_path.display()
                )),
            },
        });
    }
}

#[inline]
fn same_artifact_category(a: &str, b: &str) -> bool {
    (is_cert_extension(a) && is_cert_extension(b))
        || (is_key_extension(a) && is_key_extension(b))
        || (is_keystore_extension(a) && is_keystore_extension(b))
        || (is_acme_json_path(a) && is_acme_json_path(b))
}

fn record_cli_artifacts(
    paths: &[PathBuf],
    ctx: &ProcessContext,
    start_ticks: u64,
    acc: &mut ProcScanAccumulator,
) {
    for path in paths {
        let p_str = path.to_string_lossy();
        route_artifact_path(path, &p_str, ctx, acc);
        acc.boot_artifacts.push(ProcBootArtifact {
            ctx: ctx.clone(),
            start_ticks,
            path: path.clone(),
            detail: "cmdline",
        });
    }
}

fn route_artifact_path(
    path: &Path,
    path_str: &str,
    ctx: &ProcessContext,
    acc: &mut ProcScanAccumulator,
) {
    if is_system_ca_bundle_path(path_str) {
        return;
    }
    if is_crl_path(path_str) {
        acc.crl_paths.insert(path.to_path_buf());
    } else if is_ticket_key_path(path_str) {
        acc.ticket_paths.insert(path.to_path_buf());
    } else if is_ssh_cert_path(path_str) {
        acc.ssh_cert_paths.insert(path.to_path_buf());
    } else if is_keystore_extension(path_str) {
        acc.keystore_paths.insert(path.to_path_buf());
    } else if is_acme_json_path(path_str) {
        acc.acme_paths.insert(path.to_path_buf());
    } else if is_jwt_token_path(path_str) {
        acc.jwt_paths.insert(path.to_path_buf());
    } else if is_cert_extension(path_str) {
        acc.cert_paths.insert(path.to_path_buf());
    } else if is_key_extension(path_str) {
        acc.key_paths.insert(path.to_path_buf());
        if ctx.uid != 0 {
            acc.non_root_key_holders
                .entry(path.to_path_buf())
                .or_default()
                .push(ctx.clone());
        }
    }
}

fn audit_observed_systemd_units(cfg: &ScanConfig, acc: &mut ProcScanAccumulator) {
    if acc.observed_units.is_empty() {
        return;
    }
    let unit_dir_refs: Vec<&Path> = cfg.systemd_dirs.iter().map(PathBuf::as_path).collect();
    let unit_specs = scan_systemd_unit_specs_for(&unit_dir_refs, &acc.observed_units);
    let unit_by_name: HashMap<String, _> = unit_specs
        .into_iter()
        .map(|spec| (spec.unit_name.clone(), spec))
        .collect();

    for pending in &acc.pending_unit_checks {
        let Some(spec) = unit_by_name.get(&pending.unit_name) else {
            continue;
        };
        let Some(live_env) = pending.preloaded_env.as_ref() else {
            continue;
        };
        let drifted = check_systemd_env_drift_for_spec(
            pending.ctx.pid,
            &pending.ctx,
            spec,
            live_env,
            &mut acc.findings,
        );
        if drifted && pending.established_connections > 0 {
            for sfd in &pending.secret_fds {
                let mutated_after_open = sfd
                    .disk_mtime_secs
                    .is_some_and(|dm| dm > sfd.open_mtime_secs);
                if !mutated_after_open {
                    push_pool_staleness_finding(
                        sfd,
                        &pending.ctx,
                        pending.established_connections,
                        &mut acc.findings,
                    );
                }
            }
        }
    }
}

fn check_systemd_env_drift_for_spec(
    pid: u32,
    ctx: &ProcessContext,
    spec: &needreload_linux::SystemdUnitEnvSpec,
    live_env: &needreload_linux::EnvDigestMap,
    findings: &mut Vec<Finding>,
) -> bool {
    let mut is_drifted = false;
    for drifted in compare_process_env_against_files(live_env, spec) {
        is_drifted = true;
        let env_file = drifted.env_file;
        let keys = drifted.drifted_keys;
        findings.push(Finding {
            rule_id: std::borrow::Cow::Borrowed("NR011"),
            severity: Severity::High,
            summary: format!(
                "PID {pid} ({}) environ diverged from EnvironmentFile {env_file} (keys: {})",
                spec.unit_name,
                keys.join(", ")
            ),
            details: FindingKind::EnvironmentFileDrift {
                unit: spec.unit_name.clone(),
                env_file,
                drifted_keys: keys,
            },
            process: Some(ctx.clone()),
            remediation: RemediationAction::RestartProcessOrRecreateContainer {
                hint: Box::from(format!(
                    "daemon-reload/SIGHUP cannot update env! Run: systemctl restart {}",
                    spec.unit_name
                )),
            },
        });
    }
    is_drifted
}

fn record_worker_generation(ctx: &ProcessContext, start_ticks: u64, map: &mut ProcessStartMap) {
    // Ignore init (1) and kernel kthreadd (2) trees; only supervise real multi-worker daemons.
    if ctx.ppid <= 2 || ctx.comm.is_empty() {
        return;
    }
    let shutting_down = ctx.cmdline_preview.contains("shutting down");
    map.entry((ctx.ppid, ctx.comm.clone())).or_default().push((
        ctx.pid,
        start_ticks,
        shutting_down,
    ));
}

fn check_nofile_headroom(ctx: &ProcessContext, findings: &mut Vec<Finding>) {
    if let Some((open_fds, soft_limit)) = ctx.nofile_usage
        && soft_limit > 0
        && soft_limit != u64::MAX
        && u128::from(open_fds).saturating_mul(100)
            >= u128::from(soft_limit).saturating_mul(NOFILE_WARN_PCT)
    {
        findings.push(Finding {
            rule_id: std::borrow::Cow::Borrowed("NR009"),
            severity: Severity::Medium,
            summary: format!(
                "PID {} ({}) using {open_fds}/{soft_limit} FDs — reload may fail silently due to RLIMIT_NOFILE",
                ctx.pid, ctx.comm
            ),
            details: FindingKind::WorkerNofileExhaustion {
                open_fds,
                soft_limit,
            },
            process: Some(ctx.clone()),
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from(
                    "Raise LimitNOFILE / worker_rlimit_nofile and reload master cleanly.",
                ),
            },
        });
    }
}

fn inspect_pid_mounts(
    pid: u32,
    cfg: &ScanConfig,
    ctx: &ProcessContext,
    metrics: &ScanMetrics,
    findings: &mut Vec<Finding>,
) {
    let mut pid_dir = cfg.proc_root.join(pid.to_string());
    pid_dir.push("mountinfo");
    let bytes_res = read_bounded_nofollow(&pid_dir, 2 * 1024 * 1024);
    let _ = pid_dir.pop();
    let Ok(bytes) = bytes_res else {
        return;
    };
    let entries = parse_mountinfo_bytes(&bytes);
    metrics
        .mounts_inspected
        .add(u64::try_from(entries.len()).unwrap_or(u64::MAX));

    pid_dir.push("root");
    for entry in entries {
        if let Some(ev) = check_mount_drift(&entry, &pid_dir, &cfg.host_fs_prefix) {
            let reason = if ev.is_k8s_subpath {
                "Kubernetes subPath bind mount frozen on old ..timestamp inode"
            } else {
                "Docker single-file bind mount pinned to stale host inode"
            };
            findings.push(Finding {
                rule_id: std::borrow::Cow::Borrowed("NR003"),
                severity: Severity::High,
                summary: format!(
                    "PID {} ({}): {reason} at {}",
                    ctx.pid, ctx.comm, ev.container_target_path
                ),
                details: FindingKind::ContainerBindMountFreeze(ev),
                process: Some(ctx.clone()),
                remediation: RemediationAction::RestartProcessOrRecreateContainer {
                    hint: Box::from(
                        "SIGHUP/reload CANNOT see host updates on single-file bind/subPath mounts — restart/recreate pod or container (prefer mounting parent dir).",
                    ),
                },
            });
        }
    }
}

fn inspect_pid_secret_fds(
    fd_snap: &needreload_linux::OpenFdSnapshot,
    ctx: &ProcessContext,
    start_ticks: u64,
    probe_local: bool,
    socket_index: &HashMap<u64, TcpSocketEntry>,
    acc: &mut ProcScanAccumulator,
) -> usize {
    let net_summary = summarize_process_sockets(&fd_snap.socket_inodes, socket_index);
    for sock in &net_summary.listening {
        acc.listening_holders
            .entry(sock.addr)
            .or_default()
            .push((sock.inode, ctx.clone()));
    }
    let holds_tls_material = fd_snap.secret_fds.iter().any(|sfd| {
        is_cert_extension(&sfd.path)
            || is_key_extension(&sfd.path)
            || is_keystore_extension(&sfd.path)
            || is_acme_json_path(&sfd.path)
    }) || net_summary
        .listening
        .iter()
        .any(|sock| is_standard_tls_port(sock.addr.port()));
    if holds_tls_material {
        acc.tls_pids.insert(ctx.pid);
        if ctx.ppid > 2 && !ctx.comm.is_empty() {
            acc.tls_groups.insert((ctx.ppid, ctx.comm.clone()));
        }
    }
    let primary_cert = collect_pid_secret_fds(
        fd_snap,
        ctx,
        start_ticks,
        net_summary.established_connections,
        acc,
    );

    if probe_local {
        queue_pid_wire_candidates(&net_summary.listening, primary_cert.as_ref(), ctx, acc);
    }
    net_summary.established_connections
}

fn collect_pid_secret_fds(
    fd_snap: &needreload_linux::OpenFdSnapshot,
    ctx: &ProcessContext,
    start_ticks: u64,
    established_connections: usize,
    acc: &mut ProcScanAccumulator,
) -> Option<PathBuf> {
    let mut primary_cert: Option<PathBuf> = None;
    for sfd in &fd_snap.secret_fds {
        let path = PathBuf::from(&sfd.path);
        if primary_cert.is_none() && is_cert_extension(&sfd.path) {
            primary_cert = Some(path.clone());
        }
        route_artifact_path(&path, &sfd.path, ctx, acc);
        if is_crl_path(&sfd.path)
            || is_ticket_key_path(&sfd.path)
            || is_keystore_extension(&sfd.path)
            || is_acme_json_path(&sfd.path)
        {
            acc.boot_artifacts.push(ProcBootArtifact {
                ctx: ctx.clone(),
                start_ticks,
                path,
                detail: "open_fd",
            });
        }
        if classify_fd_drift(sfd, ctx, &mut acc.findings) {
            acc.fd_drifted_keys.insert((ctx.pid, sfd.path.clone()));
        }
        maybe_flag_pool_staleness(sfd, ctx, established_connections, &mut acc.findings);
    }
    primary_cert
}

fn queue_pid_wire_candidates(
    listening: &[needreload_linux::ListeningSocket],
    primary_cert: Option<&PathBuf>,
    ctx: &ProcessContext,
    acc: &mut ProcScanAccumulator,
) {
    for sock in listening {
        let is_std_tls = is_standard_tls_port(sock.addr.port());
        if (primary_cert.is_some() || is_std_tls) && acc.seen_wire_addrs.insert(sock.addr) {
            acc.wire_candidates.push(CandidateWireCheck {
                target: WireTargetSpec {
                    addr: sock.addr,
                    sni: None,
                    expected_cert_path: primary_cert.cloned(),
                    protocol: WireProtocol::Auto,
                    client_auth: None,
                },
                process: Some(ctx.clone()),
                strict_tls_expected: primary_cert.is_some() && is_std_tls,
                allow_multi_sni: false,
            });
        }
    }
}

fn classify_fd_drift(
    sfd: &OpenSecretFd,
    ctx: &ProcessContext,
    findings: &mut Vec<Finding>,
) -> bool {
    if sfd.is_deleted {
        let remediation = if ctx.container_id.is_some() {
            RemediationAction::RestartProcessOrRecreateContainer {
                hint: Box::from(format!(
                    "Reload daemon or restart container {:?} (open deleted fd={} for {})",
                    ctx.container_id, sfd.fd, sfd.path
                )),
            }
        } else {
            RemediationAction::ReloadProcess {
                hint: Box::from(format!(
                    "Signal process {} ({}) or run systemctl reload to release deleted fd {}",
                    ctx.pid, ctx.comm, sfd.fd
                )),
            }
        };
        findings.push(Finding {
            rule_id: std::borrow::Cow::Borrowed("NR001"),
            severity: Severity::Critical,
            summary: format!(
                "PID {} ({}) holds unlinked (deleted) file fd={} {}",
                ctx.pid, ctx.comm, sfd.fd, sfd.path
            ),
            details: FindingKind::DeletedFileDescriptor {
                path: sfd.path.clone(),
                fd: sfd.fd,
                inode: sfd.open_inode,
            },
            process: Some(ctx.clone()),
            remediation,
        });
        return true;
    } else if let Some(disk_ino) = sfd.current_disk_inode
        && disk_ino != sfd.open_inode
    {
        findings.push(Finding {
            rule_id: std::borrow::Cow::Borrowed("NR002"),
            severity: Severity::Critical,
            summary: format!(
                "PID {} ({}) holds stale inode {} while disk {} is now inode {disk_ino}",
                ctx.pid, ctx.comm, sfd.open_inode, sfd.path
            ),
            details: FindingKind::StaleInodeOnDisk {
                path: sfd.path.clone(),
                open_inode: sfd.open_inode,
                disk_inode: disk_ino,
            },
            process: Some(ctx.clone()),
            remediation: RemediationAction::ReloadProcess {
                hint: Box::from(format!(
                    "Reload/restart PID {} ({}) so it re-opens {}",
                    ctx.pid, ctx.comm, sfd.path
                )),
            },
        });
        return true;
    }
    false
}

fn maybe_flag_pool_staleness(
    sfd: &OpenSecretFd,
    ctx: &ProcessContext,
    established_connections: usize,
    findings: &mut Vec<Finding>,
) {
    let mutated_after_open = sfd
        .disk_mtime_secs
        .is_some_and(|dm| dm > sfd.open_mtime_secs);
    let inode_diverged = sfd
        .current_disk_inode
        .is_some_and(|disk_ino| disk_ino != sfd.open_inode);
    if established_connections > 0 && (mutated_after_open || sfd.is_deleted || inode_diverged) {
        push_pool_staleness_finding(sfd, ctx, established_connections, findings);
    }
}

fn push_pool_staleness_finding(
    sfd: &OpenSecretFd,
    ctx: &ProcessContext,
    established_connections: usize,
    findings: &mut Vec<Finding>,
) {
    findings.push(Finding {
        rule_id: std::borrow::Cow::Borrowed("NR012"),
        severity: Severity::Medium,
        summary: format!(
            "PID {} ({}) has {established_connections} established TCP connection pools pre-dating update of {}",
            ctx.pid, ctx.comm, sfd.path
        ),
        details: FindingKind::ConnectionPoolStaleRisk {
            secret_path: sfd.path.clone(),
            established_sockets: established_connections,
        },
        process: Some(ctx.clone()),
        remediation: RemediationAction::RestartProcessOrRecreateContainer {
            hint: Box::from(
                "Evict long-lived DB/gRPC/HTTP2 pools or trigger rolling restart so pooled sockets re-authenticate.",
            ),
        },
    });
}

fn inspect_pid_deleted_mmaps(
    pid: u32,
    proc_root: &Path,
    ctx: &ProcessContext,
    findings: &mut Vec<Finding>,
) {
    for mapped in scan_pid_maps(pid, proc_root) {
        findings.push(Finding {
            rule_id: std::borrow::Cow::Borrowed("NR001"),
            severity: Severity::Critical,
            summary: format!(
                "PID {} ({}) holds memory-mapped (deleted) artifact {}",
                ctx.pid, ctx.comm, mapped.path
            ),
            details: FindingKind::DeletedFileDescriptor {
                path: mapped.path,
                fd: -1,
                inode: mapped.inode,
            },
            process: Some(ctx.clone()),
            remediation: RemediationAction::RestartProcessOrRecreateContainer {
                hint: Box::from(format!(
                    "Restart/reload PID {} to unmap stale deleted keystore/PEM artifact.",
                    ctx.pid
                )),
            },
        });
    }
}

fn is_ignored_walk_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| matches!(name, ".git" | ".hg" | ".svn" | "node_modules"))
}

fn is_supported_extra_artifact(path: &Path) -> bool {
    let s = path.to_string_lossy();
    !is_system_ca_bundle_path(&s)
        && (is_cert_extension(&s)
            || is_keystore_extension(&s)
            || is_acme_json_path(&s)
            || is_jwt_token_path(&s)
            || is_crl_path(&s)
            || is_ticket_key_path(&s)
            || is_ssh_cert_path(&s)
            || is_kube_artifact_path(path))
}

fn collect_extra_artifact_paths(paths: &[PathBuf], acc: &mut ProcScanAccumulator) {
    const MAX_EXTRA_DIR_DEPTH: usize = 8;
    const MAX_EXTRA_DIRS_PER_ROOT: usize = 4096;

    let mut visited_dirs: HashSet<(u64, u64)> = HashSet::new();
    for root in paths {
        let mut dirs_this_root: usize = 0;
        let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
        queue.push_back((root.clone(), 0));

        while let Some((cur, depth)) = queue.pop_front() {
            if cur.is_file() {
                route_extra_file(&cur, acc);
                continue;
            }
            if !cur.is_dir()
                || depth >= MAX_EXTRA_DIR_DEPTH
                || dirs_this_root >= MAX_EXTRA_DIRS_PER_ROOT
            {
                continue;
            }
            if let Ok(meta) = fs::metadata(&cur) {
                let mf = extract_file_meta(&meta);
                if !visited_dirs.insert((mf.dev, mf.ino)) {
                    continue;
                }
            }
            dirs_this_root = dirs_this_root.saturating_add(1);
            let Ok(entries) = fs::read_dir(&cur) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    if !is_ignored_walk_dir(&p) {
                        queue.push_back((p, depth.saturating_add(1)));
                    }
                    continue;
                }
                if p.is_file() && is_supported_extra_artifact(&p) {
                    route_extra_file(&p, acc);
                }
            }
        }
    }
}

fn route_extra_file(path: &Path, acc: &mut ProcScanAccumulator) {
    let s = path.to_string_lossy();
    if is_keystore_extension(&s) {
        acc.keystore_paths.insert(path.to_path_buf());
    } else if is_acme_json_path(&s) {
        acc.acme_paths.insert(path.to_path_buf());
    } else if is_kube_artifact_path(path) {
        acc.kube_paths.insert(path.to_path_buf());
    } else if is_jwt_token_path(&s) {
        acc.jwt_paths.insert(path.to_path_buf());
    } else if is_crl_path(&s) {
        acc.crl_paths.insert(path.to_path_buf());
    } else if is_ticket_key_path(&s) {
        acc.ticket_paths.insert(path.to_path_buf());
    } else if is_ssh_cert_path(&s) {
        acc.ssh_cert_paths.insert(path.to_path_buf());
    } else if !is_system_ca_bundle_path(&s) {
        acc.cert_paths.insert(path.to_path_buf());
    }
}

async fn audit_cert_files(
    cert_paths: &BTreeSet<PathBuf>,
    cache: &DiskCertCache,
    cfg: &ScanConfig,
    now_unix: i64,
    metrics: &ScanMetrics,
    findings: &mut Vec<Finding>,
) -> (HashMap<String, PathBuf>, Vec<(String, CertIdentity)>) {
    let mut san_to_disk: HashMap<String, PathBuf> = HashMap::new();
    let mut observed: Vec<(String, CertIdentity)> = Vec::new();
    for path in cert_paths {
        let Ok(bundle) = cache.load_or_parse(path, metrics).await else {
            continue;
        };
        let path_str = path.display().to_string();
        observed.push((path_str.clone(), bundle.leaf.clone()));
        for san in &bundle.leaf.sans {
            let lower = san.to_ascii_lowercase();
            let _ = san_to_disk.entry(lower).or_insert_with(|| path.clone());
        }

        if bundle.incomplete_chain {
            findings.push(Finding {
                rule_id: std::borrow::Cow::Borrowed("NR007"),
                severity: Severity::Medium,
                summary: format!(
                    "Disk certificate {path_str} lacks intermediate CA chain (chain_len=1)"
                ),
                details: FindingKind::IncompleteCertChain {
                    target: path_str.clone(),
                    chain_len: bundle.leaf.chain_len,
                },
                process: None,
                remediation: RemediationAction::FixArtifactBeforeReload {
                    hint: Box::from("Append intermediate CA certificate(s) into fullchain PEM."),
                },
            });
        }

        let status = cfg.expiry_policy.evaluate(
            bundle.leaf.not_before_unix,
            bundle.leaf.not_after_unix,
            now_unix,
        );
        if let Some(alert) = expiry_to_finding_fields(status) {
            findings.push(Finding {
                rule_id: std::borrow::Cow::Borrowed("NR015"),
                severity: alert.severity,
                summary: format!(
                    "Disk certificate {path_str} {}",
                    format_expiry_budget(&alert)
                ),
                details: FindingKind::CertificateLifecycleAlert {
                    target: path_str.clone(),
                    seconds_delta: alert.seconds_delta,
                    remaining_permille: alert.remaining_permille,
                    subject: bundle.leaf.subject.clone(),
                },
                process: None,
                remediation: RemediationAction::RenewCertificate {
                    hint: Box::from("Renew certificate and reload consumers."),
                },
            });
        }
        append_intermediate_expiry_finding(
            &path_str,
            bundle.earliest_intermediate.as_ref(),
            cfg.expiry_policy,
            now_unix,
            findings,
        );
        audit_embedded_bundle_key(&path_str, &bundle, findings);
    }
    (san_to_disk, observed)
}

fn audit_embedded_bundle_key(
    path_str: &str,
    bundle: &needreload_tls::ParsedCertBundle,
    findings: &mut Vec<Finding>,
) {
    let Some(ek) = bundle.embedded_key.as_ref() else {
        return;
    };
    if (bundle.mode & 0o077) != 0 {
        findings.push(Finding {
            rule_id: std::borrow::Cow::Borrowed("NR008"),
            severity: Severity::High,
            summary: format!(
                "Combined PEM bundle with embedded private key {path_str} has over-permissive mode {:04o}",
                bundle.mode
            ),
            details: FindingKind::InvalidKeyPermissions {
                path: String::from(path_str),
                mode: bundle.mode,
                detail: String::from("combined_pem_key_over_permissive"),
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from(format!("Run: chmod 0600 {path_str}")),
            },
        });
    }
    if ek.is_encrypted {
        findings.push(Finding {
            rule_id: std::borrow::Cow::Borrowed("NR006"),
            severity: Severity::Medium,
            summary: format!(
                "Combined PEM bundle {path_str} embeds an encrypted private key (silent daemon reload risk)"
            ),
            details: FindingKind::EncryptedKeyReloadTrap {
                key_path: String::from(path_str),
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from("Strip passphrase or verify non-interactive systemd ask-password support."),
            },
        });
    } else if let Some(key_spki) = ek.spki_sha256_hex.as_deref()
        && key_spki != bundle.leaf.spki_sha256_hex
    {
        findings.push(Finding {
            rule_id: std::borrow::Cow::Borrowed("NR005"),
            severity: Severity::Critical,
            summary: format!(
                "Combined PEM bundle {path_str} embeds a mismatched private key SPKI ({} != {})",
                short_hex(key_spki),
                short_hex(&bundle.leaf.spki_sha256_hex)
            ),
            details: FindingKind::PartialRotationMismatch {
                cert_path: String::from(path_str),
                key_path: String::from(path_str),
                detail: String::from("combined_pem_spki_mismatch"),
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from("Re-assemble combined cert+key PEM with matching private key before reloading HAProxy/Envoy."),
            },
        });
    }
}

fn audit_key_files(
    key_paths: &BTreeSet<PathBuf>,
    non_root_key_holders: &BTreeMap<PathBuf, Vec<ProcessContext>>,
    pid_uids: &HashMap<u32, u32>,
    findings: &mut Vec<Finding>,
) {
    for path in key_paths {
        let Ok(summary) = inspect_private_key_file(path) else {
            continue;
        };
        let path_str = path.display().to_string();
        if summary.mode & 0o077 != 0 {
            findings.push(Finding {
                rule_id: std::borrow::Cow::Borrowed("NR008"),
                severity: Severity::High,
                summary: format!(
                    "Open private key {path_str} has unsafe group/world permissions ({:#o})",
                    summary.mode
                ),
                details: FindingKind::InvalidKeyPermissions {
                    path: path_str.clone(),
                    mode: summary.mode,
                    detail: String::from("group_or_world_accessible"),
                },
                process: None,
                remediation: RemediationAction::FixArtifactBeforeReload {
                    hint: Box::from(format!("Restrict private key: chmod 0600 {path_str}")),
                },
            });
        }
        check_non_root_key_reload_trap(
            path,
            &path_str,
            &summary,
            non_root_key_holders,
            pid_uids,
            findings,
        );
        if summary.is_encrypted {
            findings.push(Finding {
                rule_id: std::borrow::Cow::Borrowed("NR006"),
                severity: Severity::Medium,
                summary: format!("Open private key {path_str} is passphrase-encrypted (reload may silently fail)"),
                details: FindingKind::EncryptedKeyReloadTrap { key_path: path_str },
                process: None,
                remediation: RemediationAction::FixArtifactBeforeReload {
                    hint: Box::from("Verify daemon supports non-interactive passphrase reload (e.g. Postgres ssl_passphrase_command_supports_reload)."),
                },
            });
        }
    }
}

fn check_non_root_key_reload_trap(
    key_path: &Path,
    path_str: &str,
    summary: &needreload_tls::KeyInspectionSummary,
    non_root_key_holders: &BTreeMap<PathBuf, Vec<ProcessContext>>,
    pid_uids: &HashMap<u32, u32>,
    findings: &mut Vec<Finding>,
) {
    let Some(holders) = non_root_key_holders.get(key_path) else {
        return;
    };
    let mut alerted_uids: HashSet<u32> = HashSet::new();
    for ctx in holders {
        if ctx.uid == summary.owner_uid || !alerted_uids.insert(ctx.uid) {
            continue;
        }
        let world_readable = (summary.mode & 0o004) != 0;
        let group_readable = ctx.gid == summary.owner_gid && (summary.mode & 0o040) != 0;
        let root_master_reloads = ctx.ppid > 2 && pid_uids.get(&ctx.ppid).copied() == Some(0);
        if world_readable || group_readable || root_master_reloads {
            continue;
        }
        findings.push(Finding {
            rule_id: std::borrow::Cow::Borrowed("NR008"),
            severity: Severity::High,
            summary: format!(
                "Non-root PID {} ({}, uid={}) holds private key {path_str} owned by UID {} (mode {:#o}); reload fails with EACCES",
                ctx.pid, ctx.comm, ctx.uid, summary.owner_uid, summary.mode
            ),
            details: FindingKind::InvalidKeyPermissions {
                path: String::from(path_str),
                mode: summary.mode,
                detail: format!("unreadable_by_worker_uid_{}", ctx.uid),
            },
            process: Some(ctx.clone()),
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from(format!(
                    "Run: chown {} {path_str} && chmod 0600 {path_str} (or reload via UID {} master)",
                    ctx.uid, summary.owner_uid
                )),
            },
        });
    }
}

fn detect_draining_workers(
    start_map: &ProcessStartMap,
    tls_groups: &HashSet<(u32, String)>,
    tls_pids: &HashSet<u32>,
    findings: &mut Vec<Finding>,
) {
    for (key @ (ppid, comm), workers) in start_map {
        if workers.len() < 2 {
            continue;
        }
        let min_tick = workers.iter().map(|w| w.1).min().unwrap_or(0);
        let max_tick = workers.iter().map(|w| w.1).max().unwrap_or(0);
        let has_shutting = workers.iter().any(|w| w.2);
        let serves_tls_or_creds = tls_groups.contains(key) || tls_pids.contains(ppid);

        if has_shutting
            || (serves_tls_or_creds
                && max_tick.saturating_sub(min_tick) >= WORKER_DRIFT_TICKS_THRESHOLD)
        {
            let stale_pids: Vec<u32> = workers
                .iter()
                .filter(|w| w.2 || w.1 < max_tick.saturating_sub(WORKER_DRIFT_TICKS_THRESHOLD / 2))
                .map(|w| w.0)
                .collect();
            if !stale_pids.is_empty() {
                findings.push(Finding {
                    rule_id: std::borrow::Cow::Borrowed("NR010"),
                    severity: Severity::High,
                    summary: format!(
                        "Split-brain worker generations under PPID {ppid} ({comm}): older draining PIDs {stale_pids:?} may still serve stale TLS"
                    ),
                    details: FindingKind::StaleDrainingWorkers {
                        master_pid: *ppid,
                        stale_worker_pids: stale_pids,
                    },
                    process: None,
                    remediation: RemediationAction::RestartProcessOrRecreateContainer {
                        hint: Box::from(
                            "Long-lived HTTP/2 or WebSocket clients pinned old workers after SIGHUP; monitor drain completion or restart service if cert already expired.",
                        ),
                    },
                });
            }
        }
    }
}

struct WireSanLookup {
    disk: HashMap<String, PathBuf>,
    identities: SanIdentityMap,
}

fn expand_multi_sni_candidates(
    candidates: &mut Vec<CandidateWireCheck>,
    san_to_disk: &HashMap<String, PathBuf>,
    san_identities: &SanIdentityMap,
    max_per_listener: usize,
) {
    if max_per_listener == 0 {
        return;
    }
    let mut known_hosts: Vec<String> = san_to_disk
        .keys()
        .chain(san_identities.keys())
        .filter(|h| is_safe_dns_label(h))
        .cloned()
        .collect();
    known_hosts.sort();
    known_hosts.dedup();
    if known_hosts.is_empty() {
        return;
    }

    let base_count = candidates.len();
    for idx in 0..base_count {
        let Some(base) = candidates.get(idx).cloned() else {
            continue;
        };
        if base.target.sni.is_some()
            || !matches!(
                base.target.protocol,
                WireProtocol::Auto | WireProtocol::RawTls
            )
            || (!base.allow_multi_sni
                && !matches!(base.target.addr.port(), 443 | 6443 | 8443 | 9443 | 10443))
        {
            continue;
        }
        for sni_host in known_hosts.iter().take(max_per_listener) {
            candidates.push(CandidateWireCheck {
                target: WireTargetSpec {
                    addr: base.target.addr,
                    sni: Some(sni_host.clone()),
                    expected_cert_path: None,
                    protocol: base.target.protocol,
                    client_auth: base.target.client_auth.clone(),
                },
                process: base.process.clone(),
                strict_tls_expected: false,
                allow_multi_sni: false,
            });
        }
    }
}

async fn run_wire_probes(
    candidates: Vec<CandidateWireCheck>,
    cfg: &ScanConfig,
    cache: &Arc<DiskCertCache>,
    san_lookup: Arc<WireSanLookup>,
    now_unix: i64,
    metrics: &Arc<ScanMetrics>,
) -> (Vec<Finding>, HashSet<PathBuf>, Vec<(String, CertIdentity)>) {
    let conc = cfg.max_concurrency.max(1);
    let sem = Arc::new(Semaphore::new(conc));
    let mut set = JoinSet::new();
    let check_host_le = cfg.proc_root == Path::new("/proc");

    for item in candidates {
        let permit_sem = Arc::clone(&sem);
        let ctx = WireProbeTaskCtx {
            cache: Arc::clone(cache),
            san_lookup: Arc::clone(&san_lookup),
            metrics: Arc::clone(metrics),
            check_host_le,
            probe_timeout: cfg.probe_timeout,
            policy: cfg.expiry_policy,
            now_unix,
        };

        set.spawn(async move {
            let Ok(_permit) = permit_sem.acquire_owned().await else {
                return (Vec::new(), None, None);
            };
            probe_single_candidate(item, &ctx).await
        });
    }

    let mut collected = Vec::new();
    let mut verified_paths = HashSet::new();
    let mut wire_certs = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok((mut part, verified, captured)) = res {
            collected.append(&mut part);
            if let Some(vp) = verified {
                verified_paths.insert(vp);
            }
            if let Some(wc) = captured {
                wire_certs.push(wc);
            }
        }
    }
    (collected, verified_paths, wire_certs)
}

struct WireProbeTaskCtx {
    cache: Arc<DiskCertCache>,
    san_lookup: Arc<WireSanLookup>,
    metrics: Arc<ScanMetrics>,
    check_host_le: bool,
    probe_timeout: Duration,
    policy: needreload_domain::ExpiryPolicy,
    now_unix: i64,
}

async fn probe_single_candidate(
    item: CandidateWireCheck,
    ctx: &WireProbeTaskCtx,
) -> (
    Vec<Finding>,
    Option<PathBuf>,
    Option<(String, CertIdentity)>,
) {
    ctx.metrics.wire_probes_run.increment();
    let wire = match probe_endpoint_with_auth(
        item.target.addr,
        item.target.sni.as_deref(),
        item.target.protocol,
        item.target.client_auth.as_ref(),
        ctx.probe_timeout,
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            ctx.metrics.wire_probes_failed.increment();
            if item.strict_tls_expected {
                return (
                    vec![Finding {
                        rule_id: std::borrow::Cow::Borrowed("NR004"),
                        severity: Severity::Medium,
                        summary: format!(
                            "Expected TLS listener {} failed active probe: {err}",
                            item.target.addr
                        ),
                        details: FindingKind::CertificateLifecycleAlert {
                            target: item.target.addr.to_string(),
                            seconds_delta: 0,
                            remaining_permille: 0,
                            subject: String::from("<PROBE_FAILED>"),
                        },
                        process: item.process,
                        remediation: RemediationAction::FixArtifactBeforeReload {
                            hint: Box::from(
                                "Inspect listener health and TLS handshake configuration.",
                            ),
                        },
                    }],
                    None,
                    None,
                );
            }
            return (Vec::new(), None, None);
        },
    };

    let mut out = Vec::new();
    let verified_path = compare_wire_against_disk_sources(&wire, &item, ctx, &mut out).await;
    append_wire_expiry_and_ocsp_findings(&wire, ctx.policy, ctx.now_unix, item.process, &mut out);
    let ep = wire.endpoint.to_string();
    (out, verified_path, Some((ep, wire.cert)))
}

async fn compare_wire_against_disk_sources(
    wire: &needreload_tls::WireProbeOutcome,
    item: &CandidateWireCheck,
    ctx: &WireProbeTaskCtx,
    out: &mut Vec<Finding>,
) -> Option<PathBuf> {
    let disk_candidate = item.target.expected_cert_path.clone().or_else(|| {
        find_disk_cert_by_wire_sans(&wire.cert, &ctx.san_lookup.disk, ctx.check_host_le)
    });

    if let Some(disk_path) = disk_candidate
        && let Ok(disk_bundle) = ctx.cache.load_or_parse(&disk_path, &ctx.metrics).await
    {
        if wire.cert.sha256_der_hex == disk_bundle.leaf.sha256_der_hex {
            return Some(disk_path);
        }
        out.push(build_wire_mismatch_finding(
            wire,
            &disk_bundle.leaf,
            &disk_path.display().to_string(),
            item.process.clone(),
        ));
        return None;
    }

    if let Some((ks_path, ks_leaf)) =
        find_identity_by_wire_sans(&wire.cert, &ctx.san_lookup.identities)
    {
        if wire.cert.sha256_der_hex == ks_leaf.sha256_der_hex {
            return Some(ks_path.clone());
        }
        out.push(build_wire_mismatch_finding(
            wire,
            ks_leaf,
            &ks_path.display().to_string(),
            item.process.clone(),
        ));
    }
    None
}

fn find_identity_by_wire_sans<'a>(
    wire_cert: &CertIdentity,
    san_identities: &'a SanIdentityMap,
) -> Option<&'a (PathBuf, CertIdentity)> {
    for san in &wire_cert.sans {
        if let Some(found) = san_identities.get(&san.to_ascii_lowercase()) {
            return Some(found);
        }
    }
    None
}

fn find_disk_cert_by_wire_sans(
    wire_cert: &CertIdentity,
    san_to_disk: &HashMap<String, PathBuf>,
    check_host_le: bool,
) -> Option<PathBuf> {
    for san in &wire_cert.sans {
        let lower = san.to_ascii_lowercase();
        if let Some(mapped) = san_to_disk.get(&lower) {
            return Some(mapped.clone());
        }
        if check_host_le && is_safe_dns_label(&lower) {
            let le_fullchain = Path::new("/etc/letsencrypt/live")
                .join(&lower)
                .join("fullchain.pem");
            if le_fullchain.is_file() {
                return Some(le_fullchain);
            }
        }
    }
    None
}

#[inline]
fn is_safe_dns_label(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('*')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn append_wire_expiry_and_ocsp_findings(
    wire: &needreload_tls::WireProbeOutcome,
    policy: needreload_domain::ExpiryPolicy,
    now_unix: i64,
    process: Option<ProcessContext>,
    findings: &mut Vec<Finding>,
) {
    let status = policy.evaluate(
        wire.cert.not_before_unix,
        wire.cert.not_after_unix,
        now_unix,
    );
    if let Some(alert) = expiry_to_finding_fields(status) {
        findings.push(Finding {
            rule_id: std::borrow::Cow::Borrowed("NR015"),
            severity: alert.severity,
            summary: format!(
                "Wire endpoint {} cert {}",
                wire.endpoint,
                format_expiry_budget(&alert)
            ),
            details: FindingKind::CertificateLifecycleAlert {
                target: wire.endpoint.to_string(),
                seconds_delta: alert.seconds_delta,
                remaining_permille: alert.remaining_permille,
                subject: wire.cert.subject.clone(),
            },
            process: None,
            remediation: RemediationAction::RenewCertificate {
                hint: Box::from("Renew certificate and reload live serving daemon."),
            },
        });
    }
    append_intermediate_expiry_finding(
        &wire.endpoint.to_string(),
        wire.earliest_intermediate.as_ref(),
        policy,
        now_unix,
        findings,
    );
    if let Some(staple) = wire.ocsp_staple {
        append_ocsp_staple_finding(wire.endpoint, staple, now_unix, process, findings);
    }
}

fn append_ocsp_staple_finding(
    endpoint: SocketAddr,
    staple: needreload_tls::OcspStapleInfo,
    now_unix: i64,
    process: Option<ProcessContext>,
    findings: &mut Vec<Finding>,
) {
    let (severity, label, seconds_delta) = if staple.is_revoked {
        (
            Severity::Critical,
            "REVOKED",
            staple
                .next_update_unix
                .map_or(0, |nu| nu.saturating_sub(now_unix)),
        )
    } else if let Some(next_update) = staple.next_update_unix {
        let delta = next_update.saturating_sub(now_unix);
        if delta <= 0 {
            (Severity::High, "EXPIRED", delta)
        } else if delta <= 3_600 {
            (Severity::Medium, "EXPIRING_SOON", delta)
        } else {
            return;
        }
    } else {
        let age = now_unix.saturating_sub(staple.this_update_unix);
        if age > 7 * 86_400 {
            (
                Severity::Medium,
                "STALE_NO_NEXT_UPDATE",
                0_i64.saturating_sub(age),
            )
        } else {
            return;
        }
    };

    findings.push(Finding {
        rule_id: std::borrow::Cow::Borrowed("NR016"),
        severity,
        summary: format!(
            "Wire endpoint {endpoint} staples {label} OCSP response (delta={seconds_delta}s)"
        ),
        details: FindingKind::StaleOcspStaple {
            endpoint: endpoint.to_string(),
            this_update_unix: staple.this_update_unix,
            next_update_unix: staple.next_update_unix,
            seconds_delta,
        },
        process,
        remediation: RemediationAction::ReloadProcess {
            hint: Box::from("Refresh OCSP staple cache and reload/restart TLS listener."),
        },
    });
}

fn build_wire_mismatch_finding(
    wire: &needreload_tls::WireProbeOutcome,
    disk: &CertIdentity,
    disk_path: &str,
    process: Option<ProcessContext>,
) -> Finding {
    let alpn_note = wire
        .alpn
        .as_deref()
        .map_or(String::new(), |a| format!(" [ALPN={a}]"));
    let hint = if wire.alpn.as_deref() == Some("h2") {
        format!(
            "UNRELOADED ON WIRE! Reload daemon serving {} — note HTTP/2 / gRPC clients keep stale certs on persistent connections until GoAway/reconnect.",
            wire.endpoint
        )
    } else {
        format!(
            "UNRELOADED ON WIRE! Daemon on {} serves old cert {} while disk {} holds {}.",
            wire.endpoint,
            short_hex(&wire.cert.sha256_der_hex),
            disk_path,
            short_hex(&disk.sha256_der_hex),
        )
    };
    Finding {
        rule_id: std::borrow::Cow::Borrowed("NR004"),
        severity: Severity::Critical,
        summary: format!(
            "Wire/Disk TLS mismatch on {}{alpn_note}: serving {} (serial {}) != disk {} ({disk_path})",
            wire.endpoint,
            short_hex(&wire.cert.sha256_der_hex),
            wire.cert.serial_hex,
            short_hex(&disk.sha256_der_hex)
        ),
        details: FindingKind::WireDiskCertMismatch(Box::new(WireVsDiskEvidence {
            endpoint: wire.endpoint.to_string(),
            protocol: String::from(wire.protocol),
            alpn: wire.alpn.clone(),
            disk_path: String::from(disk_path),
            wire_cert: wire.cert.clone(),
            disk_cert: disk.clone(),
        })),
        process,
        remediation: RemediationAction::ReloadProcess {
            hint: hint.into_boxed_str(),
        },
    }
}

async fn audit_dormant_jobs(
    cfg: &ScanConfig,
    cache: &DiskCertCache,
    now_unix: i64,
    metrics: &ScanMetrics,
    findings: &mut Vec<Finding>,
) {
    let cron_refs: Vec<&Path> = cfg.cron_roots.iter().map(PathBuf::as_path).collect();
    let sys_refs: Vec<&Path> = cfg.systemd_dirs.iter().map(PathBuf::as_path).collect();
    let jobs = scan_scheduled_jobs(&cron_refs, &sys_refs, None, metrics);

    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for job in jobs {
        if !seen.insert((job.source_file.clone(), job.referenced_artifact.clone())) {
            continue;
        }
        let art_path = Path::new(&job.referenced_artifact);
        if is_cert_extension(&job.referenced_artifact)
            && let Ok(bundle) = cache.load_or_parse(art_path, metrics).await
        {
            let status = cfg.expiry_policy.evaluate(
                bundle.leaf.not_before_unix,
                bundle.leaf.not_after_unix,
                now_unix,
            );
            if expiry_to_finding_fields(status).is_some() {
                findings.push(Finding {
                    rule_id: std::borrow::Cow::Borrowed("NR013"),
                    severity: Severity::High,
                    summary: format!(
                        "Dormant scheduled job {} relies on expiring/expired cert {}",
                        job.source_file, job.referenced_artifact
                    ),
                    details: FindingKind::DormantScheduledConsumer {
                        schedule_source: job.source_file,
                        referenced_artifact: job.referenced_artifact,
                    },
                    process: None,
                    remediation: RemediationAction::RenewCertificate {
                        hint: Box::from(
                            "Rotate dormant scheduled job certificate before next trigger window.",
                        ),
                    },
                });
                continue;
            }
        }
        if is_env_extension(&job.referenced_artifact)
            && let Ok(meta) = fs::metadata(art_path)
            && (extract_file_meta(&meta).mode & 0o077) != 0
        {
            findings.push(Finding {
                rule_id: std::borrow::Cow::Borrowed("NR013"),
                severity: Severity::Medium,
                summary: format!(
                    "Dormant scheduled job {} sources over-permissive credential file {}",
                    job.source_file, job.referenced_artifact
                ),
                details: FindingKind::DormantScheduledConsumer {
                    schedule_source: job.source_file,
                    referenced_artifact: job.referenced_artifact,
                },
                process: None,
                remediation: RemediationAction::FixArtifactBeforeReload {
                    hint: Box::from(
                        "Tighten file mode (chmod 0600) on scheduled job environment file.",
                    ),
                },
            });
        }
    }
}

#[inline]
fn is_cert_extension(p: &str) -> bool {
    Path::new(p).extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("pem")
            || ext.eq_ignore_ascii_case("crt")
            || ext.eq_ignore_ascii_case("cer")
            || ext.eq_ignore_ascii_case("der")
    })
}

#[inline]
fn is_keystore_extension(p: &str) -> bool {
    Path::new(p).extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("jks")
            || ext.eq_ignore_ascii_case("jceks")
            || ext.eq_ignore_ascii_case("keystore")
            || ext.eq_ignore_ascii_case("truststore")
            || ext.eq_ignore_ascii_case("p12")
            || ext.eq_ignore_ascii_case("pfx")
    })
}

#[inline]
fn is_acme_json_path(p: &str) -> bool {
    Path::new(p)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("acme.json"))
}

#[inline]
fn is_jwt_token_path(p: &str) -> bool {
    Path::new(p)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("jwt"))
        || p.to_ascii_lowercase().ends_with("/serviceaccount/token")
}

#[inline]
fn is_key_extension(p: &str) -> bool {
    Path::new(p)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("key"))
}

#[inline]
fn is_env_extension(p: &str) -> bool {
    Path::new(p)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("env"))
        || p.to_ascii_lowercase().contains("/.env.")
}

#[inline]
const fn is_standard_tls_port(port: u16) -> bool {
    matches!(
        port,
        143 | 389
            | 443
            | 465
            | 636
            | 993
            | 995
            | 2379
            | 2380
            | 3306
            | 4317
            | 5432
            | 5433
            | 5671
            | 6379
            | 6443
            | 8443
            | 8501
            | 8502
            | 8883
            | 9093
            | 10250
    )
}

#[inline]
fn short_hex(s: &str) -> &str {
    s.get(..12).unwrap_or(s)
}

#[cfg(test)]
mod tests {
    use needreload_domain::ExpiryPolicy;
    use needreload_tls::OcspStapleInfo;

    use super::*;

    fn sample_ctx(pid: u32, parent_pid: u32, uid: u32, gid: u32) -> ProcessContext {
        ProcessContext {
            pid,
            ppid: parent_pid,
            uid,
            gid,
            comm: String::from("worker"),
            cmdline_preview: String::from("/usr/bin/worker"),
            systemd_unit: None,
            container_id: None,
            runtime_kind: String::from("host"),
            nofile_usage: None,
        }
    }

    #[test]
    fn non_root_key_reload_check_handles_eacces_and_root_master() {
        let key_path = PathBuf::from("/etc/ssl/private/app.key");
        let summary = needreload_tls::KeyInspectionSummary {
            spki_sha256_hex: None,
            is_encrypted: false,
            mode: 0o600,
            owner_uid: 0,
            owner_gid: 0,
            mtime_secs: 100,
        };
        let mut holders: BTreeMap<PathBuf, Vec<ProcessContext>> = BTreeMap::new();
        holders.insert(
            key_path.clone(),
            vec![sample_ctx(200, 1, 1000, 1000), sample_ctx(301, 300, 33, 33)],
        );
        let mut pid_uids = HashMap::new();
        pid_uids.insert(300, 0);

        let mut findings = Vec::new();
        check_non_root_key_reload_trap(
            &key_path,
            "/etc/ssl/private/app.key",
            &summary,
            &holders,
            &pid_uids,
            &mut findings,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings.first().map(|f| f.rule_id.as_ref()), Some("NR008"));
        assert_eq!(
            findings
                .first()
                .and_then(|f| f.process.as_ref())
                .map(|p| p.pid),
            Some(200)
        );
    }

    #[test]
    fn flags_expired_soon_revoked_and_stale_ocsp_staples() {
        let ep: SocketAddr = "127.0.0.1:443"
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 443)));
        let mut findings = Vec::new();
        let now = 2_000_000_000_i64;
        let cases = [
            OcspStapleInfo {
                this_update_unix: now.saturating_sub(100),
                next_update_unix: Some(now.saturating_sub(5)),
                is_revoked: false,
            },
            OcspStapleInfo {
                this_update_unix: now.saturating_sub(100),
                next_update_unix: Some(now.saturating_add(600)),
                is_revoked: false,
            },
            OcspStapleInfo {
                this_update_unix: now.saturating_sub(100),
                next_update_unix: Some(now.saturating_add(86_400)),
                is_revoked: true,
            },
            OcspStapleInfo {
                this_update_unix: now.saturating_sub(8 * 86_400),
                next_update_unix: None,
                is_revoked: false,
            },
            OcspStapleInfo {
                this_update_unix: now.saturating_sub(100),
                next_update_unix: Some(now.saturating_add(86_400)),
                is_revoked: false,
            },
        ];
        for staple in cases {
            append_ocsp_staple_finding(ep, staple, now, None, &mut findings);
        }
        assert_eq!(findings.len(), 4);
        assert!(is_standard_tls_port(2379));
        assert!(is_standard_tls_port(4317));
        assert!(is_standard_tls_port(5671));
        assert!(is_standard_tls_port(8501));
        assert!(is_standard_tls_port(8883));
        assert!(is_standard_tls_port(9093));
        assert!(is_standard_tls_port(143));
        assert!(is_standard_tls_port(389));
        assert!(is_standard_tls_port(3306));
        let _ = ExpiryPolicy::default();
    }

    #[test]
    fn correlates_wire_sans_to_disk_cert_paths() {
        let mut san_map = HashMap::new();
        san_map.insert(
            String::from("api.internal.example"),
            PathBuf::from("/etc/ssl/api.pem"),
        );
        let wire_id = CertIdentity {
            sha256_der_hex: String::from("aa"),
            spki_sha256_hex: String::from("bb"),
            serial_hex: String::from("01"),
            subject: String::from("CN=api"),
            issuer: String::from("CN=ca"),
            not_before_unix: 1,
            not_after_unix: 2,
            sans: vec![String::from("../bad"), String::from("API.Internal.Example")],
            chain_len: 1,
        };
        assert_eq!(
            find_disk_cert_by_wire_sans(&wire_id, &san_map, false),
            Some(PathBuf::from("/etc/ssl/api.pem"))
        );
        assert!(is_safe_dns_label("api.internal.example"));
        assert!(!is_safe_dns_label("*.wildcard.example"));
        assert!(!is_safe_dns_label("../traversal"));
    }

    #[test]
    fn queues_wire_candidates_and_audits_combined_pem_keys() {
        let mut acc = ProcScanAccumulator::default();
        let ep: SocketAddr = "127.0.0.1:443"
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 443)));
        let sock = needreload_linux::ListeningSocket {
            addr: ep,
            inode: 42,
        };
        let ctx = sample_ctx(10, 1, 0, 0);
        let cert_p = PathBuf::from("/etc/haproxy/site.pem");
        queue_pid_wire_candidates(core::slice::from_ref(&sock), Some(&cert_p), &ctx, &mut acc);
        queue_pid_wire_candidates(&[sock], Some(&cert_p), &ctx, &mut acc);
        assert_eq!(acc.wire_candidates.len(), 1);

        let bundle = needreload_tls::ParsedCertBundle {
            leaf: CertIdentity {
                sha256_der_hex: String::from("aa"),
                spki_sha256_hex: String::from("leaf_spki"),
                serial_hex: String::from("01"),
                subject: String::from("CN=hap"),
                issuer: String::from("CN=ca"),
                not_before_unix: 1,
                not_after_unix: 2,
                sans: Vec::new(),
                chain_len: 1,
            },
            earliest_intermediate: None,
            embedded_key: Some(needreload_tls::EmbeddedKeySummary {
                spki_sha256_hex: Some(String::from("other_spki")),
                is_encrypted: false,
            }),
            incomplete_chain: false,
            mode: 0o644,
            owner_uid: 0,
            mtime_secs: 100,
        };
        let mut findings = Vec::new();
        audit_embedded_bundle_key("/etc/haproxy/site.pem", &bundle, &mut findings);
        assert_eq!(findings.len(), 2);
    }

    #[test]
    fn collect_extra_artifact_paths_follows_symlinks_and_breaks_loops()
    -> Result<(), Box<dyn core::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let real_repo = tmp.path().join("real_repo");
        let certs_dir = tmp.path().join("scan_root");
        fs::create_dir_all(&real_repo)?;
        fs::create_dir_all(&certs_dir)?;

        let cert_file = real_repo.join("edge.pem");
        fs::write(&cert_file, b"PEM")?;
        std::os::unix::fs::symlink(&real_repo, certs_dir.join("linked_repo"))?;

        // Symlink cycle must terminate cleanly without hanging.
        let loop_a = certs_dir.join("loop_a");
        let loop_b = certs_dir.join("loop_b");
        fs::create_dir_all(&loop_a)?;
        std::os::unix::fs::symlink(&loop_a, &loop_b)?;
        std::os::unix::fs::symlink(&loop_b, loop_a.join("back"))?;

        let mut acc = ProcScanAccumulator::default();
        collect_extra_artifact_paths(&[certs_dir], &mut acc);
        if !acc.cert_paths.iter().any(|p| p.ends_with("edge.pem")) {
            return Err("expected symlinked directory cert discovery".into());
        }
        Ok(())
    }

    #[test]
    fn cmdline_symlink_rotation_emits_nr002() -> Result<(), Box<dyn core::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let v1 = tmp.path().join("v1.pem");
        let v2 = tmp.path().join("v2.pem");
        let sym = tmp.path().join("current.pem");
        fs::write(&v1, b"V1")?;
        let past = std::time::SystemTime::now()
            .checked_sub(Duration::from_secs(60))
            .unwrap_or_else(std::time::SystemTime::now);
        fs::File::open(&v1)?.set_modified(past)?;
        fs::write(&v2, b"V2")?;
        std::os::unix::fs::symlink(&v2, &sym)?;

        let v1_mf = extract_file_meta(&fs::metadata(&v1)?);
        let open_fd = OpenSecretFd {
            fd: 3,
            path: v1.display().to_string(),
            open_inode: v1_mf.ino,
            is_deleted: false,
            current_disk_inode: Some(v1_mf.ino),
            open_mtime_secs: v1_mf.mtime_secs,
            disk_mtime_secs: Some(v1_mf.mtime_secs),
        };
        let ctx = sample_ctx(123, 1, 0, 0);
        let mut acc = ProcScanAccumulator::default();
        check_cmdline_symlink_rotation(&[sym], &[open_fd], &ctx, &mut acc);
        if acc.findings.len() != 1
            || acc.findings.first().map(|f| f.rule_id.as_ref()) != Some("NR002")
        {
            return Err("expected NR002 finding on cmdline symlink rotation".into());
        }
        Ok(())
    }

    #[test]
    fn extra_dir_walk_is_isolated_per_root_and_collects_tickets_and_ssh_certs()
    -> Result<(), Box<dyn core::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let noisy_repo = tmp.path().join("noisy_repo");
        let real_certs = tmp.path().join("real_certs");
        let git_objects = noisy_repo.join(".git/objects");
        fs::create_dir_all(&git_objects)?;
        for idx in 0_u16..2_500_u16 {
            fs::create_dir_all(git_objects.join(format!("dir_{idx}")))?;
        }
        fs::create_dir_all(&real_certs)?;
        fs::write(real_certs.join("service.pem"), b"PEM")?;
        fs::write(real_certs.join("session_ticket.key"), [0_u8; 48])?;
        fs::write(real_certs.join("ssh_host_ed25519-cert.pub"), b"SSH")?;
        fs::write(real_certs.join("stek_readme.md"), b"doc")?;

        let mut acc = ProcScanAccumulator::default();
        collect_extra_artifact_paths(&[noisy_repo, real_certs], &mut acc);
        if !acc.cert_paths.iter().any(|p| p.ends_with("service.pem"))
            || !acc
                .ticket_paths
                .iter()
                .any(|p| p.ends_with("session_ticket.key"))
            || !acc
                .ssh_cert_paths
                .iter()
                .any(|p| p.ends_with("ssh_host_ed25519-cert.pub"))
            || acc
                .ticket_paths
                .iter()
                .any(|p| p.ends_with("stek_readme.md"))
        {
            return Err(
                "per-root BFS walk failed to collect certs/tickets/ssh certs cleanly".into(),
            );
        }
        Ok(())
    }

    #[test]
    fn explicit_path_validation_and_wire_sni_expansion_work()
    -> Result<(), Box<dyn core::error::Error>> {
        let mut cfg = ScanConfig {
            extra_cert_paths: vec![PathBuf::from("/nonexistent/needreload-missing-cert.pem")],
            ..ScanConfig::default()
        };
        if validate_explicit_scan_paths(&cfg).is_ok() {
            return Err("expected missing explicit cert path to error".into());
        }
        cfg.extra_cert_paths.clear();

        let ep: SocketAddr = "127.0.0.1:18443".parse()?;
        let mut candidates = vec![CandidateWireCheck {
            target: WireTargetSpec {
                addr: ep,
                sni: None,
                expected_cert_path: None,
                protocol: WireProtocol::Auto,
                client_auth: None,
            },
            process: None,
            strict_tls_expected: true,
            allow_multi_sni: true,
        }];
        let mut san_map = HashMap::new();
        san_map.insert(String::from("alpha.local"), PathBuf::from("/tmp/a.pem"));
        san_map.insert(String::from("beta.local"), PathBuf::from("/tmp/b.pem"));
        let san_id = HashMap::new();
        expand_multi_sni_candidates(&mut candidates, &san_map, &san_id, 4);
        if candidates.len() != 3 {
            return Err(format!(
                "expected 3 candidates (1 default + 2 SNIs), got {}",
                candidates.len()
            )
            .into());
        }
        Ok(())
    }
}
