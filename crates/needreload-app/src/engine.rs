//! Bounded concurrent orchestration engine correlating `/proc`, `mountinfo`, `net/tcp`,
//! `systemd` `EnvironmentFile=`, disk X.509 metadata caches, and live wire TLS/STARTTLS probes.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs,
    os::unix::fs::MetadataExt as _,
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
    ProcessStartMap, TcpSocketEntry, check_mount_drift, compare_process_env_against_files,
    inspect_pid_fds, inspect_process_context, parse_mountinfo_bytes, parse_proc_net_tcp,
    read_bounded_nofollow, read_proc_environ_digests, scan_pid_maps, scan_scheduled_jobs,
    scan_systemd_unit_specs, summarize_process_sockets,
};
use needreload_tls::{DiskCertCache, WireProtocol, inspect_private_key_file, probe_endpoint};
use tokio::{sync::Semaphore, task::JoinSet};

use crate::{
    config::{ScanConfig, WireTargetSpec},
    error::AppResult,
    preflight::expiry_to_finding_fields,
};

const WORKER_DRIFT_TICKS_THRESHOLD: u64 = 100;
const NOFILE_WARN_PCT: u128 = 85;

struct CandidateWireCheck {
    target: WireTargetSpec,
    process: Option<ProcessContext>,
    strict_tls_expected: bool,
}

/// Executes a full zero-blindspot scan across Linux processes, container mounts, `systemd`
/// environment files, dormant cron/timer jobs, and live wire TLS listeners.
///
/// # Errors
/// Returns [`crate::AppError`] only on unrecoverable configuration failures.
pub async fn run_scan(cfg: &ScanConfig, host: &str) -> AppResult<ScanReport> {
    let start = std::time::Instant::now();
    let metrics = Arc::new(ScanMetrics::new());
    let now_unix = Timestamp::now().as_second();
    let cache = Arc::new(DiskCertCache::new());

    let socket_index = build_socket_inode_index(&cfg.proc_root);
    let unit_dir_refs: Vec<&Path> = cfg.systemd_dirs.iter().map(PathBuf::as_path).collect();
    let unit_specs = scan_systemd_unit_specs(&unit_dir_refs);
    let unit_by_name: HashMap<String, _> = unit_specs
        .into_iter()
        .map(|spec| (spec.unit_name.clone(), spec))
        .collect();

    let mut acc = ProcScanAccumulator::default();

    for target in &cfg.extra_wire_targets {
        acc.wire_candidates.push(CandidateWireCheck {
            target: target.clone(),
            process: None,
            strict_tls_expected: true,
        });
    }

    scan_proc_tree(cfg, &socket_index, &unit_by_name, &metrics, &mut acc);

    collect_extra_cert_paths(&cfg.extra_cert_paths, &mut acc.cert_paths);
    audit_cert_files(
        &acc.cert_paths,
        &cache,
        cfg,
        now_unix,
        &metrics,
        &mut acc.findings,
    )
    .await;
    audit_key_files(&acc.key_paths, &mut acc.findings);
    detect_draining_workers(
        &acc.start_map,
        &acc.tls_groups,
        &acc.tls_pids,
        &mut acc.findings,
    );

    let wire_findings = run_wire_probes(acc.wire_candidates, cfg, &cache, now_unix, &metrics).await;
    acc.findings.extend(wire_findings);

    if cfg.include_dormant_jobs {
        audit_dormant_jobs(cfg, &cache, now_unix, &metrics, &mut acc.findings).await;
    }

    metrics
        .findings_emitted
        .add(u64::try_from(acc.findings.len()).unwrap_or(u64::MAX));
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(ScanReport::build(
        String::from(host),
        now_unix,
        elapsed_ms,
        metrics.snapshot(),
        acc.findings,
    ))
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
    let start = std::time::Instant::now();
    let metrics = ScanMetrics::new();
    let now_unix = Timestamp::now().as_second();
    let cache = DiskCertCache::new();

    metrics.wire_probes_run.increment();
    let wire =
        match probe_endpoint(target.addr, target.sni.as_deref(), target.protocol, timeout).await {
            Ok(outcome) => outcome,
            Err(err) => {
                metrics.wire_probes_failed.increment();
                return Err(err.into());
            },
        };

    let mut findings = Vec::new();
    if let Some(cert_path) = &target.expected_cert_path {
        let disk = cache.load_or_parse(cert_path, &metrics).await?;
        let path_str = cert_path.display().to_string();
        if wire.cert.sha256_der_hex != disk.leaf.sha256_der_hex {
            findings.push(build_wire_mismatch_finding(
                &wire, &disk.leaf, &path_str, None,
            ));
        }
    }

    if wire.incomplete_chain {
        findings.push(Finding {
            rule_id: std::borrow::Cow::Borrowed("NR007"),
            severity: Severity::Medium,
            summary: format!(
                "Live endpoint {} serves leaf without intermediate CA chain",
                wire.endpoint
            ),
            details: FindingKind::IncompleteCertChain {
                target: wire.endpoint.to_string(),
                chain_len: wire.cert.chain_len,
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from(
                    "Serve full certificate chain including intermediate CA certificates.",
                ),
            },
        });
    }

    let policy = needreload_domain::ExpiryPolicy::default();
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
                "Live cert on {} {} (life={} permille)",
                wire.endpoint, alert.label, alert.remaining_permille
            ),
            details: FindingKind::CertificateLifecycleAlert {
                target: wire.endpoint.to_string(),
                seconds_delta: alert.seconds_delta,
                remaining_permille: alert.remaining_permille,
                subject: wire.cert.subject,
            },
            process: None,
            remediation: RemediationAction::RenewCertificate {
                hint: Box::from("Renew certificate and reload serving daemon."),
            },
        });
    }

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(ScanReport::build(
        String::from(host),
        now_unix,
        elapsed_ms,
        metrics.snapshot(),
        findings,
    ))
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

#[derive(Default)]
struct ProcScanAccumulator {
    findings: Vec<Finding>,
    start_map: ProcessStartMap,
    tls_groups: HashSet<(u32, String)>,
    tls_pids: HashSet<u32>,
    cert_paths: BTreeSet<PathBuf>,
    key_paths: BTreeSet<PathBuf>,
    wire_candidates: Vec<CandidateWireCheck>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EnvSyncState {
    Synchronized,
    Drifted,
}

fn scan_proc_tree(
    cfg: &ScanConfig,
    socket_index: &HashMap<u64, TcpSocketEntry>,
    unit_by_name: &HashMap<String, needreload_linux::SystemdUnitEnvSpec>,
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

        let fd_snap = inspect_pid_fds(pid, &cfg.proc_root, metrics);
        let Some(proc_snap) = inspect_process_context(pid, &cfg.proc_root, fd_snap.total_open_fds)
        else {
            continue;
        };
        let ctx = proc_snap.ctx;
        record_worker_generation(&ctx, proc_snap.start_time_ticks, &mut acc.start_map);
        check_nofile_headroom(&ctx, &mut acc.findings);

        let env_state = check_systemd_env_drift(pid, cfg, &ctx, unit_by_name, &mut acc.findings);
        inspect_pid_mounts(pid, cfg, &ctx, metrics, &mut acc.findings);
        inspect_pid_secret_fds(
            &fd_snap,
            &ctx,
            cfg.probe_local_listeners,
            env_state,
            socket_index,
            acc,
        );
        inspect_pid_deleted_mmaps(pid, &cfg.proc_root, &ctx, &mut acc.findings);
    }
}

fn check_systemd_env_drift(
    pid: u32,
    cfg: &ScanConfig,
    ctx: &ProcessContext,
    unit_by_name: &HashMap<String, needreload_linux::SystemdUnitEnvSpec>,
    findings: &mut Vec<Finding>,
) -> EnvSyncState {
    let Some(unit_name) = &ctx.systemd_unit else {
        return EnvSyncState::Synchronized;
    };
    let Some(spec) = unit_by_name.get(unit_name) else {
        return EnvSyncState::Synchronized;
    };
    let Some(live_env) = read_proc_environ_digests(pid, &cfg.proc_root) else {
        return EnvSyncState::Synchronized;
    };
    let mut state = EnvSyncState::Synchronized;
    for drifted in compare_process_env_against_files(&live_env, spec) {
        state = EnvSyncState::Drifted;
        let env_file = drifted.env_file;
        let keys = drifted.drifted_keys;
        findings.push(Finding {
            rule_id: std::borrow::Cow::Borrowed("NR011"),
            severity: Severity::High,
            summary: format!(
                "PID {pid} ({unit_name}) environ diverged from EnvironmentFile {env_file} (keys: {})",
                keys.join(", ")
            ),
            details: FindingKind::EnvironmentFileDrift {
                unit: unit_name.clone(),
                env_file,
                drifted_keys: keys,
            },
            process: Some(ctx.clone()),
            remediation: RemediationAction::RestartProcessOrRecreateContainer {
                hint: Box::from(format!(
                    "daemon-reload/SIGHUP cannot update env! Run: systemctl restart {unit_name}"
                )),
            },
        });
    }
    state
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
    let pid_dir = cfg.proc_root.join(pid.to_string());
    let Ok(bytes) = read_bounded_nofollow(&pid_dir.join("mountinfo"), 2 * 1024 * 1024) else {
        return;
    };
    let entries = parse_mountinfo_bytes(&bytes);
    metrics
        .mounts_inspected
        .add(u64::try_from(entries.len()).unwrap_or(u64::MAX));

    let proc_root_dir = pid_dir.join("root");
    for entry in entries {
        if let Some(ev) = check_mount_drift(&entry, &proc_root_dir, &cfg.host_fs_prefix) {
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
    probe_local: bool,
    env_state: EnvSyncState,
    socket_index: &HashMap<u64, TcpSocketEntry>,
    acc: &mut ProcScanAccumulator,
) {
    let net_summary = summarize_process_sockets(&fd_snap.socket_inodes, socket_index);
    let holds_tls_material = fd_snap
        .secret_fds
        .iter()
        .any(|sfd| is_cert_extension(&sfd.path) || is_key_extension(&sfd.path))
        || net_summary
            .listening
            .iter()
            .any(|sock| is_standard_tls_port(sock.addr.port()));
    if holds_tls_material {
        acc.tls_pids.insert(ctx.pid);
        if ctx.ppid > 2 && !ctx.comm.is_empty() {
            acc.tls_groups.insert((ctx.ppid, ctx.comm.clone()));
        }
    }
    let mut primary_cert: Option<PathBuf> = None;

    for sfd in &fd_snap.secret_fds {
        let path = PathBuf::from(&sfd.path);
        if is_cert_extension(&sfd.path) {
            acc.cert_paths.insert(path.clone());
            if primary_cert.is_none() {
                primary_cert = Some(path);
            }
        } else if is_key_extension(&sfd.path) {
            acc.key_paths.insert(path);
        }

        classify_fd_drift(sfd, ctx, &mut acc.findings);
        maybe_flag_pool_staleness(
            sfd,
            ctx,
            net_summary.established_connections,
            env_state,
            &mut acc.findings,
        );
    }

    if probe_local && let Some(cert_p) = primary_cert {
        for sock in net_summary.listening {
            acc.wire_candidates.push(CandidateWireCheck {
                target: WireTargetSpec {
                    addr: sock.addr,
                    sni: None,
                    expected_cert_path: Some(cert_p.clone()),
                    protocol: WireProtocol::Auto,
                },
                process: Some(ctx.clone()),
                strict_tls_expected: is_standard_tls_port(sock.addr.port()),
            });
        }
    }
}

fn classify_fd_drift(
    sfd: &needreload_linux::OpenSecretFd,
    ctx: &ProcessContext,
    findings: &mut Vec<Finding>,
) {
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
    }
}

fn maybe_flag_pool_staleness(
    sfd: &needreload_linux::OpenSecretFd,
    ctx: &ProcessContext,
    established_connections: usize,
    env_state: EnvSyncState,
    findings: &mut Vec<Finding>,
) {
    let mutated_after_open = sfd
        .disk_mtime_secs
        .is_some_and(|dm| dm > sfd.open_mtime_secs);
    if established_connections > 0 && (env_state == EnvSyncState::Drifted || mutated_after_open) {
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

fn collect_extra_cert_paths(paths: &[PathBuf], cert_paths: &mut BTreeSet<PathBuf>) {
    for path in paths {
        if path.is_file() {
            cert_paths.insert(path.clone());
        } else if path.is_dir()
            && let Ok(entries) = fs::read_dir(path)
        {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() && is_cert_extension(&p.to_string_lossy()) {
                    cert_paths.insert(p);
                }
            }
        }
    }
}

async fn audit_cert_files(
    cert_paths: &BTreeSet<PathBuf>,
    cache: &DiskCertCache,
    cfg: &ScanConfig,
    now_unix: i64,
    metrics: &ScanMetrics,
    findings: &mut Vec<Finding>,
) {
    for path in cert_paths {
        let Ok(bundle) = cache.load_or_parse(path, metrics).await else {
            continue;
        };
        let path_str = path.display().to_string();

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
                    "Disk certificate {path_str} {} (life={} permille)",
                    alert.label, alert.remaining_permille
                ),
                details: FindingKind::CertificateLifecycleAlert {
                    target: path_str,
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
    }
}

fn audit_key_files(key_paths: &BTreeSet<PathBuf>, findings: &mut Vec<Finding>) {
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

async fn run_wire_probes(
    candidates: Vec<CandidateWireCheck>,
    cfg: &ScanConfig,
    cache: &Arc<DiskCertCache>,
    now_unix: i64,
    metrics: &Arc<ScanMetrics>,
) -> Vec<Finding> {
    let conc = cfg.max_concurrency.max(1);
    let sem = Arc::new(Semaphore::new(conc));
    let mut set = JoinSet::new();

    for item in candidates {
        let permit_sem = Arc::clone(&sem);
        let probe_cache = Arc::clone(cache);
        let probe_metrics = Arc::clone(metrics);
        let probe_timeout = cfg.probe_timeout;
        let policy = cfg.expiry_policy;

        set.spawn(async move {
            let Ok(_permit) = permit_sem.acquire_owned().await else {
                return Vec::new();
            };
            probe_single_candidate(
                item,
                &probe_cache,
                probe_timeout,
                policy,
                now_unix,
                &probe_metrics,
            )
            .await
        });
    }

    let mut collected = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(mut part) = res {
            collected.append(&mut part);
        }
    }
    collected
}

async fn probe_single_candidate(
    item: CandidateWireCheck,
    cache: &DiskCertCache,
    probe_timeout: Duration,
    policy: needreload_domain::ExpiryPolicy,
    now_unix: i64,
    metrics: &ScanMetrics,
) -> Vec<Finding> {
    metrics.wire_probes_run.increment();
    let wire = match probe_endpoint(
        item.target.addr,
        item.target.sni.as_deref(),
        item.target.protocol,
        probe_timeout,
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            metrics.wire_probes_failed.increment();
            if item.strict_tls_expected {
                return vec![Finding {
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
                        hint: Box::from("Inspect listener health and TLS handshake configuration."),
                    },
                }];
            }
            return Vec::new();
        },
    };

    let mut out = Vec::new();
    if let Some(disk_path) = &item.target.expected_cert_path
        && let Ok(disk_bundle) = cache.load_or_parse(disk_path, metrics).await
        && wire.cert.sha256_der_hex != disk_bundle.leaf.sha256_der_hex
    {
        out.push(build_wire_mismatch_finding(
            &wire,
            &disk_bundle.leaf,
            &disk_path.display().to_string(),
            item.process,
        ));
    }

    let status = policy.evaluate(
        wire.cert.not_before_unix,
        wire.cert.not_after_unix,
        now_unix,
    );
    if let Some(alert) = expiry_to_finding_fields(status) {
        out.push(Finding {
            rule_id: std::borrow::Cow::Borrowed("NR015"),
            severity: alert.severity,
            summary: format!(
                "Wire endpoint {} cert {} (life={} permille)",
                wire.endpoint, alert.label, alert.remaining_permille
            ),
            details: FindingKind::CertificateLifecycleAlert {
                target: wire.endpoint.to_string(),
                seconds_delta: alert.seconds_delta,
                remaining_permille: alert.remaining_permille,
                subject: wire.cert.subject,
            },
            process: None,
            remediation: RemediationAction::RenewCertificate {
                hint: Box::from("Renew and reload live serving daemon."),
            },
        });
    }
    out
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
            && (meta.mode() & 0o077) != 0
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
        443 | 465 | 636 | 993 | 995 | 6379 | 6443 | 8443 | 10250
    )
}

#[inline]
fn short_hex(s: &str) -> &str {
    s.get(..12).unwrap_or(s)
}
