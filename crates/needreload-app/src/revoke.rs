//! Zero-Knowledge `safe-to-revoke` gate checking live processes, `systemd` `EnvironmentFile`s,
//! explicit config paths, and dormant scheduled `cron`/timer jobs before API key revocation.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

use jiff::Timestamp;
use needreload_domain::{
    Finding, FindingKind, RemediationAction, ScanMetrics, ScanReport, SecretNeedle, Severity,
    VerifiedDigest,
};
use needreload_linux::{
    environ::{scan_proc_environ_for_secret, scan_systemd_unit_specs, scan_unit_for_secret},
    extract_file_meta, inspect_pid_fds, inspect_process_context, read_bounded_nofollow,
    read_bounded_proc_fd, scan_scheduled_jobs,
};

use crate::error::AppResult;

const MAX_CONFIG_SCAN_BYTES: usize = 256 * 1024;

/// Configuration for `needreload revoke-check` (deliberately non-Clone to avoid duplicating secret
/// guards).
#[derive(Debug)]
pub struct RevokeCheckConfig {
    /// Linux `/proc` mount point.
    pub proc_root: PathBuf,
    /// `systemd` directories checked for active `EnvironmentFile=` bindings.
    pub systemd_dirs: Vec<PathBuf>,
    /// `cron` files/directories checked for dormant batch consumers.
    pub cron_roots: Vec<PathBuf>,
    /// Additional config files or directories to scan directly.
    pub scan_paths: Vec<PathBuf>,
    /// Validated zero-knowledge or zeroizing secret matcher.
    pub needle: SecretNeedle<VerifiedDigest>,
}

/// Checks whether ANY active process, `systemd` env file, config artifact, or dormant cron job
/// still carries `cfg.needle`. Returns `recommended_exit_code() == 2` when UNSAFE to revoke.
///
/// # Errors
/// Returns [`crate::AppError`] only on fatal configuration/traversal errors.
pub fn run_revoke_check(cfg: &RevokeCheckConfig, host: &str) -> AppResult<ScanReport> {
    let start = std::time::Instant::now();
    let metrics = ScanMetrics::new();
    let now_unix = Timestamp::now().as_second();
    let prefix = cfg.needle.redacted_prefix_hex();

    let mut findings = Vec::new();
    scan_live_processes_for_secret(cfg, &prefix, &metrics, &mut findings);
    scan_systemd_units_for_secret(cfg, &prefix, &mut findings);
    scan_dormant_jobs_for_secret(cfg, &prefix, &metrics, &mut findings);
    scan_explicit_paths_for_secret(cfg, &prefix, &mut findings);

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

fn scan_live_processes_for_secret(
    cfg: &RevokeCheckConfig,
    prefix: &str,
    metrics: &ScanMetrics,
    findings: &mut Vec<Finding>,
) {
    let Ok(entries) = fs::read_dir(&cfg.proc_root) else {
        return;
    };
    let self_pid = std::process::id();

    let mut inode_cache = HashMap::new();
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

        let env_keys = scan_proc_environ_for_secret(pid, &cfg.proc_root, &cfg.needle);
        let fd_snap = inspect_pid_fds(pid, &cfg.proc_root, metrics);
        let proc_ctx = inspect_process_context(pid, &cfg.proc_root, fd_snap.total_open_fds)
            .map(|snap| snap.ctx);

        for key_name in env_keys {
            let target_hint = proc_ctx
                .as_ref()
                .and_then(|c| c.systemd_unit.as_deref().or(c.container_id.as_deref()))
                .unwrap_or("process");
            findings.push(Finding {
                rule_id: std::borrow::Cow::Borrowed("NR014"),
                severity: Severity::Critical,
                summary: format!(
                    "DO NOT REVOKE ({prefix}..): PID {pid} ({target_hint}) holds compromised secret in environ key {key_name}"
                ),
                details: FindingKind::RevokedSecretInUse {
                    digest_prefix: String::from(prefix),
                    location: format!("proc:{pid}:environ:{key_name}"),
                },
                process: proc_ctx.clone(),
                remediation: RemediationAction::BlockRevocationUntilDrained {
                    hint: Box::from(format!(
                        "Rotate & restart PID {pid} ({target_hint}) so env key {key_name} drops secret before revoking."
                    )),
                },
            });
        }

        check_open_secret_fds(
            pid,
            cfg,
            &fd_snap,
            &mut FdScanContext {
                prefix,
                metrics,
                proc_ctx: proc_ctx.as_ref(),
                inode_cache: &mut inode_cache,
            },
            findings,
        );
    }
}

struct FdScanContext<'a> {
    prefix: &'a str,
    metrics: &'a ScanMetrics,
    proc_ctx: Option<&'a needreload_domain::ProcessContext>,
    inode_cache: &'a mut HashMap<(u64, u64), bool>,
}

fn check_open_secret_fds(
    pid: u32,
    cfg: &RevokeCheckConfig,
    fd_snap: &needreload_linux::OpenFdSnapshot,
    ctx: &mut FdScanContext<'_>,
    findings: &mut Vec<Finding>,
) {
    for secret_fd in &fd_snap.secret_fds {
        let fd_path = cfg
            .proc_root
            .join(pid.to_string())
            .join("fd")
            .join(secret_fd.fd.to_string());
        if fd_contains_secret(&fd_path, &cfg.needle, ctx.metrics, ctx.inode_cache) {
            findings.push(Finding {
                rule_id: std::borrow::Cow::Borrowed("NR014"),
                severity: Severity::Critical,
                summary: format!(
                    "DO NOT REVOKE ({prefix}..): PID {pid} holds open fd={} ({}) containing secret",
                    secret_fd.fd,
                    secret_fd.path,
                    prefix = ctx.prefix,
                ),
                details: FindingKind::RevokedSecretInUse {
                    digest_prefix: String::from(ctx.prefix),
                    location: format!("proc:{pid}:fd:{}:{}", secret_fd.fd, secret_fd.path),
                },
                process: ctx.proc_ctx.cloned(),
                remediation: RemediationAction::BlockRevocationUntilDrained {
                    hint: Box::from(format!(
                        "Update file {}, reload/restart PID {pid}, and re-verify before revoking.",
                        secret_fd.path
                    )),
                },
            });
        }
    }
}

fn fd_contains_secret(
    fd_path: &Path,
    needle: &SecretNeedle<VerifiedDigest>,
    metrics: &ScanMetrics,
    inode_cache: &mut HashMap<(u64, u64), bool>,
) -> bool {
    let Ok(meta) = fs::metadata(fd_path) else {
        return false;
    };
    let max_u64 = u64::try_from(MAX_CONFIG_SCAN_BYTES).unwrap_or(u64::MAX);
    if !meta.is_file() || meta.len() > max_u64 {
        return false;
    }
    let meta_fields = extract_file_meta(&meta);
    let key = (meta_fields.dev, meta_fields.ino);
    if let Some(&cached) = inode_cache.get(&key) {
        metrics.files_dedup_hits.increment();
        return cached;
    }
    let matched = read_bounded_proc_fd(fd_path, MAX_CONFIG_SCAN_BYTES).is_ok_and(|bytes| {
        metrics
            .files_read_bytes
            .add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        !scan_bytes_matches(needle, &bytes).is_empty()
    });
    inode_cache.insert(key, matched);
    matched
}

fn scan_systemd_units_for_secret(
    cfg: &RevokeCheckConfig,
    prefix: &str,
    findings: &mut Vec<Finding>,
) {
    let dir_refs: Vec<&Path> = cfg.systemd_dirs.iter().map(PathBuf::as_path).collect();
    let specs = scan_systemd_unit_specs(&dir_refs);
    for spec in specs {
        for env_file in &spec.env_files {
            for key in scan_unit_for_secret(env_file, &cfg.needle) {
                findings.push(Finding {
                    rule_id: std::borrow::Cow::Borrowed("NR014"),
                    severity: Severity::Critical,
                    summary: format!(
                        "DO NOT REVOKE ({prefix}..): unit {} EnvironmentFile {} key {key} still contains secret",
                        spec.unit_name,
                        env_file.display()
                    ),
                    details: FindingKind::RevokedSecretInUse {
                        digest_prefix: String::from(prefix),
                        location: format!("systemd:{}:{}:{key}", spec.unit_name, env_file.display()),
                    },
                    process: None,
                    remediation: RemediationAction::BlockRevocationUntilDrained {
                        hint: Box::from(format!(
                            "Update {} and restart {} before revoking old credential.",
                            env_file.display(),
                            spec.unit_name
                        )),
                    },
                });
            }
        }
    }
}

fn scan_dormant_jobs_for_secret(
    cfg: &RevokeCheckConfig,
    prefix: &str,
    metrics: &ScanMetrics,
    findings: &mut Vec<Finding>,
) {
    let cron_refs: Vec<&Path> = cfg.cron_roots.iter().map(PathBuf::as_path).collect();
    let sys_refs: Vec<&Path> = cfg.systemd_dirs.iter().map(PathBuf::as_path).collect();
    let jobs = scan_scheduled_jobs(&cron_refs, &sys_refs, Some(&cfg.needle), metrics);
    for job in jobs {
        for key in job.matched_secret_keys {
            findings.push(Finding {
                rule_id: std::borrow::Cow::Borrowed("NR014"),
                severity: Severity::Critical,
                summary: format!(
                    "DO NOT REVOKE ({prefix}..): dormant scheduled job in {} references {} (key {key})",
                    job.source_file, job.referenced_artifact
                ),
                details: FindingKind::RevokedSecretInUse {
                    digest_prefix: String::from(prefix),
                    location: format!("schedule:{}:{}:{key}", job.source_file, job.referenced_artifact),
                },
                process: None,
                remediation: RemediationAction::BlockRevocationUntilDrained {
                    hint: Box::from(format!(
                        "Dormant cron/timer {} still loads stale secret from {}; rotate before revocation!",
                        job.source_file, job.referenced_artifact
                    )),
                },
            });
        }
    }
}

fn scan_explicit_paths_for_secret(
    cfg: &RevokeCheckConfig,
    prefix: &str,
    findings: &mut Vec<Finding>,
) {
    for path in &cfg.scan_paths {
        walk_path_for_secret(path, &cfg.needle, prefix, findings, 0);
    }
}

fn walk_path_for_secret(
    path: &Path,
    needle: &SecretNeedle<VerifiedDigest>,
    prefix: &str,
    findings: &mut Vec<Finding>,
    depth: u8,
) {
    if depth > 6 {
        return;
    }
    if path.is_file() {
        if let Ok(bytes) = read_bounded_nofollow(path, MAX_CONFIG_SCAN_BYTES)
            && !scan_bytes_matches(needle, &bytes).is_empty()
        {
            findings.push(Finding {
                rule_id: std::borrow::Cow::Borrowed("NR014"),
                severity: Severity::Critical,
                summary: format!(
                    "DO NOT REVOKE ({prefix}..): config file {} still contains secret",
                    path.display()
                ),
                details: FindingKind::RevokedSecretInUse {
                    digest_prefix: String::from(prefix),
                    location: path.display().to_string(),
                },
                process: None,
                remediation: RemediationAction::BlockRevocationUntilDrained {
                    hint: Box::from(format!(
                        "Remove or rotate credential inside {} before revoking.",
                        path.display()
                    )),
                },
            });
        }
        return;
    }

    if path.is_dir()
        && let Ok(entries) = fs::read_dir(path)
    {
        for entry in entries.flatten() {
            walk_path_for_secret(
                &entry.path(),
                needle,
                prefix,
                findings,
                depth.saturating_add(1),
            );
        }
    }
}

fn scan_bytes_matches(needle: &SecretNeedle<VerifiedDigest>, bytes: &[u8]) -> Vec<&'static str> {
    if needle.matches_blob_or_line(bytes) {
        return vec!["RAW_FILE"];
    }
    // Cleartext matching inspects every sliding window of `bytes`; subslices cannot match if
    // `bytes` did not.
    if needle.has_cleartext() {
        return Vec::new();
    }
    for line in bytes.split(|&b| b == b'\n') {
        let trimmed = trim_ws(line);
        if trimmed.is_empty() || trimmed.first() == Some(&b'#') {
            continue;
        }
        if needle.matches_value(trimmed) {
            return vec!["LINE"];
        }
        if let Some(eq_idx) = trimmed.iter().position(|&b| b == b'=')
            && let Some(rhs) = trimmed.get(eq_idx.saturating_add(1)..)
        {
            let clean_rhs = strip_quotes(trim_ws(rhs));
            if needle.matches_value(clean_rhs) {
                return vec!["ENV_KEY"];
            }
        }
    }
    Vec::new()
}

#[inline]
const fn trim_ws(mut b: &[u8]) -> &[u8] {
    while let Some((&f, rest)) = b.split_first() {
        if matches!(f, b' ' | b'\t' | b'\r') {
            b = rest;
        } else {
            break;
        }
    }
    while let Some((&l, rest)) = b.split_last() {
        if matches!(l, b' ' | b'\t' | b'\r') {
            b = rest;
        } else {
            break;
        }
    }
    b
}

#[inline]
fn strip_quotes(b: &[u8]) -> &[u8] {
    if b.len() >= 2
        && ((b.first() == Some(&b'"') && b.last() == Some(&b'"'))
            || (b.first() == Some(&b'\'') && b.last() == Some(&b'\'')))
    {
        return b.get(1..b.len().saturating_sub(1)).unwrap_or(b);
    }
    b
}
