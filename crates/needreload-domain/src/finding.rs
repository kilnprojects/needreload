//! Canonical domain entities for drift findings, process context, remediations, and reports.

use alloc::{borrow::Cow, boxed::Box, string::String, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::metric::ScanStatsSnapshot;

/// Operational urgency classification aligned with SARIF & SRE triage pipelines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Immediate production breakage, active wire/disk TLS divergence, or unsafe secret revocation.
    Critical,
    /// Stale credential/env reload trap (`subPath`, bind mount, `EnvironmentFile`, expiring soon).
    High,
    /// Configuration hardening or impending renewal risk (`RLIMIT_NOFILE`, chain, perms, SC-081v3
    /// warn).
    Medium,
    /// Non-urgent hygiene note or informational drift signal.
    Low,
    /// Pure telemetry or baseline attestation.
    Info,
}

impl Severity {
    /// Static uppercase severity label suitable for terminal and OpenMetrics output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
            Self::Info => "INFO",
        }
    }

    /// Maps severity onto standard SARIF v2.1.0 `level` strings.
    #[must_use]
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low | Self::Info => "note",
        }
    }
}

/// Process and container runtime attribution resolved safely without executing target files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessContext {
    /// Linux process identifier (`/proc/<pid>`).
    pub pid: u32,
    /// Parent process identifier (`PPID`), useful for grouping master/worker trees like Nginx.
    pub ppid: u32,
    /// Effective UID owning the process.
    pub uid: u32,
    /// Effective GID owning the process.
    pub gid: u32,
    /// Kernel command name (`/proc/<pid>/comm`, max 15 chars).
    pub comm: String,
    /// Bounded sanitized executable or command line preview (no env/secret args leaked).
    pub cmdline_preview: String,
    /// Associated `systemd` unit extracted from `/proc/<pid>/cgroup`, if any.
    pub systemd_unit: Option<String>,
    /// Resolved container ID / pod UID from `/proc/<pid>/cgroup` or `mountinfo`, if any.
    pub container_id: Option<String>,
    /// Container runtime classification (`docker`, `containerd`, `crio`, `podman`, or host).
    pub runtime_kind: String,
    /// Process open file count vs `RLIMIT_NOFILE` soft cap `(open_fds, soft_limit)`.
    pub nofile_usage: Option<(u64, u64)>,
}

/// Minimal public X.509 metadata (zero private-key bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertIdentity {
    /// Subject distinguished name summary.
    pub subject: String,
    /// Issuer distinguished name summary.
    pub issuer: String,
    /// Hex-encoded X.509 serial number.
    pub serial_hex: String,
    /// Lowercase hex SHA-256 of the raw leaf DER certificate.
    pub sha256_der_hex: String,
    /// Lowercase hex SHA-256 of the `SubjectPublicKeyInfo` (SPKI) DER block.
    pub spki_sha256_hex: String,
    /// `NotBefore` UNIX timestamp in seconds.
    pub not_before_unix: i64,
    /// `NotAfter` UNIX timestamp in seconds.
    pub not_after_unix: i64,
    /// Number of certificates in chain served or bundled.
    pub chain_len: usize,
    /// Subject Alternative Names extracted from the leaf certificate.
    pub sans: Vec<String>,
}

/// Cryptographic proof of active TLS wire certificate diverging from disk certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireVsDiskEvidence {
    /// Socket address queried (`127.0.0.1:443`, `[::1]:5432`, etc.).
    pub endpoint: String,
    /// Wire protocol used (`tls`, `postgres_ssl`, `redis_tls`, `smtp_starttls`).
    pub protocol: String,
    /// Negotiated ALPN protocol if presented by server (`h2`, `http/1.1`, etc.).
    pub alpn: Option<String>,
    /// Disk certificate path matched to this service.
    pub disk_path: String,
    /// Identity of certificate served live over the socket.
    pub wire_cert: CertIdentity,
    /// Identity of certificate currently residing on disk.
    pub disk_cert: CertIdentity,
}

/// Evidence proving a Docker single-file bind mount or Kubernetes `subPath` froze on an old inode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountDriftEvidence {
    /// Mount destination path inside the process mount namespace.
    pub container_target_path: String,
    /// Backing mount root inside the host/source filesystem.
    pub mount_source_root: String,
    /// Device+inode currently visible inside `/proc/<pid>/root/<target>`.
    pub mounted_inode: u64,
    /// Current host/target symlink-resolved inode on disk, if accessible.
    pub host_current_inode: Option<u64>,
    /// `true` when path pattern matches Kubernetes `..data` / `..YYYY_` atomic secret writer.
    pub is_k8s_subpath: bool,
}

/// Exact prescriptive remediation command/action guaranteed to resolve the specific failure class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationAction {
    /// Standard config/TLS reload signal is safe and sufficient (`systemctl reload` / `SIGHUP`).
    ReloadProcess {
        /// Exact suggested command or signal hint.
        hint: Box<str>,
    },
    /// Reload (`SIGHUP`/`daemon-reload`) CANNOT fix this (`subPath`, bind mount, `EnvironmentFile`,
    /// frozen HTTP/2 gRPC channel, or PostgreSQL encrypted key without reload support); full
    /// process restart or container recreation is strictly mandatory.
    RestartProcessOrRecreateContainer {
        /// Why soft reload is provably insufficient + exact restart command.
        hint: Box<str>,
    },
    /// Abort credential revocation immediately until listed consumers cycle off the old version.
    BlockRevocationUntilDrained {
        /// Specific consumer identity and grace verification step.
        hint: Box<str>,
    },
    /// Fix pre-reload disk artifact mismatch, permissions, chain, or `RLIMIT_NOFILE` BEFORE reload!
    FixArtifactBeforeReload {
        /// Exact diagnostic step before sending reload signal.
        hint: Box<str>,
    },
    /// Rotate or renew certificate prior to SC-081v3 deadline.
    RenewCertificate {
        /// Renewal urgency summary.
        hint: Box<str>,
    },
}

/// Distinct root-cause taxonomy covering all production reload & secret-rotation traps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FindingKind {
    /// Open FD points to an unlinked/deleted certificate, private key, keystore, or secret file.
    DeletedFileDescriptor {
        /// Kernel path reported in `/proc/<pid>/fd` (trimmed of ` (deleted)`).
        path: String,
        /// Numeric file descriptor inside the process.
        fd: i32,
        /// Unlinked inode number.
        inode: u64,
    },
    /// Process holds an open FD or mmap pointing to an older inode than disk at the same path.
    StaleInodeOnDisk {
        /// Target file path on disk.
        path: String,
        /// Inode held by process.
        open_inode: u64,
        /// Current inode present on disk.
        disk_inode: u64,
    },
    /// Docker single-file bind mount or Kubernetes `subPath` pinned container on stale inode.
    ContainerBindMountFreeze(MountDriftEvidence),
    /// Active listener serves a different X.509 certificate SHA-256/serial than the disk file.
    WireDiskCertMismatch(Box<WireVsDiskEvidence>),
    /// On-disk certificate leaf public key does not match private key SPKI (split-rotation race).
    PartialRotationMismatch {
        /// Certificate path.
        cert_path: String,
        /// Private key path.
        key_path: String,
        /// Reason (`spki_mismatch`, `mtime_skew`, `parse_failure`).
        detail: String,
    },
    /// Passphrase-protected private key detected (PostgreSQL
    /// `ssl_passphrase_command_supports_reload` silent reload ignore trap, or daemon reload
    /// incompatibility).
    EncryptedKeyReloadTrap {
        /// Path to encrypted private key.
        key_path: String,
    },
    /// Non-self-signed certificate lacks intermediate CA certs (`redis#7303`, HAProxy/Nginx break).
    IncompleteCertChain {
        /// Certificate path or endpoint.
        target: String,
        /// Chain length observed.
        chain_len: usize,
    },
    /// Private key file has insecure permissions (`mode & 0o077 != 0`) or worker UID cannot read
    /// it.
    InvalidKeyPermissions {
        /// File path inspected.
        path: String,
        /// POSIX mode bits observed (`0o644`, etc.).
        mode: u32,
        /// Specific violation detail.
        detail: String,
    },
    /// Open FD count dangerously close to `RLIMIT_NOFILE` (Nginx silent reload failure vector).
    WorkerNofileExhaustion {
        /// Current open FDs.
        open_fds: u64,
        /// Process soft FD limit.
        soft_limit: u64,
    },
    /// Multiple worker generations running side-by-side (draining workers still serving old certs).
    StaleDrainingWorkers {
        /// Parent master PID.
        master_pid: u32,
        /// Comma/list summary of older worker PIDs.
        stale_worker_pids: Vec<u32>,
    },
    /// `systemd` `EnvironmentFile=` on disk diverged from live process `/proc/<pid>/environ`.
    EnvironmentFileDrift {
        /// `systemd` unit name.
        unit: String,
        /// Path to `EnvironmentFile=`.
        env_file: String,
        /// Variable names whose SHA-256 digests differ or are missing in live process (no secret
        /// values).
        drifted_keys: Vec<String>,
    },
    /// Active upstream TCP connections opened before latest secret/cert modification on disk.
    ConnectionPoolStaleRisk {
        /// Target file mutated after process startup/pool establishment.
        secret_path: String,
        /// Number of established TCP connections held by this process.
        established_sockets: usize,
    },
    /// Dormant `cron` or `systemd.timer` unit references expiring/stale credential artifact.
    DormantScheduledConsumer {
        /// Cron line or timer unit identifier.
        schedule_source: String,
        /// Path or env file referenced by scheduled command.
        referenced_artifact: String,
    },
    /// Compromised/rotated secret digest is still actively loaded or referenced in target location.
    RevokedSecretInUse {
        /// Redacted SHA-256 prefix (never plaintext secret).
        digest_prefix: String,
        /// Location description (env key, FD path, or dormant unit — never secret value).
        location: String,
    },
    /// Certificate expired, not yet valid, or inside critical/warn SC-081v3 lifetime window.
    CertificateLifecycleAlert {
        /// Target path or socket endpoint.
        target: String,
        /// Seconds remaining (or overdue if expired/negative marker).
        seconds_delta: i64,
        /// Remaining lifetime permille (`0..=1000`).
        remaining_permille: u16,
        /// Subject summary.
        subject: String,
    },
    /// TLS listener staples an expired, soon-expiring, or stale OCSP response (`NR016`).
    StaleOcspStaple {
        /// Socket endpoint stapling the OCSP response.
        endpoint: String,
        /// `thisUpdate` UNIX timestamp seconds from the stapled OCSP response.
        this_update_unix: i64,
        /// Optional `nextUpdate` UNIX timestamp seconds from the stapled OCSP response.
        next_update_unix: Option<i64>,
        /// Seconds remaining until `nextUpdate` (negative when already expired).
        seconds_delta: i64,
    },
    /// TLS session ticket encryption key (`STEK`) is over-permissive, malformed, or unrotated (`NR017`).
    StaleSessionTicketKey {
        /// Session ticket key path.
        path: String,
        /// Age since last file modification in seconds.
        age_secs: u64,
        /// POSIX mode bits.
        mode: u32,
        /// Reason marker (`unsafe_permissions`, `invalid_key_length`, `stale_forward_secrecy`).
        detail: String,
    },
    /// X.509 CRL or mTLS truststore has expired, is expiring soon, or is invalid (`NR018`).
    StaleCrlOrTruststore {
        /// Disk CRL or truststore path.
        path: String,
        /// Seconds until `nextUpdate` (negative when overdue).
        seconds_delta: i64,
        /// Issuer distinguished name summary.
        issuer: String,
        /// Reason marker (`crl_expired`, `crl_expiring_soon`, `crl_missing_next_update`).
        detail: String,
    },
    /// OpenSSH host/user/CA certificate expired, not yet valid, or near expiry (`NR019`).
    SshCertificateAlert {
        /// Certificate path (`*-cert.pub`).
        path: String,
        /// OpenSSH certificate key identifier.
        key_id: String,
        /// Seconds remaining until `valid_before` (negative when expired).
        seconds_delta: i64,
        /// Alert marker (`expired`, `not_yet_valid`, `critical_window`, `warn_window`).
        detail: String,
    },
    /// Disk certificate, key, CRL, or SSH artifact changed after a read-and-close daemon booted (`NR020`).
    DiskArtifactMutatedAfterBoot {
        /// On-disk artifact path mutated after process start.
        path: String,
        /// Process start timestamp in UNIX seconds.
        process_started_unix: i64,
        /// Artifact modification timestamp in UNIX seconds.
        file_mtime_secs: i64,
        /// Correlation source (`cmdline`, `open_fd`, `ssh_host_cert`).
        detail: String,
    },
    /// System CA truststore bundle is older than local anchor files or updated after daemon boot (`NR021`).
    TruststoreAnchorDesync {
        /// Compiled truststore bundle or env-configured CA bundle path.
        bundle_path: String,
        /// Newer anchor certificate or source directory triggering desync.
        anchor_path: String,
        /// Reason marker (`uncompiled_ca_anchors` or `process_started_before_truststore_update`).
        detail: String,
    },
    /// Disjoint process lineages hold separate `LISTEN` sockets (`SO_REUSEPORT`/orphan master) on the same endpoint (`NR022`).
    OrphanedSocketListenerConflict {
        /// Contended IP:port endpoint (`0.0.0.0:443`, etc.).
        endpoint: String,
        /// Distinct competing master/daemon PIDs holding listening sockets on `endpoint`.
        pids: Vec<u32>,
        /// Distinct `/proc/net/tcp{,6}` socket inodes bound to `endpoint`.
        inodes: Vec<u64>,
    },
    /// Kubernetes projected `ServiceAccount` token or JWT/lease artifact expired or near expiry (`NR023`).
    ProjectedTokenOrLeaseAlert {
        /// Path to mounted JWT/token artifact.
        path: String,
        /// Seconds remaining until `exp` (negative when already expired).
        seconds_delta: i64,
        /// Issuer claim summary (non-secret metadata).
        issuer: String,
        /// Alert marker (`token_expired`, `token_expiring_soon`, `token_not_yet_valid`).
        detail: String,
    },
    /// Kubeconfig or Kubernetes YAML `Secret`/`ConfigMap`/`caBundle` embedded cert failure (`NR024`).
    KubeEmbeddedCertAlert {
        /// Kubeconfig or Kubernetes manifest file path.
        path: String,
        /// Embedded field path (`cluster/prod`, `webhook/validating`, `tls.crt`, etc.).
        field_key: String,
        /// Failure marker (`bad_base64`, `bad_pem`, `missing_referenced_file`).
        detail: String,
    },
}

/// Returns `true` when two live process contexts belong to the same master/worker supervision tree,
/// preventing false `NR022` alerts on `systemd` socket activation or `SO_REUSEPORT` sibling workers.
#[must_use]
pub fn same_socket_lineage(a: &ProcessContext, b: &ProcessContext) -> bool {
    if a.pid == b.pid {
        return true;
    }
    if a.ppid == b.pid || b.ppid == a.pid {
        return true;
    }
    a.ppid > 2 && a.ppid == b.ppid && a.comm == b.comm
}

/// Complete audit finding pairing root cause, process attribution, and safe remediation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Deterministic rule code (`NR001..NR024`) stable across CLI, SARIF, and OpenMetrics outputs.
    pub rule_id: Cow<'static, str>,
    /// Severity level determining exit code and alert routing.
    pub severity: Severity,
    /// Concise single-line human summary (safe to log; contains ZERO raw secrets).
    pub summary: String,
    /// Structured root-cause payload.
    pub details: FindingKind,
    /// Attributed OS process / container context, if bound to a live PID.
    pub process: Option<ProcessContext>,
    /// Deterministic remediation guarantee.
    pub remediation: RemediationAction,
}

/// High-level totals emitted alongside findings for instant CI/UI consumption.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReportSummary {
    /// Total findings across all severities.
    pub total: usize,
    /// Count of `Critical` findings.
    pub critical: usize,
    /// Count of `High` findings.
    pub high: usize,
    /// Count of `Medium` findings.
    pub medium: usize,
    /// Count of `Low` findings.
    pub low: usize,
    /// Count of `Info` findings.
    pub info: usize,
}

/// Non-secret observed X.509 certificate metadata exposed via JSON and Prometheus `/metrics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedCertTelemetry {
    /// Source category (`disk_pem`, `keystore`, `acme_json`, `kubeconfig`, `kube_yaml`, `wire`).
    pub source_kind: String,
    /// Artifact path, `path#alias`, `path:resolver:domain`, or socket endpoint.
    pub target: String,
    /// Distinguished subject summary.
    pub subject: String,
    /// Distinguished issuer summary.
    pub issuer: String,
    /// Lowercase hex X.509 serial number.
    pub serial_hex: String,
    /// Lowercase hex SHA-256 of leaf DER bytes.
    pub sha256_der_hex: String,
    /// Certificate `NotBefore` UNIX timestamp seconds.
    pub not_before_unix: i64,
    /// Certificate `NotAfter` UNIX timestamp seconds.
    pub not_after_unix: i64,
    /// Signed seconds until `NotAfter` (negative when expired).
    pub remaining_secs: i64,
}

/// Non-secret observed X.509 CRL metadata exposed via JSON and Prometheus `/metrics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedCrlTelemetry {
    /// File path or CRL Distribution Point URL.
    pub path: String,
    /// CRL issuer summary.
    pub issuer: String,
    /// `thisUpdate` UNIX timestamp seconds.
    pub this_update_unix: i64,
    /// Optional `nextUpdate` UNIX timestamp seconds.
    pub next_update_unix: Option<i64>,
    /// Seconds until `nextUpdate` (negative when stale).
    pub stale_in_secs: Option<i64>,
    /// Total revoked entries present in the CRL.
    pub revoked_count: usize,
}

/// Canonical scan result shared between CLI formatters, Prometheus/HTTP server, and future UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    /// Hostname reported by OS or configured target label.
    pub host: String,
    /// UNIX timestamp seconds when report was finalized.
    pub generated_at_unix: i64,
    /// Wall-clock scan duration in milliseconds.
    pub duration_ms: u64,
    /// Counters captured during scan.
    pub stats: ScanStatsSnapshot,
    /// Severity breakdown.
    pub summary: ReportSummary,
    /// Findings sorted deterministically (`Critical` -> `Info`).
    pub findings: Vec<Finding>,
    /// Observed X.509 certificate metadata for Grafana/Prometheus per-cert time-series.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_certs: Vec<ObservedCertTelemetry>,
    /// Observed X.509 CRL freshness metadata for Grafana/Prometheus `crl_*` time-series.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_crls: Vec<ObservedCrlTelemetry>,
}

impl ScanReport {
    /// Constructs a canonically sorted report and summarizes severity counts without panics.
    #[must_use]
    pub fn build(
        host: String,
        generated_at_unix: i64,
        duration_ms: u64,
        stats: ScanStatsSnapshot,
        mut findings: Vec<Finding>,
    ) -> Self {
        findings.sort_by(|a, b| {
            a.severity
                .cmp(&b.severity)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
                .then_with(|| {
                    let pid_a = a.process.as_ref().map_or(0, |p| p.pid);
                    let pid_b = b.process.as_ref().map_or(0, |p| p.pid);
                    pid_a.cmp(&pid_b)
                })
                .then_with(|| a.summary.cmp(&b.summary))
        });

        let mut summary = ReportSummary {
            total: findings.len(),
            ..ReportSummary::default()
        };
        for f in &findings {
            match f.severity {
                Severity::Critical => summary.critical = summary.critical.saturating_add(1),
                Severity::High => summary.high = summary.high.saturating_add(1),
                Severity::Medium => summary.medium = summary.medium.saturating_add(1),
                Severity::Low => summary.low = summary.low.saturating_add(1),
                Severity::Info => summary.info = summary.info.saturating_add(1),
            }
        }

        Self {
            host,
            generated_at_unix,
            duration_ms,
            stats,
            summary,
            findings,
            observed_certs: Vec::new(),
            observed_crls: Vec::new(),
        }
    }

    /// Attaches deduplicated certificate and CRL observability series for OpenMetrics/UI export.
    #[must_use]
    pub fn with_telemetry(
        mut self,
        observed_certs: Vec<ObservedCertTelemetry>,
        observed_crls: Vec<ObservedCrlTelemetry>,
    ) -> Self {
        self.observed_certs = observed_certs;
        self.observed_crls = observed_crls;
        self
    }

    /// Returns exit code `2` when reload/restart/revocation block is required, else `0`.
    #[must_use]
    pub const fn recommended_exit_code(&self) -> u8 {
        if self.summary.critical > 0 || self.summary.high > 0 {
            2
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_sorts_critical_first_and_computes_exit_codes() {
        let low = Finding {
            rule_id: Cow::Borrowed("NR010"),
            severity: Severity::Low,
            summary: String::from("low"),
            details: FindingKind::EncryptedKeyReloadTrap {
                key_path: String::from("/tmp/a.key"),
            },
            process: None,
            remediation: RemediationAction::FixArtifactBeforeReload {
                hint: Box::from("fix"),
            },
        };
        let high = Finding {
            rule_id: Cow::Borrowed("NR011"),
            severity: Severity::High,
            summary: String::from("high"),
            details: FindingKind::EncryptedKeyReloadTrap {
                key_path: String::from("/tmp/b.key"),
            },
            process: None,
            remediation: RemediationAction::ReloadProcess {
                hint: Box::from("reload"),
            },
        };
        let crit = Finding {
            rule_id: Cow::Borrowed("NR001"),
            severity: Severity::Critical,
            summary: String::from("crit"),
            details: FindingKind::DeletedFileDescriptor {
                path: String::from("/etc/ssl/cert.pem"),
                fd: 7,
                inode: 42,
            },
            process: None,
            remediation: RemediationAction::ReloadProcess {
                hint: Box::from("reload"),
            },
        };
        let report = ScanReport::build(
            String::from("node-1"),
            1_700_000_000,
            12,
            ScanStatsSnapshot::default(),
            alloc::vec![low.clone(), crit.clone(), crit],
        );
        assert_eq!(report.recommended_exit_code(), 2);
        assert_eq!(report.summary.total, 3);
        assert_eq!(report.summary.critical, 2);
        assert_eq!(report.summary.low, 1);
        assert_eq!(
            report.findings.first().map(|f| f.severity),
            Some(Severity::Critical)
        );

        let high_only = ScanReport::build(
            String::from("node-2"),
            1,
            1,
            ScanStatsSnapshot::default(),
            alloc::vec![high.clone(), high],
        );
        assert_eq!(high_only.recommended_exit_code(), 2);

        let low_only = ScanReport::build(
            String::from("node-3"),
            1,
            1,
            ScanStatsSnapshot::default(),
            alloc::vec![low],
        );
        assert_eq!(low_only.recommended_exit_code(), 0);
        assert_eq!(Severity::Critical.as_str(), "CRITICAL");
        assert_eq!(Severity::High.as_str(), "HIGH");
        assert_eq!(Severity::Medium.as_str(), "MEDIUM");
        assert_eq!(Severity::Low.as_str(), "LOW");
        assert_eq!(Severity::Info.as_str(), "INFO");
        assert_eq!(Severity::Medium.sarif_level(), "warning");
        assert_eq!(Severity::Info.sarif_level(), "note");
    }

    #[test]
    fn socket_lineage_allows_workers_and_flags_orphans() {
        let mk = |pid: u32, ppid: u32, comm: &str| ProcessContext {
            pid,
            ppid,
            uid: 0,
            gid: 0,
            comm: String::from(comm),
            cmdline_preview: String::new(),
            systemd_unit: None,
            container_id: None,
            runtime_kind: String::from("host"),
            nofile_usage: None,
        };
        let master = mk(100, 1, "nginx");
        let worker1 = mk(101, 100, "nginx");
        let worker2 = mk(102, 100, "nginx");
        let orphan = mk(55, 1, "nginx");
        assert!(same_socket_lineage(&master, &worker1));
        assert!(same_socket_lineage(&worker1, &worker2));
        assert!(!same_socket_lineage(&master, &orphan));
        assert!(!same_socket_lineage(&worker1, &orphan));
    }

    #[cfg(kani)]
    #[kani::proof]
    fn kani_socket_lineage_symmetry_and_worker_siblings() {
        let pid_a: u32 = kani::any();
        let ppid_a: u32 = kani::any();
        let pid_b: u32 = kani::any();
        let ppid_b: u32 = kani::any();
        let a = ProcessContext {
            pid: pid_a,
            ppid: ppid_a,
            uid: 0,
            gid: 0,
            comm: String::from("worker"),
            cmdline_preview: String::new(),
            systemd_unit: None,
            container_id: None,
            runtime_kind: String::from("host"),
            nofile_usage: None,
        };
        let b = ProcessContext {
            pid: pid_b,
            ppid: ppid_b,
            uid: 0,
            gid: 0,
            comm: String::from("worker"),
            cmdline_preview: String::new(),
            systemd_unit: None,
            container_id: None,
            runtime_kind: String::from("host"),
            nofile_usage: None,
        };
        assert!(same_socket_lineage(&a, &a));
        assert_eq!(same_socket_lineage(&a, &b), same_socket_lineage(&b, &a));
    }
}
