//! Strongly typed application configuration (`Parse, Don't Validate`).

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use needreload_domain::ExpiryPolicy;
use needreload_tls::{ClientAuthSpec, WireProtocol};
use zeroize::Zeroizing;

/// Target service profile used during `preflight` checks to catch daemon-specific reload traps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServiceMode {
    /// Standard TLS/config consumer rules.
    #[default]
    Generic,
    /// PostgreSQL (`chmod 600` strict key enforcement + encrypted passphrase reload warning).
    Postgresql,
    /// Nginx (`RLIMIT_NOFILE` sensitivity + master/worker draining check).
    Nginx,
    /// Redis / Valkey (chain completeness `#7303` + encrypted key incompatibility).
    Redis,
    /// Envoy proxy (disk bundle integrity & chain completeness).
    Envoy,
    /// Apache Kafka / JVM (`JKS`/`PKCS12` key/chain completeness checks).
    Kafka,
    /// HAProxy (requires full-chain leaf+key bundle compatibility & strict key permissions).
    Haproxy,
}

/// Explicit socket + optional disk cert expectation configured by operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireTargetSpec {
    /// Target host:port socket address.
    pub addr: SocketAddr,
    /// Optional SNI hostname for multi-domain virtual hosts.
    pub sni: Option<String>,
    /// Optional path to expected on-disk leaf/fullchain PEM certificate.
    pub expected_cert_path: Option<PathBuf>,
    /// Wire negotiation protocol.
    pub protocol: WireProtocol,
    /// Optional mTLS client certificate + key for authenticating against client-auth-gated
    /// listeners.
    pub client_auth: Option<ClientAuthSpec>,
}

/// Runtime parameters governing `needreload scan`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent runtime scan feature flags (local wire, cron, truststore anchors)"
)]
pub struct ScanConfig {
    /// Root path to Linux `procfs` (default `/proc`).
    pub proc_root: PathBuf,
    /// Host filesystem prefix used when comparing container bind mounts (default `/`).
    pub host_fs_prefix: PathBuf,
    /// Directories scanned for `systemd` `.service` units and `.d/*.conf` drop-ins.
    pub systemd_dirs: Vec<PathBuf>,
    /// Files or directories scanned for dormant `cron` jobs.
    pub cron_roots: Vec<PathBuf>,
    /// Additional explicit TLS certificate paths to audit directly on disk.
    pub extra_cert_paths: Vec<PathBuf>,
    /// Additional explicit wire socket probes + disk comparisons.
    pub extra_wire_targets: Vec<WireTargetSpec>,
    /// SC-081v3 relative & day-based expiration policy.
    pub expiry_policy: ExpiryPolicy,
    /// Per-socket connect + TLS handshake timeout.
    pub probe_timeout: Duration,
    /// Maximum concurrent async wire probes (`>= 1`).
    pub max_concurrency: usize,
    /// Whether to auto-probe local TLS-looking listening sockets discovered via
    /// `/proc/net/tcp{,6}`.
    pub probe_local_listeners: bool,
    /// Whether to scan dormant scheduled jobs (`cron` / `systemd.timer`).
    pub include_dormant_jobs: bool,
    /// Directories scanned for OpenSSH host/CA certificates (`*-cert.pub`, `NR019`).
    pub ssh_dirs: Vec<PathBuf>,
    /// Maximum age in seconds before an unrotated TLS session ticket encryption key (`NR017`)
    /// compromises Forward Secrecy (default 7 days).
    pub ticket_key_max_age_secs: u64,
    /// Optional passphrases used when inspecting encrypted `PKCS#12` (`.p12`/`.pfx`) archives.
    pub keystore_passwords: Vec<Zeroizing<String>>,
    /// Whether to inspect system CA anchor directories vs compiled CA bundles (`NR021`).
    pub check_truststore_anchors: bool,
    /// Maximum SAN-derived SNI virtual-host probes expanded per listening socket (`0` disables).
    pub max_sni_probes_per_listener: usize,
    /// Explicit kubeconfig or Kubernetes Secret/Webhook YAML paths to audit directly.
    pub kube_paths: Vec<PathBuf>,
    /// Auto-discover standard `/etc/kubernetes/*.conf` and `~/.kube/config` on native hosts.
    pub audit_kubeconfigs: bool,
    /// Audit live Kubernetes cluster resources (`Secrets`, `ConfigMaps`, `Webhooks`,
    /// `APIServices`, `CRDs`) over the Kubernetes REST API (`--k8s-api`).
    pub k8s_api: bool,
    /// Optional explicit kubeconfig path overriding In-Cluster `ServiceAccount` / default config.
    pub k8s_kubeconfig: Option<PathBuf>,
    /// Optional Kubernetes namespaces filter (empty scans all namespaces cluster-wide).
    pub k8s_namespaces: Vec<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
            host_fs_prefix: PathBuf::from("/"),
            systemd_dirs: vec![
                PathBuf::from("/etc/systemd/system"),
                PathBuf::from("/lib/systemd/system"),
                PathBuf::from("/usr/lib/systemd/system"),
            ],
            cron_roots: vec![
                PathBuf::from("/etc/crontab"),
                PathBuf::from("/etc/cron.d"),
                PathBuf::from("/var/spool/cron/crontabs"),
            ],
            extra_cert_paths: Vec::new(),
            extra_wire_targets: Vec::new(),
            expiry_policy: ExpiryPolicy::default(),
            probe_timeout: Duration::from_millis(1500),
            max_concurrency: 16,
            probe_local_listeners: true,
            include_dormant_jobs: true,
            ssh_dirs: vec![PathBuf::from("/etc/ssh")],
            ticket_key_max_age_secs: 7 * 86_400,
            keystore_passwords: Vec::new(),
            check_truststore_anchors: true,
            max_sni_probes_per_listener: 8,
            kube_paths: Vec::new(),
            audit_kubeconfigs: true,
            k8s_api: false,
            k8s_kubeconfig: None,
            k8s_namespaces: Vec::new(),
        }
    }
}

/// Configuration for `needreload preflight`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightConfig {
    /// Certificate bundle PEM/DER path.
    pub cert_path: PathBuf,
    /// Private key PEM/DER path.
    pub key_path: PathBuf,
    /// Optional CA bundle PEM/DER path to verify cryptographic issuer signature.
    pub ca_path: Option<PathBuf>,
    /// Optional UID expected to read the private key (worker/daemon UID).
    pub expected_owner_uid: Option<u32>,
    /// Service-specific reload semantics check.
    pub service_mode: ServiceMode,
    /// SC-081v3 expiry policy.
    pub expiry_policy: ExpiryPolicy,
}

/// Configuration for `needreload serve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeConfig {
    /// TCP bind socket for `/metrics`, `/healthz`, and `/v1/report`.
    pub listen_addr: SocketAddr,
    /// Refresh scan cadence.
    pub interval: Duration,
    /// Underlying scan settings.
    pub scan: ScanConfig,
}

/// Optional policy and trust controls for `needreload verify-wire`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerifyWireOptions {
    /// SC-081v3 expiry policy applied to leaf and intermediate certificates.
    pub expiry_policy: ExpiryPolicy,
    /// When `true`, additionally verify the presented chain against the host OS CA trust bundle.
    pub system_trust: bool,
}
