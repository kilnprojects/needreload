//! Strongly typed `clap` CLI definition for `needreload`.

use std::{net::SocketAddr, path::PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};
use needreload_app::{ServiceMode, WireTargetSpec};
use needreload_tls::WireProtocol;

/// Exit codes documented for CI/CD and incident automation pipelines:
/// - `0`: Clean / Safe to revoke.
/// - `1`: Operational/argument failure.
/// - `2`: Actionable reload/restart required OR secret still in use (`DO NOT REVOKE`).
#[derive(Debug, Parser)]
#[command(
    name = "needreload",
    version,
    about = "The missing `needrestart` for TLS certificates, API keys, bind mounts, and live sockets"
)]
pub(crate) struct Cli {
    /// Increase structured diagnostic logging to stderr (`info` / `debug`).
    #[arg(short, long, global = true, default_value_t = false)]
    pub verbose: bool,

    /// Command to execute.
    #[command(subcommand)]
    pub command: Commands,
}

/// Supported CLI output encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub(crate) enum OutputFormat {
    /// Human-readable color/status table with exact remediations.
    #[default]
    Table,
    /// Structured JSON (`ScanReport` or `DoctorReport`).
    Json,
    /// GitHub Code Scanning / SARIF v2.1.0 report.
    Sarif,
    /// Prometheus / OpenMetrics exposition format.
    #[value(alias = "openmetrics")]
    Metrics,
}

/// Wire protocol selector for active probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub(crate) enum CliWireProtocol {
    /// Infer by TCP port (`5432` Postgres, `25/587` SMTP, `143` IMAP, `389` LDAP, `3306` MySQL,
    /// otherwise raw TLS).
    #[default]
    Auto,
    /// Direct TLS (`HTTPS`, `gRPC/h2`, `Redis TLS`, `Kafka SSL`, `etcd`, `kubelet`).
    Tls,
    /// PostgreSQL `SSLRequest` preamble -> TLS upgrade.
    Postgres,
    /// Redis / Valkey TLS handshake.
    Redis,
    /// SMTP `EHLO` + `STARTTLS` upgrade.
    Smtp,
    /// IMAP `a001 STARTTLS` upgrade (`143`).
    Imap,
    /// `LDAPv3` `StartTLS` extended request (`389`).
    Ldap,
    /// MySQL/MariaDB `CLIENT_SSL` upgrade (`3306`).
    Mysql,
}

impl From<CliWireProtocol> for WireProtocol {
    fn from(value: CliWireProtocol) -> Self {
        match value {
            CliWireProtocol::Auto => Self::Auto,
            CliWireProtocol::Tls | CliWireProtocol::Redis => Self::RawTls,
            CliWireProtocol::Postgres => Self::PostgresSslRequest,
            CliWireProtocol::Smtp => Self::SmtpStarttls,
            CliWireProtocol::Imap => Self::ImapStarttls,
            CliWireProtocol::Ldap => Self::LdapStarttls,
            CliWireProtocol::Mysql => Self::MysqlSsl,
        }
    }
}

/// Target daemon profile selector for `preflight`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub(crate) enum CliServiceMode {
    /// Generic TLS daemon checks.
    #[default]
    Generic,
    /// PostgreSQL strict key mode (`0600`) & encrypted key passphrase reload trap.
    Postgresql,
    /// Nginx `RLIMIT_NOFILE` & chain sensitivity.
    Nginx,
    /// Redis / Valkey chain completeness & encrypted-key traps.
    Redis,
    /// Envoy proxy static/SDS file bundle checks.
    Envoy,
    /// Apache Kafka keystore & chain checks.
    Kafka,
    /// HAProxy combined/fullchain PEM & reload safety checks.
    Haproxy,
}

impl From<CliServiceMode> for ServiceMode {
    fn from(value: CliServiceMode) -> Self {
        match value {
            CliServiceMode::Generic => Self::Generic,
            CliServiceMode::Postgresql => Self::Postgresql,
            CliServiceMode::Nginx => Self::Nginx,
            CliServiceMode::Redis => Self::Redis,
            CliServiceMode::Envoy => Self::Envoy,
            CliServiceMode::Kafka => Self::Kafka,
            CliServiceMode::Haproxy => Self::Haproxy,
        }
    }
}

/// Top-level `needreload` subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
    /// Full host/container audit across `/proc` FDs, `mountinfo` `subPath` bind mounts, `systemd`
    /// `EnvironmentFile`s, dormant cron jobs, and Disk-vs-Wire live TLS listeners.
    Scan(Box<ScanArgs>),

    /// Compare the live certificate presented on a network port against an on-disk PEM/DER file,
    /// SAN/SNI hostname, SC-081v3 expiry, intermediate chain, OCSP staple, and optional HTTP CRL
    /// CDP revocation (does not enforce OS CA trust so private/self-signed PKIs can be audited).
    VerifyWire(VerifyWireArgs),

    /// Validate cert/key SPKI match, CA signature, permissions, and daemon traps BEFORE `SIGHUP`.
    Preflight(PreflightArgs),

    /// Digest-only `safe-to-revoke` gate verifying whether any running PID, env file, or
    /// dormant scheduled cron job still references a compromised/rotated credential digest.
    RevokeCheck(RevokeCheckArgs),

    /// Run continuous low-overhead Prometheus `/metrics` & JSON `/v1/report` HTTP exporter.
    Serve(ServeArgs),

    /// Inspect Linux kernel capabilities (`CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH`) & namespaces.
    Doctor(DoctorArgs),
}

/// Arguments for `needreload scan`.
#[derive(Debug, Parser)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent CLI opt-out flags for clap (--no-local-wire, --no-cron, --no-ssh, --no-truststore)"
)]
pub(crate) struct ScanArgs {
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,

    /// Custom `/proc` path (e.g., `/host/proc` when running inside a sidecar/DaemonSet).
    #[arg(long, default_value = "/proc")]
    pub proc_root: PathBuf,

    /// Host root filesystem prefix when auditing container bind mounts from outside root.
    #[arg(long, default_value = "/")]
    pub host_prefix: PathBuf,

    /// Additional disk certificate files or directories to audit explicitly.
    #[arg(long = "cert", value_name = "PATH")]
    pub extra_certs: Vec<PathBuf>,

    /// Explicit wire target formatted as `ADDR:PORT` or `ADDR:PORT=/path/to/disk.crt`.
    #[arg(long = "wire", value_name = "ADDR[:PORT][=CERT_PATH]")]
    pub extra_wires: Vec<String>,

    /// Disable automatic discovery & TLS probing of local listening PID sockets.
    #[arg(long, default_value_t = false)]
    pub no_local_wire: bool,

    /// Skip scanning cron / systemd.timer units for dormant jobs.
    #[arg(long, default_value_t = false)]
    pub no_cron: bool,

    /// Directories scanned for OpenSSH `*-cert.pub` host/CA certificates (defaults to `/etc/ssh`
    /// on host `/proc`).
    #[arg(long = "ssh-dir", value_name = "PATH")]
    pub ssh_dirs: Vec<PathBuf>,

    /// Disable OpenSSH host/CA certificate audit (`NR019`).
    #[arg(long, default_value_t = false)]
    pub no_ssh: bool,

    /// Shared `SC-081v3` fixed-day and bounded proportional expiry thresholds (`NR015`).
    #[command(flatten)]
    pub expiry: ExpiryThresholdArgs,

    /// Wire probe timeout in milliseconds.
    #[arg(long, visible_alias = "wire-timeout-ms", default_value_t = 1500)]
    pub timeout_ms: u64,

    /// Optional passphrase(s) to decrypt password-protected PKCS#12 (`.p12`/`.pfx`) archives.
    #[arg(long = "keystore-pass", value_name = "PASS")]
    pub keystore_passwords: Vec<String>,

    /// Files containing passphrases (newline-delimited) for PKCS#12 archives without CLI leakage.
    #[arg(long = "keystore-pass-file", value_name = "PATH")]
    pub keystore_pass_files: Vec<PathBuf>,

    /// Disable system CA truststore anchor desync check (`NR021`).
    #[arg(long, default_value_t = false)]
    pub no_truststore: bool,

    /// Maximum SAN-derived SNI virtual-host probes expanded per TLS listener (`0` disables).
    #[arg(long, default_value_t = 8)]
    pub max_sni_probes: usize,

    /// Explicit kubeconfig or Kubernetes Secret/Webhook YAML files to audit (`NR015`, `NR024`).
    #[arg(long = "kubeconfig", value_name = "PATH")]
    pub kubeconfigs: Vec<PathBuf>,

    /// Disable automatic discovery of `/etc/kubernetes/*.conf` and `~/.kube/config`.
    #[arg(long, default_value_t = false)]
    pub no_kubeconfig: bool,

    /// Audit live Kubernetes cluster `Secrets`, `ConfigMaps`, `Webhooks`, `APIServices`, and
    /// `CRD` `caBundle`s via Kubernetes HTTPS REST API.
    #[arg(long, default_value_t = false)]
    pub k8s_api: bool,

    /// Explicit kubeconfig path for `--k8s-api` (defaults to In-Cluster `ServiceAccount`,
    /// `KUBECONFIG`, or `~/.kube/config`).
    #[arg(long, value_name = "PATH")]
    pub k8s_kubeconfig: Option<PathBuf>,

    /// Filter `--k8s-api` cluster audit to specific namespace(s) (repeatable).
    #[arg(long = "k8s-namespace", value_name = "NS")]
    pub k8s_namespaces: Vec<String>,
}

/// Shared `SC-081v3` fixed-day and proportional expiry threshold flags across audit subcommands.
#[derive(Debug, Clone, Copy, Args)]
pub(crate) struct ExpiryThresholdArgs {
    /// Warning expiry threshold in days (`SC-081v3`).
    #[arg(long, default_value_t = 14)]
    pub warn_days: u32,

    /// Critical expiry threshold in days.
    #[arg(long, default_value_t = 7)]
    pub critical_days: u32,

    /// Warning threshold as percentage of issued lifetime remaining (`0..=100`, capped at 28d).
    #[arg(long, default_value_t = 20)]
    pub warn_pct: u8,

    /// Critical threshold as percentage of issued lifetime remaining (`0..=100`, capped at 14d).
    #[arg(long, default_value_t = 10)]
    pub critical_pct: u8,
}

impl Default for ExpiryThresholdArgs {
    fn default() -> Self {
        Self {
            warn_days: 14,
            critical_days: 7,
            warn_pct: 20,
            critical_pct: 10,
        }
    }
}

/// Arguments for `needreload verify-wire`.
#[derive(Debug, Parser)]
pub(crate) struct VerifyWireArgs {
    /// Target socket (`127.0.0.1:443`, `[::1]:5432`) or DNS endpoint (`example.com:443`).
    #[arg(value_name = "HOST_OR_ADDR")]
    pub target: String,

    /// Optional expected on-disk certificate PEM/DER path for direct comparison.
    #[arg(long)]
    pub cert: Option<PathBuf>,

    /// Optional SNI hostname sent inside TLS `ClientHello` (auto-inferred from hostname targets).
    #[arg(long)]
    pub sni: Option<String>,

    /// Optional client certificate PEM/DER chain for mTLS authentication (`requires
    /// --client-key`).
    #[arg(long, requires = "client_key", value_name = "PATH")]
    pub client_cert: Option<PathBuf>,

    /// Optional client private key PEM/DER path for mTLS authentication (`requires
    /// --client-cert`).
    #[arg(long, requires = "client_cert", value_name = "PATH")]
    pub client_key: Option<PathBuf>,

    /// Opt-in live HTTP CRL Distribution Point (`CDP`) revocation check (`NR018`).
    #[arg(long, default_value_t = false)]
    pub check_cdp: bool,

    /// Strictly verify live certificate chain against the host OS CA trust bundle (`NR005`).
    #[arg(long, default_value_t = false)]
    pub system_trust: bool,

    /// Wire framing protocol (`auto` infers `5432 -> postgres`, `25/587 -> smtp`).
    #[arg(long, value_enum, default_value_t = CliWireProtocol::Auto)]
    pub proto: CliWireProtocol,

    /// Probe timeout in milliseconds.
    #[arg(long, visible_alias = "wire-timeout-ms", default_value_t = 5000)]
    pub timeout_ms: u64,

    /// Shared `SC-081v3` expiry thresholds (`NR015`).
    #[command(flatten)]
    pub expiry: ExpiryThresholdArgs,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,
}

/// Arguments for `needreload preflight`.
#[derive(Debug, Parser)]
pub(crate) struct PreflightArgs {
    /// Path to PEM/DER certificate chain (or combined HAProxy PEM bundle under `--mode haproxy`).
    pub cert_path: PathBuf,

    /// Path to matching private key (optional when `--mode haproxy` and key is embedded in `CERT_PATH`).
    pub key_path: Option<PathBuf>,

    /// Optional issuer CA certificate to cryptographically verify leaf signature.
    #[arg(long)]
    pub ca: Option<PathBuf>,

    /// Optional effective UID of daemon worker that will read the private key.
    #[arg(long)]
    pub owner_uid: Option<u32>,

    /// Daemon-specific reload semantics checks (`postgresql`, `nginx`, `redis`, ...).
    #[arg(long, value_enum, default_value_t = CliServiceMode::Generic)]
    pub mode: CliServiceMode,

    /// Shared `SC-081v3` expiry thresholds (`NR015`).
    #[command(flatten)]
    pub expiry: ExpiryThresholdArgs,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,
}

/// Arguments for `needreload revoke-check`.
#[derive(Debug, Parser)]
pub(crate) struct RevokeCheckArgs {
    /// SHA-256 hex digest (64 chars) of the old secret to audit safely without passing cleartext.
    #[arg(long, conflicts_with_all = ["digest_stdin", "secret_stdin"])]
    pub digest: Option<String>,

    /// Read 64-char SHA-256 hex digest from `stdin`.
    #[arg(long, default_value_t = false, conflicts_with_all = ["digest", "secret_stdin"])]
    pub digest_stdin: bool,

    /// Read compromised cleartext credential from `stdin` (immediately locked in `Zeroizing` RAM).
    #[arg(long, default_value_t = false, conflicts_with_all = ["digest", "digest_stdin"])]
    pub secret_stdin: bool,

    /// Custom `/proc` path.
    #[arg(long, default_value = "/proc")]
    pub proc_root: PathBuf,

    /// Additional configuration files or directories to search recursively.
    #[arg(long = "scan-path", value_name = "PATH")]
    pub scan_paths: Vec<PathBuf>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,
}

/// Arguments for `needreload serve`.
#[derive(Debug, Parser)]
pub(crate) struct ServeArgs {
    /// TCP bind socket for `/metrics`, `/healthz`, and `/v1/report`.
    #[arg(long, default_value = "127.0.0.1:9108")]
    pub listen: SocketAddr,

    /// Background audit scan interval in seconds.
    #[arg(long, default_value_t = 30)]
    pub interval_secs: u64,

    /// Custom `/proc` path.
    #[arg(long, default_value = "/proc")]
    pub proc_root: PathBuf,

    /// Audit live Kubernetes cluster `Secrets`, `ConfigMaps`, `Webhooks`, `APIServices`, and
    /// `CRD` `caBundle`s in each exporter scrape interval.
    #[arg(long, default_value_t = false)]
    pub k8s_api: bool,

    /// Explicit kubeconfig path for `--k8s-api`.
    #[arg(long, value_name = "PATH")]
    pub k8s_kubeconfig: Option<PathBuf>,

    /// Filter `--k8s-api` exporter audit to specific namespace(s) (repeatable).
    #[arg(long = "k8s-namespace", value_name = "NS")]
    pub k8s_namespaces: Vec<String>,

    /// Shared `SC-081v3` expiry thresholds (`NR015`).
    #[command(flatten)]
    pub expiry: ExpiryThresholdArgs,
}

/// Arguments for `needreload doctor`.
#[derive(Debug, Parser)]
pub(crate) struct DoctorArgs {
    /// Custom `/proc` path.
    #[arg(long, default_value = "/proc")]
    pub proc_root: PathBuf,

    /// Output format (`table` or `json`).
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,
}

/// Parses `--wire ADDR:PORT[=CERT_PATH]` strings into [`WireTargetSpec`] without panicking.
///
/// # Errors
/// Returns descriptive string error if the socket address fails to parse.
pub(crate) fn parse_wire_arg(raw: &str) -> Result<WireTargetSpec, String> {
    use std::net::ToSocketAddrs as _;

    let (addr_part, cert_part) = match raw.split_once('=') {
        Some((a, c)) => (a.trim(), Some(PathBuf::from(c.trim()))),
        None => (raw.trim(), None),
    };
    let (addr, inferred_sni) = if let Ok(sock) = addr_part.parse::<SocketAddr>() {
        (sock, None)
    } else {
        let host_only = addr_part
            .rsplit_once(':')
            .map(|(h, _)| h.trim_matches(['[', ']']).to_owned());
        let resolved = addr_part
            .to_socket_addrs()
            .map_err(|err| format!("invalid wire target '{addr_part}': {err}"))?
            .next()
            .ok_or_else(|| format!("DNS lookup returned zero addresses for '{addr_part}'"))?;
        (resolved, host_only)
    };
    Ok(WireTargetSpec {
        addr,
        sni: inferred_sni,
        expected_cert_path: cert_part,
        protocol: WireProtocol::Auto,
        client_auth: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(cond: bool, msg: &'static str) -> Result<(), Box<dyn core::error::Error>> {
        if cond { Ok(()) } else { Err(msg.into()) }
    }

    #[test]
    fn parses_all_subcommands_and_wire_targets() -> Result<(), Box<dyn core::error::Error>> {
        let parsed = parse_wire_arg("127.0.0.1:443=/etc/ssl/cert.pem")?;
        req(parsed.addr.port() == 443, "wrong port")?;
        req(
            parsed.expected_cert_path == Some(PathBuf::from("/etc/ssl/cert.pem")),
            "wrong cert path",
        )?;

        let cli = Cli::try_parse_from([
            "needreload",
            "preflight",
            "/tmp/a.crt",
            "/tmp/a.key",
            "--mode",
            "postgresql",
            "--format",
            "sarif",
        ])?;
        req(
            matches!(cli.command, Commands::Preflight(_)),
            "expected Preflight",
        )?;
        let _proto: WireProtocol = CliWireProtocol::Postgres.into();
        let _mode: ServiceMode = CliServiceMode::Redis.into();
        Ok(())
    }
}
