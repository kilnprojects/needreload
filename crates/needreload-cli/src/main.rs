//! `needreload` binary entrypoint returning semantic exit codes cleanly without `exit()` or
//! `println!`.

#![forbid(unsafe_code)]

#[expect(
    clippy::redundant_pub_crate,
    reason = "binary crate private module: rustc unreachable_pub rejects pub while clippy redundant_pub_crate flags pub(crate)"
)]
mod cli;
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary crate private module: rustc unreachable_pub rejects pub while clippy redundant_pub_crate flags pub(crate)"
)]
mod output;

type CliResult<T> = Result<T, Box<dyn core::error::Error>>;

use std::{
    io::Read as _,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use clap::Parser as _;
use mimalloc::MiMalloc;
use needreload_app::{
    PreflightConfig, RevokeCheckConfig, ScanConfig, ServeConfig, VerifyWireOptions, WireTargetSpec,
    run_doctor, run_preflight, run_revoke_check, run_scan, run_server,
    run_verify_wire_with_options,
};
use needreload_domain::{ExpiryPolicy, RawInput, SecretNeedle, VerifiedDigest};
use needreload_tls::resolve_wire_target;
#[cfg(unix)]
use tokio::signal::unix::{SignalKind, signal};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use crate::{
    cli::{
        Cli, Commands, DoctorArgs, ExpiryThresholdArgs, PreflightArgs, RevokeCheckArgs, ScanArgs,
        ServeArgs, VerifyWireArgs, parse_wire_arg,
    },
    output::{emit_doctor_report, emit_error, emit_scan_report, emit_verify_wire_trust_note},
};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn main() -> ExitCode {
    let args = Cli::parse();
    init_tracing(args.verbose);

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            emit_error(&format!("failed starting tokio runtime: {err}"));
            return ExitCode::from(1);
        },
    };

    match rt.block_on(dispatch(args.command)) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            emit_error(&err.to_string());
            ExitCode::from(1)
        },
    }
}

fn init_tracing(verbose: bool) {
    let level = if verbose { "debug" } else { "warn" };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .finish();
    if let Err(err) = tracing::subscriber::set_global_default(subscriber) {
        emit_error(&format!("warning: tracing setup failed: {err}"));
    }
}

async fn dispatch(command: Commands) -> CliResult<u8> {
    let host = resolve_hostname();

    match command {
        Commands::Scan(args) => exec_scan(*args, &host).await,
        Commands::VerifyWire(args) => Box::pin(exec_verify_wire(args, &host)).await,
        Commands::Preflight(args) => exec_preflight(args, &host),
        Commands::RevokeCheck(args) => exec_revoke_check(args, &host),
        Commands::Serve(args) => exec_serve(args, host).await,
        Commands::Doctor(args) => exec_doctor(&args),
    }
}

async fn exec_scan(args: ScanArgs, host: &str) -> CliResult<u8> {
    let format = args.format;
    let cfg = build_scan_config(args)?;
    let report = Box::pin(run_scan(&cfg, host)).await?;
    emit_scan_report(&report, format)?;
    Ok(report.recommended_exit_code())
}

async fn exec_verify_wire(args: VerifyWireArgs, host: &str) -> CliResult<u8> {
    let format = args.format;
    let check_cdp = args.check_cdp;
    let system_trust = args.system_trust;
    let used_cert = args.cert.is_some();
    let timeout = Duration::from_millis(args.timeout_ms);
    let expiry_policy = build_expiry_policy(args.expiry)?;
    let target = Box::pin(build_verify_wire_target(args)).await?;
    let report = Box::pin(run_verify_wire_with_options(
        &target,
        host,
        timeout,
        check_cdp,
        VerifyWireOptions {
            expiry_policy,
            system_trust,
        },
    ))
    .await?;
    emit_scan_report(&report, format)?;
    if matches!(format, cli::OutputFormat::Table) && !used_cert && !system_trust {
        emit_verify_wire_trust_note()?;
    }
    Ok(report.recommended_exit_code())
}

fn exec_preflight(args: PreflightArgs, host: &str) -> CliResult<u8> {
    let format = args.format;
    let cfg = build_preflight_config(args)?;
    let report = run_preflight(&cfg, host)?;
    emit_scan_report(&report, format)?;
    Ok(report.recommended_exit_code())
}

fn exec_revoke_check(args: RevokeCheckArgs, host: &str) -> CliResult<u8> {
    let format = args.format;
    let cfg = build_revoke_config(args)?;
    let report = run_revoke_check(&cfg, host)?;
    emit_scan_report(&report, format)?;
    Ok(report.recommended_exit_code())
}

async fn exec_serve(args: ServeArgs, host: String) -> CliResult<u8> {
    let token = CancellationToken::new();
    spawn_shutdown_listener(token.clone());
    let cfg = build_serve_config(args)?;
    Box::pin(run_server(cfg, host, token)).await?;
    Ok(0)
}

fn exec_doctor(args: &DoctorArgs) -> CliResult<u8> {
    let doc = run_doctor(&args.proc_root);
    emit_doctor_report(&doc, args.format)?;
    Ok(0)
}

async fn build_verify_wire_target(args: VerifyWireArgs) -> CliResult<WireTargetSpec> {
    let (addr, inferred_sni) = Box::pin(resolve_wire_target(&args.target)).await?;
    let client_auth = match (args.client_cert, args.client_key) {
        (Some(cert_path), Some(key_path)) => Some(needreload_tls::ClientAuthSpec {
            cert_path,
            key_path,
        }),
        _ => None,
    };
    Ok(WireTargetSpec {
        addr,
        sni: args.sni.or(inferred_sni),
        expected_cert_path: args.cert,
        protocol: args.proto.into(),
        client_auth,
    })
}

fn build_expiry_policy(args: ExpiryThresholdArgs) -> CliResult<ExpiryPolicy> {
    let warn_permille = u16::from(args.warn_pct).saturating_mul(10);
    let crit_permille = u16::from(args.critical_pct).saturating_mul(10);
    Ok(ExpiryPolicy::new(
        args.critical_days,
        args.warn_days,
        crit_permille,
        warn_permille,
    )?)
}

fn build_preflight_config(args: PreflightArgs) -> CliResult<PreflightConfig> {
    let expiry_policy = build_expiry_policy(args.expiry)?;
    let key_path = match args.key_path {
        Some(path) => path,
        None if matches!(args.mode, cli::CliServiceMode::Haproxy) => args.cert_path.clone(),
        None => {
            return Err(
                "KEY_PATH is required unless checking a combined PEM bundle with `--mode haproxy`"
                    .into(),
            );
        },
    };
    Ok(PreflightConfig {
        cert_path: args.cert_path,
        key_path,
        ca_path: args.ca,
        expected_owner_uid: args.owner_uid,
        service_mode: args.mode.into(),
        expiry_policy,
    })
}

fn build_serve_config(args: ServeArgs) -> CliResult<ServeConfig> {
    let expiry_policy = build_expiry_policy(args.expiry)?;
    let scan = ScanConfig {
        proc_root: args.proc_root,
        expiry_policy,
        k8s_api: args.k8s_api,
        k8s_kubeconfig: args.k8s_kubeconfig,
        k8s_namespaces: args.k8s_namespaces,
        ..ScanConfig::default()
    };
    Ok(ServeConfig {
        listen_addr: args.listen,
        interval: Duration::from_secs(args.interval_secs.max(5)),
        scan,
    })
}

fn build_scan_config(args: ScanArgs) -> CliResult<ScanConfig> {
    let expiry_policy = build_expiry_policy(args.expiry)?;

    let mut extra_wire_targets = Vec::with_capacity(args.extra_wires.len());
    for raw in &args.extra_wires {
        extra_wire_targets.push(parse_wire_arg(raw)?);
    }

    let ssh_dirs = if args.no_ssh {
        Vec::new()
    } else if !args.ssh_dirs.is_empty() {
        args.ssh_dirs
    } else if args.proc_root == Path::new("/proc") {
        ScanConfig::default().ssh_dirs
    } else {
        Vec::new()
    };

    let mut keystore_passwords: Vec<Zeroizing<String>> = args
        .keystore_passwords
        .into_iter()
        .map(Zeroizing::new)
        .collect();
    for pass_file in args.keystore_pass_files {
        let raw = Zeroizing::new(std::fs::read_to_string(&pass_file)?);
        for line in raw.lines() {
            let trimmed = line.trim_end_matches('\r');
            if !trimmed.is_empty() {
                keystore_passwords.push(Zeroizing::new(String::from(trimmed)));
            }
        }
    }

    Ok(ScanConfig {
        proc_root: args.proc_root,
        host_fs_prefix: args.host_prefix,
        extra_cert_paths: args.extra_certs,
        extra_wire_targets,
        expiry_policy,
        probe_timeout: Duration::from_millis(args.timeout_ms),
        probe_local_listeners: !args.no_local_wire,
        include_dormant_jobs: !args.no_cron,
        ssh_dirs,
        keystore_passwords,
        check_truststore_anchors: !args.no_truststore,
        max_sni_probes_per_listener: args.max_sni_probes,
        kube_paths: args.kubeconfigs,
        audit_kubeconfigs: !args.no_kubeconfig,
        k8s_api: args.k8s_api,
        k8s_kubeconfig: args.k8s_kubeconfig,
        k8s_namespaces: args.k8s_namespaces,
        ..ScanConfig::default()
    })
}

fn build_revoke_config(args: RevokeCheckArgs) -> CliResult<RevokeCheckConfig> {
    let needle = parse_revoke_needle(&args)?;
    let defaults = ScanConfig::default();
    Ok(RevokeCheckConfig {
        proc_root: args.proc_root,
        systemd_dirs: defaults.systemd_dirs,
        cron_roots: defaults.cron_roots,
        scan_paths: args.scan_paths,
        needle,
    })
}

fn parse_revoke_needle(args: &RevokeCheckArgs) -> CliResult<SecretNeedle<VerifiedDigest>> {
    if let Some(hex) = &args.digest {
        return Ok(SecretNeedle::<RawInput>::from_sha256_hex(hex)?);
    }

    if args.digest_stdin {
        let mut buf = Zeroizing::new(String::new());
        let _ = std::io::stdin().take(1024).read_to_string(&mut buf)?;
        return Ok(SecretNeedle::<RawInput>::from_sha256_hex(buf.trim())?);
    }

    if args.secret_stdin {
        let mut raw = Zeroizing::new(Vec::new());
        let _ = std::io::stdin().take(65_537).read_to_end(&mut raw)?;
        while matches!(raw.last(), Some(b'\n' | b'\r')) {
            raw.pop();
        }
        return Ok(SecretNeedle::<RawInput>::from_cleartext(raw.to_vec())?);
    }

    Err("specify one of --digest, --digest-stdin, or --secret-stdin".into())
}

fn spawn_shutdown_listener(token: CancellationToken) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut sigterm = signal(SignalKind::terminate()).ok();
            let mut sigint = signal(SignalKind::interrupt()).ok();
            tokio::select! {
                () = async {
                    if let Some(s) = &mut sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
                () = async {
                    if let Some(s) = &mut sigint {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        token.cancel();
    });
}

fn resolve_hostname() -> String {
    let etc_hostname = PathBuf::from("/etc/hostname");
    if let Ok(name) = std::fs::read_to_string(etc_hostname) {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return String::from(trimmed);
        }
    }
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| String::from("localhost"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::OutputFormat;

    #[test]
    fn build_scan_config_maps_cli_thresholds_and_wire_targets() -> CliResult<()> {
        let args = ScanArgs {
            format: OutputFormat::Json,
            proc_root: PathBuf::from("/proc"),
            host_prefix: PathBuf::from("/host"),
            extra_certs: vec![PathBuf::from("/etc/ssl/test.pem")],
            extra_wires: vec![String::from("127.0.0.1:443=/etc/ssl/test.pem")],
            ssh_dirs: Vec::new(),
            no_ssh: false,
            no_local_wire: true,
            no_cron: true,
            expiry: ExpiryThresholdArgs {
                warn_days: 30,
                critical_days: 5,
                warn_pct: 40,
                critical_pct: 10,
            },
            timeout_ms: 900,
            keystore_passwords: Vec::new(),
            keystore_pass_files: Vec::new(),
            no_truststore: false,
            max_sni_probes: 8,
            kubeconfigs: Vec::new(),
            no_kubeconfig: true,
            k8s_api: false,
            k8s_kubeconfig: None,
            k8s_namespaces: Vec::new(),
        };
        let cfg = build_scan_config(args)?;
        if cfg.probe_timeout != Duration::from_millis(900)
            || cfg.probe_local_listeners
            || cfg.include_dormant_jobs
            || cfg.extra_wire_targets.len() != 1
        {
            return Err("unexpected scan config mapping".into());
        }
        Ok(())
    }

    #[test]
    fn build_revoke_config_requires_digest_or_stdin_flag() {
        let missing = RevokeCheckArgs {
            digest: None,
            digest_stdin: false,
            secret_stdin: false,
            proc_root: PathBuf::from("/proc"),
            scan_paths: Vec::new(),
            format: OutputFormat::Table,
        };
        assert!(build_revoke_config(missing).is_err());

        let valid = RevokeCheckArgs {
            digest: Some("a".repeat(64)),
            digest_stdin: false,
            secret_stdin: false,
            proc_root: PathBuf::from("/proc"),
            scan_paths: vec![PathBuf::from("/etc/app")],
            format: OutputFormat::Json,
        };
        assert!(build_revoke_config(valid).is_ok());
        assert_ne!(resolve_hostname(), "");
    }

    #[tokio::test]
    async fn dispatch_executes_doctor_preflight_scan_and_revoke_check() -> CliResult<()> {
        let proc_root = PathBuf::from("/nonexistent_needreload_test_proc");

        let doc_code = Box::pin(dispatch(Commands::Doctor(DoctorArgs {
            proc_root: proc_root.clone(),
            format: OutputFormat::Json,
        })))
        .await?;
        if doc_code != 0 {
            return Err("doctor dispatch failed".into());
        }

        let scan_code = Box::pin(dispatch(Commands::Scan(Box::new(ScanArgs {
            format: OutputFormat::Table,
            proc_root: proc_root.clone(),
            host_prefix: PathBuf::from("/nonexistent_needreload_host"),
            extra_certs: Vec::new(),
            extra_wires: Vec::new(),
            ssh_dirs: Vec::new(),
            no_ssh: false,
            no_local_wire: true,
            no_cron: true,
            expiry: ExpiryThresholdArgs::default(),
            timeout_ms: 200,
            keystore_passwords: Vec::new(),
            keystore_pass_files: Vec::new(),
            no_truststore: true,
            max_sni_probes: 0,
            kubeconfigs: Vec::new(),
            no_kubeconfig: true,
            k8s_api: false,
            k8s_kubeconfig: None,
            k8s_namespaces: Vec::new(),
        }))))
        .await?;
        if scan_code != 0 {
            return Err("empty scan dispatch should exit 0".into());
        }

        let rev_code = Box::pin(dispatch(Commands::RevokeCheck(RevokeCheckArgs {
            digest: Some("0".repeat(64)),
            digest_stdin: false,
            secret_stdin: false,
            proc_root: proc_root.clone(),
            scan_paths: Vec::new(),
            format: OutputFormat::Sarif,
        })))
        .await?;
        if rev_code != 0 {
            return Err("unused digest revoke-check dispatch should exit 0".into());
        }
        Ok(())
    }

    #[tokio::test]
    async fn config_builders_and_error_dispatches_work_without_panicking() -> CliResult<()> {
        let proc_root = PathBuf::from("/nonexistent_needreload_test_proc");
        let target = Box::pin(build_verify_wire_target(VerifyWireArgs {
            target: String::from("127.0.0.1:5432"),
            cert: Some(PathBuf::from("/etc/ssl/srv.pem")),
            sni: Some(String::from("db.internal")),
            client_cert: None,
            client_key: None,
            check_cdp: false,
            system_trust: false,
            proto: cli::CliWireProtocol::Postgres,
            timeout_ms: 500,
            expiry: ExpiryThresholdArgs::default(),
            format: OutputFormat::Json,
        }))
        .await?;
        if target.expected_cert_path.is_none() {
            return Err("expected cert_path on VerifyWireTargetSpec".into());
        }

        let pre_cfg = build_preflight_config(PreflightArgs {
            cert_path: PathBuf::from("/etc/ssl/srv.pem"),
            key_path: Some(PathBuf::from("/etc/ssl/srv.key")),
            ca: None,
            owner_uid: Some(33),
            mode: cli::CliServiceMode::Postgresql,
            expiry: ExpiryThresholdArgs::default(),
            format: OutputFormat::Table,
        })?;
        if pre_cfg.expected_owner_uid != Some(33) {
            return Err("unexpected owner_uid".into());
        }

        let srv_cfg = build_serve_config(ServeArgs {
            listen: "127.0.0.1:9108".parse()?,
            interval_secs: 1,
            proc_root,
            k8s_api: false,
            k8s_kubeconfig: None,
            k8s_namespaces: Vec::new(),
            expiry: ExpiryThresholdArgs::default(),
        })?;
        if srv_cfg.interval != Duration::from_secs(5) {
            return Err("serve interval floor must be >= 5s".into());
        }

        if Box::pin(dispatch(Commands::VerifyWire(VerifyWireArgs {
            target: String::from("127.0.0.1:1"),
            cert: None,
            sni: None,
            client_cert: None,
            client_key: None,
            check_cdp: false,
            system_trust: false,
            proto: cli::CliWireProtocol::Tls,
            timeout_ms: 50,
            expiry: ExpiryThresholdArgs::default(),
            format: OutputFormat::Json,
        })))
        .await
        .is_ok()
        {
            return Err("connecting to closed port 1 should fail".into());
        }
        if Box::pin(dispatch(Commands::Preflight(PreflightArgs {
            cert_path: PathBuf::from("/nonexistent_cert.pem"),
            key_path: Some(PathBuf::from("/nonexistent_key.key")),
            ca: None,
            owner_uid: None,
            mode: cli::CliServiceMode::Generic,
            expiry: ExpiryThresholdArgs::default(),
            format: OutputFormat::Json,
        })))
        .await
        .is_ok()
        {
            return Err("preflight on nonexistent cert should fail".into());
        }
        Ok(())
    }

    #[test]
    fn build_preflight_config_supports_single_file_haproxy_mode() -> CliResult<()> {
        let hap_cfg = build_preflight_config(PreflightArgs {
            cert_path: PathBuf::from("/etc/haproxy/site.pem"),
            key_path: None,
            ca: None,
            owner_uid: None,
            mode: cli::CliServiceMode::Haproxy,
            expiry: ExpiryThresholdArgs::default(),
            format: OutputFormat::Table,
        })?;
        if hap_cfg.key_path != Path::new("/etc/haproxy/site.pem") {
            return Err("expected haproxy single-file preflight to reuse cert_path".into());
        }
        if build_preflight_config(PreflightArgs {
            cert_path: PathBuf::from("/etc/ssl/srv.pem"),
            key_path: None,
            ca: None,
            owner_uid: None,
            mode: cli::CliServiceMode::Generic,
            expiry: ExpiryThresholdArgs::default(),
            format: OutputFormat::Table,
        })
        .is_ok()
        {
            return Err("generic preflight without key_path must fail cleanly".into());
        }
        Ok(())
    }
}
