//! Integration QA suite crate exercising all `needreload` subsystems end-to-end.

#![forbid(unsafe_code)]

mod app_coverage;
mod cli_e2e;

use std::{
    fs,
    os::unix::fs::{PermissionsExt as _, symlink},
    sync::Arc,
    time::Duration,
};

use needreload_app::{
    PreflightConfig, RevokeCheckConfig, ScanConfig, ServeConfig, ServiceMode, WireTargetSpec,
    render_openmetrics, render_sarif_json, run_doctor, run_preflight, run_revoke_check, run_scan,
    run_server, run_verify_wire,
};
use needreload_domain::{
    CertExpiryStatus, DigestNeedle, ExpiryPolicy, FindingKind, RawInput, ScanMetrics, ScanReport,
    ScanStatsSnapshot, SecretNeedle, Severity, sha256_bytes,
};
use needreload_linux::{check_mount_drift, parse_mountinfo_bytes, scan_scheduled_jobs};
use needreload_tls::{DiskCertCache, WireProtocol};
use proptest::prelude::*;
use rustls::{ServerConfig, crypto::ring::default_provider, pki_types::PrivateKeyDer};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn core::error::Error>>;

fn ensure(cond: bool, msg: &'static str) -> TestResult {
    if cond { Ok(()) } else { Err(msg.into()) }
}

#[tokio::test]
async fn e2e_live_tls_wire_disk_mismatch_and_sarif_openmetrics() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let old_pair = rcgen::generate_simple_self_signed(vec![String::from("127.0.0.1")])?;
    let new_pair = rcgen::generate_simple_self_signed(vec![String::from("127.0.0.1")])?;

    let disk_cert_path = tmp.path().join("fullchain.pem");
    fs::write(&disk_cert_path, new_pair.cert.pem())?;

    let old_cert_der = old_pair.cert.der().clone();
    let old_key_der = PrivateKeyDer::try_from(old_pair.signing_key.serialize_der())
        .map_err(|e| format!("key der error: {e}"))?;
    let server_cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![old_cert_der], old_key_der)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let server_task = tokio::spawn(async move {
        if let Ok((stream, _peer)) = listener.accept().await {
            drop(acceptor.accept(stream).await);
        }
    });

    let target = WireTargetSpec {
        addr,
        sni: Some(String::from("localhost")),
        expected_cert_path: Some(disk_cert_path),
        protocol: WireProtocol::RawTls,
        client_auth: None,
    };

    let report = run_verify_wire(&target, "test-node", Duration::from_secs(2)).await?;
    server_task.abort();

    ensure(report.recommended_exit_code() == 2, "expected exit code 2")?;
    ensure(
        report.findings.iter().any(|f| {
            f.rule_id.as_ref() == "NR004"
                && f.severity == Severity::Critical
                && matches!(f.details, FindingKind::WireDiskCertMismatch(_))
        }),
        "expected NR004 WireDiskCertMismatch finding",
    )?;

    let sarif = render_sarif_json(&report)?;
    ensure(sarif.contains("\"NR004\""), "SARIF missing NR004")?;
    let prom = render_openmetrics(&report)?;
    ensure(
        prom.contains("needreload_findings_by_severity{severity=\"CRITICAL\"} 1"),
        "OpenMetrics missing CRITICAL counter",
    )?;
    Ok(())
}

#[tokio::test]
async fn e2e_postgres_ssl_request_protocol_upgrade_works() -> TestResult {
    let cert_pair = rcgen::generate_simple_self_signed(vec![String::from("127.0.0.1")])?;
    let tmp = tempfile::tempdir()?;
    let disk_cert = tmp.path().join("pg.crt");
    fs::write(&disk_cert, cert_pair.cert.pem())?;

    let key_der = PrivateKeyDer::try_from(cert_pair.signing_key.serialize_der())
        .map_err(|e| format!("key der error: {e}"))?;
    let server_cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert_pair.cert.der().clone()], key_der)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let pg_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut hdr = [0_u8; 8];
            if stream.read_exact(&mut hdr).await.is_ok()
                && hdr == [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f]
                && stream.write_all(b"S").await.is_ok()
            {
                drop(acceptor.accept(stream).await);
            }
        }
    });

    let target = WireTargetSpec {
        addr,
        sni: None,
        expected_cert_path: Some(disk_cert),
        protocol: WireProtocol::PostgresSslRequest,
        client_auth: None,
    };
    let report = run_verify_wire(&target, "pg-node", Duration::from_secs(2)).await?;
    pg_task.abort();

    ensure(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR004"),
        "unexpected wire/disk mismatch on matching Postgres TLS",
    )?;
    Ok(())
}

#[tokio::test]
async fn e2e_inode_dedup_cache_prevents_redundant_disk_reads() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let pair = rcgen::generate_simple_self_signed(vec![String::from("cache.local")])?;
    let cert_path = tmp.path().join("cert.pem");
    fs::write(&cert_path, pair.cert.pem())?;

    let cache = DiskCertCache::new();
    let metrics = ScanMetrics::new();
    let first = cache.load_or_parse(&cert_path, &metrics).await?;
    let second = cache.load_or_parse(&cert_path, &metrics).await?;
    let third = cache.load_or_parse(&cert_path, &metrics).await?;

    ensure(
        first == second && second == third,
        "cache returned mismatched bundles",
    )?;
    let snap = metrics.snapshot();
    ensure(snap.files_dedup_hits == 2, "expected exact 2 dedup hits")?;
    Ok(())
}

#[test]
fn e2e_preflight_blocks_spki_mismatch_ca_mismatch_and_postgres_perms() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let leaf = rcgen::generate_simple_self_signed(vec![String::from("pg.internal")])?;
    let wrong = rcgen::generate_simple_self_signed(vec![String::from("wrong.internal")])?;

    let cert_path = tmp.path().join("server.crt");
    let key_path = tmp.path().join("server.key");
    let ca_path = tmp.path().join("wrong-ca.crt");

    fs::write(&cert_path, leaf.cert.pem())?;
    fs::write(&key_path, wrong.signing_key.serialize_pem())?;
    fs::write(&ca_path, wrong.cert.pem())?;
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644))?;

    let cfg = PreflightConfig {
        cert_path,
        key_path,
        ca_path: Some(ca_path),
        expected_owner_uid: None,
        service_mode: ServiceMode::Postgresql,
        expiry_policy: ExpiryPolicy::default(),
    };

    let report = run_preflight(&cfg, "pg-primary")?;
    ensure(report.recommended_exit_code() == 2, "expected exit code 2")?;
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR005"),
        "expected NR005 key/CA mismatch",
    )?;
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR008"),
        "expected NR008 chmod 0644 permission failure",
    )?;
    Ok(())
}

#[test]
fn e2e_revoke_check_blocks_secret_and_never_leaks_plaintext() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let fake_proc = tmp.path().join("proc");
    let systemd_dir = tmp.path().join("systemd");
    let cron_dir = tmp.path().join("cron.d");
    fs::create_dir_all(&fake_proc)?;
    fs::create_dir_all(&systemd_dir)?;
    fs::create_dir_all(&cron_dir)?;

    let secret_plaintext = "nr_test_tok_9999_secret_never_leak_me";
    let env_file = tmp.path().join("worker.env");
    fs::write(&env_file, format!("PAYMENT_API_KEY={secret_plaintext}\n"))?;
    fs::write(
        systemd_dir.join("payments.service"),
        format!("[Service]\nEnvironmentFile={}\n", env_file.display()),
    )?;

    let digest_hex = hex::encode(sha256_bytes(secret_plaintext.as_bytes()));
    let needle = SecretNeedle::<RawInput>::from_sha256_hex(&digest_hex)?;

    let cfg = RevokeCheckConfig {
        proc_root: fake_proc,
        systemd_dirs: vec![systemd_dir],
        cron_roots: vec![cron_dir],
        scan_paths: Vec::new(),
        needle,
    };

    let report = run_revoke_check(&cfg, "prod-01")?;
    ensure(
        report.recommended_exit_code() == 2,
        "expected REVOKE_BLOCKED exit 2",
    )?;
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR014"),
        "expected NR014 finding",
    )?;

    let json = serde_json::to_string_pretty(&report)?;
    ensure(
        !json.contains(secret_plaintext),
        "JSON leaked plaintext secret!",
    )?;
    Ok(())
}

fn write_subpath_and_env_fixtures(tmp_root: &std::path::Path) -> TestResult {
    let host = tmp_root.join("host");
    let proc_root = tmp_root.join("proc");
    let systemd_dir = tmp_root.join("systemd");
    let pid_dir = proc_root.join("7777");
    fs::create_dir_all(pid_dir.join("fd"))?;
    fs::create_dir_all(pid_dir.join("root/etc/ssl"))?;
    fs::create_dir_all(&systemd_dir)?;

    let vol = host.join("var/lib/kubelet/pods/p1/volumes/kubernetes.io~secret/cert");
    let ts1 = vol.join("..2026_11_01_00_00_00.1");
    let ts2 = vol.join("..2026_11_30_00_00_00.2");
    fs::create_dir_all(&ts1)?;
    fs::create_dir_all(&ts2)?;
    fs::write(ts1.join("tls.crt"), b"OLD")?;
    fs::write(ts2.join("tls.crt"), b"NEW")?;
    symlink(&ts2, vol.join("..data"))?;
    fs::hard_link(ts1.join("tls.crt"), pid_dir.join("root/etc/ssl/tls.crt"))?;

    let mountinfo = "452 440 259:1 /var/lib/kubelet/pods/p1/volumes/kubernetes.io~secret/cert/..2026_11_01_00_00_00.1/tls.crt /etc/ssl/tls.crt ro - tmpfs tmpfs rw\n";
    fs::write(pid_dir.join("mountinfo"), mountinfo)?;
    let entries = parse_mountinfo_bytes(mountinfo.as_bytes());
    let first_mount = entries.first().ok_or("missing mount entry")?;
    ensure(
        check_mount_drift(first_mount, &pid_dir.join("root"), &host).is_some(),
        "expected mount drift on fixture",
    )?;

    let env_file = tmp_root.join("svc.env");
    fs::write(&env_file, b"API_TOKEN=new_v2\n")?;
    fs::write(
        systemd_dir.join("api.service"),
        format!("[Service]\nEnvironmentFile={}\n", env_file.display()),
    )?;
    fs::write(
        pid_dir.join("status"),
        "Name:\tapi\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
    )?;
    fs::write(
        pid_dir.join("stat"),
        "7777 (api) S 1 7777 7777 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 500 0 0 0\n",
    )?;
    fs::write(pid_dir.join("comm"), "api\n")?;
    fs::write(
        pid_dir.join("cmdline"),
        b"/usr/bin/api\0--token=super_secret_flag\0",
    )?;
    fs::write(pid_dir.join("cgroup"), "0::/system.slice/api.service\n")?;
    fs::write(pid_dir.join("environ"), b"API_TOKEN=old_v1\0")?;
    Ok(())
}

#[tokio::test]
async fn e2e_synthetic_proc_catches_k8s_subpath_env_drift_and_deleted_fd() -> TestResult {
    let tmp = tempfile::tempdir()?;
    write_subpath_and_env_fixtures(tmp.path())?;

    let cfg = ScanConfig {
        proc_root: tmp.path().join("proc"),
        host_fs_prefix: tmp.path().join("host"),
        systemd_dirs: vec![tmp.path().join("systemd")],
        cron_roots: Vec::new(),
        ssh_dirs: Vec::new(),
        extra_cert_paths: Vec::new(),
        extra_wire_targets: Vec::new(),
        expiry_policy: ExpiryPolicy::default(),
        ticket_key_max_age_secs: 7 * 86_400,
        probe_timeout: Duration::from_millis(500),
        max_concurrency: 4,
        probe_local_listeners: false,
        include_dormant_jobs: false,
        ..ScanConfig::default()
    };

    let report = run_scan(&cfg, "synthetic-node").await?;
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR003"),
        "expected NR003 subPath freeze finding",
    )?;
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR011"),
        "expected NR011 EnvironmentFile drift finding",
    )?;
    ensure(
        !serde_json::to_string(&report)?.contains("super_secret_flag"),
        "cmdline leaked secret flag value!",
    )?;

    let doc = run_doctor(std::path::Path::new("/proc"));
    ensure(
        doc.self_nofile_limit.is_some(),
        "expected doctor RLIMIT_NOFILE",
    )?;
    let empty_jobs = scan_scheduled_jobs(&[], &[], None, &ScanMetrics::new());
    ensure(empty_jobs.is_empty(), "expected 0 scheduled jobs")?;
    Ok(())
}

#[test]
fn property_tests_domain_invariants() {
    let policy_config = ProptestConfig::with_cases(128);
    proptest!(policy_config, |(nb in any::<i64>(), na in any::<i64>(), now in any::<i64>())| {
        let policy = ExpiryPolicy::default();
        let status = policy.evaluate(nb, na, now);
        match status {
            CertExpiryStatus::CriticalExpiry { remaining_permille, .. }
            | CertExpiryStatus::WarnExpiry { remaining_permille, .. }
            | CertExpiryStatus::Healthy { remaining_permille, .. } => {
                if remaining_permille > 1000 {
                    return Err(TestCaseError::fail("permille > 1000"));
                }
            }
            CertExpiryStatus::NotYetValid { .. } | CertExpiryStatus::Expired { .. } => {}
        }
    });

    let digest_config = ProptestConfig::with_cases(64);
    proptest!(digest_config, |(secret in proptest::collection::vec(any::<u8>(), 1..128))| {
        let hex_str = hex::encode(sha256_bytes(&secret));
        let Ok(needle) = DigestNeedle::parse_hex(&hex_str) else {
            return Err(TestCaseError::fail("digest parse failed"));
        };
        if !needle.matches_cleartext(&secret) {
            return Err(TestCaseError::fail("digest match failed"));
        }
        let report = ScanReport::build(
            String::from("node"),
            0,
            0,
            ScanStatsSnapshot::default(),
            Vec::new(),
        );
        if report.recommended_exit_code() != 0 {
            return Err(TestCaseError::fail("expected clean code"));
        }
    });
}

async fn spawn_smtp_mock(
    cert_pair: &rcgen::CertifiedKey<rcgen::KeyPair>,
) -> Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>), Box<dyn core::error::Error>> {
    let key_der = PrivateKeyDer::try_from(cert_pair.signing_key.serialize_der())
        .map_err(|e| format!("key der error: {e}"))?;
    let server_cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert_pair.cert.der().clone()], key_der)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let smtp_listener = TcpListener::bind("127.0.0.1:0").await?;
    let smtp_addr = smtp_listener.local_addr()?;

    let handle = tokio::spawn(async move {
        if let Ok((stream, _peer)) = smtp_listener.accept().await {
            let mut reader = BufReader::new(stream);
            if reader
                .get_mut()
                .write_all(b"220 mail.local ESMTP\r\n")
                .await
                .is_ok()
            {
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_ok()
                    && reader
                        .get_mut()
                        .write_all(b"250-mail.local\r\n250 STARTTLS\r\n")
                        .await
                        .is_ok()
                {
                    line.clear();
                    if reader.read_line(&mut line).await.is_ok()
                        && reader
                            .get_mut()
                            .write_all(b"220 Go ahead\r\n")
                            .await
                            .is_ok()
                    {
                        drop(acceptor.accept(reader.into_inner()).await);
                    }
                }
            }
        }
    });
    Ok((smtp_addr, handle))
}

#[tokio::test]
async fn e2e_smtp_starttls_and_healthy_preflight_work() -> TestResult {
    let cert_pair = rcgen::generate_simple_self_signed(vec![String::from("mail.local")])?;
    let tmp = tempfile::tempdir()?;
    let cert_path = tmp.path().join("mail.crt");
    let key_path = tmp.path().join("mail.key");
    fs::write(&cert_path, cert_pair.cert.pem())?;
    fs::write(&key_path, cert_pair.signing_key.serialize_pem())?;
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;

    let preflight_ok = run_preflight(
        &PreflightConfig {
            cert_path: cert_path.clone(),
            key_path,
            ca_path: None,
            expected_owner_uid: None,
            service_mode: ServiceMode::Generic,
            expiry_policy: ExpiryPolicy::default(),
        },
        "mail-1",
    )?;
    ensure(
        preflight_ok.recommended_exit_code() == 0,
        "healthy preflight should pass",
    )?;

    let (smtp_addr, smtp_task) = spawn_smtp_mock(&cert_pair).await?;
    let smtp_report = run_verify_wire(
        &WireTargetSpec {
            addr: smtp_addr,
            sni: None,
            expected_cert_path: Some(cert_path),
            protocol: WireProtocol::SmtpStarttls,
            client_auth: None,
        },
        "mail-1",
        Duration::from_secs(2),
    )
    .await?;
    smtp_task.abort();
    ensure(
        !smtp_report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR004"),
        "expected SMTP STARTTLS cert to match disk",
    )?;
    Ok(())
}

fn setup_worker_drain_fixture(tmp_root: &std::path::Path) -> TestResult {
    let proc_root = tmp_root.join("proc2");
    let cron_dir = tmp_root.join("cron.d");
    fs::create_dir_all(&cron_dir)?;
    let cron_env = tmp_root.join("batch.env");
    fs::write(&cron_env, b"BATCH_KEY=alpha\n")?;
    fs::set_permissions(&cron_env, fs::Permissions::from_mode(0o644))?;
    fs::write(
        cron_dir.join("nightly"),
        format!("0 2 * * * root . {} && /bin/true\n", cron_env.display()),
    )?;

    for (pid, start_ticks, cmd_extra, fds) in
        [(2001, 10, "worker", 1), (2002, 5000, "shutting down", 90)]
    {
        let pdir = proc_root.join(pid.to_string());
        fs::create_dir_all(pdir.join("fd"))?;
        for idx in 0..fds {
            fs::write(pdir.join("fd").join(idx.to_string()), b"")?;
        }
        fs::write(
            pdir.join("status"),
            "Name:\tnginx\nPPid:\t100\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n",
        )?;
        fs::write(
            pdir.join("stat"),
            format!(
                "{pid} (nginx) S 100 100 100 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {start_ticks} 0 0 0\n"
            ),
        )?;
        fs::write(pdir.join("comm"), "nginx\n")?;
        fs::write(pdir.join("cmdline"), format!("nginx: {cmd_extra}\0"))?;
        fs::write(
            pdir.join("limits"),
            "Max open files            100                  1024                 files\n",
        )?;
        fs::write(
            pdir.join("maps"),
            "7f9b0000-7f9b4000 r--p 00000000 fd:01 555 /etc/ssl/private/old.key (deleted)\n",
        )?;
    }
    Ok(())
}

#[tokio::test]
async fn e2e_draining_workers_nofile_deleted_mmap_and_cron() -> TestResult {
    let cert_pair = rcgen::generate_simple_self_signed(vec![String::from("edge.local")])?;
    let tmp = tempfile::tempdir()?;
    let cert_path = tmp.path().join("edge.crt");
    fs::write(&cert_path, cert_pair.cert.pem())?;
    setup_worker_drain_fixture(tmp.path())?;

    let scan_cfg = ScanConfig {
        proc_root: tmp.path().join("proc2"),
        host_fs_prefix: tmp.path().to_path_buf(),
        systemd_dirs: Vec::new(),
        cron_roots: vec![tmp.path().join("cron.d")],
        ssh_dirs: Vec::new(),
        extra_cert_paths: vec![cert_path],
        extra_wire_targets: Vec::new(),
        expiry_policy: ExpiryPolicy::default(),
        ticket_key_max_age_secs: 7 * 86_400,
        probe_timeout: Duration::from_millis(300),
        max_concurrency: 2,
        probe_local_listeners: false,
        include_dormant_jobs: true,
        ..ScanConfig::default()
    };
    let report = run_scan(&scan_cfg, "worker-node").await?;
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR001"),
        "expected NR001",
    )?;
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR009"),
        "expected NR009",
    )?;
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR010"),
        "expected NR010",
    )?;
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR013"),
        "expected NR013",
    )?;
    Ok(())
}

#[tokio::test]
async fn e2e_http_metrics_daemon_serves_endpoints_and_shuts_down() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let probe_sock = TcpListener::bind("127.0.0.1:0").await?;
    let serve_addr = probe_sock.local_addr()?;
    drop(probe_sock);

    let scan_cfg = ScanConfig {
        proc_root: tmp.path().join("empty_proc"),
        host_fs_prefix: tmp.path().to_path_buf(),
        systemd_dirs: Vec::new(),
        cron_roots: Vec::new(),
        ssh_dirs: Vec::new(),
        extra_cert_paths: Vec::new(),
        extra_wire_targets: Vec::new(),
        expiry_policy: ExpiryPolicy::default(),
        ticket_key_max_age_secs: 7 * 86_400,
        probe_timeout: Duration::from_millis(200),
        max_concurrency: 2,
        probe_local_listeners: false,
        include_dormant_jobs: false,
        ..ScanConfig::default()
    };

    let token = CancellationToken::new();
    let srv_token = token.clone();
    let srv_task = tokio::spawn(async move {
        run_server(
            ServeConfig {
                listen_addr: serve_addr,
                interval: Duration::from_secs(60),
                scan: scan_cfg,
            },
            String::from("exporter-node"),
            srv_token,
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    for (req, expect_substr) in [
        (
            "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "\"status\":\"ok\"",
        ),
        (
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "needreload_up 1",
        ),
        (
            "GET /v1/report HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "exporter-node",
        ),
        (
            "GET /nope HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "404 Not Found",
        ),
    ] {
        let mut client = TcpStream::connect(serve_addr).await?;
        client.write_all(req.as_bytes()).await?;
        let mut resp = Vec::new();
        let bytes = client.read_to_end(&mut resp).await?;
        ensure(bytes > 0, "empty HTTP response")?;
        ensure(
            String::from_utf8_lossy(&resp).contains(expect_substr),
            "missing payload",
        )?;
    }
    token.cancel();
    srv_task.await??;
    Ok(())
}
