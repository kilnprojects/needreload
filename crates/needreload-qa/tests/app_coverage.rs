//! Direct in-process integration tests exercising all branches of `needreload_app`
//! (`run_revoke_check`, `run_preflight`, `run_scan`, `run_doctor`, and wire edge cases) under
//! instrumentation coverage.

use std::{
    fs,
    os::unix::fs::{PermissionsExt as _, symlink},
    path::Path,
    time::{Duration, SystemTime},
};

use needreload_app::{
    PreflightConfig, RevokeCheckConfig, ScanConfig, ServiceMode, run_doctor, run_preflight,
    run_revoke_check, run_scan,
};
use needreload_domain::{ExpiryPolicy, RawInput, SecretNeedle, sha256_bytes};
use needreload_tls::WireProtocol;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use tempfile::TempDir;

type TestResult<T = ()> = Result<T, Box<dyn core::error::Error>>;

fn ensure(cond: bool, msg: &str) -> TestResult {
    if cond { Ok(()) } else { Err(msg.into()) }
}

fn make_ca(cn: &str) -> TestResult<CertifiedIssuer<'static, KeyPair>> {
    let mut params = CertificateParams::new(Vec::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    Ok(CertifiedIssuer::self_signed(params, KeyPair::generate()?)?)
}

fn write_cert_with_window(
    path: &Path,
    key_path: &Path,
    not_before: SystemTime,
    not_after: SystemTime,
    ca: Option<&CertifiedIssuer<'static, KeyPair>>,
) -> TestResult {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(vec![String::from("svc.internal.local")])?;
    params.not_before = not_before.into();
    params.not_after = not_after.into();
    let cert = match ca {
        Some(issuer) => params.signed_by(&key, issuer)?,
        None => params.self_signed(&key)?,
    };
    fs::write(path, cert.pem())?;
    fs::write(key_path, key.serialize_pem())?;
    fs::set_permissions(key_path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[test]
fn app_revoke_check_covers_fds_dedup_digest_modes_systemd_cron_and_nested_walk() -> TestResult {
    let tmp = TempDir::new()?;
    let proc_root = tmp.path().join("proc");
    let sys_dir = tmp.path().join("systemd");
    let cron_dir = tmp.path().join("cron.d");
    let scan_dir = tmp.path().join("configs/sub");
    fs::create_dir_all(&sys_dir)?;
    fs::create_dir_all(&cron_dir)?;
    fs::create_dir_all(&scan_dir)?;

    let secret = "nr_inproc_tok_77665544";
    let shared_fd_file = tmp.path().join("shared_fd.env");
    fs::write(
        &shared_fd_file,
        format!("# header\n   \nAPP_KEY='{secret}'\n"),
    )?;
    let raw_line_file = scan_dir.join("raw_line.env");
    fs::write(&raw_line_file, format!("{secret}\n"))?;
    let unit_env = tmp.path().join("unit.env");
    fs::write(&unit_env, format!("UNIT_TOKEN={secret}\n"))?;
    fs::write(
        sys_dir.join("worker.service"),
        format!("[Service]\nEnvironmentFile={}\n", unit_env.display()),
    )?;
    fs::write(
        cron_dir.join("job"),
        format!("0 * * * * root KEY={secret}\n"),
    )?;

    for pid in ["601", "602"] {
        let pdir = proc_root.join(pid);
        fs::create_dir_all(pdir.join("fd"))?;
        fs::write(
            pdir.join("status"),
            "Name:\tsvc\nPPid:\t1\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n",
        )?;
        fs::write(
            pdir.join("stat"),
            format!("{pid} (svc) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0 0\n"),
        )?;
        fs::write(pdir.join("cgroup"), "0::/system.slice/worker.service\n")?;
        symlink(&shared_fd_file, pdir.join("fd/3"))?;
    }

    let digest_hex = hex::encode(sha256_bytes(secret.as_bytes()));
    let rep_digest = run_revoke_check(
        &RevokeCheckConfig {
            proc_root: proc_root.clone(),
            systemd_dirs: vec![sys_dir.clone()],
            cron_roots: vec![cron_dir.clone()],
            scan_paths: vec![tmp.path().join("configs")],
            needle: SecretNeedle::<RawInput>::from_sha256_hex(&digest_hex)?,
        },
        "app-host",
    )?;
    ensure(
        rep_digest.recommended_exit_code() == 2,
        "digest revoke should block",
    )?;
    ensure(
        rep_digest.stats.files_dedup_hits >= 1,
        "expected open FD inode dedup",
    )?;

    let rep_clear = run_revoke_check(
        &RevokeCheckConfig {
            proc_root,
            systemd_dirs: vec![sys_dir],
            cron_roots: vec![cron_dir],
            scan_paths: vec![tmp.path().join("configs")],
            needle: SecretNeedle::<RawInput>::from_cleartext(b"unused_clear_token".to_vec())?,
        },
        "app-host",
    )?;
    ensure(
        rep_clear.recommended_exit_code() == 0,
        "unused clear token should pass",
    )?;
    Ok(())
}

#[test]
fn app_preflight_covers_expired_and_future_traps() -> TestResult {
    let tmp = TempDir::new()?;
    let now = SystemTime::now();
    let day = Duration::from_hours(24);
    let ca = make_ca("App CA")?;

    let exp_c = tmp.path().join("exp.crt");
    let exp_k = tmp.path().join("exp.key");
    let exp_start = now.checked_sub(day.saturating_mul(10)).ok_or("time")?;
    let exp_end = now.checked_sub(day).ok_or("time")?;
    write_cert_with_window(&exp_c, &exp_k, exp_start, exp_end, Some(&ca))?;
    let rep_exp = run_preflight(
        &PreflightConfig {
            cert_path: exp_c,
            key_path: exp_k,
            ca_path: None,
            expected_owner_uid: None,
            service_mode: ServiceMode::Redis,
            expiry_policy: ExpiryPolicy::default(),
        },
        "node",
    )?;
    ensure(
        rep_exp.recommended_exit_code() == 2,
        "expired cert should exit 2",
    )?;
    ensure(
        rep_exp
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR015")
            && rep_exp
                .findings
                .iter()
                .any(|f| f.rule_id.as_ref() == "NR007"),
        "expected NR015 expired and NR007 incomplete chain",
    )?;

    let future_c = tmp.path().join("future.crt");
    let future_k = tmp.path().join("future.key");
    let fut_start = now.checked_add(day.saturating_mul(2)).ok_or("time")?;
    let fut_end = now.checked_add(day.saturating_mul(30)).ok_or("time")?;
    write_cert_with_window(&future_c, &future_k, fut_start, fut_end, None)?;
    let enc_k = tmp.path().join("enc.key");
    fs::write(
        &enc_k,
        b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
    )?;
    fs::set_permissions(&enc_k, fs::Permissions::from_mode(0o600))?;
    let rep_fut = run_preflight(
        &PreflightConfig {
            cert_path: future_c,
            key_path: enc_k,
            ca_path: None,
            expected_owner_uid: None,
            service_mode: ServiceMode::Nginx,
            expiry_policy: ExpiryPolicy::default(),
        },
        "node",
    )?;
    ensure(
        rep_fut
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR006")
            && rep_fut
                .findings
                .iter()
                .any(|f| f.rule_id.as_ref() == "NR015"),
        "expected NR006 generic and NR015 not-yet-valid",
    )?;
    Ok(())
}

#[test]
fn app_preflight_covers_warn_window() -> TestResult {
    let tmp = TempDir::new()?;
    let now = SystemTime::now();
    let day = Duration::from_hours(24);
    let warn_c = tmp.path().join("warn.crt");
    let warn_k = tmp.path().join("warn.key");
    let warn_start = now.checked_sub(day.saturating_mul(82)).ok_or("time")?;
    let warn_end = now.checked_add(day.saturating_mul(18)).ok_or("time")?;
    write_cert_with_window(&warn_c, &warn_k, warn_start, warn_end, None)?;
    let rep_warn = run_preflight(
        &PreflightConfig {
            cert_path: warn_c,
            key_path: warn_k,
            ca_path: None,
            expected_owner_uid: None,
            service_mode: ServiceMode::Envoy,
            expiry_policy: ExpiryPolicy::default(),
        },
        "node",
    )?;
    ensure(
        rep_warn
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR015"),
        "expected NR015 warn window",
    )?;
    Ok(())
}

#[tokio::test]
async fn app_scan_covers_nr002_stale_inode_nr012_pools_nr006_nr008_and_nr013() -> TestResult {
    let tmp = TempDir::new()?;
    let (proc_root, cron_dir, cert_dir) = setup_stale_scan_fixture(tmp.path())?;

    let cfg = ScanConfig {
        proc_root: proc_root.clone(),
        host_fs_prefix: tmp.path().to_path_buf(),
        systemd_dirs: Vec::new(),
        cron_roots: vec![cron_dir],
        ssh_dirs: Vec::new(),
        extra_cert_paths: vec![cert_dir],
        extra_wire_targets: vec![needreload_app::WireTargetSpec {
            addr: "127.0.0.1:9".parse()?,
            sni: None,
            expected_cert_path: None,
            protocol: WireProtocol::RawTls,
            client_auth: None,
        }],
        expiry_policy: ExpiryPolicy::default(),
        ticket_key_max_age_secs: 7 * 86_400,
        probe_timeout: Duration::from_millis(80),
        max_concurrency: 2,
        probe_local_listeners: false,
        include_dormant_jobs: true,
        ..ScanConfig::default()
    };

    let report = run_scan(&cfg, "edge-node").await?;
    let doc = run_doctor(&proc_root);
    ensure(
        !doc.recommendations.is_empty() || doc.euid == 0,
        "doctor failed",
    )?;

    for code in [
        "NR002", "NR006", "NR007", "NR008", "NR012", "NR013", "NR015",
    ] {
        ensure(
            report.findings.iter().any(|f| f.rule_id.as_ref() == code),
            &format!("expected rule {code} in run_scan report"),
        )?;
    }
    Ok(())
}

fn setup_stale_scan_fixture(
    root: &Path,
) -> TestResult<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
    let now = SystemTime::now();
    let day = Duration::from_hours(24);
    let proc_root = root.join("proc");
    let pdir = proc_root.join("8801");
    let root_dir = pdir.join("root");
    let cron_dir = root.join("cron.d");
    let cert_dir = root.join("certs");
    fs::create_dir_all(pdir.join("fd"))?;
    fs::create_dir_all(&cron_dir)?;
    fs::create_dir_all(&cert_dir)?;
    fs::create_dir_all(proc_root.join("net"))?;

    let ca = make_ca("Scan CA")?;
    let old_cert = cert_dir.join("live.crt");
    let tmp_k = root.join("tmp.key");
    let cert_start = now.checked_sub(day.saturating_mul(30)).ok_or("time")?;
    let cert_end = now.checked_add(day.saturating_mul(2)).ok_or("time")?;
    write_cert_with_window(&old_cert, &tmp_k, cert_start, cert_end, Some(&ca))?;
    let old_mtime = now.checked_sub(Duration::from_secs(300)).ok_or("time")?;
    fs::File::open(&old_cert)?.set_modified(old_mtime)?;

    let rel = old_cert
        .to_string_lossy()
        .trim_start_matches('/')
        .to_owned();
    let new_cert_in_root = root_dir.join(rel);
    if let Some(parent) = new_cert_in_root.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(&old_cert, &new_cert_in_root)?;

    let bad_key = cert_dir.join("service.key");
    fs::write(
        &bad_key,
        b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
    )?;
    fs::set_permissions(&bad_key, fs::Permissions::from_mode(0o644))?;
    fs::write(
        cron_dir.join("cert_job"),
        format!("0 1 * * * root cat {} >/dev/null\n", old_cert.display()),
    )?;
    write_proc_meta(&pdir, &proc_root, &old_cert, &bad_key)?;
    Ok((proc_root, cron_dir, cert_dir))
}

fn write_proc_meta(pdir: &Path, proc_root: &Path, cert_p: &Path, key_p: &Path) -> TestResult {
    fs::write(
        pdir.join("status"),
        "Name:\tgateway\nPPid:\t1\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n",
    )?;
    fs::write(
        pdir.join("stat"),
        "8801 (gateway) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0 0\n",
    )?;
    fs::write(pdir.join("comm"), "gateway")?;
    fs::write(pdir.join("cmdline"), b"/usr/bin/gateway\0")?;
    fs::write(pdir.join("cgroup"), "0::/\n")?;
    fs::write(
        pdir.join("limits"),
        "Max open files            1024                 4096                 files\n",
    )?;
    symlink(cert_p, pdir.join("fd/3"))?;
    symlink(key_p, pdir.join("fd/4"))?;
    symlink("socket:[777888]", pdir.join("fd/5"))?;
    fs::write(
        proc_root.join("net/tcp"),
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:9000 0100007F:01BB 01 00000000:00000000 00:00000000 00000000 0 0 777888 1 0 0 0 0\n",
    )?;
    Ok(())
}

#[tokio::test]
async fn e2e_v2_infra_audits_cover_acme_intermediate_jwt_nr021_and_nr022() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (proc_root, extras) = build_v2_infra_fixture(tmp.path())?;
    let cfg = ScanConfig {
        proc_root,
        host_fs_prefix: tmp.path().to_path_buf(),
        systemd_dirs: Vec::new(),
        cron_roots: Vec::new(),
        ssh_dirs: Vec::new(),
        extra_cert_paths: extras,
        extra_wire_targets: Vec::new(),
        probe_local_listeners: false,
        include_dormant_jobs: false,
        check_truststore_anchors: false,
        max_sni_probes_per_listener: 0,
        ..ScanConfig::default()
    };
    let report = run_scan(&cfg, "elite-node").await?;
    for rule in ["NR005", "NR008", "NR015", "NR021", "NR022", "NR023"] {
        ensure(
            report.findings.iter().any(|f| f.rule_id.as_ref() == rule),
            &format!("expected {rule} finding in v2 infra scan"),
        )?;
    }
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR015" && f.summary.contains("Intermediate CA")),
        "expected NR015 for expiring intermediate CA",
    )?;
    Ok(())
}

type V2FixturePaths = (std::path::PathBuf, Vec<std::path::PathBuf>);

fn build_v2_infra_fixture(root: &Path) -> TestResult<V2FixturePaths> {
    let now = SystemTime::now();
    let day = Duration::from_hours(24);
    let past = now.checked_sub(day.saturating_mul(10)).ok_or("time")?;
    let inter_exp = now.checked_add(day.saturating_mul(2)).ok_or("time")?;
    let leaf_exp = now.checked_add(day.saturating_mul(180)).ok_or("time")?;

    let root_ca = make_ca("Root CA")?;
    let mut inter_params = CertificateParams::new(Vec::new())?;
    inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    inter_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Shortlived Inter");
    inter_params.not_before = past.into();
    inter_params.not_after = inter_exp.into();
    let inter_issuer = CertifiedIssuer::signed_by(inter_params, KeyPair::generate()?, &root_ca)?;

    let mut leaf_params = CertificateParams::new(vec![String::from("v2.internal")])?;
    leaf_params.not_before = past.into();
    leaf_params.not_after = leaf_exp.into();
    let leaf_cert = leaf_params.signed_by(&KeyPair::generate()?, &inter_issuer)?;

    let chain_pem = format!("{}{}", leaf_cert.pem(), inter_issuer.pem());
    let chain_path = root.join("fullchain.pem");
    fs::write(&chain_path, &chain_pem)?;

    let acme_path = root.join("acme.json");
    let cert_b64 = encode_b64_simple(chain_pem.as_bytes());
    let acme_json = format!(
        "{{\"le\":{{\"Certificates\":[{{\"domain\":{{\"main\":\"v2.internal\"}},\"certificate\":\"{cert_b64}\",\"key\":\"\"}}]}}}}"
    );
    fs::write(&acme_path, acme_json)?;
    fs::set_permissions(&acme_path, fs::Permissions::from_mode(0o644))?;

    let jwt_path = root.join("sa.jwt");
    let hdr_b64 = encode_b64url_simple(br#"{"alg":"RS256"}"#);
    let pay_b64 = encode_b64url_simple(br#"{"exp":100,"iss":"https://kubernetes.default.svc"}"#);
    fs::write(&jwt_path, format!("{hdr_b64}.{pay_b64}.sig"))?;

    let proc_root = root.join("proc");
    let ca_override = root.join("extra-ca.pem");
    fs::write(&ca_override, root_ca.pem())?;
    write_disjoint_socket_and_ca_proc(&proc_root, &ca_override)?;
    Ok((proc_root, vec![chain_path, acme_path, jwt_path]))
}

fn write_disjoint_socket_and_ca_proc(proc_root: &Path, ca_override: &Path) -> TestResult {
    fs::create_dir_all(proc_root.join("net"))?;
    let now = SystemTime::now();
    let old_btime = now
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs()
        .saturating_sub(3600);
    fs::write(
        proc_root.join("stat"),
        format!("cpu 0 0 0 0\nbtime {old_btime}\n"),
    )?;
    fs::write(
        proc_root.join("net/tcp"),
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 991001 1 0 0 0 0\n   1: 0100007F:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 991002 1 0 0 0 0\n",
    )?;
    for (pid, ino) in [(9101_u32, 991_001_u64), (9102_u32, 991_002_u64)] {
        let pdir = proc_root.join(pid.to_string());
        fs::create_dir_all(pdir.join("fd"))?;
        fs::write(
            pdir.join("status"),
            "Name:\tenvoy\nPPid:\t1\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n",
        )?;
        fs::write(
            pdir.join("stat"),
            format!("{pid} (envoy) S 1 {pid} {pid} 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0 0\n"),
        )?;
        fs::write(pdir.join("comm"), "envoy")?;
        fs::write(pdir.join("cmdline"), b"/usr/bin/envoy\0")?;
        fs::write(pdir.join("cgroup"), "0::/\n")?;
        fs::write(pdir.join("limits"), "Max open files 1024 4096 files\n")?;
        fs::write(
            pdir.join("environ"),
            format!("NODE_EXTRA_CA_CERTS={}\0", ca_override.display()),
        )?;
        symlink(format!("socket:[{ino}]"), pdir.join("fd/3"))?;
    }
    Ok(())
}

#[tokio::test]
async fn e2e_mtls_verify_wire_authenticates_client_certificate() -> TestResult {
    use rustls::{
        RootCertStore, ServerConfig, pki_types::PrivateKeyDer, server::WebPkiClientVerifier,
    };
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let tmp = tempfile::tempdir()?;
    let ca = make_ca("mTLS Test CA")?;
    let mut srv_params = CertificateParams::new(vec![String::from("localhost")])?;
    let srv_key = KeyPair::generate()?;
    let srv_cert = srv_params.signed_by(&srv_key, &ca)?;
    srv_params = CertificateParams::new(vec![String::from("client.internal")])?;
    let cli_key = KeyPair::generate()?;
    let cli_cert = srv_params.signed_by(&cli_key, &ca)?;

    let cli_cert_path = tmp.path().join("client.crt");
    let cli_key_path = tmp.path().join("client.key");
    let srv_cert_path = tmp.path().join("server.crt");
    fs::write(&cli_cert_path, cli_cert.pem())?;
    fs::write(&cli_key_path, cli_key.serialize_pem())?;
    fs::write(&srv_cert_path, srv_cert.pem())?;

    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone())?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key_der =
        PrivateKeyDer::try_from(srv_key.serialize_der()).map_err(|e| format!("key der: {e}"))?;
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![srv_cert.der().clone()], key_der)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            drop(acceptor.accept(stream).await);
        }
    });

    let target = needreload_app::WireTargetSpec {
        addr,
        sni: Some(String::from("localhost")),
        expected_cert_path: Some(srv_cert_path),
        protocol: WireProtocol::RawTls,
        client_auth: Some(needreload_tls::ClientAuthSpec {
            cert_path: cli_cert_path,
            key_path: cli_key_path,
        }),
    };
    let report =
        needreload_app::run_verify_wire(&target, "mtls-host", Duration::from_secs(2)).await?;
    task.abort();
    ensure(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR004"),
        "mTLS handshake + disk match should succeed without NR004",
    )?;
    Ok(())
}

fn encode_b64_simple(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = u32::from(*chunk.first().unwrap_or(&0));
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        for shift in [18_u32, 12, 6, 0] {
            let idx = usize::try_from((triple >> shift) & 0x3F).unwrap_or(0);
            if let Some(&ch) = TABLE.get(idx) {
                out.push(char::from(ch));
            }
        }
        if chunk.len() < 3 {
            let trim = 3_usize.saturating_sub(chunk.len());
            out.truncate(out.len().saturating_sub(trim));
            for _ in 0..trim {
                out.push('=');
            }
        }
    }
    out
}

fn encode_b64url_simple(input: &[u8]) -> String {
    encode_b64_simple(input)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned()
}

#[tokio::test]
async fn e2e_pkcs12_scan_and_wire_expansion_detect_stale_sni_and_keystore() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let now = SystemTime::now();
    let past = now.checked_sub(Duration::from_hours(240)).ok_or("time")?;
    let soon = now.checked_add(Duration::from_hours(48)).ok_or("time")?;
    let key_p = tmp.path().join("p12_src.key");
    let crt_p = tmp.path().join("p12_src.crt");
    let p12_p = tmp.path().join("broker.p12");
    write_cert_with_window(&crt_p, &key_p, past, soon, None)?;
    let status = std::process::Command::new("openssl")
        .args(["pkcs12", "-export", "-in"])
        .arg(&crt_p)
        .arg("-inkey")
        .arg(&key_p)
        .arg("-out")
        .arg(&p12_p)
        .args(["-passout", "pass:kafka-pw"])
        .status()?;
    ensure(status.success(), "openssl pkcs12 export failed")?;
    fs::set_permissions(&p12_p, fs::Permissions::from_mode(0o644))?;

    let (disk_cert_path, addr, task) = spawn_sni_mock(tmp.path(), "vhost.internal").await?;
    let cfg = ScanConfig {
        proc_root: tmp.path().join("empty_proc"),
        host_fs_prefix: tmp.path().to_path_buf(),
        systemd_dirs: Vec::new(),
        cron_roots: Vec::new(),
        ssh_dirs: Vec::new(),
        extra_cert_paths: vec![p12_p, disk_cert_path],
        extra_wire_targets: vec![needreload_app::WireTargetSpec {
            addr,
            sni: Some(String::from("vhost.internal")),
            expected_cert_path: None,
            protocol: WireProtocol::RawTls,
            client_auth: None,
        }],
        keystore_passwords: vec![zeroize::Zeroizing::new(String::from("kafka-pw"))],
        probe_local_listeners: false,
        include_dormant_jobs: false,
        check_truststore_anchors: false,
        ..ScanConfig::default()
    };
    let report = run_scan(&cfg, "kafka-node").await?;
    task.abort();
    for rule in ["NR004", "NR008", "NR015"] {
        ensure(
            report.findings.iter().any(|f| f.rule_id.as_ref() == rule),
            &format!("expected {rule} for PKCS#12 + SNI scan"),
        )?;
    }
    Ok(())
}

type SniMockHandle = (
    std::path::PathBuf,
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
);

async fn spawn_sni_mock(dir: &Path, hostname: &str) -> TestResult<SniMockHandle> {
    use rustls::{
        ServerConfig, pki_types::PrivateKeyDer, server::ResolvesServerCertUsingSni,
        sign::CertifiedKey,
    };
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let disk_p = CertificateParams::new(vec![String::from(hostname)])?;
    let disk_c = disk_p.self_signed(&KeyPair::generate()?)?;
    let disk_cert_path = dir.join("vhost.crt");
    fs::write(&disk_cert_path, disk_c.pem())?;

    let wire_p = CertificateParams::new(vec![String::from(hostname)])?;
    let wire_k = KeyPair::generate()?;
    let wire_c = wire_p.self_signed(&wire_k)?;
    let provider = rustls::crypto::ring::default_provider();
    let sni_key = provider.key_provider.load_private_key(
        PrivateKeyDer::try_from(wire_k.serialize_der()).map_err(ToString::to_string)?,
    )?;
    let mut resolver = ResolvesServerCertUsingSni::new();
    resolver.add(
        hostname,
        CertifiedKey::new(vec![wire_c.der().clone()], sni_key),
    )?;
    let srv_cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            drop(acceptor.accept(stream).await);
        }
    });
    Ok((disk_cert_path, addr, task))
}

#[tokio::test]
async fn audits_kubeconfig_cabundle_yaml_and_exports_per_cert_openmetrics() -> TestResult {
    let tmp = TempDir::new()?;
    let now = SystemTime::now();
    let day = Duration::from_hours(24);
    let cert_p = tmp.path().join("kube.crt");
    let key_p = tmp.path().join("kube.key");
    let start = now.checked_sub(day.saturating_mul(25)).ok_or("time")?;
    let end = now.checked_add(day.saturating_mul(2)).ok_or("time")?;
    write_cert_with_window(&cert_p, &key_p, start, end, None)?;

    let kube_file = tmp.path().join("admin.conf");
    let yaml = format!(
        "apiVersion: v1\nkind: Config\nclusters:\n- name: prod\n  cluster:\n    certificate-authority: {}\nusers:\n- name: broken\n  user:\n    client-certificate-data: @@@invalid@@@\n",
        cert_p.display()
    );
    fs::write(&kube_file, yaml)?;

    let cfg = ScanConfig {
        proc_root: tmp.path().join("no_proc"),
        systemd_dirs: Vec::new(),
        cron_roots: Vec::new(),
        ssh_dirs: Vec::new(),
        kube_paths: vec![kube_file],
        audit_kubeconfigs: false,
        probe_local_listeners: false,
        include_dormant_jobs: false,
        check_truststore_anchors: false,
        ..ScanConfig::default()
    };
    let report = run_scan(&cfg, "kube-node").await?;
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR015"),
        "expected NR015 for expiring kubeconfig cert",
    )?;
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR024"),
        "expected NR024 for corrupt embedded base64 in kubeconfig",
    )?;
    ensure(
        !report.observed_certs.is_empty(),
        "expected observed_certs populated for kubeconfig cert",
    )?;

    let prom = needreload_app::render_openmetrics(&report)?;
    ensure(
        prom.contains("needreload_cert_not_after_timestamp_seconds{")
            && prom.contains("needreload_cert_expires_in_seconds{")
            && prom.contains("needreload_build_info{"),
        "OpenMetrics output missing per-cert telemetry gauges",
    )?;
    Ok(())
}

#[tokio::test]
async fn resolves_dns_wire_target_and_detects_cdp_revocation() -> TestResult {
    let (resolved, sni) = needreload_tls::resolve_wire_target("localhost:443").await?;
    ensure(
        resolved.port() == 443 && sni.as_deref() == Some("localhost"),
        "DNS target should resolve port 443 and infer SNI",
    )?;

    let (tls_addr, crl_task, tls_task) = spawn_cdp_and_tls_mock().await?;
    let report = Box::pin(needreload_app::run_verify_wire_checked(
        &needreload_app::WireTargetSpec {
            addr: tls_addr,
            sni: Some(String::from("localhost")),
            expected_cert_path: None,
            protocol: WireProtocol::RawTls,
            client_auth: None,
        },
        "cdp-host",
        Duration::from_secs(3),
        true,
    ))
    .await?;

    crl_task.abort();
    tls_task.abort();

    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR018" && f.summary.contains("REVOKED")),
        "expected CRITICAL NR018 revoked finding from live CDP check",
    )?;
    ensure(
        !report.observed_crls.is_empty(),
        "expected observed_crls recorded from live CDP verification",
    )?;
    Ok(())
}

type CdpMockBundle = (
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
);

async fn spawn_cdp_and_tls_mock() -> TestResult<CdpMockBundle> {
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
    };

    let crl_listener = TcpListener::bind("127.0.0.1:0").await?;
    let crl_addr = crl_listener.local_addr()?;
    let crl_url = format!("http://{crl_addr}/ca.crl");

    let ca_key = KeyPair::generate()?;
    let ca_params = CertificateParams::new(vec![String::from("CDP Test CA")])?;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let mut leaf_params = CertificateParams::new(vec![String::from("localhost")])?;
    leaf_params.serial_number = Some(rcgen::SerialNumber::from(0x42_u64));
    leaf_params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 31],
            der_cdp_extension_single_uri(&crl_url),
        ));
    let leaf_key = KeyPair::generate()?;
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;

    let der_crl = minimal_crl_with_revoked_serial(0x42);
    let crl_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = crl_listener.accept().await {
            let mut req = [0_u8; 512];
            drop(s.read(&mut req).await);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                der_crl.len()
            );
            drop(s.write_all(hdr.as_bytes()).await);
            drop(s.write_all(&der_crl).await);
        }
    });

    let provider = rustls::crypto::ring::default_provider();
    let srv_key = rustls::pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der())
        .map_err(ToString::to_string)?;
    let srv_cfg = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone(), ca_cert.der().clone()],
            srv_key,
        )?;
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(srv_cfg));
    let tls_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tls_addr = tls_listener.local_addr()?;
    let tls_task = tokio::spawn(async move {
        if let Ok((stream, _)) = tls_listener.accept().await {
            drop(acceptor.accept(stream).await);
        }
    });
    Ok((tls_addr, crl_task, tls_task))
}

fn der_tlv(tag: u8, inner: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.push(u8::try_from(inner.len()).unwrap_or(0));
    out.extend_from_slice(inner);
    out
}

fn der_cdp_extension_single_uri(uri: &str) -> Vec<u8> {
    let gen_name = der_tlv(0x86, uri.as_bytes());
    let full_names = der_tlv(0xa0, &gen_name);
    let dp_name = der_tlv(0xa0, &full_names);
    let dp = der_tlv(0x30, &dp_name);
    der_tlv(0x30, &dp)
}

fn minimal_crl_with_revoked_serial(serial_byte: u8) -> Vec<u8> {
    let oid_rsa_sha256 = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    ];
    let sig_alg = der_tlv(0x30, &oid_rsa_sha256);
    let atv = der_tlv(
        0x30,
        &[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x02, b'c', b'a'],
    );
    let issuer = der_tlv(0x30, &der_tlv(0x31, &atv));
    let this_t = der_tlv(0x18, b"20260101000000Z");
    let next_t = der_tlv(0x18, b"20300101000000Z");
    let rev_entry = der_tlv(
        0x30,
        &[
            0x02,
            0x01,
            serial_byte,
            0x18,
            0x0f,
            b'2',
            b'0',
            b'2',
            b'6',
            b'0',
            b'6',
            b'0',
            b'1',
            b'0',
            b'0',
            b'0',
            b'0',
            b'0',
            b'0',
            b'Z',
        ],
    );
    let rev_seq = der_tlv(0x30, &rev_entry);

    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&sig_alg);
    tbs_inner.extend_from_slice(&issuer);
    tbs_inner.extend_from_slice(&this_t);
    tbs_inner.extend_from_slice(&next_t);
    tbs_inner.extend_from_slice(&rev_seq);
    let tbs = der_tlv(0x30, &tbs_inner);

    let mut crl_inner = Vec::new();
    crl_inner.extend_from_slice(&tbs);
    crl_inner.extend_from_slice(&sig_alg);
    crl_inner.extend_from_slice(&[0x03, 0x02, 0x00, 0x01]);
    der_tlv(0x30, &crl_inner)
}

fn qa_b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    for chunk in input.chunks(3) {
        let b0 = *chunk.first().unwrap_or(&0);
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let triple = (usize::from(b0) << 16) | (usize::from(b1) << 8) | usize::from(b2);
        let idx0 = (triple >> 18) & 0x3f;
        let idx1 = (triple >> 12) & 0x3f;
        let idx2 = (triple >> 6) & 0x3f;
        let idx3 = triple & 0x3f;
        let ch = |i: usize| char::from(TABLE.get(i).copied().unwrap_or(b'A'));
        out.push(ch(idx0));
        out.push(ch(idx1));
        out.push(if chunk.len() > 1 { ch(idx2) } else { '=' });
        out.push(if chunk.len() > 2 { ch(idx3) } else { '=' });
    }
    out
}

fn minimal_expired_crl_der() -> Vec<u8> {
    let oid_rsa_sha256 = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    ];
    let sig_alg = der_tlv(0x30, &oid_rsa_sha256);
    let atv = der_tlv(
        0x30,
        &[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x02, b'c', b'a'],
    );
    let issuer = der_tlv(0x30, &der_tlv(0x31, &atv));
    let this_t = der_tlv(0x18, b"20190101000000Z");
    let next_t = der_tlv(0x18, b"20200101000000Z");
    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&sig_alg);
    tbs_inner.extend_from_slice(&issuer);
    tbs_inner.extend_from_slice(&this_t);
    tbs_inner.extend_from_slice(&next_t);
    let tbs = der_tlv(0x30, &tbs_inner);
    let mut crl_inner = Vec::new();
    crl_inner.extend_from_slice(&tbs);
    crl_inner.extend_from_slice(&sig_alg);
    crl_inner.extend_from_slice(&[0x03, 0x02, 0x00, 0x01]);
    der_tlv(0x30, &crl_inner)
}

fn k8s_mock_json_for_path(
    req_line: &str,
    cert1_b64: &str,
    key_mismatch_b64: &str,
    expiring_cert_b64: &str,
    expired_crl_b64: &str,
) -> String {
    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
    if path.starts_with("/api/v1/secrets") && !path.contains("continue=page2") {
        return format!(
            r#"{{"kind":"SecretList","metadata":{{"continue":"page2"}},"items":[{{"metadata":{{"name":"ingress-tls","namespace":"prod"}},"type":"kubernetes.io/tls","data":{{"tls.crt":"{cert1_b64}","tls.key":"{key_mismatch_b64}"}}}}]}}"#
        );
    }
    if path.starts_with("/api/v1/secrets") && path.contains("continue=page2") {
        return format!(
            r#"{{"kind":"SecretList","metadata":{{}},"items":[{{"metadata":{{"name":"expiring-tls","namespace":"prod"}},"type":"kubernetes.io/tls","data":{{"tls.crt":"{expiring_cert_b64}"}}}}]}}"#
        );
    }
    if path.starts_with("/api/v1/configmaps") {
        return format!(
            r#"{{"kind":"ConfigMapList","metadata":{{}},"items":[{{"metadata":{{"name":"ca-crl-map","namespace":"prod"}},"binaryData":{{"revoked.crl":"{expired_crl_b64}"}}}}]}}"#
        );
    }
    if path.contains("validatingwebhookconfigurations") {
        return format!(
            r#"{{"kind":"ValidatingWebhookConfigurationList","metadata":{{}},"items":[{{"metadata":{{"name":"vault-webhook"}},"webhooks":[{{"name":"vault.hook","clientConfig":{{"caBundle":"{expiring_cert_b64}"}}}}]}}]}}"#
        );
    }
    String::from(r#"{"metadata":{},"items":[]}"#)
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end TLS Kubernetes REST mock + pagination + Prometheus telemetry assertion"
)]
async fn e2e_live_k8s_api_audits_paginated_secrets_spki_mismatch_crl_and_webhooks() -> TestResult {
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
    };

    let tmp = TempDir::new()?;
    let srv_key = KeyPair::generate()?;
    let mut srv_params = CertificateParams::new(vec![String::from("127.0.0.1")])?;
    srv_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "127.0.0.1");
    let srv_cert = srv_params.self_signed(&srv_key)?;

    let ca = make_ca("k8s-test-ca")?;
    let k1 = KeyPair::generate()?;
    let mut p1 = CertificateParams::new(vec![String::from("api.k8s.local")])?;
    p1.not_before = (SystemTime::now() - Duration::from_hours(24)).into();
    p1.not_after = (SystemTime::now() + Duration::from_hours(120 * 24)).into();
    let cert1 = p1.signed_by(&k1, &ca)?;
    let mismatched_key = KeyPair::generate()?;

    let k2 = KeyPair::generate()?;
    let mut p2 = CertificateParams::new(vec![String::from("expiring.k8s.local")])?;
    p2.not_before = (SystemTime::now() - Duration::from_hours(60 * 24)).into();
    p2.not_after = (SystemTime::now() + Duration::from_hours(2 * 24)).into();
    let exp_cert = p2.signed_by(&k2, &ca)?;

    let cert1_b64 = qa_b64_encode(format!("{}{}", cert1.pem(), ca.pem()).as_bytes());
    let mismatch_key_b64 = qa_b64_encode(mismatched_key.serialize_pem().as_bytes());
    let exp_cert_b64 = qa_b64_encode(format!("{}{}", exp_cert.pem(), ca.pem()).as_bytes());
    let exp_crl_b64 = qa_b64_encode(&minimal_expired_crl_der());

    let provider = rustls::crypto::ring::default_provider();
    let srv_priv = rustls::pki_types::PrivateKeyDer::try_from(srv_key.serialize_der())
        .map_err(ToString::to_string)?;
    let tls_cfg = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![srv_cert.der().clone()], srv_priv)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(tls_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let srv_task = tokio::spawn(async move {
        for _ in 0..16 {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut buf = [0_u8; 4096];
            let Ok(n) = tls.read(&mut buf).await else {
                continue;
            };
            let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
            let req_line = req.lines().next().unwrap_or("");
            let body = if req.contains("Authorization: Bearer mock-k8s-token") {
                k8s_mock_json_for_path(
                    req_line,
                    &cert1_b64,
                    &mismatch_key_b64,
                    &exp_cert_b64,
                    &exp_crl_b64,
                )
            } else {
                String::from(r#"{"kind":"Status","code":401}"#)
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            drop(tls.write_all(resp.as_bytes()).await);
            drop(tls.shutdown().await);
        }
    });

    let kc_path = tmp.path().join("kubeconfig");
    let srv_ca_b64 = qa_b64_encode(srv_cert.pem().as_bytes());
    fs::write(
        &kc_path,
        format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    certificate-authority-data: {srv_ca_b64}\n    server: https://{addr}\nusers:\n- user:\n    token: mock-k8s-token\n"
        ),
    )?;

    let cfg = ScanConfig {
        proc_root: tmp.path().join("missing-proc"),
        host_fs_prefix: tmp.path().to_path_buf(),
        systemd_dirs: Vec::new(),
        cron_roots: Vec::new(),
        ssh_dirs: Vec::new(),
        probe_local_listeners: false,
        include_dormant_jobs: false,
        check_truststore_anchors: false,
        audit_kubeconfigs: false,
        k8s_api: true,
        k8s_kubeconfig: Some(kc_path),
        probe_timeout: Duration::from_millis(1500),
        ..ScanConfig::default()
    };

    let report = run_scan(&cfg, "k8s-cluster").await?;
    srv_task.abort();

    let diag: Vec<String> = report
        .findings
        .iter()
        .map(|f| format!("{}: {}", f.rule_id, f.summary))
        .collect();
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR005"),
        &format!("expected NR005 for Secret tls.crt vs tls.key SPKI mismatch; got: {diag:?}"),
    )?;
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR015"),
        "expected NR015 for paginated page2 expiring Secret/Webhook cert",
    )?;
    ensure(
        report
            .findings
            .iter()
            .any(|f| f.rule_id.as_ref() == "NR018"),
        "expected NR018 for ConfigMap expired CRL",
    )?;
    ensure(
        report
            .observed_certs
            .iter()
            .any(|c| c.source_kind == "k8s_secret")
            && report
                .observed_certs
                .iter()
                .any(|c| c.source_kind == "k8s_webhook"),
        "expected observed_certs from k8s_secret and k8s_webhook",
    )?;
    let prom = needreload_app::render_openmetrics(&report)?;
    ensure(
        prom.contains("k8s_webhook") && prom.contains("needreload_crl_stale"),
        "OpenMetrics output missing Kubernetes Webhook/CRL series",
    )?;
    Ok(())
}
