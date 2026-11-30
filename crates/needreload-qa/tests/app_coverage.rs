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
        }],
        expiry_policy: ExpiryPolicy::default(),
        ticket_key_max_age_secs: 7 * 86_400,
        probe_timeout: Duration::from_millis(80),
        max_concurrency: 2,
        probe_local_listeners: false,
        include_dormant_jobs: true,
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
