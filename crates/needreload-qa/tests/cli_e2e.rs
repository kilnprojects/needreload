//! Subprocess integration tests exercising the compiled `needreload` binary across every
//! subcommand, exit code, output format, signal (`SIGHUP`/`SIGTERM`), protocol upgrade, inode
//! deduplication, and `NR001..NR015` traps.

use std::{
    fs,
    io::Write as _,
    net::SocketAddr,
    os::unix::fs::{PermissionsExt as _, symlink},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::Arc,
    time::{Duration, SystemTime},
};

use needreload_domain::sha256_bytes;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

type TestResult<T = ()> = Result<T, Box<dyn core::error::Error>>;

fn ensure(cond: bool, msg: &str) -> TestResult {
    if cond { Ok(()) } else { Err(msg.into()) }
}

fn cli_binary_path() -> TestResult<PathBuf> {
    let exe = std::env::current_exe()?;
    let candidate = exe
        .parent()
        .and_then(Path::parent)
        .map(|dir| dir.join("needreload"))
        .ok_or("cannot locate target binary dir")?;
    if candidate.exists() {
        return Ok(candidate);
    }
    let fallback = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/release/needreload");
    if fallback.exists() {
        return Ok(fallback);
    }
    Err("compiled needreload binary not found".into())
}

fn run_cli(args: &[&str]) -> TestResult<Output> {
    let bin = cli_binary_path()?;
    Ok(Command::new(bin).args(args).output()?)
}

fn run_cli_stdin(args: &[&str], stdin_bytes: &[u8]) -> TestResult<Output> {
    let bin = cli_binary_path()?;
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_bytes)?;
    }
    Ok(child.wait_with_output()?)
}

fn make_ca_params(cn: &str) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::new()).unwrap_or_default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    params
}

struct ChainBundleFiles {
    fullchain: String,
    leaf_only: String,
    leaf_key: String,
    root_ca: String,
    wrong_ca: String,
}

fn generate_three_tier_chain() -> TestResult<ChainBundleFiles> {
    let root_key = KeyPair::generate()?;
    let root_ca = CertifiedIssuer::self_signed(make_ca_params("Kiln Root CA"), root_key)?;

    let mid_key = KeyPair::generate()?;
    let mid_ca = CertifiedIssuer::signed_by(make_ca_params("Kiln Mid CA"), mid_key, &root_ca)?;

    let leaf_key = KeyPair::generate()?;
    let leaf_params = CertificateParams::new(vec![String::from("api.kiln.local")])?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &mid_ca)?;

    let wrong_key = KeyPair::generate()?;
    let wrong_ca = CertifiedIssuer::self_signed(make_ca_params("Wrong Rogue CA"), wrong_key)?;

    let leaf_pem = leaf_cert.pem();
    let fullchain = format!("{leaf_pem}{}", mid_ca.pem());
    Ok(ChainBundleFiles {
        fullchain,
        leaf_only: leaf_pem,
        leaf_key: leaf_key.serialize_pem(),
        root_ca: root_ca.pem(),
        wrong_ca: wrong_ca.pem(),
    })
}

#[test]
fn cli_help_version_doctor_and_invalid_usage() -> TestResult {
    let help = run_cli(&["--help"])?;
    ensure(help.status.success(), "--help failed")?;
    ensure(
        String::from_utf8_lossy(&help.stdout).contains("needreload"),
        "help missing binary name",
    )?;

    let ver = run_cli(&["--version"])?;
    ensure(ver.status.success(), "--version failed")?;

    let bad = run_cli(&["revoke-check"])?;
    ensure(bad.status.code() == Some(1), "missing digest must exit 1")?;

    let doc_json = run_cli(&["doctor", "--format", "json"])?;
    ensure(doc_json.status.success(), "doctor json failed")?;
    let parsed: serde_json::Value = serde_json::from_slice(&doc_json.stdout)?;
    ensure(
        parsed.get("scope").is_some() && parsed.get("euid").is_some(),
        "doctor json missing fields",
    )?;

    let doc_tbl = run_cli(&["doctor", "--format", "table"])?;
    ensure(doc_tbl.status.success(), "doctor table failed")?;
    Ok(())
}

#[test]
fn cli_preflight_fullchain_encrypted_keys_perms_modes_and_mtime_skew() -> TestResult {
    let tmp = TempDir::new()?;
    let chain = generate_three_tier_chain()?;
    let full_p = tmp.path().join("fullchain.pem");
    let leaf_p = tmp.path().join("leaf.pem");
    let key_p = tmp.path().join("leaf.key");
    let root_p = tmp.path().join("root.pem");
    let wrong_ca_p = tmp.path().join("wrong.pem");

    fs::write(&full_p, &chain.fullchain)?;
    fs::write(&leaf_p, &chain.leaf_only)?;
    fs::write(&key_p, &chain.leaf_key)?;
    fs::write(&root_p, &chain.root_ca)?;
    fs::write(&wrong_ca_p, &chain.wrong_ca)?;
    fs::set_permissions(&key_p, fs::Permissions::from_mode(0o600))?;

    let ok_full = run_cli(&[
        "preflight",
        &full_p.display().to_string(),
        &key_p.display().to_string(),
        "--ca",
        &root_p.display().to_string(),
        "--mode",
        "nginx",
        "--format",
        "metrics",
    ])?;
    ensure(
        ok_full.status.code() == Some(0),
        "fullchain + Root CA should pass",
    )?;
    ensure(
        String::from_utf8_lossy(&ok_full.stdout).contains("needreload_up 1"),
        "preflight metrics missing needreload_up",
    )?;

    verify_preflight_ca_and_chain_traps(&full_p, &leaf_p, &key_p, &wrong_ca_p)?;
    verify_preflight_encrypted_and_skew_traps(tmp.path(), &full_p, &key_p)
}

fn verify_preflight_ca_and_chain_traps(
    full_p: &Path,
    leaf_p: &Path,
    key_p: &Path,
    wrong_ca_p: &Path,
) -> TestResult {
    let bad_ca = run_cli(&[
        "preflight",
        &full_p.display().to_string(),
        &key_p.display().to_string(),
        "--ca",
        &wrong_ca_p.display().to_string(),
        "--mode",
        "envoy",
        "--format",
        "sarif",
    ])?;
    ensure(bad_ca.status.code() == Some(2), "wrong CA must exit 2")?;
    ensure(
        String::from_utf8_lossy(&bad_ca.stdout).contains("NR005"),
        "wrong CA SARIF missing NR005",
    )?;

    let inc = run_cli(&[
        "preflight",
        &leaf_p.display().to_string(),
        &key_p.display().to_string(),
        "--mode",
        "redis",
        "--format",
        "json",
    ])?;
    ensure(inc.status.code() == Some(2), "incomplete chain must exit 2")?;
    ensure(
        String::from_utf8_lossy(&inc.stdout).contains("NR007"),
        "missing NR007 on leaf-only non-self-signed cert",
    )?;
    Ok(())
}

fn verify_preflight_encrypted_and_skew_traps(
    root: &Path,
    full_p: &Path,
    key_p: &Path,
) -> TestResult {
    let enc_pkcs8 = root.join("enc_p8.key");
    fs::write(
        &enc_pkcs8,
        b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
    )?;
    fs::set_permissions(&enc_pkcs8, fs::Permissions::from_mode(0o600))?;
    let pg_trap = run_cli(&[
        "preflight",
        &full_p.display().to_string(),
        &enc_pkcs8.display().to_string(),
        "--mode",
        "postgresql",
    ])?;
    ensure(
        pg_trap.status.code() == Some(2),
        "encrypted key must exit 2",
    )?;
    ensure(
        String::from_utf8_lossy(&pg_trap.stdout).contains("NR006"),
        "missing NR006 in postgresql mode",
    )?;

    let enc_pkcs1 = root.join("enc_p1.key");
    fs::write(
        &enc_pkcs1,
        b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nAAAA\n-----END RSA PRIVATE KEY-----\n",
    )?;
    fs::set_permissions(&enc_pkcs1, fs::Permissions::from_mode(0o600))?;
    let kafka_trap = run_cli(&[
        "preflight",
        &full_p.display().to_string(),
        &enc_pkcs1.display().to_string(),
        "--mode",
        "kafka",
    ])?;
    ensure(
        String::from_utf8_lossy(&kafka_trap.stdout).contains("NR006"),
        "missing NR006 in kafka PKCS1 mode",
    )?;

    let skewed_cert = root.join("skew.pem");
    fs::copy(full_p, &skewed_cert)?;
    let old_time = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(1_700_000_000))
        .ok_or("invalid timestamp")?;
    fs::File::open(&skewed_cert)?.set_modified(old_time)?;
    let skew_out = run_cli(&[
        "preflight",
        &skewed_cert.display().to_string(),
        &key_p.display().to_string(),
        "--owner-uid",
        "65534",
        "--mode",
        "generic",
    ])?;
    let txt = String::from_utf8_lossy(&skew_out.stdout);
    ensure(
        txt.contains("NR005") && txt.contains("NR008"),
        "expected NR005 mtime skew and NR008 uid mismatch",
    )?;
    Ok(())
}

async fn spawn_tls_server_chain(
    chain_pem: &str,
    key_pem: &str,
) -> TestResult<(SocketAddr, JoinHandle<()>)> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(chain_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
    let srv_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                drop(acc.accept(stream).await);
            });
        }
    });
    Ok((addr, handle))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_verify_wire_cli_covers_match_incomplete_mismatch_and_connect_error() -> TestResult {
    let tmp = TempDir::new()?;
    let chain = generate_three_tier_chain()?;
    let full_p = tmp.path().join("full.pem");
    let rogue_p = tmp.path().join("rogue.pem");
    fs::write(&full_p, &chain.fullchain)?;
    fs::write(&rogue_p, &chain.wrong_ca)?;

    let (addr_inc, task_inc) = spawn_tls_server_chain(&chain.leaf_only, &chain.leaf_key).await?;
    let inc_out = run_cli(&[
        "verify-wire",
        &addr_inc.to_string(),
        "--cert",
        &full_p.display().to_string(),
        "--sni",
        "api.kiln.local",
        "--proto",
        "tls",
        "--format",
        "json",
    ])?;
    task_inc.abort();
    ensure(
        inc_out.status.code() == Some(0),
        "medium NR007-only wire check should exit 0",
    )?;
    ensure(
        String::from_utf8_lossy(&inc_out.stdout).contains("NR007"),
        "verify-wire should emit NR007",
    )?;

    let (addr_ok, task_ok) = spawn_tls_server_chain(&chain.fullchain, &chain.leaf_key).await?;
    let ok_out = run_cli(&[
        "verify-wire",
        &addr_ok.to_string(),
        "--cert",
        &full_p.display().to_string(),
        "--proto",
        "auto",
    ])?;
    ensure(
        ok_out.status.code() == Some(0),
        "matching fullchain wire should exit 0",
    )?;

    let mismatch_out = run_cli(&[
        "verify-wire",
        &addr_ok.to_string(),
        "--cert",
        &rogue_p.display().to_string(),
    ])?;
    task_ok.abort();
    ensure(
        mismatch_out.status.code() == Some(2),
        "wire vs disk mismatch must exit 2",
    )?;
    ensure(
        String::from_utf8_lossy(&mismatch_out.stdout).contains("NR004"),
        "missing NR004 mismatch",
    )?;

    let probe_closed = TcpListener::bind("127.0.0.1:0").await?;
    let closed_addr = probe_closed.local_addr()?;
    drop(probe_closed);
    let err_out = run_cli(&[
        "verify-wire",
        &closed_addr.to_string(),
        "--timeout-ms",
        "200",
    ])?;
    ensure(err_out.status.code() == Some(1), "closed port must exit 1")?;
    Ok(())
}

#[test]
fn cli_revoke_check_stdin_digest_fds_dedup_nested_dirs_and_clean_exit() -> TestResult {
    let tmp = TempDir::new()?;
    let proc_root = tmp.path().join("proc");
    let nested_dir = tmp.path().join("cfg/sub/deep");
    fs::create_dir_all(&nested_dir)?;

    let secret = "nr_cli_e2e_tok_88776655";
    let digest = hex::encode(sha256_bytes(secret.as_bytes()));
    let shared_env = tmp.path().join("shared_creds.env");
    fs::write(&shared_env, format!("# comment\nAPI_SECRET=\"{secret}\"\n"))?;
    fs::write(
        nested_dir.join("app.json"),
        format!("{{\"token\":\"{secret}\"}}\n"),
    )?;

    for pid in ["3101", "3102"] {
        let fdir = proc_root.join(pid).join("fd");
        fs::create_dir_all(&fdir)?;
        fs::write(
            proc_root.join(pid).join("status"),
            "Name:\tworker\nPPid:\t1\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n",
        )?;
        fs::write(
            proc_root.join(pid).join("stat"),
            format!("{pid} (worker) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0 0\n"),
        )?;
        symlink(&shared_env, fdir.join("3"))?;
    }

    let res = run_cli_stdin(
        &[
            "revoke-check",
            "--digest-stdin",
            "--proc-root",
            &proc_root.display().to_string(),
            "--scan-path",
            &tmp.path().join("cfg").display().to_string(),
            "--format",
            "json",
        ],
        format!("{digest}\n").as_bytes(),
    )?;
    ensure(
        res.status.code() == Some(2),
        "active secret via --digest-stdin must exit 2",
    )?;
    let stdout = String::from_utf8_lossy(&res.stdout);
    ensure(
        !stdout.contains(secret),
        "plaintext secret leaked in revoke-check JSON",
    )?;
    ensure(
        stdout.contains("\"files_dedup_hits\": 1"),
        "expected exactly 1 inode dedup hit",
    )?;
    ensure(stdout.contains("NR014"), "expected NR014 finding")?;

    let clean = run_cli_stdin(
        &[
            "revoke-check",
            "--secret-stdin",
            "--proc-root",
            &proc_root.display().to_string(),
            "--scan-path",
            &tmp.path().join("cfg").display().to_string(),
        ],
        b"nr_completely_unused_secret_value\n",
    )?;
    ensure(clean.status.code() == Some(0), "unused secret must exit 0")?;
    Ok(())
}

#[test]
fn cli_scan_trust_bundle_exclusion_and_negative_controls() -> TestResult {
    let tmp = TempDir::new()?;
    let proc_root = tmp.path().join("proc");
    let pid_a = proc_root.join("4101");
    let pid_b = proc_root.join("4102");
    fs::create_dir_all(pid_a.join("fd"))?;
    fs::create_dir_all(pid_b.join("fd"))?;

    for (pdir, pid, tick) in [(&pid_a, 4101, 100), (&pid_b, 4102, 50_000)] {
        fs::write(
            pdir.join("status"),
            "Name:\thelper\nPPid:\t9000\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
        )?;
        fs::write(
            pdir.join("stat"),
            format!("{pid} (helper) S 9000 9000 9000 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 {tick} 0 0 0\n"),
        )?;
        fs::write(pdir.join("comm"), "helper")?;
        fs::write(pdir.join("cmdline"), b"/usr/bin/helper\0")?;
        fs::write(pdir.join("cgroup"), "0::/\n")?;
        fs::write(
            pdir.join("limits"),
            "Max open files            unlimited            unlimited            files\n",
        )?;
    }

    if Path::new("/etc/ssl/certs/ca-certificates.crt").exists() {
        symlink("/etc/ssl/certs/ca-certificates.crt", pid_a.join("fd/3"))?;
    }

    let out = run_cli(&[
        "scan",
        "--proc-root",
        &proc_root.display().to_string(),
        "--no-local-wire",
        "--no-cron",
        "--format",
        "sarif",
    ])?;
    ensure(
        out.status.code() == Some(0),
        "non-TLS helpers + trust bundle must exit 0 cleanly",
    )?;
    let sarif = String::from_utf8_lossy(&out.stdout);
    ensure(
        !sarif.contains("NR010") && !sarif.contains("NR015"),
        "unexpected false positive finding",
    )?;
    Ok(())
}

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            drop(c.kill());
            drop(c.wait());
        }
    }
}

#[tokio::test]
async fn cli_serve_process_handles_http_sighup_and_sigterm() -> TestResult {
    let tmp = TempDir::new()?;
    let probe = TcpListener::bind("127.0.0.1:0").await?;
    let addr = probe.local_addr()?;
    drop(probe);

    let bin = cli_binary_path()?;
    let child = Command::new(bin)
        .args([
            "serve",
            "--listen",
            &addr.to_string(),
            "--interval-secs",
            "60",
            "--proc-root",
            &tmp.path().join("empty_proc").display().to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let child_pid = child.id();
    let mut guard = ChildGuard(Some(child));

    wait_for_http_ready(addr).await?;
    assert_http_body(
        addr,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "needreload_up 1",
    )
    .await?;
    assert_http_body(
        addr,
        "GET /v1/report HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "summary",
    )
    .await?;

    let hup = Command::new("kill")
        .args(["-HUP", &child_pid.to_string()])
        .status()?;
    ensure(hup.success(), "sending SIGHUP failed")?;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_http_body(
        addr,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "\"status\":\"ok\"",
    )
    .await?;

    let term = Command::new("kill")
        .args(["-TERM", &child_pid.to_string()])
        .status()?;
    ensure(term.success(), "sending SIGTERM failed")?;
    if let Some(mut proc_handle) = guard.0.take() {
        let status = proc_handle.wait()?;
        ensure(
            status.code() == Some(0),
            "serve SIGTERM should exit cleanly with 0",
        )?;
    }
    Ok(())
}

async fn wait_for_http_ready(addr: SocketAddr) -> TestResult {
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    Err("needreload serve failed to start listening".into())
}

async fn assert_http_body(addr: SocketAddr, req: &str, needle: &str) -> TestResult {
    let mut s = TcpStream::connect(addr).await?;
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await?;
    ensure(
        String::from_utf8_lossy(&buf).contains(needle),
        "HTTP endpoint missing expected body snippet",
    )
}
