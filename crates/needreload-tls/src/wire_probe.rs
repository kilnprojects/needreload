//! Asynchronous multi-protocol TLS/STARTTLS wire prober capturing live certificates served on
//! TCP listeners (`HTTPS`, `gRPC/h2`, `Redis TLS`, `PostgreSQL SSLRequest`, `SMTP STARTTLS`).

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::Duration,
};

use needreload_domain::CertIdentity;
use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, ring::default_provider},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject as _},
};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::TcpStream,
    sync::Mutex,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use x509_parser::prelude::{ASN1Time, FromDer as _};

use crate::{
    cert_disk::{ChainMemberExpiry, chain_intermediates_earliest_expiry, identity_from_der_chain},
    error::{TlsInspectError, TlsInspectResult},
    fs_meta::read_bounded_tls_file,
};

const MAX_CLIENT_AUTH_BYTES: usize = 256 * 1024;

/// Optional client certificate + private key pair used for strict mutual-TLS (`mTLS`) probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAuthSpec {
    /// Path to PEM client certificate chain presented in TLS `Certificate` message.
    pub cert_path: PathBuf,
    /// Path to PEM/PKCS#8 private key matching `cert_path`.
    pub key_path: PathBuf,
}

/// Wire protocol framing used to negotiate TLS with a local or remote socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireProtocol {
    /// Automatically choose protocol based on canonical TCP port (`5432` Postgres, `25/587` SMTP,
    /// `143` IMAP, `389` LDAP, `3306` MySQL/MariaDB, otherwise direct TLS).
    Auto,
    /// Direct TLS handshake (`HTTPS`, `gRPC`, `Redis TLS`, `Kafka SSL`, `etcd`, `kubelet`).
    RawTls,
    /// PostgreSQL `SSLRequest` 8-byte preamble (`[0,0,0,8, 4,210,22,47]` -> `'S'`) before TLS.
    PostgresSslRequest,
    /// SMTP `EHLO` + `STARTTLS` upgrade negotiation.
    SmtpStarttls,
    /// IMAP `a001 STARTTLS` upgrade negotiation (`143`).
    ImapStarttls,
    /// `LDAPv3` `ExtendedRequest` `StartTLS` OID `1.3.6.1.4.1.1466.20037` (`389`).
    LdapStarttls,
    /// MySQL/MariaDB initial Greeting + 36-byte `CLIENT_SSL` `SSLRequest` (`3306`).
    MysqlSsl,
}

impl WireProtocol {
    /// Resolves `Auto` into a concrete protocol name using standard port assignments.
    #[must_use]
    pub const fn resolve_for_port(self, port: u16) -> &'static str {
        match self {
            Self::PostgresSslRequest => "postgres_ssl",
            Self::SmtpStarttls => "smtp_starttls",
            Self::ImapStarttls => "imap_starttls",
            Self::LdapStarttls => "ldap_starttls",
            Self::MysqlSsl => "mysql_ssl",
            Self::RawTls => "tls",
            Self::Auto => match port {
                5432 | 5433 => "postgres_ssl",
                25 | 587 => "smtp_starttls",
                143 => "imap_starttls",
                389 => "ldap_starttls",
                3306 => "mysql_ssl",
                _ => "tls",
            },
        }
    }
}

/// Parsed passive OCSP staple metadata captured during a TLS handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OcspStapleInfo {
    /// `thisUpdate` UNIX timestamp (seconds).
    pub this_update_unix: i64,
    /// Optional `nextUpdate` UNIX timestamp (seconds).
    pub next_update_unix: Option<i64>,
    /// True if any stapled `SingleResponse` reports `certStatus == revoked`.
    pub is_revoked: bool,
}

/// Captured identity of the live certificate chain served over the network wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireProbeOutcome {
    /// Socket queried.
    pub endpoint: SocketAddr,
    /// Resolved wire protocol string (`tls`, `postgres_ssl`, `smtp_starttls`).
    pub protocol: &'static str,
    /// Negotiated ALPN protocol (`h2`, `http/1.1`), if presented.
    pub alpn: Option<String>,
    /// Extracted X.509 leaf identity from the live TLS handshake.
    pub cert: CertIdentity,
    /// Raw DER bytes of the presented leaf certificate (used for opt-in CDP/CRL verification).
    pub leaf_der: Vec<u8>,
    /// Full raw DER certificate chain captured during handshake (`chain[0]` is leaf).
    pub chain: Vec<CertificateDer<'static>>,
    /// Earliest expiring intermediate CA certificate inside the wire chain (`2 <= len <= 16`).
    pub earliest_intermediate: Option<ChainMemberExpiry>,
    /// True if server presented a non-self-signed leaf with chain length 1.
    pub incomplete_chain: bool,
    /// Parsed metadata from any OCSP response stapled by the server, if present.
    pub ocsp_staple: Option<OcspStapleInfo>,
}

/// Resolves an explicit `IP:PORT` or `HOST:PORT` string into a concrete [`SocketAddr`] and an
/// inferred SNI hostname when the input used a DNS name rather than a literal IP.
///
/// # Errors
/// Returns [`TlsInspectError::WireProbeFailed`] if syntax or DNS resolution fails cleanly.
pub async fn resolve_wire_target(
    raw_target: &str,
) -> TlsInspectResult<(SocketAddr, Option<String>)> {
    let trimmed = raw_target.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Ok((sock, None));
    }
    let (host, port_str) =
        trimmed
            .rsplit_once(':')
            .ok_or_else(|| TlsInspectError::WireProbeFailed {
                endpoint: Box::from(trimmed),
                detail: Box::from("expected <IP:PORT> or <HOST:PORT>"),
            })?;
    let host_clean = host.trim_matches(['[', ']']);
    let port: u16 = port_str
        .parse()
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(trimmed),
            detail: format!("invalid TCP port '{port_str}': {err}").into_boxed_str(),
        })?;
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host_clean, port))
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(trimmed),
            detail: format!("DNS lookup failed: {err}").into_boxed_str(),
        })?
        .collect();
    let addr = addrs
        .iter()
        .copied()
        .find(SocketAddr::is_ipv4)
        .or_else(|| addrs.first().copied())
        .ok_or_else(|| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(trimmed),
            detail: Box::from("DNS lookup returned zero socket addresses"),
        })?;
    Ok((addr, Some(String::from(host_clean))))
}

/// Returns `true` when `hostname` matches a DNS SAN (supporting RFC 6125 single-label wildcards
/// like `*.example.com`) or, when SANs are absent, the leaf `CN=` attribute.
#[must_use]
pub fn san_matches_hostname(cert: &CertIdentity, hostname: &str) -> bool {
    let target = hostname.trim().trim_end_matches('.');
    if target.is_empty() {
        return false;
    }
    if cert
        .sans
        .iter()
        .any(|san| dns_pattern_matches(san.trim().trim_end_matches('.'), target))
    {
        return true;
    }
    if cert.sans.is_empty()
        && let Some(cn) = extract_cn_from_subject(&cert.subject)
    {
        return dns_pattern_matches(cn.trim().trim_end_matches('.'), target);
    }
    false
}

fn dns_pattern_matches(pattern: &str, host: &str) -> bool {
    if pattern.eq_ignore_ascii_case(host) {
        return true;
    }
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    if suffix.is_empty() || !suffix.contains('.') || host.len() <= suffix.len().saturating_add(1) {
        return false;
    }
    let split_at = host.len().saturating_sub(suffix.len());
    let (prefix, tail) = host.split_at(split_at);
    let Some(label) = prefix.strip_suffix('.') else {
        return false;
    };
    !label.is_empty() && !label.contains('.') && tail.eq_ignore_ascii_case(suffix)
}

fn extract_cn_from_subject(subject: &str) -> Option<&str> {
    for part in subject.split(',') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("CN")
        {
            return Some(v.trim());
        }
    }
    None
}

/// Read-only passive verifier capturing the server's presented certificate chain without trusting
/// it for application traffic — strictly used during wire inspection to extract expired or
/// self-signed local certificates for comparison against disk.
type CapturedTlsPayload = (Vec<CertificateDer<'static>>, Vec<u8>);

#[derive(Debug)]
struct CaptureWireChainVerifier {
    captured: Mutex<Option<CapturedTlsPayload>>,
}

impl CaptureWireChainVerifier {
    fn new() -> Self {
        Self {
            captured: Mutex::new(None),
        }
    }

    async fn take_capture(&self) -> Option<CapturedTlsPayload> {
        let mut guard = self.captured.lock().await;
        guard.take()
    }
}

impl ServerCertVerifier for CaptureWireChainVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut chain = Vec::with_capacity(intermediates.len().saturating_add(1));
        chain.push(end_entity.clone().into_owned());
        for mid in intermediates {
            chain.push(mid.clone().into_owned());
        }
        if let Ok(mut guard) = self.captured.try_lock() {
            *guard = Some((chain, ocsp_response.to_vec()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Executes a time-bounded TLS/STARTTLS handshake and returns the live certificate chain.
///
/// Wildcard bind addresses (`0.0.0.0`, `[::]`) are normalized automatically to loopback.
///
/// # Errors
/// Returns [`TlsInspectError::WireProbeFailed`] on timeout, refused connection, missing TLS
/// support (`'N'` from Postgres), or invalid X.509 wire certificate.
pub async fn probe_endpoint(
    bind_addr: SocketAddr,
    sni_override: Option<&str>,
    proto: WireProtocol,
    probe_timeout: Duration,
) -> TlsInspectResult<WireProbeOutcome> {
    probe_endpoint_with_auth(bind_addr, sni_override, proto, None, probe_timeout).await
}

/// Executes a time-bounded TLS/STARTTLS handshake with optional mutual-TLS (`mTLS`) client
/// identity and returns the live certificate chain.
///
/// # Errors
/// Returns [`TlsInspectError`] if client identity loading, protocol upgrade, or TLS handshake fails.
pub async fn probe_endpoint_with_auth(
    bind_addr: SocketAddr,
    sni_override: Option<&str>,
    proto: WireProtocol,
    client_auth: Option<&ClientAuthSpec>,
    probe_timeout: Duration,
) -> TlsInspectResult<WireProbeOutcome> {
    let loaded_client_auth = match client_auth {
        Some(spec) => Some(load_client_auth_material(spec)?),
        None => None,
    };
    let connect_addr = normalize_connect_addr(bind_addr);
    let resolved_proto = proto.resolve_for_port(connect_addr.port());
    let endpoint_label = connect_addr.to_string();

    timeout(probe_timeout, async {
        let mut stream = TcpStream::connect(connect_addr).await.map_err(|err| {
            TlsInspectError::WireProbeFailed {
                endpoint: Box::from(endpoint_label.as_str()),
                detail: err.to_string().into_boxed_str(),
            }
        })?;

        match resolved_proto {
            "postgres_ssl" => negotiate_postgres_ssl(&mut stream, &endpoint_label).await?,
            "smtp_starttls" => negotiate_smtp_starttls(&mut stream, &endpoint_label).await?,
            "imap_starttls" => negotiate_imap_starttls(&mut stream, &endpoint_label).await?,
            "ldap_starttls" => negotiate_ldap_starttls(&mut stream, &endpoint_label).await?,
            "mysql_ssl" => negotiate_mysql_ssl(&mut stream, &endpoint_label).await?,
            _ => {},
        }

        perform_tls_capture(
            stream,
            connect_addr,
            sni_override,
            resolved_proto,
            &endpoint_label,
            loaded_client_auth,
        )
        .await
    })
    .await
    .map_err(|elapsed| TlsInspectError::WireProbeFailed {
        endpoint: Box::from(endpoint_label.as_str()),
        detail: format!(
            "timed out ({elapsed}) after {}ms",
            probe_timeout.as_millis()
        )
        .into_boxed_str(),
    })?
}

type ClientAuthMaterial = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

fn load_client_auth_material(spec: &ClientAuthSpec) -> TlsInspectResult<ClientAuthMaterial> {
    let cert_raw = read_bounded_tls_file(&spec.cert_path, MAX_CLIENT_AUTH_BYTES)?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_raw)
        .flatten()
        .collect();
    if certs.is_empty() {
        return Err(TlsInspectError::InvalidCertificate {
            origin: spec.cert_path.display().to_string().into_boxed_str(),
            detail: Box::from("client auth certificate file contained no PEM certificates"),
        });
    }
    let key_raw = read_bounded_tls_file(&spec.key_path, MAX_CLIENT_AUTH_BYTES)?;
    let key = PrivateKeyDer::from_pem_slice(&key_raw)
        .or_else(|_| PrivateKeyDer::try_from(key_raw.to_vec()).map_err(ToOwned::to_owned))
        .map_err(|err| TlsInspectError::InvalidPrivateKey {
            path: spec.key_path.display().to_string().into_boxed_str(),
            detail: Box::from(err.as_str()),
        })?;
    Ok((certs, key))
}

#[inline]
fn shared_crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(default_provider())))
}

async fn perform_tls_capture(
    stream: TcpStream,
    connect_addr: SocketAddr,
    sni_override: Option<&str>,
    resolved_proto: &'static str,
    endpoint_label: &str,
    client_auth: Option<ClientAuthMaterial>,
) -> TlsInspectResult<WireProbeOutcome> {
    let verifier = Arc::new(CaptureWireChainVerifier::new());
    let provider = shared_crypto_provider();
    let verifier_owned: Arc<CaptureWireChainVerifier> = Arc::clone(&verifier);
    let verifier_trait: Arc<dyn ServerCertVerifier> = verifier_owned;
    let base_builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(endpoint_label),
            detail: err.to_string().into_boxed_str(),
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier_trait);
    let mut cfg = match client_auth {
        Some((certs, key)) => base_builder
            .with_client_auth_cert(certs, key)
            .map_err(|err| TlsInspectError::InvalidPrivateKey {
                path: Box::from(endpoint_label),
                detail: err.to_string().into_boxed_str(),
            })?,
        None => base_builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let server_name = build_server_name(sni_override, connect_addr);
    let connector = TlsConnector::from(Arc::new(cfg));
    let tls_stream = connector
        .connect(server_name, stream)
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(endpoint_label),
            detail: err.to_string().into_boxed_str(),
        })?;

    let alpn = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .and_then(|bytes| core::str::from_utf8(bytes).ok())
        .map(String::from);

    let (chain, ocsp_raw) =
        verifier
            .take_capture()
            .await
            .ok_or_else(|| TlsInspectError::WireProbeFailed {
                endpoint: Box::from(endpoint_label),
                detail: Box::from("TLS handshake succeeded but server presented no certificates"),
            })?;

    let (cert, incomplete_chain) = identity_from_der_chain(&chain, endpoint_label)?;
    let leaf_der = chain.first().map_or_else(Vec::new, |c| c.as_ref().to_vec());
    let earliest_intermediate = chain_intermediates_earliest_expiry(&chain);
    let ocsp_staple = parse_ocsp_staple_info(&ocsp_raw);
    Ok(WireProbeOutcome {
        endpoint: connect_addr,
        protocol: resolved_proto,
        alpn,
        cert,
        leaf_der,
        chain,
        earliest_intermediate,
        incomplete_chain,
        ocsp_staple,
    })
}

const MAX_SYSTEM_CA_BUNDLE_BYTES: usize = 4 * 1024 * 1024;
const SYSTEM_CA_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
];

fn load_system_root_store() -> Result<rustls::RootCertStore, String> {
    let mut store = rustls::RootCertStore::empty();
    let mut loaded_any = false;
    for path_str in SYSTEM_CA_BUNDLE_PATHS {
        let path = std::path::Path::new(path_str);
        if let Ok(raw) = read_bounded_tls_file(path, MAX_SYSTEM_CA_BUNDLE_BYTES) {
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(&raw).flatten().collect();
            let (added, _) = store.add_parsable_certificates(certs);
            if added > 0 {
                loaded_any = true;
                break;
            }
        }
    }
    if !loaded_any {
        return Err(String::from("no system CA trust bundle readable on host"));
    }
    Ok(store)
}

/// Validates a captured wire certificate chain against the host's OS root CA trust store.
///
/// # Errors
/// Returns a concise human-readable verification failure reason when OS trust verification fails
/// or no host CA trust bundle is readable.
pub fn verify_chain_against_system_trust(
    chain: &[CertificateDer<'_>],
    bind_addr: SocketAddr,
    sni_override: Option<&str>,
) -> Result<(), String> {
    let (end_entity, intermediates) = chain
        .split_first()
        .ok_or_else(|| String::from("certificate chain is empty"))?;
    let store = load_system_root_store()?;
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(store),
        shared_crypto_provider(),
    )
    .build()
    .map_err(|err| format!("failed to build system trust verifier: {err}"))?;
    let server_name = build_server_name(sni_override, bind_addr);
    verifier
        .verify_server_cert(
            end_entity,
            intermediates,
            &server_name,
            &[],
            UnixTime::now(),
        )
        .map(|_| ())
        .map_err(|err| err.to_string())
}

async fn negotiate_postgres_ssl(stream: &mut TcpStream, label: &str) -> TlsInspectResult<()> {
    // PostgreSQL Frontend/Backend Protocol: Int32(8), Int32(80877103).
    const SSL_REQUEST: [u8; 8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];
    stream
        .write_all(&SSL_REQUEST)
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: format!("postgres SSLRequest write failed: {err}").into_boxed_str(),
        })?;

    let mut reply = [0_u8; 1];
    stream
        .read_exact(&mut reply)
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: format!("postgres SSLRequest read failed: {err}").into_boxed_str(),
        })?;

    if reply != *b"S" {
        return Err(TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: format!("postgres declined SSL upgrade (reply byte={reply:?})")
                .into_boxed_str(),
        });
    }
    Ok(())
}

async fn negotiate_smtp_starttls(stream: &mut TcpStream, label: &str) -> TlsInspectResult<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let _ = reader
        .read_line(&mut line)
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: err.to_string().into_boxed_str(),
        })?;
    if !line.starts_with("220") {
        return Err(TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: format!("unexpected SMTP banner: {}", line.trim()).into_boxed_str(),
        });
    }

    reader
        .get_mut()
        .write_all(b"EHLO needreload.local\r\n")
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: err.to_string().into_boxed_str(),
        })?;

    // Drain multi-line `250-` responses until final `250 `.
    loop {
        line.clear();
        let bytes_read =
            reader
                .read_line(&mut line)
                .await
                .map_err(|err| TlsInspectError::WireProbeFailed {
                    endpoint: Box::from(label),
                    detail: err.to_string().into_boxed_str(),
                })?;
        if bytes_read == 0 || line.starts_with("250 ") {
            break;
        }
        if !line.starts_with("250-") {
            return Err(TlsInspectError::WireProbeFailed {
                endpoint: Box::from(label),
                detail: format!("unexpected EHLO response: {}", line.trim()).into_boxed_str(),
            });
        }
    }

    reader
        .get_mut()
        .write_all(b"STARTTLS\r\n")
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: err.to_string().into_boxed_str(),
        })?;

    line.clear();
    let _ = reader
        .read_line(&mut line)
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: err.to_string().into_boxed_str(),
        })?;
    if !line.starts_with("220") {
        return Err(TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: format!("SMTP STARTTLS rejected: {}", line.trim()).into_boxed_str(),
        });
    }
    Ok(())
}

async fn negotiate_imap_starttls(stream: &mut TcpStream, label: &str) -> TlsInspectResult<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let _ = reader
        .read_line(&mut line)
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: err.to_string().into_boxed_str(),
        })?;
    if !line.starts_with("* OK") && !line.starts_with("* PREAUTH") {
        return Err(TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: format!("unexpected IMAP banner: {}", line.trim()).into_boxed_str(),
        });
    }
    reader
        .get_mut()
        .write_all(b"a001 STARTTLS\r\n")
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: err.to_string().into_boxed_str(),
        })?;
    for _ in 0..32 {
        line.clear();
        let read =
            reader
                .read_line(&mut line)
                .await
                .map_err(|err| TlsInspectError::WireProbeFailed {
                    endpoint: Box::from(label),
                    detail: err.to_string().into_boxed_str(),
                })?;
        if read == 0 {
            break;
        }
        if line.starts_with("a001 OK") {
            return Ok(());
        }
        if line.starts_with("a001 NO") || line.starts_with("a001 BAD") {
            return Err(TlsInspectError::WireProbeFailed {
                endpoint: Box::from(label),
                detail: format!("IMAP STARTTLS rejected: {}", line.trim()).into_boxed_str(),
            });
        }
    }
    Err(TlsInspectError::WireProbeFailed {
        endpoint: Box::from(label),
        detail: Box::from("IMAP STARTTLS received no completion status"),
    })
}

async fn negotiate_ldap_starttls(stream: &mut TcpStream, label: &str) -> TlsInspectResult<()> {
    // LDAPv3 ExtendedRequest for StartTLS OID 1.3.6.1.4.1.1466.20037 (RFC 4511/4513).
    const LDAP_STARTTLS_REQ: [u8; 31] = [
        0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16, b'1', b'.', b'3', b'.', b'6', b'.',
        b'1', b'.', b'4', b'.', b'1', b'.', b'1', b'4', b'6', b'6', b'.', b'2', b'0', b'0', b'3',
        b'7',
    ];
    stream
        .write_all(&LDAP_STARTTLS_REQ)
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: format!("LDAP StartTLS write failed: {err}").into_boxed_str(),
        })?;
    let mut buf = [0_u8; 512];
    let n = stream
        .read(&mut buf)
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: format!("LDAP StartTLS read failed: {err}").into_boxed_str(),
        })?;
    let ok = parse_ldap_starttls_ok(buf.get(..n).unwrap_or(&[]));
    if !ok {
        return Err(TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: Box::from("LDAP server rejected StartTLS ExtendedRequest"),
        });
    }
    Ok(())
}

fn parse_ldap_starttls_ok(raw: &[u8]) -> bool {
    let Some(msg) = parse_der_tlv(raw) else {
        return false;
    };
    if msg.tag != 0x30 {
        return false;
    }
    let Some(id) = parse_der_tlv(msg.value) else {
        return false;
    };
    let Some(ext_resp) = parse_der_tlv(id.rest) else {
        return false;
    };
    if ext_resp.tag != 0x78 {
        return false;
    }
    let Some(res_code) = parse_der_tlv(ext_resp.value) else {
        return false;
    };
    res_code.tag == 0x0a && res_code.value == [0]
}

async fn negotiate_mysql_ssl(stream: &mut TcpStream, label: &str) -> TlsInspectResult<()> {
    let mut hdr = [0_u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: format!("MySQL greeting header failed: {err}").into_boxed_str(),
        })?;
    let [b0, b1, b2, _seq] = hdr;
    let payload_len = usize::from(b0) | (usize::from(b1) << 8) | (usize::from(b2) << 16);
    if !(16..=16 * 1024).contains(&payload_len) {
        return Err(TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: Box::from("unexpected MySQL greeting length"),
        });
    }
    let mut payload = vec![0_u8; payload_len];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: format!("MySQL greeting read failed: {err}").into_boxed_str(),
        })?;
    let nul_pos = payload.iter().skip(1).position(|&b| b == 0).unwrap_or(0);
    // Offset after proto(1) + version(nul_pos+1) + conn_id(4) + scramble1(8) + filler(1).
    let cap_off = nul_pos.saturating_add(15);
    let cap_lo = payload.get(cap_off).copied().unwrap_or(0);
    let cap_hi = payload.get(cap_off.saturating_add(1)).copied().unwrap_or(0);
    let caps = u16::from_le_bytes([cap_lo, cap_hi]);
    if (caps & 0x0800) == 0 {
        return Err(TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: Box::from("MySQL server does not advertise CLIENT_SSL capability"),
        });
    }
    // 32-byte MySQL SSLRequest payload (CLIENT_SSL | CLIENT_PROTOCOL_41 | utf8).
    let req: [u8; 36] = [
        0x20, 0x00, 0x00, 0x01, 0x05, 0x88, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x01, 0x21, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    stream
        .write_all(&req)
        .await
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(label),
            detail: format!("MySQL SSLRequest write failed: {err}").into_boxed_str(),
        })?;
    Ok(())
}

#[inline]
#[must_use]
const fn normalize_connect_addr(addr: SocketAddr) -> SocketAddr {
    let ip = addr.ip();
    if ip.is_unspecified() {
        let local_ip = if addr.is_ipv6() {
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        } else {
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        };
        return SocketAddr::new(local_ip, addr.port());
    }
    addr
}

#[inline]
fn build_server_name(sni_override: Option<&str>, addr: SocketAddr) -> ServerName<'static> {
    if let Some(sni) = sni_override
        && let Ok(dns) = ServerName::try_from(sni.to_owned())
    {
        return dns;
    }
    ServerName::IpAddress(addr.ip().into())
}

const ID_PKIX_OCSP_BASIC: [u8; 9] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

struct DerTlv<'a> {
    tag: u8,
    value: &'a [u8],
    rest: &'a [u8],
}

fn parse_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, hdr_len) = if len_byte < 0x80 {
        (usize::from(len_byte), 2_usize)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 {
            return None;
        }
        let len_slice = input.get(2..2_usize.saturating_add(num_octets))?;
        let mut acc = 0_usize;
        for &b in len_slice {
            acc = acc.checked_shl(8)?.saturating_add(usize::from(b));
        }
        (acc, 2_usize.saturating_add(num_octets))
    };
    let end = hdr_len.checked_add(len)?;
    let value = input.get(hdr_len..end)?;
    let rest = input.get(end..)?;
    Some(DerTlv { tag, value, rest })
}

fn extract_basic_ocsp_bytes(der: &[u8]) -> Option<&[u8]> {
    let outer = parse_der_tlv(der)?;
    if outer.tag != 0x30 {
        return None;
    }
    let st = parse_der_tlv(outer.value)?;
    if st.tag != 0x0a || st.value != [0] {
        return None;
    }
    let wrap = parse_der_tlv(st.rest)?;
    if wrap.tag != 0xa0 {
        return None;
    }
    let rb = parse_der_tlv(wrap.value)?;
    if rb.tag != 0x30 {
        return None;
    }
    let oid = parse_der_tlv(rb.value)?;
    if oid.tag != 0x06 || oid.value != ID_PKIX_OCSP_BASIC {
        return None;
    }
    let oct = parse_der_tlv(oid.rest)?;
    (oct.tag == 0x04).then_some(oct.value)
}

fn extract_ocsp_responses_seq(basic_der: &[u8]) -> Option<&[u8]> {
    let basic = parse_der_tlv(basic_der)?;
    if basic.tag != 0x30 {
        return None;
    }
    let tbs = parse_der_tlv(basic.value)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let first = parse_der_tlv(tbs.value)?;
    let after_version = if first.tag == 0xa0 {
        first.rest
    } else {
        tbs.value
    };
    let responder = parse_der_tlv(after_version)?;
    let produced = parse_der_tlv(responder.rest)?;
    if produced.tag != 0x18 && produced.tag != 0x17 {
        return None;
    }
    let resp = parse_der_tlv(produced.rest)?;
    (resp.tag == 0x30).then_some(resp.value)
}

fn parse_single_ocsp_response(single_val: &[u8]) -> Option<OcspStapleInfo> {
    let cid = parse_der_tlv(single_val)?;
    if cid.tag != 0x30 {
        return None;
    }
    let status = parse_der_tlv(cid.rest)?;
    let is_revoked = status.tag == 0xa1;
    let (after_this, this_t) = ASN1Time::from_der(status.rest).ok()?;
    let this_update_unix = this_t.timestamp();
    let next_update_unix = match parse_der_tlv(after_this) {
        Some(next) if next.tag == 0xa0 => ASN1Time::from_der(next.value)
            .ok()
            .map(|(_, nt)| nt.timestamp()),
        _ => None,
    };
    Some(OcspStapleInfo {
        this_update_unix,
        next_update_unix,
        is_revoked,
    })
}

/// Parses passive RFC 6960 DER OCSP response timestamps and revocation flag without heap work.
#[must_use]
pub fn parse_ocsp_staple_info(der: &[u8]) -> Option<OcspStapleInfo> {
    if der.is_empty() {
        return None;
    }
    let basic = extract_basic_ocsp_bytes(der)?;
    let mut cursor = extract_ocsp_responses_seq(basic)?;
    let mut merged: Option<OcspStapleInfo> = None;

    while let Some(elem) = parse_der_tlv(cursor) {
        cursor = elem.rest;
        if elem.tag != 0x30 {
            continue;
        }
        let Some(entry) = parse_single_ocsp_response(elem.value) else {
            continue;
        };
        merged = Some(merged.map_or(entry, |prev| OcspStapleInfo {
            this_update_unix: prev.this_update_unix.max(entry.this_update_unix),
            next_update_unix: match (prev.next_update_unix, entry.next_update_unix) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) | (None, Some(a)) => Some(a),
                (None, None) => None,
            },
            is_revoked: prev.is_revoked || entry.is_revoked,
        }));
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_wildcard_listen_addresses() {
        let v4: SocketAddr = "0.0.0.0:443"
            .parse()
            .unwrap_or_else(|_| unreachable_fallback());
        assert_eq!(normalize_connect_addr(v4).to_string(), "127.0.0.1:443");

        let v6: SocketAddr = "[::]:8443"
            .parse()
            .unwrap_or_else(|_| unreachable_fallback());
        assert_eq!(normalize_connect_addr(v6).to_string(), "[::1]:8443");

        assert_eq!(WireProtocol::Auto.resolve_for_port(5432), "postgres_ssl");
        assert_eq!(WireProtocol::Auto.resolve_for_port(5433), "postgres_ssl");
        assert_eq!(WireProtocol::Auto.resolve_for_port(25), "smtp_starttls");
        assert_eq!(WireProtocol::Auto.resolve_for_port(587), "smtp_starttls");
        assert_eq!(WireProtocol::Auto.resolve_for_port(6379), "tls");
        assert_eq!(WireProtocol::RawTls.resolve_for_port(443), "tls");
        assert_eq!(
            WireProtocol::PostgresSslRequest.resolve_for_port(1),
            "postgres_ssl"
        );
        assert_eq!(
            WireProtocol::SmtpStarttls.resolve_for_port(1),
            "smtp_starttls"
        );

        assert!(matches!(
            build_server_name(Some("api.kiln.local"), v4),
            ServerName::DnsName(_)
        ));
        assert!(matches!(
            build_server_name(None, v4),
            ServerName::IpAddress(_)
        ));
    }

    const fn unreachable_fallback() -> SocketAddr {
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 443)
    }

    fn tlv(tag: u8, inner: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = inner.len();
        if len >= 0x80 {
            out.push(0x81);
        }
        out.push(u8::try_from(len).unwrap_or(0));
        out.extend_from_slice(inner);
        out
    }

    fn build_synthetic_ocsp(status_tag: u8, this_gt: &[u8], next_gt: Option<&[u8]>) -> Vec<u8> {
        let mut single_inner = tlv(0x30, &[0x05, 0x00]);
        if status_tag == 0xa1 {
            single_inner.extend_from_slice(&tlv(0xa1, &tlv(0x18, this_gt)));
        } else {
            single_inner.extend_from_slice(&[status_tag, 0x00]);
        }
        single_inner.extend_from_slice(&tlv(0x18, this_gt));
        if let Some(nu) = next_gt {
            single_inner.extend_from_slice(&tlv(0xa0, &tlv(0x18, nu)));
        }
        let responses = tlv(0x30, &tlv(0x30, &single_inner));
        let mut tbs = tlv(0xa2, &[0x04, 0x01, 0xaa]);
        tbs.extend_from_slice(&tlv(0x18, this_gt));
        tbs.extend_from_slice(&responses);

        let mut basic_inner = tlv(0x30, &tbs);
        basic_inner.extend_from_slice(&[0x30, 0x00, 0x03, 0x01, 0x00]);
        let basic = tlv(0x30, &basic_inner);

        let mut rb_inner = tlv(0x06, &ID_PKIX_OCSP_BASIC);
        rb_inner.extend_from_slice(&tlv(0x04, &basic));
        let mut outer = vec![0x0a, 0x01, 0x00];
        outer.extend_from_slice(&tlv(0xa0, &tlv(0x30, &rb_inner)));
        tlv(0x30, &outer)
    }

    #[test]
    fn parses_valid_revoked_and_malformed_ocsp_der() {
        assert!(parse_ocsp_staple_info(&[]).is_none());
        assert!(parse_ocsp_staple_info(&[0x30, 0x01, 0xff]).is_none());

        let good = build_synthetic_ocsp(0x80, b"20200101000000Z", Some(b"20210101000000Z"));
        let parsed = parse_ocsp_staple_info(&good);
        assert!(matches!(
            parsed,
            Some(OcspStapleInfo {
                this_update_unix: 1_577_836_800,
                next_update_unix: Some(1_609_459_200),
                is_revoked: false
            })
        ));

        let revoked = build_synthetic_ocsp(0xa1, b"20220101000000Z", None);
        let parsed_rev = parse_ocsp_staple_info(&revoked);
        assert!(matches!(
            parsed_rev,
            Some(OcspStapleInfo {
                next_update_unix: None,
                is_revoked: true,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn captures_live_tls_stapled_ocsp_response() -> Result<(), Box<dyn core::error::Error>> {
        let pair = rcgen::generate_simple_self_signed(vec![String::from("127.0.0.1")])?;
        let ocsp_der = build_synthetic_ocsp(0x80, b"20200101000000Z", Some(b"20210101000000Z"));
        let key_der = PrivateKeyDer::try_from(pair.signing_key.serialize_der())
            .map_err(|e| format!("key der: {e}"))?;
        let server_cfg = rustls::ServerConfig::builder_with_provider(shared_crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert_with_ocsp(vec![pair.cert.der().clone()], key_der, ocsp_der)?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let srv = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                drop(acceptor.accept(stream).await);
            }
        });
        let outcome =
            probe_endpoint(addr, None, WireProtocol::RawTls, Duration::from_secs(2)).await?;
        srv.abort();
        let expected = Some(OcspStapleInfo {
            this_update_unix: 1_577_836_800,
            next_update_unix: Some(1_609_459_200),
            is_revoked: false,
        });
        if outcome.ocsp_staple != expected {
            return Err("live TLS handshake did not capture stapled OCSP response".into());
        }
        Ok(())
    }

    async fn spawn_upgrade_server<F, Fut>(
        srv_cfg: Arc<rustls::ServerConfig>,
        handler: F,
    ) -> Result<SocketAddr, Box<dyn core::error::Error>>
    where
        F: FnOnce(TcpStream) -> Fut + Send + 'static,
        Fut: Future<Output = Option<TcpStream>> + Send,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let acceptor = tokio_rustls::TlsAcceptor::from(srv_cfg);
        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Some(upgraded) = handler(stream).await
            {
                drop(acceptor.accept(upgraded).await);
            }
        });
        Ok(addr)
    }

    #[tokio::test]
    async fn upgrades_imap_ldap_and_mysql_tls_handshakes() -> Result<(), Box<dyn core::error::Error>>
    {
        let pair = rcgen::generate_simple_self_signed(vec![String::from("127.0.0.1")])?;
        let key_der = PrivateKeyDer::try_from(pair.signing_key.serialize_der())
            .map_err(|e| format!("key der: {e}"))?;
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(shared_crypto_provider())
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(vec![pair.cert.der().clone()], key_der)?,
        );

        let imap_addr = spawn_upgrade_server(Arc::clone(&srv_cfg), |mut s| async move {
            (s.write_all(b"* OK Dovecot ready\r\n").await.is_ok()
                && s.read(&mut [0_u8; 64]).await.is_ok()
                && s.write_all(b"a001 OK Begin TLS\r\n").await.is_ok())
            .then_some(s)
        })
        .await?;
        let imap_res = probe_endpoint(
            imap_addr,
            None,
            WireProtocol::ImapStarttls,
            Duration::from_secs(2),
        )
        .await?;

        let ldap_addr = spawn_upgrade_server(Arc::clone(&srv_cfg), |mut s| async move {
            let resp = [
                0x30_u8, 0x0a, 0x02, 0x01, 0x01, 0x78, 0x05, 0x0a, 0x01, 0x00, 0x04, 0x00,
            ];
            (s.read(&mut [0_u8; 64]).await.is_ok() && s.write_all(&resp).await.is_ok()).then_some(s)
        })
        .await?;
        let ldap_res = probe_endpoint(
            ldap_addr,
            None,
            WireProtocol::LdapStarttls,
            Duration::from_secs(2),
        )
        .await?;

        let sql_addr = spawn_upgrade_server(srv_cfg, |mut s| async move {
            let greeting: [u8; 32] = [
                28, 0, 0, 0, 10, b'8', b'.', b'0', 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0x08, 0x08, 0, 0, 0, 0, 0, 0, 0,
            ];
            (s.write_all(&greeting).await.is_ok() && s.read_exact(&mut [0_u8; 36]).await.is_ok())
                .then_some(s)
        })
        .await?;
        let sql_res = probe_endpoint(
            sql_addr,
            None,
            WireProtocol::MysqlSsl,
            Duration::from_secs(2),
        )
        .await?;

        if imap_res.protocol != "imap_starttls"
            || ldap_res.protocol != "ldap_starttls"
            || sql_res.protocol != "mysql_ssl"
        {
            return Err("unexpected protocol label".into());
        }
        Ok(())
    }

    #[test]
    fn validates_san_and_rfc6125_wildcards_cleanly() {
        let mk = |sans: Vec<&str>, subj: &str| CertIdentity {
            subject: String::from(subj),
            issuer: String::from("CN=CA"),
            serial_hex: String::from("01"),
            sha256_der_hex: String::from("aa"),
            spki_sha256_hex: String::from("bb"),
            not_before_unix: 0,
            not_after_unix: 10,
            chain_len: 2,
            sans: sans.into_iter().map(String::from).collect(),
        };
        let wild = mk(vec!["*.badssl.com"], "CN=*.badssl.com");
        assert!(san_matches_hostname(&wild, "expired.badssl.com"));
        assert!(!san_matches_hostname(&wild, "badssl.com"));
        assert!(!san_matches_hostname(&wild, "a.b.badssl.com"));

        let wrong = mk(vec!["wrong.example"], "CN=wrong.example");
        assert!(!san_matches_hostname(&wrong, "wrong.host.badssl.com"));

        let legacy = mk(Vec::new(), "O=Test, CN=api.internal");
        assert!(san_matches_hostname(&legacy, "API.INTERNAL"));
        assert!(!san_matches_hostname(&legacy, "other.internal"));
    }

    #[test]
    fn self_signed_cert_is_rejected_by_system_trust_check()
    -> Result<(), Box<dyn core::error::Error>> {
        let ck = rcgen::generate_simple_self_signed(vec![String::from("self-signed.local")])?;
        let der = CertificateDer::from(ck.cert.der().to_vec());
        let res = verify_chain_against_system_trust(
            &[der],
            "127.0.0.1:443".parse()?,
            Some("self-signed.local"),
        );
        if res.is_ok() {
            return Err("self-signed cert must not verify against system CA trust".into());
        }
        Ok(())
    }
}
