//! Asynchronous multi-protocol TLS/STARTTLS wire prober capturing live certificates served on
//! TCP listeners (`HTTPS`, `gRPC/h2`, `Redis TLS`, `PostgreSQL SSLRequest`, `SMTP STARTTLS`).

use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use needreload_domain::CertIdentity;
use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, ring::default_provider},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::TcpStream,
    sync::Mutex,
    time::timeout,
};
use tokio_rustls::TlsConnector;

use crate::{
    cert_disk::identity_from_der_chain,
    error::{TlsInspectError, TlsInspectResult},
};

/// Wire protocol framing used to negotiate TLS with a local or remote socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireProtocol {
    /// Automatically choose protocol based on canonical TCP port (`5432` Postgres, `25/587` SMTP,
    /// otherwise direct TLS).
    Auto,
    /// Direct TLS handshake (`HTTPS`, `gRPC`, `Redis TLS`, `Kafka SSL`, `kubelet`).
    RawTls,
    /// PostgreSQL `SSLRequest` 8-byte preamble (`[0,0,0,8, 4,210,22,47]` -> `'S'`) before TLS.
    PostgresSslRequest,
    /// SMTP `EHLO` + `STARTTLS` upgrade negotiation.
    SmtpStarttls,
}

impl WireProtocol {
    /// Resolves `Auto` into a concrete protocol name using standard port assignments.
    #[must_use]
    pub const fn resolve_for_port(self, port: u16) -> &'static str {
        match self {
            Self::PostgresSslRequest => "postgres_ssl",
            Self::SmtpStarttls => "smtp_starttls",
            Self::RawTls => "tls",
            Self::Auto => match port {
                5432 | 5433 => "postgres_ssl",
                25 | 587 => "smtp_starttls",
                _ => "tls",
            },
        }
    }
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
    /// True if server presented a non-self-signed leaf with chain length 1.
    pub incomplete_chain: bool,
}

/// Read-only passive verifier capturing the server's presented certificate chain without trusting
/// it for application traffic — strictly used during wire inspection to extract expired or
/// self-signed local certificates for comparison against disk.
#[derive(Debug)]
struct CaptureWireChainVerifier {
    captured: Mutex<Option<Vec<CertificateDer<'static>>>>,
}

impl CaptureWireChainVerifier {
    fn new() -> Self {
        Self {
            captured: Mutex::new(None),
        }
    }

    async fn take_chain(&self) -> Option<Vec<CertificateDer<'static>>> {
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
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut chain = Vec::with_capacity(intermediates.len().saturating_add(1));
        chain.push(end_entity.clone().into_owned());
        for mid in intermediates {
            chain.push(mid.clone().into_owned());
        }
        if let Ok(mut guard) = self.captured.try_lock() {
            *guard = Some(chain);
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
            _ => {},
        }

        perform_tls_capture(
            stream,
            connect_addr,
            sni_override,
            resolved_proto,
            &endpoint_label,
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
) -> TlsInspectResult<WireProbeOutcome> {
    let verifier = Arc::new(CaptureWireChainVerifier::new());
    let provider = shared_crypto_provider();
    let verifier_owned: Arc<CaptureWireChainVerifier> = Arc::clone(&verifier);
    let verifier_trait: Arc<dyn ServerCertVerifier> = verifier_owned;
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(endpoint_label),
            detail: err.to_string().into_boxed_str(),
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier_trait)
        .with_no_client_auth();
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

    let chain = verifier
        .take_chain()
        .await
        .ok_or_else(|| TlsInspectError::WireProbeFailed {
            endpoint: Box::from(endpoint_label),
            detail: Box::from("TLS handshake succeeded but server presented no certificates"),
        })?;

    let (cert, incomplete_chain) = identity_from_der_chain(&chain, endpoint_label)?;
    Ok(WireProbeOutcome {
        endpoint: connect_addr,
        protocol: resolved_proto,
        alpn,
        cert,
        incomplete_chain,
    })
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
}
