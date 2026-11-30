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
use x509_parser::prelude::{ASN1Time, FromDer as _};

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
    /// True if server presented a non-self-signed leaf with chain length 1.
    pub incomplete_chain: bool,
    /// Parsed metadata from any OCSP response stapled by the server, if present.
    pub ocsp_staple: Option<OcspStapleInfo>,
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

    let (chain, ocsp_raw) =
        verifier
            .take_capture()
            .await
            .ok_or_else(|| TlsInspectError::WireProbeFailed {
                endpoint: Box::from(endpoint_label),
                detail: Box::from("TLS handshake succeeded but server presented no certificates"),
            })?;

    let (cert, incomplete_chain) = identity_from_der_chain(&chain, endpoint_label)?;
    let ocsp_staple = parse_ocsp_staple_info(&ocsp_raw);
    Ok(WireProbeOutcome {
        endpoint: connect_addr,
        protocol: resolved_proto,
        alpn,
        cert,
        incomplete_chain,
        ocsp_staple,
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
        let key_der = rustls::pki_types::PrivateKeyDer::try_from(pair.signing_key.serialize_der())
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
}
