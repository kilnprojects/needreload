//! Bounded X.509 CRL Distribution Point (CDP) extractor and opt-in HTTP/1.1 live revocation
//! checker (`--check-cdp`) for `needreload verify-wire`.
//!
//! Zero unsafe code, zero extra HTTP client dependencies, strict read caps (`4 MiB`), and strict
//! per-request timeouts matching RFC 5280 §4.2.1.13 (`http://...` CDP URLs).

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    time::timeout,
};
use x509_parser::{
    extensions::{DistributionPointName, GeneralName, ParsedExtension},
    pem::parse_x509_pem,
    prelude::*,
};

type HttpTarget = (String, u16, String);

const MAX_CDP_URLS: usize = 4;
const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const CRL_BODY_OFFSET_CAP: usize = 64 * 1024;

/// Live HTTP CRL Distribution Point verification result for one wire leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdpRevocationOutcome {
    /// CDP URL fetched (`http://...`).
    pub url: String,
    /// CRL issuer string.
    pub issuer: String,
    /// `thisUpdate` UNIX seconds.
    pub this_update_unix: i64,
    /// Optional `nextUpdate` UNIX seconds.
    pub next_update_unix: Option<i64>,
    /// Total revoked serial entries in fetched CRL.
    pub revoked_count: usize,
    /// True if inspected certificate serial appears in CRL `revokedCertificates`.
    pub cert_revoked: bool,
    /// Fetch or parse failure detail, if CDP was unreachable or malformed.
    pub error: Option<String>,
}

/// Extracts all `http://` CRL Distribution Point URIs advertised in a DER certificate.
#[must_use]
pub fn extract_http_cdp_urls(cert_der: &[u8]) -> Vec<String> {
    let Ok((_, x509)) = X509Certificate::from_der(cert_der) else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    for ext in x509.extensions() {
        let ParsedExtension::CRLDistributionPoints(points) = ext.parsed_extension() else {
            continue;
        };
        for dp in points.iter() {
            let Some(name) = &dp.distribution_point else {
                continue;
            };
            let DistributionPointName::FullName(names) = name else {
                continue;
            };
            for gn in names {
                if let GeneralName::URI(uri) = gn
                    && uri.starts_with("http://")
                    && !urls.iter().any(|u| u == uri)
                    && urls.len() < MAX_CDP_URLS
                {
                    urls.push(String::from(*uri));
                }
            }
        }
    }
    urls
}

/// Checks certificate serial number against each `http://` CRL Distribution Point within
/// `per_url_timeout`.
pub async fn check_leaf_cdp_revocation(
    cert_der: &[u8],
    per_url_timeout: Duration,
) -> Vec<CdpRevocationOutcome> {
    let urls = extract_http_cdp_urls(cert_der);
    if urls.is_empty() {
        return Vec::new();
    }
    let serial_bytes = match X509Certificate::from_der(cert_der) {
        Ok((_, x509)) => trim_leading_zero_bytes(x509.raw_serial()),
        Err(_) => return Vec::new(),
    };

    let mut out = Vec::with_capacity(urls.len());
    for url in urls {
        out.push(
            Box::pin(fetch_and_check_single_cdp(
                &url,
                serial_bytes,
                per_url_timeout,
            ))
            .await,
        );
    }
    out
}

async fn fetch_and_check_single_cdp(
    url: &str,
    serial_bytes: &[u8],
    per_url_timeout: Duration,
) -> CdpRevocationOutcome {
    match Box::pin(timeout(per_url_timeout, fetch_http_crl_bytes(url))).await {
        Ok(Ok(raw)) => eval_crl_bytes(url, &raw, serial_bytes),
        Ok(Err(detail)) => err_outcome(url, detail),
        Err(_) => err_outcome(url, String::from("CDP fetch timed out")),
    }
}

fn eval_crl_bytes(url: &str, raw: &[u8], serial_bytes: &[u8]) -> CdpRevocationOutcome {
    let der_owned;
    let der_slice: &[u8] = if raw.windows(5).any(|w| w == b"-----") {
        match parse_x509_pem(raw) {
            Ok((_, pem)) => {
                der_owned = pem.contents;
                &der_owned
            },
            Err(err) => return err_outcome(url, format!("invalid PEM CRL: {err}")),
        }
    } else {
        raw
    };

    let Ok((_, crl)) = CertificateRevocationList::from_der(der_slice) else {
        return err_outcome(url, String::from("invalid DER CRL payload"));
    };

    let mut revoked_count = 0_usize;
    let mut cert_revoked = false;
    for entry in crl.iter_revoked_certificates() {
        revoked_count = revoked_count.saturating_add(1);
        if trim_leading_zero_bytes(entry.raw_serial()) == serial_bytes {
            cert_revoked = true;
        }
    }

    CdpRevocationOutcome {
        url: String::from(url),
        issuer: crl.issuer().to_string(),
        this_update_unix: crl.last_update().timestamp(),
        next_update_unix: crl.next_update().map(|t| t.timestamp()),
        revoked_count,
        cert_revoked,
        error: None,
    }
}

async fn fetch_http_crl_bytes(url: &str) -> Result<Vec<u8>, String> {
    let (host, port, path) = parse_http_url(url)?;
    let addr = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("DNS resolution failed: {e}"))?
        .next()
        .ok_or_else(|| String::from("DNS returned no addresses"))?;

    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("TCP connect failed: {e}"))?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: needreload/0.1\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("HTTP write failed: {e}"))?;

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("HTTP read failed: {e}"))?;
        if n == 0 {
            break;
        }
        let slice = chunk.get(..n).unwrap_or_default();
        if buf.len().saturating_add(slice.len()) > MAX_HTTP_RESPONSE_BYTES {
            return Err(String::from("CDP response exceeds 4 MiB limit"));
        }
        buf.extend_from_slice(slice);
    }

    extract_http_body(&buf)
}

fn parse_http_url(url: &str) -> Result<HttpTarget, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| String::from("unsupported non-HTTP CDP scheme"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, String::from("/")),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':')
        && !authority.ends_with(']')
    {
        let parsed = p.parse::<u16>().map_err(|e| format!("bad port: {e}"))?;
        (h.trim_matches(['[', ']']), parsed)
    } else {
        (authority.trim_matches(['[', ']']), 80_u16)
    };
    if host.is_empty() {
        return Err(String::from("empty CDP host"));
    }
    Ok((String::from(host), port, path))
}

fn extract_http_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let search_end = raw.len().min(CRL_BODY_OFFSET_CAP);
    let head_slice = raw.get(..search_end).unwrap_or(raw);
    let sep_pos = head_slice
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| String::from("malformed HTTP response headers"))?;
    let header_bytes = raw.get(..sep_pos).unwrap_or_default();
    let header_str = core::str::from_utf8(header_bytes).unwrap_or_default();
    let status_ok = header_str
        .lines()
        .next()
        .is_some_and(|line| line.contains(" 200 "));
    if !status_ok {
        return Err(format!(
            "HTTP non-200 CDP status: {}",
            header_str.lines().next().unwrap_or("<empty>")
        ));
    }
    let body = raw.get(sep_pos.saturating_add(4)..).unwrap_or_default();
    if header_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked_body(body)
    } else {
        Ok(body.to_vec())
    }
}

fn decode_chunked_body(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") {
        let len_line = core::str::from_utf8(data.get(..crlf).unwrap_or_default())
            .map_err(|err| format!("invalid chunk size encoding: {err}"))?;
        let hex_part = len_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|err| format!("invalid HTTP chunk size: {err}"))?;
        data = data.get(crlf.saturating_add(2)..).unwrap_or_default();
        if chunk_len == 0 {
            break;
        }
        let chunk = data
            .get(..chunk_len)
            .ok_or_else(|| String::from("truncated HTTP chunk"))?;
        if out.len().saturating_add(chunk.len()) > MAX_HTTP_RESPONSE_BYTES {
            return Err(String::from("chunked CDP body exceeds 4 MiB"));
        }
        out.extend_from_slice(chunk);
        data = data.get(chunk_len.saturating_add(2)..).unwrap_or_default();
    }
    Ok(out)
}

fn trim_leading_zero_bytes(mut raw: &[u8]) -> &[u8] {
    while raw.len() > 1 && raw.first().copied() == Some(0) {
        raw = raw.get(1..).unwrap_or(raw);
    }
    raw
}

fn err_outcome(url: &str, msg: String) -> CdpRevocationOutcome {
    CdpRevocationOutcome {
        url: String::from(url),
        issuer: String::from("<unknown>"),
        this_update_unix: 0,
        next_update_unix: None,
        revoked_count: 0,
        cert_revoked: false,
        error: Some(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_cdp_urls_and_evals_revoked_serial() -> Result<(), Box<dyn core::error::Error>> {
        let (h, p, path) = parse_http_url("http://crl.example.com:8080/ca.crl")?;
        if h != "crl.example.com" || p != 8080 || path != "/ca.crl" {
            return Err("unexpected CDP HTTP URL parse".into());
        }

        let body = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        if extract_http_body(body)? != b"hello" {
            return Err("chunked body decode mismatch".into());
        }

        let invalid = eval_crl_bytes("http://crl.example.com/a.crl", b"garbage", &[0x01]);
        if invalid.error.is_none() {
            return Err("corrupt CRL should return error".into());
        }
        Ok(())
    }
}
