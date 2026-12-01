//! Bounded inspectors for X.509 CRLs (`NR018`), TLS session ticket encryption keys (`NR017`),
//! and OpenSSH host/user certificates (`NR019`) without external runtime dependencies.

use std::{fs, path::Path};

use x509_parser::{pem::parse_x509_pem, prelude::*};

use crate::{
    error::{TlsInspectError, TlsInspectResult},
    fs_meta::{extract_tls_meta, read_bounded_tls_file},
};

const MAX_CRL_BYTES: usize = 4 * 1024 * 1024;
const MAX_TICKET_BYTES: usize = 64 * 1024;
const MAX_SSH_CERT_BYTES: usize = 64 * 1024;

/// Parsed metadata for an on-disk X.509 Certificate Revocation List (PEM or DER).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlInspectionSummary {
    /// CRL issuer summary.
    pub issuer: String,
    /// CRL `thisUpdate` UNIX timestamp seconds.
    pub this_update_unix: i64,
    /// Optional CRL `nextUpdate` UNIX timestamp seconds.
    pub next_update_unix: Option<i64>,
    /// Number of revoked entries contained in the CRL.
    pub revoked_count: usize,
    /// Modification time in UNIX seconds.
    pub mtime_secs: i64,
}

/// Parsed metadata for a TLS Session Ticket Encryption Key (`STEK`) artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketKeyInspectionSummary {
    /// Raw file length in bytes.
    pub byte_len: usize,
    /// Number of decoded 48- or 80-byte ticket keys detected.
    pub key_count: usize,
    /// POSIX file mode (`mode & 0o7777`).
    pub mode: u32,
    /// File modification timestamp in UNIX seconds.
    pub mtime_secs: i64,
    /// Whether contents match valid raw/Base64/PEM RFC 5077 ticket key framing.
    pub is_valid_format: bool,
}

/// Parsed metadata for an OpenSSH certificate (`*-cert.pub`, RFC/PROTOCOL.certkeys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCertInspectionSummary {
    /// OpenSSH cert algorithm string (e.g. `ssh-ed25519-cert-v01@openssh.com`).
    pub algorithm: String,
    /// Certificate type (`1` = user cert, `2` = host cert).
    pub cert_type: u32,
    /// Embedded certificate `key_id` label.
    pub key_id: String,
    /// Certificate `valid_after` timestamp in UNIX seconds.
    pub valid_after_unix: i64,
    /// Certificate `valid_before` timestamp in UNIX seconds.
    pub valid_before_unix: i64,
    /// File modification timestamp in UNIX seconds.
    pub mtime_secs: i64,
}

/// Inspects a PEM or DER X.509 Certificate Revocation List (`*.crl` / `-----BEGIN X509 CRL-----`).
///
/// # Errors
/// Returns [`TlsInspectError`] if reading or X.509 CRL parsing fails.
pub fn inspect_crl_file(path: &Path) -> TlsInspectResult<CrlInspectionSummary> {
    let meta = fs::metadata(path).map_err(|err| TlsInspectError::IoFailed {
        path: path.display().to_string().into_boxed_str(),
        detail: err.to_string().into_boxed_str(),
    })?;
    let raw = read_bounded_tls_file(path, MAX_CRL_BYTES)?;
    let source = path.display().to_string();
    inspect_crl_bytes(&raw, &source, extract_tls_meta(&meta).mtime_secs)
}

/// Inspects raw PEM or DER X.509 Certificate Revocation List bytes safely.
///
/// # Errors
/// Returns [`TlsInspectError`] if X.509 CRL parsing fails.
pub fn inspect_crl_bytes(
    raw: &[u8],
    source: &str,
    mtime_secs: i64,
) -> TlsInspectResult<CrlInspectionSummary> {
    let der_owned;
    let der_slice: &[u8] = if raw.windows(5).any(|w| w == b"-----") {
        let (_, pem) = parse_x509_pem(raw).map_err(|err| TlsInspectError::InvalidCertificate {
            origin: Box::from(source),
            detail: format!("invalid PEM CRL: {err}").into_boxed_str(),
        })?;
        der_owned = pem.contents;
        &der_owned
    } else {
        raw
    };

    let (_, crl) = CertificateRevocationList::from_der(der_slice).map_err(|err| {
        TlsInspectError::InvalidCertificate {
            origin: Box::from(source),
            detail: format!("invalid DER CRL: {err}").into_boxed_str(),
        }
    })?;

    Ok(CrlInspectionSummary {
        issuer: crl.issuer().to_string(),
        this_update_unix: crl.last_update().timestamp(),
        next_update_unix: crl.next_update().map(|t| t.timestamp()),
        revoked_count: crl.iter_revoked_certificates().count(),
        mtime_secs,
    })
}

/// Inspects an Nginx/Envoy/HAProxy TLS Session Ticket Encryption Key (`STEK`) file safely.
///
/// # Errors
/// Returns [`TlsInspectError::IoFailed`] if metadata or bounded read fails.
pub fn inspect_session_ticket_key_file(
    path: &Path,
) -> TlsInspectResult<TicketKeyInspectionSummary> {
    let meta = fs::metadata(path).map_err(|err| TlsInspectError::IoFailed {
        path: path.display().to_string().into_boxed_str(),
        detail: err.to_string().into_boxed_str(),
    })?;
    let m = extract_tls_meta(&meta);
    let raw = read_bounded_tls_file(path, MAX_TICKET_BYTES)?;
    let (is_valid_format, key_count) = classify_ticket_key_payload(&raw);

    Ok(TicketKeyInspectionSummary {
        byte_len: raw.len(),
        key_count,
        mode: m.mode,
        mtime_secs: m.mtime_secs,
        is_valid_format,
    })
}

fn classify_ticket_key_payload(raw: &[u8]) -> (bool, usize) {
    let len = raw.len();
    if len > 0 && len.is_multiple_of(80) {
        return (true, len / 80);
    }
    if len > 0 && len.is_multiple_of(48) {
        return (true, len / 48);
    }
    let trimmed = trim_ascii_ws(raw);
    if trimmed.starts_with(b"-----BEGIN ") {
        return (trimmed.windows(9).any(|w| w == b"-----END "), 1);
    }
    if let Some(decoded) = decode_base64_lines(trimmed) {
        let dlen = decoded.len();
        if dlen > 0 && dlen.is_multiple_of(80) {
            return (true, dlen / 80);
        }
        if dlen > 0 && dlen.is_multiple_of(48) {
            return (true, dlen / 48);
        }
    }
    (false, 0)
}

/// Parses an OpenSSH certificate (`*-cert.pub`) extracting `cert_type`, `key_id`, and validity
/// timestamps (`valid_after`..`valid_before`).
///
/// # Errors
/// Returns [`TlsInspectError`] if reading or OpenSSH wire decoding fails.
pub fn inspect_ssh_cert_file(path: &Path) -> TlsInspectResult<SshCertInspectionSummary> {
    let meta = fs::metadata(path).map_err(|err| TlsInspectError::IoFailed {
        path: path.display().to_string().into_boxed_str(),
        detail: err.to_string().into_boxed_str(),
    })?;
    let raw = read_bounded_tls_file(path, MAX_SSH_CERT_BYTES)?;
    let text = core::str::from_utf8(&raw).map_err(|err| TlsInspectError::InvalidCertificate {
        origin: Box::from(path.display().to_string()),
        detail: format!("non-UTF8 OpenSSH certificate: {err}").into_boxed_str(),
    })?;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_ascii_whitespace();
        let Some(alg) = parts.next() else { continue };
        let Some(b64) = parts.next() else {
            return Err(TlsInspectError::InvalidCertificate {
                origin: Box::from(path.display().to_string()),
                detail: Box::from("OpenSSH certificate line missing Base64 blob"),
            });
        };
        let blob = decode_base64_lines(b64.as_bytes()).ok_or_else(|| {
            TlsInspectError::InvalidCertificate {
                origin: Box::from(path.display().to_string()),
                detail: Box::from("invalid Base64 OpenSSH certificate payload"),
            }
        })?;
        return parse_openssh_cert_blob(alg, &blob, extract_tls_meta(&meta).mtime_secs, path);
    }

    Err(TlsInspectError::InvalidCertificate {
        origin: Box::from(path.display().to_string()),
        detail: Box::from("empty OpenSSH certificate file"),
    })
}

fn parse_openssh_cert_blob(
    expected_alg: &str,
    blob: &[u8],
    mtime_secs: i64,
    path: &Path,
) -> TlsInspectResult<SshCertInspectionSummary> {
    let invalid = |msg: &str| TlsInspectError::InvalidCertificate {
        origin: Box::from(path.display().to_string()),
        detail: Box::from(msg),
    };
    let mut cur = blob;
    let alg_bytes = take_ssh_string(&mut cur).ok_or_else(|| invalid("missing SSH cert header"))?;
    let algorithm =
        core::str::from_utf8(alg_bytes).map_err(|_utf8_err| invalid("non-UTF8 cert algorithm"))?;
    if algorithm != expected_alg {
        return Err(invalid("OpenSSH cert header algorithm mismatch"));
    }
    let skip_fields = pubkey_string_skip_count(algorithm)
        .ok_or_else(|| invalid("unsupported OpenSSH cert algorithm"))?;
    // Skip nonce + algorithm-specific public key strings.
    let _nonce = take_ssh_string(&mut cur).ok_or_else(|| invalid("missing SSH cert nonce"))?;
    for _ in 0..skip_fields {
        let _ = take_ssh_string(&mut cur).ok_or_else(|| invalid("truncated SSH pubkey field"))?;
    }
    let _serial = take_ssh_u64(&mut cur).ok_or_else(|| invalid("missing SSH cert serial"))?;
    let cert_type = take_ssh_u32(&mut cur).ok_or_else(|| invalid("missing SSH cert type"))?;
    let key_id_bytes = take_ssh_string(&mut cur).ok_or_else(|| invalid("missing SSH key_id"))?;
    let key_id = String::from_utf8_lossy(key_id_bytes).into_owned();
    let _principals =
        take_ssh_string(&mut cur).ok_or_else(|| invalid("missing SSH valid_principals"))?;
    let valid_after = take_ssh_u64(&mut cur).ok_or_else(|| invalid("missing valid_after"))?;
    let valid_before = take_ssh_u64(&mut cur).ok_or_else(|| invalid("missing valid_before"))?;

    Ok(SshCertInspectionSummary {
        algorithm: String::from(algorithm),
        cert_type,
        key_id,
        valid_after_unix: i64::try_from(valid_after).unwrap_or(i64::MAX),
        valid_before_unix: i64::try_from(valid_before).unwrap_or(i64::MAX),
        mtime_secs,
    })
}

const fn pubkey_string_skip_count(alg: &str) -> Option<usize> {
    if matches!(alg.as_bytes(), b"ssh-ed25519-cert-v01@openssh.com") {
        Some(1)
    } else if matches!(
        alg.as_bytes(),
        b"ssh-rsa-cert-v01@openssh.com"
            | b"ecdsa-sha2-nistp256-cert-v01@openssh.com"
            | b"ecdsa-sha2-nistp384-cert-v01@openssh.com"
            | b"ecdsa-sha2-nistp521-cert-v01@openssh.com"
            | b"sk-ssh-ed25519-cert-v01@openssh.com"
    ) {
        Some(2)
    } else if matches!(
        alg.as_bytes(),
        b"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
    ) {
        Some(3)
    } else {
        None
    }
}

fn take_ssh_u32(cur: &mut &[u8]) -> Option<u32> {
    let bytes = cur.get(..4)?;
    let arr = <[u8; 4]>::try_from(bytes).ok()?;
    *cur = cur.get(4..)?;
    Some(u32::from_be_bytes(arr))
}

fn take_ssh_u64(cur: &mut &[u8]) -> Option<u64> {
    let bytes = cur.get(..8)?;
    let arr = <[u8; 8]>::try_from(bytes).ok()?;
    *cur = cur.get(8..)?;
    Some(u64::from_be_bytes(arr))
}

fn take_ssh_string<'a>(cur: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::try_from(take_ssh_u32(cur)?).ok()?;
    let val = cur.get(..len)?;
    *cur = cur.get(len..)?;
    Some(val)
}

const fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if b.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// Decodes standard Base64 payloads while tolerating embedded ASCII whitespace/newlines.
#[must_use]
pub fn decode_base64_lines(input: &[u8]) -> Option<Vec<u8>> {
    decode_b64_with(input, decode_b64_char)
}

pub(crate) fn decode_base64url(input: &[u8]) -> Option<Vec<u8>> {
    decode_b64_with(input, decode_b64url_char)
}

fn decode_b64_with(input: &[u8], mapper: fn(u8) -> Option<u8>) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() / 4).saturating_mul(3).saturating_add(4));
    let mut acc = 0_u32;
    let mut bits = 0_u8;
    let mut padding = 0_u8;

    for &b in input {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            padding = padding.saturating_add(1);
            if padding > 2 {
                return None;
            }
            continue;
        }
        if padding > 0 {
            return None;
        }
        let val = mapper(b)?;
        acc = (acc << 6) | u32::from(val);
        bits = bits.saturating_add(6);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            let byte = u8::try_from((acc >> bits) & 0xff).ok()?;
            out.push(byte);
        }
    }
    (bits < 6).then_some(out)
}

const fn decode_b64_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b.saturating_sub(b'A')),
        b'a'..=b'z' => Some(b.saturating_sub(b'a').saturating_add(26)),
        b'0'..=b'9' => Some(b.saturating_sub(b'0').saturating_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

const fn decode_b64url_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b.saturating_sub(b'A')),
        b'a'..=b'z' => Some(b.saturating_sub(b'a').saturating_add(26)),
        b'0'..=b'9' => Some(b.saturating_sub(b'0').saturating_add(52)),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) fn encode_b64_test(bytes: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        let idx = |shift: u32| usize::try_from((n >> shift) & 0x3f).unwrap_or(0);
        let ch = |i: usize| char::from(ALPHA.get(i).copied().unwrap_or(b'A'));
        out.push(ch(idx(18)));
        out.push(ch(idx(12)));
        out.push(if chunk.len() > 1 { ch(idx(6)) } else { '=' });
        out.push(if chunk.len() > 2 { ch(idx(0)) } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn push_ssh_str(buf: &mut Vec<u8>, data: &[u8]) {
        let len = u32::try_from(data.len()).unwrap_or(0);
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(data);
    }

    fn encode_b64(bytes: &[u8]) -> String {
        encode_b64_test(bytes)
    }

    #[test]
    fn parses_valid_and_invalid_ticket_keys_and_ssh_certs()
    -> Result<(), Box<dyn core::error::Error>> {
        let tmp = tempfile::tempdir()?;

        let stek48 = tmp.path().join("ticket48.key");
        fs::write(&stek48, [0xab_u8; 96])?;
        fs::set_permissions(&stek48, fs::Permissions::from_mode(0o600))?;
        let s48 = inspect_session_ticket_key_file(&stek48)?;
        if !s48.is_valid_format || s48.key_count != 2 || s48.mode != 0o600 {
            return Err("invalid ticket key summary".into());
        }

        let stek_bad = tmp.path().join("bad_ticket.key");
        fs::write(&stek_bad, [0xcd_u8; 17])?;
        let sbad = inspect_session_ticket_key_file(&stek_bad)?;
        if sbad.is_valid_format || sbad.key_count != 0 {
            return Err("corrupt ticket key should not validate".into());
        }

        let alg = "ssh-ed25519-cert-v01@openssh.com";
        let mut raw = Vec::new();
        push_ssh_str(&mut raw, alg.as_bytes());
        push_ssh_str(&mut raw, &[1_u8; 32]);
        push_ssh_str(&mut raw, &[2_u8; 32]);
        raw.extend_from_slice(&42_u64.to_be_bytes());
        raw.extend_from_slice(&2_u32.to_be_bytes());
        push_ssh_str(&mut raw, b"web-01.prod");
        push_ssh_str(&mut raw, b"");
        raw.extend_from_slice(&1_700_000_000_u64.to_be_bytes());
        raw.extend_from_slice(&1_700_086_400_u64.to_be_bytes());

        let cert_path = tmp.path().join("ssh_host_ed25519_key-cert.pub");
        fs::write(&cert_path, format!("{alg} {} host\n", encode_b64(&raw)))?;
        let ssh_info = inspect_ssh_cert_file(&cert_path)?;
        if ssh_info.cert_type != 2
            || ssh_info.key_id != "web-01.prod"
            || ssh_info.valid_after_unix != 1_700_000_000
            || ssh_info.valid_before_unix != 1_700_086_400
        {
            return Err("unexpected parsed OpenSSH cert metadata".into());
        }

        Ok(())
    }

    #[test]
    fn parses_der_x509_crl_and_rejects_corrupt_crl() -> Result<(), Box<dyn core::error::Error>> {
        fn tlv(tag: u8, inner: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            out.push(u8::try_from(inner.len()).unwrap_or(0));
            out.extend_from_slice(inner);
            out
        }
        let oid_rsa_sha256 = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
        ];
        let sig_alg = tlv(0x30, &oid_rsa_sha256);
        let atv = tlv(
            0x30,
            &[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x02, b'c', b'a'],
        );
        let issuer = tlv(0x30, &tlv(0x31, &atv));
        let this_t = tlv(0x18, b"20230101000000Z");
        let next_t = tlv(0x18, b"20240101000000Z");
        let mut tbs_inner = Vec::new();
        tbs_inner.extend_from_slice(&sig_alg);
        tbs_inner.extend_from_slice(&issuer);
        tbs_inner.extend_from_slice(&this_t);
        tbs_inner.extend_from_slice(&next_t);
        let tbs = tlv(0x30, &tbs_inner);

        let mut crl_inner = Vec::new();
        crl_inner.extend_from_slice(&tbs);
        crl_inner.extend_from_slice(&sig_alg);
        crl_inner.extend_from_slice(&[0x03, 0x02, 0x00, 0x01]);
        let der_crl = tlv(0x30, &crl_inner);

        let tmp = tempfile::tempdir()?;
        let crl_path = tmp.path().join("mtls.crl");
        fs::write(&crl_path, &der_crl)?;
        let summary = inspect_crl_file(&crl_path)?;
        if summary.this_update_unix != 1_672_531_200
            || summary.next_update_unix != Some(1_704_067_200)
            || summary.revoked_count != 0
        {
            return Err("unexpected CRL inspection metadata".into());
        }

        let bad_crl = tmp.path().join("bad.crl");
        fs::write(&bad_crl, b"not a crl")?;
        if inspect_crl_file(&bad_crl).is_ok() {
            return Err("corrupt CRL should be rejected".into());
        }
        Ok(())
    }
}
