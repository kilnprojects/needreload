//! Bounded parsers for Java keystores (`JKS`/`JCEKS`), `PKCS#12` (`*.p12`/`*.pfx`), Traefik
//! `acme.json` stores, and mounted `JWT` / Kubernetes projected `ServiceAccount` tokens.

use std::{collections::HashMap, fs, path::Path};

use needreload_domain::CertIdentity;
use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{
    artifacts::{decode_base64_lines, decode_base64url},
    cert_disk::{
        ChainMemberExpiry, chain_intermediates_earliest_expiry, identity_from_der_chain,
        parse_cert_chain_bytes, spki_hex_from_key_bytes,
    },
    error::{TlsInspectError, TlsInspectResult},
    fs_meta::{extract_tls_meta, read_bounded_tls_file},
    pkcs12::extract_pkcs12_certs,
};

const MAX_KEYSTORE_BYTES: usize = 2 * 1024 * 1024;
const MAX_ACME_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_JWT_BYTES: usize = 32 * 1024;
const MAX_KEYSTORE_ENTRIES: usize = 1024;
const MAX_CERT_BLOB_LEN: usize = 512 * 1024;

const JKS_MAGIC: u32 = 0xFEED_FEED;
const JCEKS_MAGIC: u32 = 0xCECE_CECE;

/// Container format detected when inspecting binary Java / PKCS#12 keystores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreFormatKind {
    /// Traditional Sun Java keystore (`0xFEEDFEED`).
    Jks,
    /// Java Cryptography Extension keystore (`0xCECECECE`).
    Jceks,
    /// `PKCS#12` / `PFX` container (`ASN.1 SEQUENCE`).
    Pkcs12,
}

/// One certificate or key-chain entry inside a Java or PKCS#12 keystore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeystoreCertEntry {
    /// Entry alias (`JKS`) or sequential bag identifier (`PKCS#12`).
    pub alias: String,
    /// True when paired with a private key entry.
    pub has_private_key: bool,
    /// Leaf certificate metadata.
    pub leaf: CertIdentity,
    /// Earliest intermediate expiry (`2 <= chain_len <= 16`).
    pub earliest_intermediate: Option<ChainMemberExpiry>,
    /// True when leaf is non-self-signed with `chain_len == 1`.
    pub incomplete_chain: bool,
}

/// Aggregated inspection summary for `.jks`, `.jceks`, `.keystore`, `.p12`, or `.pfx` files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeystoreInspectionSummary {
    /// Detected keystore container format.
    pub format: KeystoreFormatKind,
    /// POSIX permission bits (`mode & 0o7777`).
    pub mode: u32,
    /// File modification UNIX seconds.
    pub mtime_secs: i64,
    /// True if keystore contains private key entries (requires strict `0600` permissions).
    pub contains_private_keys: bool,
    /// True when encrypted `PKCS#12` bags remained locked with available passphrases.
    pub locked_by_password: bool,
    /// Extracted certificate entries.
    pub entries: Vec<KeystoreCertEntry>,
}

/// Key pairing state observed for an entry inside Traefik `acme.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcmeKeyStatus {
    /// Embedded private key parsed cleanly and matches leaf certificate SPKI.
    Valid,
    /// `key` field is missing, empty, or failed PEM/DER decoding.
    MissingOrMalformed,
    /// Decoded private key SPKI SHA-256 diverges from leaf certificate SPKI (`NR005`).
    SpkiMismatch,
}

/// One TLS certificate entry inside Traefik `acme.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeCertEntry {
    /// Resolver key name inside `acme.json`.
    pub resolver: String,
    /// Primary domain name.
    pub domain: String,
    /// Leaf certificate identity.
    pub leaf: CertIdentity,
    /// Earliest intermediate CA inside the bundle.
    pub earliest_intermediate: Option<ChainMemberExpiry>,
    /// True if leaf lacks intermediate CA chain.
    pub incomplete_chain: bool,
    /// Embedded private key validation outcome.
    pub key_status: AcmeKeyStatus,
}

/// Inspection summary for a Traefik `acme.json` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeStoreInspectionSummary {
    /// POSIX permission bits (`mode & 0o7777`).
    pub mode: u32,
    /// File modification UNIX seconds.
    pub mtime_secs: i64,
    /// Parsed certificate entries across all ACME resolvers.
    pub entries: Vec<AcmeCertEntry>,
}

/// Extracted non-secret expiration claims from a mounted JWT or Kubernetes `ServiceAccount` token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtTokenSummary {
    /// Optional `exp` claim UNIX timestamp in seconds.
    pub exp_unix: Option<i64>,
    /// Optional `nbf` claim UNIX timestamp in seconds.
    pub nbf_unix: Option<i64>,
    /// Non-secret issuer string (`iss`), or `"<unknown>"`.
    pub issuer: String,
}

/// Inspects a binary `JKS`/`JCEKS` or `PKCS#12` (`.p12`/`.pfx`) keystore cleanly.
///
/// Auto-sniffs magic bytes so misnamed `.keystore` / `.p12` files work seamlessly.
///
/// # Errors
/// Returns [`TlsInspectError`] if opening or parsing fails cleanly.
pub fn inspect_keystore_file(
    path: &Path,
    extra_passwords: &[Zeroizing<String>],
) -> TlsInspectResult<KeystoreInspectionSummary> {
    let meta = fs::metadata(path).map_err(|err| TlsInspectError::IoFailed {
        path: path.display().to_string().into_boxed_str(),
        detail: err.to_string().into_boxed_str(),
    })?;
    let raw = read_bounded_tls_file(path, MAX_KEYSTORE_BYTES)?;
    let mf = extract_tls_meta(&meta);
    let source = path.display().to_string();
    inspect_keystore_bytes(&raw, extra_passwords, mf.mode, mf.mtime_secs, &source)
}

/// Inspects raw `JKS`/`JCEKS` or `PKCS#12` keystore bytes safely without touching disk.
///
/// # Errors
/// Returns [`TlsInspectError::InvalidCertificate`] if format or decryption fails cleanly.
pub fn inspect_keystore_bytes(
    raw: &[u8],
    extra_passwords: &[Zeroizing<String>],
    mode: u32,
    mtime_secs: i64,
    origin: &str,
) -> TlsInspectResult<KeystoreInspectionSummary> {
    if let Some(magic) = raw
        .get(..4)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(u32::from_be_bytes)
        && (magic == JKS_MAGIC || magic == JCEKS_MAGIC)
    {
        return parse_jks_bytes(
            raw,
            if magic == JCEKS_MAGIC {
                KeystoreFormatKind::Jceks
            } else {
                KeystoreFormatKind::Jks
            },
            mode,
            mtime_secs,
            origin,
        );
    }

    let mut candidate_passes: Vec<Zeroizing<String>> = extra_passwords.to_vec();
    candidate_passes.push(Zeroizing::new(String::new()));
    candidate_passes.push(Zeroizing::new(String::from("changeit")));

    let extracted = extract_pkcs12_certs(raw, &candidate_passes).ok_or_else(|| {
        TlsInspectError::InvalidCertificate {
            origin: Box::from(origin),
            detail: Box::from("unrecognized JKS/JCEKS/PKCS12 keystore payload"),
        }
    })?;

    let mut entries = Vec::new();
    if !extracted.cert_ders.is_empty()
        && let Ok((leaf, incomplete_chain)) = identity_from_der_chain(&extracted.cert_ders, origin)
    {
        entries.push(KeystoreCertEntry {
            alias: String::from("pkcs12"),
            has_private_key: extracted.has_private_keys,
            leaf,
            earliest_intermediate: chain_intermediates_earliest_expiry(&extracted.cert_ders),
            incomplete_chain,
        });
    }

    Ok(KeystoreInspectionSummary {
        format: KeystoreFormatKind::Pkcs12,
        mode,
        mtime_secs,
        contains_private_keys: extracted.has_private_keys,
        locked_by_password: extracted.locked_encrypted_bag,
        entries,
    })
}

fn parse_jks_bytes(
    raw: &[u8],
    format: KeystoreFormatKind,
    mode: u32,
    mtime_secs: i64,
    origin: &str,
) -> TlsInspectResult<KeystoreInspectionSummary> {
    let mut cur = raw.get(4..).unwrap_or_default();
    let version = take_u32_be(&mut cur).ok_or_else(|| invalid_ks(origin, "truncated version"))?;
    if version != 1 && version != 2 {
        return Err(invalid_ks(origin, "unsupported JKS version"));
    }
    let count_u32 = take_u32_be(&mut cur).ok_or_else(|| invalid_ks(origin, "truncated count"))?;
    let count = usize::try_from(count_u32)
        .unwrap_or(usize::MAX)
        .min(MAX_KEYSTORE_ENTRIES);

    let mut entries = Vec::new();
    let mut contains_private_keys = false;
    for _ in 0..count {
        let tag = take_u32_be(&mut cur).ok_or_else(|| invalid_ks(origin, "truncated tag"))?;
        let alias = take_jks_utf(&mut cur).ok_or_else(|| invalid_ks(origin, "truncated alias"))?;
        take_bytes(&mut cur, 8).ok_or_else(|| invalid_ks(origin, "truncated timestamp"))?;
        if tag == 1 {
            contains_private_keys = true;
            let key_len = take_len_bounded(&mut cur, origin)?;
            take_bytes(&mut cur, key_len)
                .ok_or_else(|| invalid_ks(origin, "truncated key blob"))?;
            let chain_len =
                take_u32_be(&mut cur).ok_or_else(|| invalid_ks(origin, "truncated chain len"))?;
            let ders = take_jks_cert_chain(&mut cur, version, chain_len, origin)?;
            push_jks_entry(alias, true, &ders, origin, &mut entries);
        } else if tag == 2 {
            let ders = take_jks_cert_chain(&mut cur, version, 1, origin)?;
            push_jks_entry(alias, false, &ders, origin, &mut entries);
        } else {
            return Err(invalid_ks(origin, "unknown JKS entry tag"));
        }
    }

    Ok(KeystoreInspectionSummary {
        format,
        mode,
        mtime_secs,
        contains_private_keys,
        locked_by_password: false,
        entries,
    })
}

fn take_jks_cert_chain(
    cur: &mut &[u8],
    version: u32,
    chain_len: u32,
    origin: &str,
) -> TlsInspectResult<Vec<CertificateDer<'static>>> {
    let count = usize::try_from(chain_len).unwrap_or(0).min(32);
    let mut ders = Vec::with_capacity(count);
    for _ in 0..count {
        if version == 2 {
            take_jks_utf(cur).ok_or_else(|| invalid_ks(origin, "truncated cert type"))?;
        }
        let len = take_len_bounded(cur, origin)?;
        let bytes = take_bytes(cur, len).ok_or_else(|| invalid_ks(origin, "truncated cert der"))?;
        ders.push(CertificateDer::from(bytes.to_vec()));
    }
    Ok(ders)
}

fn push_jks_entry(
    alias: String,
    has_private_key: bool,
    ders: &[CertificateDer<'static>],
    origin: &str,
    out: &mut Vec<KeystoreCertEntry>,
) {
    if let Ok((leaf, incomplete_chain)) = identity_from_der_chain(ders, origin) {
        out.push(KeystoreCertEntry {
            alias,
            has_private_key,
            leaf,
            earliest_intermediate: chain_intermediates_earliest_expiry(ders),
            incomplete_chain,
        });
    }
}

#[derive(Deserialize)]
struct RawAcmeResolver {
    #[serde(rename = "Certificates")]
    certificates: Option<Vec<RawAcmeCertItem>>,
}

#[derive(Deserialize)]
struct RawAcmeCertItem {
    domain: Option<RawAcmeDomain>,
    certificate: Option<String>,
    key: Option<String>,
}

#[derive(Deserialize)]
struct RawAcmeDomain {
    main: Option<String>,
}

/// Inspects a Traefik `acme.json` file for mode `0600`, empty keys, and per-domain expiry.
///
/// # Errors
/// Returns [`TlsInspectError`] if file cannot be read or is not valid JSON.
pub fn inspect_traefik_acme_json(path: &Path) -> TlsInspectResult<AcmeStoreInspectionSummary> {
    let meta = fs::metadata(path).map_err(|err| TlsInspectError::IoFailed {
        path: path.display().to_string().into_boxed_str(),
        detail: err.to_string().into_boxed_str(),
    })?;
    let raw = read_bounded_tls_file(path, MAX_ACME_JSON_BYTES)?;
    let parsed: HashMap<String, RawAcmeResolver> =
        serde_json::from_slice(&raw).map_err(|err| TlsInspectError::InvalidCertificate {
            origin: path.display().to_string().into_boxed_str(),
            detail: format!("invalid Traefik acme.json: {err}").into_boxed_str(),
        })?;

    let mut entries = Vec::new();
    for (resolver, data) in parsed {
        let Some(certs) = data.certificates else {
            continue;
        };
        for item in certs {
            let domain = item
                .domain
                .and_then(|d| d.main)
                .unwrap_or_else(|| String::from("<unknown>"));
            let decoded_key = item
                .key
                .as_deref()
                .and_then(|k| decode_base64_lines(k.as_bytes()))
                .filter(|b| !b.is_empty())
                .map(Zeroizing::new);
            let mut key_status = if decoded_key.is_some() {
                AcmeKeyStatus::Valid
            } else {
                AcmeKeyStatus::MissingOrMalformed
            };
            let Some(cert_b64) = item.certificate else {
                continue;
            };
            let Some(cert_pem) = decode_base64_lines(cert_b64.as_bytes()) else {
                continue;
            };
            let source = format!("{}:{domain}", path.display());
            if let Ok((leaf, incomplete_chain)) = parse_cert_chain_bytes(&cert_pem, &source) {
                if let Some(key_bytes) = decoded_key.as_deref() {
                    match spki_hex_from_key_bytes(key_bytes, &source) {
                        Ok(Some(key_spki)) if key_spki != leaf.spki_sha256_hex => {
                            key_status = AcmeKeyStatus::SpkiMismatch;
                        },
                        Ok(_) => {},
                        Err(_) => {
                            key_status = AcmeKeyStatus::MissingOrMalformed;
                        },
                    }
                }
                let ders: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
                    .flatten()
                    .collect();
                entries.push(AcmeCertEntry {
                    resolver: resolver.clone(),
                    domain,
                    leaf,
                    earliest_intermediate: chain_intermediates_earliest_expiry(&ders),
                    incomplete_chain,
                    key_status,
                });
            }
        }
    }

    let mf = extract_tls_meta(&meta);
    Ok(AcmeStoreInspectionSummary {
        mode: mf.mode,
        mtime_secs: mf.mtime_secs,
        entries,
    })
}

/// Inspects a mounted JWT / Kubernetes `ServiceAccount` token inside `Zeroizing` RAM, returning
/// ONLY `exp`, `nbf`, and `iss` claims (never token bytes or signature material).
///
/// # Errors
/// Returns [`TlsInspectError`] when unreadable or not a 3-segment JWT payload.
pub fn inspect_jwt_token_file(path: &Path) -> TlsInspectResult<JwtTokenSummary> {
    let raw = read_bounded_tls_file(path, MAX_JWT_BYTES)?;
    let trimmed = std::str::from_utf8(&raw)
        .map_err(|err| TlsInspectError::InvalidCertificate {
            origin: path.display().to_string().into_boxed_str(),
            detail: format!("token file is not valid UTF-8: {err}").into_boxed_str(),
        })?
        .trim();
    let mut parts = trimmed.split('.');
    let header_seg = parts.next();
    let _ = header_seg;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| TlsInspectError::InvalidCertificate {
            origin: path.display().to_string().into_boxed_str(),
            detail: Box::from("missing JWT payload segment"),
        })?;
    if parts.next().is_none() {
        return Err(TlsInspectError::InvalidCertificate {
            origin: path.display().to_string().into_boxed_str(),
            detail: Box::from("missing JWT signature segment"),
        });
    }

    let payload_bytes =
        Zeroizing::new(decode_base64url(payload_b64.as_bytes()).ok_or_else(|| {
            TlsInspectError::InvalidCertificate {
                origin: path.display().to_string().into_boxed_str(),
                detail: Box::from("invalid base64url JWT payload"),
            }
        })?);
    let claims: serde_json::Value = serde_json::from_slice(&payload_bytes).map_err(|err| {
        TlsInspectError::InvalidCertificate {
            origin: path.display().to_string().into_boxed_str(),
            detail: format!("invalid JWT claims JSON: {err}").into_boxed_str(),
        }
    })?;
    let exp_unix = claims.get("exp").and_then(serde_json::Value::as_i64);
    let nbf_unix = claims.get("nbf").and_then(serde_json::Value::as_i64);
    let issuer = claims
        .get("iss")
        .and_then(serde_json::Value::as_str)
        .map_or_else(|| String::from("<unknown>"), String::from);
    Ok(JwtTokenSummary {
        exp_unix,
        nbf_unix,
        issuer,
    })
}

fn invalid_ks(origin: &str, msg: &str) -> TlsInspectError {
    TlsInspectError::InvalidCertificate {
        origin: Box::from(origin),
        detail: Box::from(msg),
    }
}

fn take_bytes<'a>(cur: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let head = cur.get(..len)?;
    *cur = cur.get(len..)?;
    Some(head)
}

fn take_u32_be(cur: &mut &[u8]) -> Option<u32> {
    let head = take_bytes(cur, 4)?;
    <[u8; 4]>::try_from(head).ok().map(u32::from_be_bytes)
}

fn take_len_bounded(cur: &mut &[u8], origin: &str) -> TlsInspectResult<usize> {
    let raw = take_u32_be(cur).ok_or_else(|| invalid_ks(origin, "truncated entry length"))?;
    let val = usize::try_from(raw)
        .map_err(|err| invalid_ks(origin, &format!("length overflow: {err}")))?;
    if val > MAX_CERT_BLOB_LEN {
        return Err(invalid_ks(origin, "keystore entry exceeds bounded limit"));
    }
    Ok(val)
}

fn take_jks_utf(cur: &mut &[u8]) -> Option<String> {
    let len_bytes = take_bytes(cur, 2)?;
    let len = usize::from(u16::from_be_bytes(<[u8; 2]>::try_from(len_bytes).ok()?));
    let raw = take_bytes(cur, len)?;
    Some(String::from_utf8_lossy(raw).into_owned())
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use crate::artifacts::encode_b64_test;

    use super::*;

    #[test]
    fn parses_real_openssl_pkcs12_pbes2_empty_and_custom_password_and_acme_and_jwt()
    -> Result<(), Box<dyn core::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let pair = rcgen::generate_simple_self_signed(vec![String::from("kafka.internal.local")])?;
        let cert_pem = pair.cert.pem();
        let key_pem = pair.signing_key.serialize_pem();
        let cert_path = tmp.path().join("srv.crt");
        let key_path = tmp.path().join("srv.key");
        fs::write(&cert_path, &cert_pem)?;
        fs::write(&key_path, &key_pem)?;

        let p12_path = tmp.path().join("kafka.p12");
        let status = Command::new("openssl")
            .args([
                "pkcs12",
                "-export",
                "-in",
                &cert_path.display().to_string(),
                "-inkey",
                &key_path.display().to_string(),
                "-out",
                &p12_path.display().to_string(),
                "-passout",
                "pass:secretpass",
            ])
            .status()?;
        if !status.success() {
            return Err("openssl pkcs12 export failed".into());
        }

        let locked = inspect_keystore_file(&p12_path, &[])?;
        if !locked.locked_by_password || !locked.contains_private_keys {
            return Err("expected locked PKCS12 summary with wrong password".into());
        }

        let unlocked =
            inspect_keystore_file(&p12_path, &[Zeroizing::new(String::from("secretpass"))])?;
        if unlocked.locked_by_password || unlocked.entries.len() != 1 {
            return Err("expected decrypted PKCS12 entry with valid password".into());
        }
        let Some(first) = unlocked.entries.first() else {
            return Err("missing PKCS12 entry".into());
        };
        if !first.leaf.sans.iter().any(|s| s == "kafka.internal.local") {
            return Err("missing SAN in decrypted PKCS12 cert".into());
        }

        let acme_path = tmp.path().join("acme.json");
        let json = format!(
            "{{\"le\":{{\"Certificates\":[{{\"domain\":{{\"main\":\"edge.example\"}},\"certificate\":\"{}\",\"key\":\"{}\"}}]}}}}",
            encode_b64_test(cert_pem.as_bytes()),
            encode_b64_test(key_pem.as_bytes()),
        );
        fs::write(&acme_path, json)?;
        let acme = inspect_traefik_acme_json(&acme_path)?;
        if acme.entries.len() != 1
            || acme
                .entries
                .first()
                .is_some_and(|e| e.key_status != AcmeKeyStatus::Valid)
        {
            return Err("expected 1 matching Traefik acme.json certificate entry".into());
        }

        let jwt_path = tmp.path().join("token");
        let payload = encode_b64_test(br#"{"iss":"kubernetes/serviceaccount","exp":1900000000}"#)
            .replace('+', "-")
            .replace('/', "_")
            .replace('=', "");
        fs::write(&jwt_path, format!("eyJhbGciOiJSUzI1NiJ9.{payload}.sig"))?;
        let jwt = inspect_jwt_token_file(&jwt_path)?;
        if jwt.exp_unix != Some(1_900_000_000) || jwt.issuer != "kubernetes/serviceaccount" {
            return Err("unexpected parsed JWT summary".into());
        }
        Ok(())
    }

    #[test]
    fn parses_synthetic_jks_v2_without_password() -> Result<(), Box<dyn core::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let pair = rcgen::generate_simple_self_signed(vec![String::from("jks.local")])?;
        let der = pair.cert.der().as_ref();

        let mut buf = Vec::new();
        buf.extend_from_slice(&JKS_MAGIC.to_be_bytes());
        buf.extend_from_slice(&2_u32.to_be_bytes());
        buf.extend_from_slice(&1_u32.to_be_bytes());
        buf.extend_from_slice(&2_u32.to_be_bytes()); // Tag 2: TrustedCert
        buf.extend_from_slice(&4_u16.to_be_bytes());
        buf.extend_from_slice(b"root");
        buf.extend_from_slice(&1_700_000_000_000_i64.to_be_bytes());
        buf.extend_from_slice(&5_u16.to_be_bytes());
        buf.extend_from_slice(b"X.509");
        buf.extend_from_slice(&u32::try_from(der.len()).unwrap_or(0).to_be_bytes());
        buf.extend_from_slice(der);

        let jks_path = tmp.path().join("truststore.jks");
        fs::write(&jks_path, buf)?;
        let summary = inspect_keystore_file(&jks_path, &[])?;
        if summary.format != KeystoreFormatKind::Jks || summary.entries.len() != 1 {
            return Err("expected JKS v2 entry extraction without password".into());
        }
        Ok(())
    }

    #[test]
    fn detects_traefik_acme_spki_mismatch() -> Result<(), Box<dyn core::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let cert_pair = rcgen::generate_simple_self_signed(vec![String::from("edge.example")])?;
        let wrong_pair = rcgen::generate_simple_self_signed(vec![String::from("edge.example")])?;
        let bad_acme_path = tmp.path().join("bad_acme.json");
        let bad_json = format!(
            "{{\"le\":{{\"Certificates\":[{{\"domain\":{{\"main\":\"edge.example\"}},\"certificate\":\"{}\",\"key\":\"{}\"}}]}}}}",
            encode_b64_test(cert_pair.cert.pem().as_bytes()),
            encode_b64_test(wrong_pair.signing_key.serialize_pem().as_bytes()),
        );
        fs::write(&bad_acme_path, bad_json)?;
        let bad_acme = inspect_traefik_acme_json(&bad_acme_path)?;
        if !bad_acme
            .entries
            .first()
            .is_some_and(|e| e.key_status == AcmeKeyStatus::SpkiMismatch)
        {
            return Err("expected Traefik acme.json SPKI mismatch status".into());
        }
        Ok(())
    }
}
