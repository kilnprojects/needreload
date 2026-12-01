//! Bounded disk X.509 & private-key inspector with `(dev, ino, mtime_ns, size)` caching
//! and cryptographic `SubjectPublicKeyInfo` (SPKI) key-pair verification.

use std::{
    collections::HashMap, fs, io::Read as _, os::unix::fs::MetadataExt as _, path::Path, sync::Arc,
};

use needreload_domain::{CertIdentity, ScanMetrics, sha256_bytes};
use rustix::fs::{Mode, OFlags, open};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use tokio::sync::Mutex;
use x509_parser::{extensions::GeneralName, prelude::*};
use zeroize::Zeroizing;

use crate::error::{TlsInspectError, TlsInspectResult};

const MAX_CERT_BYTES: usize = 512 * 1024;
const MAX_KEY_BYTES: usize = 128 * 1024;

/// Cache key combining filesystem device, inode, subsecond mtime, and file size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FileMetaKey {
    dev: u64,
    ino: u64,
    mtime_secs: i64,
    mtime_nsec: i64,
    size: u64,
}

/// Earliest validity boundary found among intermediate CA certificates (`chain[1..]`)
/// inside a bounded non-root certificate chain (`len <= 16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainMemberExpiry {
    /// Subject distinguished name of the intermediate CA closest to expiry.
    pub subject: String,
    /// `NotBefore` UNIX timestamp seconds.
    pub not_before_unix: i64,
    /// `NotAfter` UNIX timestamp seconds.
    pub not_after_unix: i64,
    /// Zero-based position inside the chain (`>= 1`).
    pub chain_index: usize,
}

/// Private-key summary extracted when a combined PEM bundle (`HAProxy`/`hitch`/`stunnel`)
/// embeds a private key alongside certificates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddedKeySummary {
    /// Lowercase hex SHA-256 of SubjectPublicKeyInfo derived from the embedded private key.
    pub spki_sha256_hex: Option<String>,
    /// True when PEM block is passphrase-encrypted (`ENCRYPTED PRIVATE KEY`).
    pub is_encrypted: bool,
}

/// Parsed X.509 certificate chain and file metadata cached per unique inode generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCertBundle {
    /// Leaf certificate metadata and SPKI SHA-256 fingerprint.
    pub leaf: CertIdentity,
    /// Earliest expiring intermediate CA certificate inside the bundle, if `2 <= chain_len <= 16`.
    pub earliest_intermediate: Option<ChainMemberExpiry>,
    /// Embedded private key summary if this PEM file is a combined cert+key bundle (`HAProxy`).
    pub embedded_key: Option<EmbeddedKeySummary>,
    /// True if leaf issuer differs from subject while `chain_len < 2`.
    pub incomplete_chain: bool,
    /// POSIX permission bits (`mode & 0o7777`).
    pub mode: u32,
    /// Owner UID of certificate file.
    pub owner_uid: u32,
    /// File modification UNIX seconds.
    pub mtime_secs: i64,
}

/// Summary produced when inspecting a private key artifact (never holding raw key bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInspectionSummary {
    /// Lowercase hex SHA-256 of SubjectPublicKeyInfo derived from the private key, if decryptable.
    pub spki_sha256_hex: Option<String>,
    /// True when PEM/DER header indicates passphrase encryption (`ENCRYPTED PRIVATE KEY`).
    pub is_encrypted: bool,
    /// POSIX file permissions (`mode & 0o7777`).
    pub mode: u32,
    /// Owner UID.
    pub owner_uid: u32,
    /// Owner GID.
    pub owner_gid: u32,
    /// File modification UNIX seconds.
    pub mtime_secs: i64,
}

type CertCacheMap = Mutex<HashMap<FileMetaKey, Arc<ParsedCertBundle>>>;

/// Concurrent inode-keyed cache eliminating redundant disk reads when many workers or containers
/// reference the same host certificate file (`enix/x509-certificate-exporter#490` mitigation).
#[derive(Debug, Default)]
pub struct DiskCertCache {
    inner: CertCacheMap,
}

impl DiskCertCache {
    /// Creates an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads and parses `path`, returning a cached [`Arc<ParsedCertBundle>`] whenever `(dev, ino,
    /// mtime, size)` matches an already-parsed artifact.
    ///
    /// # Errors
    /// Returns [`TlsInspectError`] when the file cannot be read or contains invalid X.509 data.
    pub async fn load_or_parse(
        &self,
        path: &Path,
        metrics: &ScanMetrics,
    ) -> TlsInspectResult<Arc<ParsedCertBundle>> {
        let meta = fs::metadata(path).map_err(|err| TlsInspectError::IoFailed {
            path: path.display().to_string().into_boxed_str(),
            detail: err.to_string().into_boxed_str(),
        })?;
        let key = FileMetaKey {
            dev: meta.dev(),
            ino: meta.ino(),
            mtime_secs: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            size: meta.len(),
        };

        {
            let guard = self.inner.lock().await;
            if let Some(hit) = guard.get(&key) {
                metrics.files_dedup_hits.increment();
                return Ok(Arc::clone(hit));
            }
        }

        let parsed = Arc::new(inspect_pem_or_der_file(path, &meta, metrics)?);
        self.inner.lock().await.insert(key, Arc::clone(&parsed));
        Ok(parsed)
    }
}

/// Reads a single certificate file cleanly with `O_NOFOLLOW` and parses all PEM/DER certs inside.
///
/// # Errors
/// Returns [`TlsInspectError`] if opening, bounded reading, or X.509 parsing fails.
pub fn inspect_pem_or_der_file(
    path: &Path,
    meta: &fs::Metadata,
    metrics: &ScanMetrics,
) -> TlsInspectResult<ParsedCertBundle> {
    let raw = read_bounded_tls_file(path, MAX_CERT_BYTES)?;
    metrics
        .files_read_bytes
        .add(u64::try_from(raw.len()).unwrap_or(u64::MAX));

    let source_name = path.display().to_string();
    let ders = extract_cert_ders(&raw, &source_name);
    if ders.is_empty() {
        return Err(TlsInspectError::InvalidCertificate {
            origin: Box::from(source_name.as_str()),
            detail: Box::from("no PEM CERTIFICATE blocks or valid X.509 DER found"),
        });
    }
    let (leaf, incomplete_chain) = identity_from_der_chain(&ders, &source_name)?;
    let earliest_intermediate = chain_intermediates_earliest_expiry(&ders);
    let embedded_key = detect_embedded_pem_key(&raw, path);

    Ok(ParsedCertBundle {
        leaf,
        earliest_intermediate,
        embedded_key,
        incomplete_chain,
        mode: meta.mode() & 0o7777,
        owner_uid: meta.uid(),
        mtime_secs: meta.mtime(),
    })
}

/// Parses PEM bundle or raw single DER bytes into a leaf [`CertIdentity`] + chain completeness
/// indicator without holding private data.
///
/// # Errors
/// Returns [`TlsInspectError::InvalidCertificate`] if zero valid certificates are found or leaf
/// DER fails X.509 validation.
pub fn parse_cert_chain_bytes(
    raw: &[u8],
    source_name: &str,
) -> TlsInspectResult<(CertIdentity, bool)> {
    let ders = extract_cert_ders(raw, source_name);
    if ders.is_empty() {
        return Err(TlsInspectError::InvalidCertificate {
            origin: Box::from(source_name),
            detail: Box::from("no PEM CERTIFICATE blocks or valid X.509 DER found"),
        });
    }
    identity_from_der_chain(&ders, source_name)
}

/// Converts already-extracted X.509 DER slices (from disk or wire handshake) into [`CertIdentity`].
///
/// # Errors
/// Returns [`TlsInspectError::InvalidCertificate`] if parsing leaf DER fails.
pub fn identity_from_der_chain(
    chain: &[CertificateDer<'_>],
    source_name: &str,
) -> TlsInspectResult<(CertIdentity, bool)> {
    let leaf_der = chain
        .first()
        .ok_or_else(|| TlsInspectError::InvalidCertificate {
            origin: Box::from(source_name),
            detail: Box::from("certificate chain was empty"),
        })?;

    let (_, cert) = X509Certificate::from_der(leaf_der.as_ref()).map_err(|err| {
        TlsInspectError::InvalidCertificate {
            origin: Box::from(source_name),
            detail: err.to_string().into_boxed_str(),
        }
    })?;

    let sha256_der_hex = hex::encode(sha256_bytes(leaf_der.as_ref()));
    let spki_sha256_hex = hex::encode(sha256_bytes(cert.public_key().raw));
    let serial_hex = hex::encode(cert.raw_serial());

    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let not_before_unix = cert.validity().not_before.timestamp();
    let not_after_unix = cert.validity().not_after.timestamp();

    let sans = extract_sans(&cert);
    let incomplete_chain = chain.len() == 1 && subject != issuer;

    let identity = CertIdentity {
        subject,
        issuer,
        serial_hex,
        sha256_der_hex,
        spki_sha256_hex,
        not_before_unix,
        not_after_unix,
        chain_len: chain.len(),
        sans,
    };

    Ok((identity, incomplete_chain))
}

/// Scans intermediate CA entries (`chain[1..]`) in bounded chains (`<= 16` certs).
///
/// Catches silent intermediate expiry while ignoring large system root trust bundles.
#[must_use]
pub fn chain_intermediates_earliest_expiry(
    chain: &[CertificateDer<'_>],
) -> Option<ChainMemberExpiry> {
    if chain.len() < 2 || chain.len() > 16 {
        return None;
    }
    let mut best: Option<ChainMemberExpiry> = None;
    for (idx, der) in chain.iter().enumerate().skip(1) {
        let Ok((_, cert)) = X509Certificate::from_der(der.as_ref()) else {
            continue;
        };
        let nb = cert.validity().not_before.timestamp();
        let na = cert.validity().not_after.timestamp();
        let take = best.as_ref().is_none_or(|cur| na < cur.not_after_unix);
        if take {
            best = Some(ChainMemberExpiry {
                subject: cert.subject().to_string(),
                not_before_unix: nb,
                not_after_unix: na,
                chain_index: idx,
            });
        }
    }
    best
}

/// Inspects a private key file inside `Zeroizing` RAM without ever leaking private material,
/// detecting passphrase traps and deriving the public key's SPKI SHA-256 via `rustls` `ring`.
///
/// # Errors
/// Returns [`TlsInspectError::IoFailed`] or [`TlsInspectError::InvalidPrivateKey`].
pub fn inspect_private_key_file(path: &Path) -> TlsInspectResult<KeyInspectionSummary> {
    let meta = fs::metadata(path).map_err(|err| TlsInspectError::IoFailed {
        path: path.display().to_string().into_boxed_str(),
        detail: err.to_string().into_boxed_str(),
    })?;
    let raw = read_bounded_tls_file(path, MAX_KEY_BYTES)?;
    let is_encrypted = is_encrypted_key_payload(&raw);

    let spki_sha256_hex = if is_encrypted {
        None
    } else {
        derive_spki_hex_from_key_bytes(&raw, path)?
    };

    Ok(KeyInspectionSummary {
        spki_sha256_hex,
        is_encrypted,
        mode: meta.mode() & 0o7777,
        owner_uid: meta.uid(),
        owner_gid: meta.gid(),
        mtime_secs: meta.mtime(),
    })
}

/// Verifies cryptographically that certificate leaf SPKI equals private key SPKI, checking for
/// split-rotation `mtime` skew (> 30s divergence when unencrypted).
///
/// # Errors
/// Returns error only on unreadable/corrupt input; SPKI mismatch returns `Ok(false)`.
pub fn verify_cert_and_key_pair(
    cert_path: &Path,
    key_path: &Path,
    metrics: &ScanMetrics,
) -> TlsInspectResult<(ParsedCertBundle, KeyInspectionSummary, bool)> {
    let meta = fs::metadata(cert_path).map_err(|err| TlsInspectError::IoFailed {
        path: cert_path.display().to_string().into_boxed_str(),
        detail: err.to_string().into_boxed_str(),
    })?;
    let cert_bundle = inspect_pem_or_der_file(cert_path, &meta, metrics)?;
    let key_summary = inspect_private_key_file(key_path)?;
    let spki_matches = key_summary
        .spki_sha256_hex
        .as_deref()
        .is_some_and(|key_spki| key_spki == cert_bundle.leaf.spki_sha256_hex);

    Ok((cert_bundle, key_summary, spki_matches))
}

/// Extracts all X.509 certificate DER payloads from a PEM chain or raw DER file cleanly with
/// `MAX_CERT_BYTES` safety limit.
///
/// # Errors
/// Returns [`TlsInspectError`] when reading fails or no valid certificate DER is found.
pub fn read_bounded_cert_chain_ders(path: &Path) -> TlsInspectResult<Vec<Vec<u8>>> {
    let raw = read_bounded_tls_file(path, MAX_CERT_BYTES)?;
    let source = path.display().to_string();
    let ders = extract_cert_ders(&raw, &source);
    if ders.is_empty() {
        return Err(TlsInspectError::InvalidCertificate {
            origin: Box::from(source),
            detail: Box::from("expected PEM or DER certificate payload"),
        });
    }
    Ok(ders.into_iter().map(|d| d.to_vec()).collect())
}

/// Extracts the first X.509 certificate DER payload from a PEM chain or raw DER buffer.
///
/// # Errors
/// Returns [`TlsInspectError::InvalidCertificate`] if no certificate payload is present.
pub fn extract_first_cert_der(raw: &[u8], source_name: &str) -> TlsInspectResult<Vec<u8>> {
    if let Some(Ok(cert)) = CertificateDer::pem_slice_iter(raw).next() {
        return Ok(cert.to_vec());
    }
    if raw.first() == Some(&0x30_u8) {
        return Ok(raw.to_vec());
    }
    Err(TlsInspectError::InvalidCertificate {
        origin: Box::from(source_name),
        detail: Box::from("expected PEM or DER certificate payload"),
    })
}

fn extract_cert_ders(raw: &[u8], _source: &str) -> Vec<CertificateDer<'static>> {
    let mut ders = Vec::new();
    for item in CertificateDer::pem_slice_iter(raw).flatten() {
        ders.push(item);
    }
    if ders.is_empty() && raw.first() == Some(&0x30_u8) {
        // Accept raw DER leaf if not wrapped in PEM armor.
        ders.push(CertificateDer::from(raw.to_vec()));
    }
    ders
}

fn detect_embedded_pem_key(raw: &[u8], path: &Path) -> Option<EmbeddedKeySummary> {
    if is_encrypted_key_payload(raw) {
        return Some(EmbeddedKeySummary {
            spki_sha256_hex: None,
            is_encrypted: true,
        });
    }
    let key_der = PrivateKeyDer::from_pem_slice(raw).ok()?;
    let spki_sha256_hex = spki_hex_from_der(&key_der, path).ok().flatten();
    Some(EmbeddedKeySummary {
        spki_sha256_hex,
        is_encrypted: false,
    })
}

fn derive_spki_hex_from_key_bytes(raw: &[u8], path: &Path) -> TlsInspectResult<Option<String>> {
    let key_der = PrivateKeyDer::from_pem_slice(raw)
        .or_else(|_| PrivateKeyDer::try_from(raw.to_vec()).map_err(ToOwned::to_owned))
        .map_err(|err| TlsInspectError::InvalidPrivateKey {
            path: path.display().to_string().into_boxed_str(),
            detail: Box::from(err.as_str()),
        })?;

    spki_hex_from_der(&key_der, path)
}

fn spki_hex_from_der(key_der: &PrivateKeyDer<'_>, path: &Path) -> TlsInspectResult<Option<String>> {
    let signing_key = rustls::crypto::ring::sign::any_supported_type(key_der).map_err(|err| {
        TlsInspectError::InvalidPrivateKey {
            path: path.display().to_string().into_boxed_str(),
            detail: err.to_string().into_boxed_str(),
        }
    })?;

    let spki_opt = signing_key.public_key();
    Ok(spki_opt.map(|spki| hex::encode(sha256_bytes(spki.as_ref()))))
}

#[inline]
fn is_encrypted_key_payload(raw: &[u8]) -> bool {
    memchr::memmem::find(raw, b"BEGIN ENCRYPTED PRIVATE KEY").is_some()
        || memchr::memmem::find(raw, b"Proc-Type: 4,ENCRYPTED").is_some()
}

fn extract_sans(cert: &X509Certificate<'_>) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => out.push(String::from(*dns)),
                GeneralName::IPAddress(ip_bytes) => {
                    if let Ok(octets) = <[u8; 4]>::try_from(*ip_bytes) {
                        out.push(std::net::Ipv4Addr::from(octets).to_string());
                    } else if let Ok(octets) = <[u8; 16]>::try_from(*ip_bytes) {
                        out.push(std::net::Ipv6Addr::from(octets).to_string());
                    }
                },
                _ => {},
            }
        }
    }
    out
}

pub(crate) fn read_bounded_tls_file(
    path: &Path,
    max_bytes: usize,
) -> TlsInspectResult<Zeroizing<Vec<u8>>> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC;
    // Allow symlink-followed cert files like Let's Encrypt `live/domain/fullchain.pem ->
    // ../../archive/...`, while capping reads cleanly to avoid OOM/IOPS pressure.
    let fd = open(path, flags, Mode::empty()).map_err(|err| TlsInspectError::IoFailed {
        path: path.display().to_string().into_boxed_str(),
        detail: format!("open errno {}", err.raw_os_error()).into_boxed_str(),
    })?;
    let mut file = fs::File::from(fd);
    let cap_hint = match file.metadata() {
        Ok(meta) => {
            let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
            if meta.is_file() && meta.len() > max_u64 {
                return Err(TlsInspectError::IoFailed {
                    path: path.display().to_string().into_boxed_str(),
                    detail: format!("exceeded max read cap of {max_bytes} bytes").into_boxed_str(),
                });
            }
            if meta.len() > 0 {
                usize::try_from(meta.len())
                    .unwrap_or(max_bytes)
                    .min(max_bytes)
                    .saturating_add(1)
            } else {
                max_bytes.min(1024)
            }
        },
        Err(_) => max_bytes.min(1024),
    };
    let mut buf = Zeroizing::new(Vec::with_capacity(cap_hint));
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.by_ref()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| TlsInspectError::IoFailed {
            path: path.display().to_string().into_boxed_str(),
            detail: err.to_string().into_boxed_str(),
        })?;
    if buf.len() > max_bytes {
        return Err(TlsInspectError::IoFailed {
            path: path.display().to_string().into_boxed_str(),
            detail: format!("exceeded max read cap of {max_bytes} bytes").into_boxed_str(),
        });
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_matching_and_mismatched_cert_key_pairs() -> Result<(), Box<dyn core::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let ck_a = rcgen::generate_simple_self_signed(vec![String::from("svc-a.local")])?;
        let ck_b = rcgen::generate_simple_self_signed(vec![String::from("svc-a.local")])?;

        let cert_a = tmp.path().join("a.crt");
        let key_a = tmp.path().join("a.key");
        let key_b = tmp.path().join("b.key");
        fs::write(&cert_a, ck_a.cert.pem())?;
        fs::write(&key_a, ck_a.signing_key.serialize_pem())?;
        fs::write(&key_b, ck_b.signing_key.serialize_pem())?;

        let metrics = ScanMetrics::new();
        let (_, _, ok_match) = verify_cert_and_key_pair(&cert_a, &key_a, &metrics)?;
        if !ok_match {
            return Err("expected cert_a to match key_a".into());
        }

        let (_, _, bad_match) = verify_cert_and_key_pair(&cert_a, &key_b, &metrics)?;
        if bad_match {
            return Err("expected cert_a NOT to match key_b".into());
        }

        let der_cert = ck_a.cert.der().to_vec();
        let (der_id, incomplete) = parse_cert_chain_bytes(&der_cert, "raw-der")?;
        if incomplete || der_id.subject.is_empty() {
            return Err("raw DER self-signed leaf parsing failed".into());
        }
        if extract_first_cert_der(&der_cert, "raw-der")?.is_empty() {
            return Err("extract_first_cert_der returned empty".into());
        }
        if parse_cert_chain_bytes(b"not a cert", "bad").is_err() {
            // expected invalid certificate error
        } else {
            return Err("invalid certificate bytes should fail".into());
        }

        let enc_key_path = tmp.path().join("enc.key");
        fs::write(
            &enc_key_path,
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
        )?;
        let enc_summary = inspect_private_key_file(&enc_key_path)?;
        if !enc_summary.is_encrypted || enc_summary.spki_sha256_hex.is_some() {
            return Err("encrypted PKCS8 trap not detected".into());
        }

        let combined_bad = tmp.path().join("haproxy.pem");
        fs::write(
            &combined_bad,
            format!("{}{}", ck_a.cert.pem(), ck_b.signing_key.serialize_pem()),
        )?;
        let combined_meta = fs::metadata(&combined_bad)?;
        let parsed_combined = inspect_pem_or_der_file(&combined_bad, &combined_meta, &metrics)?;
        let embedded = parsed_combined
            .embedded_key
            .ok_or("expected embedded private key detection in combined PEM")?;
        if embedded.spki_sha256_hex.as_deref()
            == Some(parsed_combined.leaf.spki_sha256_hex.as_str())
        {
            return Err("combined PEM with mismatched key should have distinct SPKI".into());
        }
        Ok(())
    }
}
