//! Bounded pure-Rust `PKCS#12` / `PFX` (`RFC 7292`) certificate & key-bag inspector.
//!
//! Supports plaintext `certBag` entries without a password as well as `PBES2`
//! (`PBKDF2-HMAC-SHA1/SHA256/SHA512` + `AES-128/192/256-CBC` / `3DES-CBC`) and legacy `PBES1`
//! (`PKCS#12` KDF + `3DES-CBC`) encrypted `SafeContents`, using `Zeroizing` buffers for all
//! candidate passphrases and decrypted plaintext.

use aes::{Aes128, Aes192, Aes256};
use cbc::cipher::{BlockModeDecrypt as _, KeyIvInit as _, block_padding::Pkcs7};
use des::TdesEde3;
use pbkdf2::pbkdf2_hmac;
use rustls_pki_types::CertificateDer;
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

const MAX_PBKDF2_ITERS: u32 = 1_000_000;
const MAX_BER_DEPTH: usize = 24;

// RFC 7292 / PKCS#7 / NIST OIDs in DER content byte encoding.
const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_ENCRYPTED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06];
const OID_KEY_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x01,
];
const OID_SHROUDED_KEY_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02,
];
const OID_CERT_BAG: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03,
];
const OID_X509_CERT: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01];
const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_HMAC_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];
const OID_DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];
const OID_AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const OID_AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const OID_PBES1_SHA_3DES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03];

#[derive(Debug, Clone, Default)]
pub(crate) struct Pkcs12Extracted {
    pub cert_ders: Vec<CertificateDer<'static>>,
    pub has_private_keys: bool,
    pub locked_encrypted_bag: bool,
}

#[derive(Clone, Copy)]
struct BerTlv<'a> {
    tag: u8,
    value: &'a [u8],
    rest: &'a [u8],
}

/// Extracts X.509 certificate chains and private-key presence from a `PKCS#12` / `PFX` archive.
pub(crate) fn extract_pkcs12_certs(
    raw: &[u8],
    passwords: &[Zeroizing<String>],
) -> Option<Pkcs12Extracted> {
    let outer = parse_ber_tlv(raw, 0)?;
    if outer.tag != 0x30 {
        return None;
    }
    let version = parse_ber_tlv(outer.value, 0)?;
    let auth_safe_ci = parse_ber_tlv(version.rest, 0)?;
    let info = parse_content_info(auth_safe_ci)?;
    if info.oid != OID_DATA {
        return None;
    }
    let inner_bytes = info.inner.and_then(|v| flatten_octet_string(v, 0))?;
    let safe_seq = parse_ber_tlv(&inner_bytes, 0)?;
    if safe_seq.tag != 0x30 {
        return None;
    }

    let mut acc = Pkcs12Extracted::default();
    let mut cur = safe_seq.value;
    while !cur.is_empty() {
        let Some(ci) = parse_ber_tlv(cur, 0) else {
            break;
        };
        cur = ci.rest;
        process_auth_safe_item(ci, passwords, &mut acc);
    }
    (!acc.cert_ders.is_empty() || acc.has_private_keys || acc.locked_encrypted_bag).then_some(acc)
}

fn process_auth_safe_item(
    ci: BerTlv<'_>,
    passwords: &[Zeroizing<String>],
    acc: &mut Pkcs12Extracted,
) {
    let Some(info) = parse_content_info(ci) else {
        return;
    };
    let Some(inner) = info.inner else {
        return;
    };
    if info.oid == OID_DATA {
        if let Some(plain) = flatten_octet_string(inner, 0) {
            parse_safe_contents(&plain, acc);
        }
    } else if info.oid == OID_ENCRYPTED_DATA && !try_decrypt_encrypted_data(inner, passwords, acc) {
        acc.locked_encrypted_bag = true;
    }
}

fn try_decrypt_encrypted_data(
    enc_data_bytes: &[u8],
    passwords: &[Zeroizing<String>],
    acc: &mut Pkcs12Extracted,
) -> bool {
    let Some(seq) = parse_ber_tlv(enc_data_bytes, 0) else {
        return false;
    };
    let Some(ver) = parse_ber_tlv(seq.value, 0) else {
        return false;
    };
    let Some(eci) = parse_ber_tlv(ver.rest, 0) else {
        return false;
    };
    let Some(ec_type) = parse_ber_tlv(eci.value, 0) else {
        return false;
    };
    let Some(alg_tlv) = parse_ber_tlv(ec_type.rest, 0) else {
        return false;
    };
    let Some(ct_tlv) = parse_ber_tlv(alg_tlv.rest, 0) else {
        return false;
    };
    let Some(ciphertext) = flatten_octet_string_raw(ct_tlv, 0) else {
        return false;
    };
    let Some(scheme) = parse_encryption_scheme(alg_tlv.value) else {
        return false;
    };

    for pass in passwords {
        if let Some(plain) = decrypt_with_scheme(&scheme, &ciphertext, pass.as_str())
            && parse_safe_contents(&plain, acc)
        {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy)]
enum PrfKind {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CbcCipher {
    Aes128,
    Aes192,
    Aes256,
    TripleDes,
}

struct PbeScheme<'a> {
    is_pbes1: bool,
    salt: &'a [u8],
    iters: u32,
    prf: PrfKind,
    cipher: CbcCipher,
    iv: &'a [u8],
}

fn parse_encryption_scheme(alg_seq_val: &[u8]) -> Option<PbeScheme<'_>> {
    let oid = parse_ber_tlv(alg_seq_val, 0)?;
    if oid.value == OID_PBES2 {
        return parse_pbes2_params(oid.rest);
    }
    if oid.value == OID_PBES1_SHA_3DES {
        let p = parse_ber_tlv(oid.rest, 0)?;
        let salt = parse_ber_tlv(p.value, 0)?;
        let iters_tlv = parse_ber_tlv(salt.rest, 0)?;
        let iters = parse_asn1_u32(iters_tlv.value)?;
        if iters == 0 || iters > MAX_PBKDF2_ITERS {
            return None;
        }
        return Some(PbeScheme {
            is_pbes1: true,
            salt: salt.value,
            iters,
            prf: PrfKind::Sha1,
            cipher: CbcCipher::TripleDes,
            iv: &[],
        });
    }
    None
}

fn parse_pbes2_params(rest: &[u8]) -> Option<PbeScheme<'_>> {
    let params = parse_ber_tlv(rest, 0)?;
    let kdf = parse_ber_tlv(params.value, 0)?;
    let enc = parse_ber_tlv(kdf.rest, 0)?;

    let kdf_oid = parse_ber_tlv(kdf.value, 0)?;
    if kdf_oid.value != OID_PBKDF2 {
        return None;
    }
    let pbkdf2_seq = parse_ber_tlv(kdf_oid.rest, 0)?;
    let salt = parse_ber_tlv(pbkdf2_seq.value, 0)?;
    let iters_tlv = parse_ber_tlv(salt.rest, 0)?;
    let iters = parse_asn1_u32(iters_tlv.value)?;
    if iters == 0 || iters > MAX_PBKDF2_ITERS {
        return None;
    }

    let prf = parse_pbes2_prf(iters_tlv.rest);
    let enc_oid = parse_ber_tlv(enc.value, 0)?;
    let cipher = match enc_oid.value {
        OID_AES128_CBC => CbcCipher::Aes128,
        OID_AES192_CBC => CbcCipher::Aes192,
        OID_AES256_CBC => CbcCipher::Aes256,
        OID_DES_EDE3_CBC => CbcCipher::TripleDes,
        _ => return None,
    };
    let iv_tlv = parse_ber_tlv(enc_oid.rest, 0)?;
    Some(PbeScheme {
        is_pbes1: false,
        salt: salt.value,
        iters,
        prf,
        cipher,
        iv: iv_tlv.value,
    })
}

fn parse_pbes2_prf(mut tail: &[u8]) -> PrfKind {
    while let Some(next) = parse_ber_tlv(tail, 0) {
        if next.tag == 0x30
            && let Some(prf_oid) = parse_ber_tlv(next.value, 0)
        {
            return match prf_oid.value {
                OID_HMAC_SHA256 => PrfKind::Sha256,
                OID_HMAC_SHA512 => PrfKind::Sha512,
                _ => PrfKind::Sha1,
            };
        }
        tail = next.rest;
    }
    PrfKind::Sha1
}

fn decrypt_with_scheme(
    scheme: &PbeScheme<'_>,
    ciphertext: &[u8],
    pass: &str,
) -> Option<Zeroizing<Vec<u8>>> {
    let key_len = match scheme.cipher {
        CbcCipher::Aes128 => 16,
        CbcCipher::Aes192 | CbcCipher::TripleDes => 24,
        CbcCipher::Aes256 => 32,
    };
    let mut key = Zeroizing::new(vec![0_u8; key_len]);
    let mut iv_buf = Zeroizing::new([0_u8; 16]);
    let iv_slice: &[u8] = if scheme.is_pbes1 {
        pkcs12_kdf_sha1(1, pass, scheme.salt, scheme.iters, &mut key);
        pkcs12_kdf_sha1(2, pass, scheme.salt, scheme.iters, iv_buf.get_mut(..8)?);
        iv_buf.get(..8)?
    } else {
        derive_pbkdf2(
            scheme.prf,
            pass.as_bytes(),
            scheme.salt,
            scheme.iters,
            &mut key,
        );
        scheme.iv
    };

    let mut out = Zeroizing::new(ciphertext.to_vec());
    let decrypted_len = match scheme.cipher {
        CbcCipher::Aes128 => cbc::Decryptor::<Aes128>::new_from_slices(&key, iv_slice)
            .ok()?
            .decrypt_padded::<Pkcs7>(&mut out)
            .ok()?
            .len(),
        CbcCipher::Aes192 => cbc::Decryptor::<Aes192>::new_from_slices(&key, iv_slice)
            .ok()?
            .decrypt_padded::<Pkcs7>(&mut out)
            .ok()?
            .len(),
        CbcCipher::Aes256 => cbc::Decryptor::<Aes256>::new_from_slices(&key, iv_slice)
            .ok()?
            .decrypt_padded::<Pkcs7>(&mut out)
            .ok()?
            .len(),
        CbcCipher::TripleDes => cbc::Decryptor::<TdesEde3>::new_from_slices(&key, iv_slice)
            .ok()?
            .decrypt_padded::<Pkcs7>(&mut out)
            .ok()?
            .len(),
    };
    out.truncate(decrypted_len);
    Some(out)
}

fn derive_pbkdf2(prf: PrfKind, pass: &[u8], salt: &[u8], iters: u32, key_out: &mut [u8]) {
    match prf {
        PrfKind::Sha1 => pbkdf2_hmac::<Sha1>(pass, salt, iters, key_out),
        PrfKind::Sha256 => pbkdf2_hmac::<Sha256>(pass, salt, iters, key_out),
        PrfKind::Sha512 => pbkdf2_hmac::<Sha512>(pass, salt, iters, key_out),
    }
}

/// RFC 7292 Appendix B.2 SHA-1 PKCS#12 KDF (`u = 20`, `v = 64`).
fn pkcs12_kdf_sha1(id_byte: u8, pass: &str, salt: &[u8], iters: u32, out: &mut [u8]) {
    const U: usize = 20;
    const V: usize = 64;
    let d_block = [id_byte; V];
    let mut bmp_pass = Zeroizing::new(Vec::with_capacity(
        pass.len().saturating_mul(2).saturating_add(2),
    ));
    for unit in pass.encode_utf16() {
        bmp_pass.extend_from_slice(&unit.to_be_bytes());
    }
    bmp_pass.extend_from_slice(&[0, 0]);

    let s_padded = pad_kdf_component(salt, V);
    let p_padded = pad_kdf_component(&bmp_pass, V);
    let mut i_buf = Zeroizing::new(Vec::with_capacity(
        s_padded.len().saturating_add(p_padded.len()),
    ));
    i_buf.extend_from_slice(&s_padded);
    i_buf.extend_from_slice(&p_padded);

    let mut pos = 0_usize;
    while pos < out.len() {
        let mut h = Sha1::new();
        h.update(d_block);
        h.update(&i_buf);
        let mut a = h.finalize();
        for _ in 1..iters {
            let mut h2 = Sha1::new();
            h2.update(a);
            a = h2.finalize();
        }
        let take = (out.len().saturating_sub(pos)).min(U);
        if let (Some(dst), Some(src)) = (out.get_mut(pos..pos.saturating_add(take)), a.get(..take))
        {
            dst.copy_from_slice(src);
        }
        pos = pos.saturating_add(take);
        if pos >= out.len() {
            break;
        }
        add_kdf_counter(&mut i_buf, &a, V);
    }
}

fn pad_kdf_component(src: &[u8], v: usize) -> Zeroizing<Vec<u8>> {
    if src.is_empty() || v == 0 {
        return Zeroizing::new(Vec::new());
    }
    let blocks = src
        .len()
        .saturating_add(v.saturating_sub(1))
        .checked_div(v)
        .unwrap_or(0);
    let total = blocks.saturating_mul(v);
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    for idx in 0..total {
        if let Some(pos) = idx.checked_rem(src.len())
            && let Some(&b) = src.get(pos)
        {
            out.push(b);
        }
    }
    out
}

fn add_kdf_counter(i_buf: &mut [u8], a: &[u8], v: usize) {
    if a.is_empty() {
        return;
    }
    let mut b_block = [0_u8; 64];
    for (idx, dst) in b_block.iter_mut().enumerate() {
        let pos = idx.checked_rem(a.len()).unwrap_or(0);
        *dst = a.get(pos).copied().unwrap_or(0);
    }
    for chunk in i_buf.chunks_mut(v) {
        let mut carry = 1_u16;
        for j in (0..chunk.len()).rev() {
            let cur = u16::from(chunk.get(j).copied().unwrap_or(0));
            let b = u16::from(b_block.get(j).copied().unwrap_or(0));
            let sum = cur.saturating_add(b).saturating_add(carry);
            if let Some(slot) = chunk.get_mut(j) {
                *slot = u8::try_from(sum & 0xff).unwrap_or(0);
            }
            carry = sum >> 8;
        }
    }
}

fn parse_safe_contents(raw: &[u8], acc: &mut Pkcs12Extracted) -> bool {
    let Some(seq) = parse_ber_tlv(raw, 0) else {
        return false;
    };
    if seq.tag != 0x30 {
        return false;
    }
    let mut cur = seq.value;
    let mut saw_bag = false;
    while !cur.is_empty() {
        let Some(bag) = parse_ber_tlv(cur, 0) else {
            break;
        };
        cur = bag.rest;
        saw_bag = true;
        inspect_safe_bag(bag.value, acc);
    }
    saw_bag
}

fn inspect_safe_bag(bag_inner: &[u8], acc: &mut Pkcs12Extracted) {
    let Some(bag_oid) = parse_ber_tlv(bag_inner, 0) else {
        return;
    };
    if bag_oid.value == OID_KEY_BAG || bag_oid.value == OID_SHROUDED_KEY_BAG {
        acc.has_private_keys = true;
        return;
    }
    if bag_oid.value != OID_CERT_BAG {
        return;
    }
    let Some(bag_val_wrapper) = parse_ber_tlv(bag_oid.rest, 0) else {
        return;
    };
    let Some(cert_bag_seq) = parse_ber_tlv(bag_val_wrapper.value, 0) else {
        return;
    };
    let Some(cert_id) = parse_ber_tlv(cert_bag_seq.value, 0) else {
        return;
    };
    if cert_id.value != OID_X509_CERT {
        return;
    }
    let Some(cert_val_ctx) = parse_ber_tlv(cert_id.rest, 0) else {
        return;
    };
    if let Some(der) = flatten_octet_string(cert_val_ctx.value, 0) {
        acc.cert_ders.push(CertificateDer::from(der));
    }
}

struct ContentInfoParts<'a> {
    oid: &'a [u8],
    inner: Option<&'a [u8]>,
}

fn parse_content_info(ci: BerTlv<'_>) -> Option<ContentInfoParts<'_>> {
    if ci.tag != 0x30 {
        return None;
    }
    let oid = parse_ber_tlv(ci.value, 0)?;
    if oid.tag != 0x06 {
        return None;
    }
    let inner = parse_ber_tlv(oid.rest, 0).map(|t| t.value);
    Some(ContentInfoParts {
        oid: oid.value,
        inner,
    })
}

fn flatten_octet_string(input: &[u8], depth: usize) -> Option<Vec<u8>> {
    let tlv = parse_ber_tlv(input, depth)?;
    flatten_octet_string_raw(tlv, depth)
}

fn flatten_octet_string_raw(tlv: BerTlv<'_>, depth: usize) -> Option<Vec<u8>> {
    if depth >= MAX_BER_DEPTH {
        return None;
    }
    if tlv.tag == 0x04 || tlv.tag == 0x80 {
        return Some(tlv.value.to_vec());
    }
    if tlv.tag == 0x24 {
        let mut out = Vec::new();
        let mut cur = tlv.value;
        while !cur.is_empty() {
            let child = parse_ber_tlv(cur, depth.saturating_add(1))?;
            cur = child.rest;
            out.extend_from_slice(&flatten_octet_string_raw(child, depth.saturating_add(1))?);
        }
        return Some(out);
    }
    None
}

fn parse_ber_tlv(input: &[u8], depth: usize) -> Option<BerTlv<'_>> {
    if depth >= MAX_BER_DEPTH {
        return None;
    }
    let (&tag, after_tag) = input.split_first()?;
    let (&len_byte, after_len) = after_tag.split_first()?;
    if len_byte == 0x80 {
        let end_off = find_indefinite_end(after_len, depth.saturating_add(1))?;
        let val = after_len.get(..end_off)?;
        let rest = after_len.get(end_off.saturating_add(2)..)?;
        return Some(BerTlv {
            tag,
            value: val,
            rest,
        });
    }
    let (len, content_start) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), after_len)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let len_bytes = after_len.get(..count)?;
        let mut acc = 0_usize;
        for &b in len_bytes {
            acc = (acc << 8) | usize::from(b);
        }
        (acc, after_len.get(count..)?)
    };
    let value = content_start.get(..len)?;
    let rest = content_start.get(len..)?;
    Some(BerTlv { tag, value, rest })
}

fn find_indefinite_end(input: &[u8], depth: usize) -> Option<usize> {
    if depth >= MAX_BER_DEPTH {
        return None;
    }
    let mut offset = 0_usize;
    while offset < input.len() {
        let rem = input.get(offset..)?;
        if rem.starts_with(&[0x00, 0x00]) {
            return Some(offset);
        }
        let child = parse_ber_tlv(rem, depth.saturating_add(1))?;
        let consumed = rem.len().checked_sub(child.rest.len())?;
        if consumed == 0 {
            return None;
        }
        offset = offset.checked_add(consumed)?;
    }
    None
}

fn parse_asn1_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }
    let mut acc = 0_u32;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ber_indefinite_and_pbes1_pkcs12_kdf_and_openssl_legacy()
    -> Result<(), Box<dyn core::error::Error>> {
        // Construct BER constructed indefinite OCTET STRING (`0x24 0x80` [ `0x04 0x02 "ab"` ] `0x00 0x00`)
        let ber_indef = [
            0x24_u8, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c', 0x00, 0x00,
        ];
        let tlv = parse_ber_tlv(&ber_indef, 0).ok_or("failed BER indefinite")?;
        let flat = flatten_octet_string_raw(tlv, 0).ok_or("failed flatten BER")?;
        if flat != b"abc" {
            return Err("unexpected flattened indefinite octet string".into());
        }

        // Exercise PBES1 PKCS#12 KDF (`id=1` key, `id=2` iv) directly
        let mut key = [0_u8; 24];
        let mut iv = [0_u8; 8];
        pkcs12_kdf_sha1(
            1,
            "changeit",
            b"\x01\x02\x03\x04\x05\x06\x07\x08",
            2048,
            &mut key,
        );
        pkcs12_kdf_sha1(
            2,
            "changeit",
            b"\x01\x02\x03\x04\x05\x06\x07\x08",
            2048,
            &mut iv,
        );
        if key == [0_u8; 24] || iv == [0_u8; 8] {
            return Err("pkcs12 kdf returned all-zero key/iv".into());
        }

        // Also test PBES2 AES-128-CBC / 3DES via real OpenSSL CLI when available
        let tmp = tempfile::tempdir()?;
        let pair = rcgen::generate_simple_self_signed(vec![String::from("pbes1.local")])?;
        let cert_p = tmp.path().join("c.crt");
        let key_p = tmp.path().join("k.key");
        let p12_aes128 = tmp.path().join("aes128.p12");
        std::fs::write(&cert_p, pair.cert.pem())?;
        std::fs::write(&key_p, pair.signing_key.serialize_pem())?;
        let st128 = std::process::Command::new("openssl")
            .args([
                "pkcs12",
                "-export",
                "-certpbe",
                "AES-128-CBC",
                "-keypbe",
                "AES-192-CBC",
                "-in",
            ])
            .arg(&cert_p)
            .arg("-inkey")
            .arg(&key_p)
            .arg("-out")
            .arg(&p12_aes128)
            .args(["-passout", "pass:p12pass"])
            .status()?;
        if st128.success() {
            let bytes = std::fs::read(&p12_aes128)?;
            let parsed = extract_pkcs12_certs(&bytes, &[Zeroizing::new(String::from("p12pass"))])
                .ok_or("failed AES-128-CBC PBES2 extraction")?;
            if parsed.cert_ders.is_empty() || !parsed.has_private_keys {
                return Err("missing cert or key in AES-128 PBES2 archive".into());
            }
        }

        // Test PBES1 SHA-1 / 3DES AlgorithmIdentifier parser directly
        let mut pbes1_alg = vec![0x06, 0x0a];
        pbes1_alg.extend_from_slice(OID_PBES1_SHA_3DES);
        pbes1_alg.extend_from_slice(&[
            0x30, 0x0b, 0x04, 0x04, 1, 2, 3, 4, 0x02, 0x03, 0x00, 0x08, 0x00,
        ]);
        let scheme = parse_encryption_scheme(&pbes1_alg).ok_or("expected valid PBES1 scheme")?;
        if !scheme.is_pbes1 || scheme.iters != 2048 || scheme.cipher != CbcCipher::TripleDes {
            return Err("unexpected parsed PBES1 fields".into());
        }
        if parse_encryption_scheme(&[0x06, 0x01, 0x2a]).is_some() {
            return Err("unknown OID should return None".into());
        }
        Ok(())
    }
}
