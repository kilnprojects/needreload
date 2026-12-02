//! Type-State, constant-time, zeroizing secret verification primitives.
//!
//! Ensures compromised or rotated API keys/credentials are NEVER logged, printed,
//! held past scope, or compared with variable-time equality.

use alloc::{boxed::Box, vec::Vec};
use core::{fmt, marker::PhantomData};

use arrayvec::ArrayString;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{DomainError, DomainResult};

/// Maximum permitted raw needle byte length (64 KiB cap mitigates OOM/DoS attacks).
pub const MAX_SECRET_BYTES: usize = 65_536;

/// ZST state marker indicating an unparsed/raw credential buffer before normalization.
#[derive(Debug, Clone, Copy)]
pub struct RawInput;

/// ZST state marker indicating a validated SHA-256 digest safe for matching.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedDigest;

/// Computes canonical lowercase SHA-256 digest bytes for arbitrary input.
#[must_use]
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    digest.into()
}

/// Computes keyed `HMAC-SHA256` digest bytes cleanly without allocation for rainbow-table
/// resistant credential verification across distributed nodes.
///
/// # Errors
/// Returns [`DomainError::SecretBoundsViolation`] only if the HMAC primitive rejects empty key.
pub fn hmac_sha256_bytes(key: &[u8], msg: &[u8]) -> DomainResult<[u8; 32]> {
    type HmacSha256 = Hmac<Sha256>;
    if key.is_empty() {
        return Err(DomainError::SecretBoundsViolation {
            len: 0,
            max: MAX_SECRET_BYTES,
        });
    }
    let mut mac = match <HmacSha256 as hmac::KeyInit>::new_from_slice(key) {
        Ok(m) => m,
        Err(invalid_len) => {
            return Err(DomainError::InvalidPolicy {
                reason: Box::from(alloc::format!(
                    "HMAC key initialization rejected: {invalid_len}"
                )),
            });
        },
    };
    mac.update(msg);
    Ok(mac.finalize().into_bytes().into())
}

/// Safe wrapper that scrubs contained key material in memory on drop and redacts `Debug`.
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct SecretMaterialGuard {
    bytes: Vec<u8>,
    fingerprint: [u8; 32],
}

impl SecretMaterialGuard {
    /// Wraps raw secret bytes, immediately computing its SHA-256 fingerprint for safe logging,
    /// and returns a zeroize-on-drop guard.
    ///
    /// # Errors
    /// Returns [`DomainError::SecretBoundsViolation`] when `raw` is empty or exceeds
    /// [`MAX_SECRET_BYTES`].
    pub fn from_raw(mut raw: Vec<u8>) -> DomainResult<Self> {
        if raw.is_empty() || raw.len() > MAX_SECRET_BYTES {
            raw.zeroize();
            return Err(DomainError::SecretBoundsViolation {
                len: raw.len(),
                max: MAX_SECRET_BYTES,
            });
        }
        let fingerprint = sha256_bytes(&raw);
        Ok(Self {
            bytes: raw,
            fingerprint,
        })
    }

    /// Returns the SHA-256 fingerprint of the wrapped secret (safe to print or serialize).
    #[must_use]
    pub const fn sha256_fingerprint(&self) -> &[u8; 32] {
        &self.fingerprint
    }

    /// Returns an immutable slice to raw bytes strictly inside sealed matchers.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for SecretMaterialGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut prefix_hex = [0_u8; 8];
        if let Some(head) = self.fingerprint.get(..4)
            && hex::encode_to_slice(head, &mut prefix_hex).is_ok()
        {
            let prefix = core::str::from_utf8(&prefix_hex).unwrap_or("????????");
            return write!(f, "SecretMaterialGuard(<REDACTED sha256={prefix}..>)");
        }
        write!(f, "SecretMaterialGuard(<REDACTED>)")
    }
}

/// Validated 32-byte SHA-256 secret digest for digest-only constant-time matching.
#[derive(Clone, PartialEq, Eq)]
pub struct DigestNeedle {
    digest: [u8; 32],
}

impl DigestNeedle {
    /// Parses a 64-character hex string into a validated [`DigestNeedle`].
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidDigestLength`] or [`DomainError::InvalidHexByte`].
    pub fn parse_hex(input: &str) -> DomainResult<Self> {
        let trimmed = input.trim_ascii();
        let bytes = trimmed.as_bytes();
        if bytes.len() != 64 {
            return Err(DomainError::InvalidDigestLength { len: bytes.len() });
        }
        let mut digest = [0_u8; 32];
        let (chunks, _remainder) = bytes.as_chunks::<2>();
        for (idx, &[hi, lo]) in chunks.iter().enumerate() {
            let hi_val = hex_nibble(hi).ok_or_else(|| DomainError::InvalidHexByte {
                offset: idx.saturating_mul(2),
            })?;
            let lo_val = hex_nibble(lo).ok_or_else(|| DomainError::InvalidHexByte {
                offset: idx.saturating_mul(2).saturating_add(1),
            })?;
            if let Some(slot) = digest.get_mut(idx) {
                *slot = (hi_val << 4) | lo_val;
            }
        }
        Ok(Self { digest })
    }

    /// Wraps a raw 32-byte SHA-256 digest directly.
    #[must_use]
    pub const fn from_bytes(digest: [u8; 32]) -> Self {
        Self { digest }
    }

    /// Returns constant-time equality against another digest slice.
    #[must_use]
    pub fn matches_digest(&self, candidate: &[u8; 32]) -> bool {
        bool::from(self.digest.ct_eq(candidate))
    }

    /// Computes `SHA-256(candidate)` and performs a constant-time equality check.
    #[must_use]
    pub fn matches_cleartext(&self, candidate: &[u8]) -> bool {
        let computed = Zeroizing::new(sha256_bytes(candidate));
        self.matches_digest(&computed)
    }

    /// Returns a redacted stack-allocated short prefix (first 16 hex chars) safe for audit logs.
    #[must_use]
    pub fn redacted_prefix_hex(&self) -> ArrayString<16> {
        let mut out = [0_u8; 16];
        if let Some(head) = self.digest.get(..8)
            && hex::encode_to_slice(head, &mut out).is_ok()
            && let Ok(s) = core::str::from_utf8(&out)
            && let Ok(arr) = ArrayString::<16>::from(s)
        {
            return arr;
        }
        let mut fallback = ArrayString::<16>::new();
        for _ in 0..16 {
            fallback.push('0');
        }
        fallback
    }
}

impl fmt::Debug for DigestNeedle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DigestNeedle(sha256={}..)", self.redacted_prefix_hex())
    }
}

/// Type-state builder enforcing validation/scrubbing before matching against runtime artifacts.
pub struct SecretNeedle<State> {
    digest: DigestNeedle,
    raw_guard: Option<SecretMaterialGuard>,
    _state: PhantomData<State>,
}

impl<State> fmt::Debug for SecretNeedle<State> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SecretNeedle(sha256_prefix={}, raw_present={})",
            self.digest.redacted_prefix_hex(),
            self.raw_guard.is_some()
        )
    }
}

impl SecretNeedle<RawInput> {
    /// Captures plaintext bytes supplied via `stdin` or secret prompt, immediately hashing
    /// and locking the sensitive buffer inside [`SecretMaterialGuard`].
    ///
    /// # Errors
    /// Returns [`DomainError::SecretBoundsViolation`] when outside `1..=MAX_SECRET_BYTES`.
    pub fn from_cleartext(raw: Vec<u8>) -> DomainResult<SecretNeedle<VerifiedDigest>> {
        let guard = SecretMaterialGuard::from_raw(raw)?;
        let digest = DigestNeedle::from_bytes(*guard.sha256_fingerprint());
        Ok(SecretNeedle {
            digest,
            raw_guard: Some(guard),
            _state: PhantomData,
        })
    }

    /// Parses a pre-hashed SHA-256 hex digest without ever handling the raw credential.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidDigestLength`] or [`DomainError::InvalidHexByte`].
    pub fn from_sha256_hex(hex_digest: &str) -> DomainResult<SecretNeedle<VerifiedDigest>> {
        let digest = DigestNeedle::parse_hex(hex_digest)?;
        Ok(SecretNeedle {
            digest,
            raw_guard: None,
            _state: PhantomData,
        })
    }
}

impl SecretNeedle<VerifiedDigest> {
    /// Returns `true` when raw cleartext material is present for constant-time substring matching.
    #[must_use]
    pub const fn has_cleartext(&self) -> bool {
        self.raw_guard.is_some()
    }

    /// Returns the redacted stack-allocated prefix safe for audit logs and Prometheus labels.
    #[must_use]
    pub fn redacted_prefix_hex(&self) -> ArrayString<16> {
        self.digest.redacted_prefix_hex()
    }

    /// Checks whether a full candidate secret matches by constant-time SHA-256 comparison.
    #[must_use]
    pub fn matches_value(&self, candidate: &[u8]) -> bool {
        self.digest.matches_cleartext(candidate)
    }

    /// Checks whether `haystack` contains the target value either as an exact assignment
    /// value OR (when cleartext stdin mode was used) as an embedded constant-time slice
    /// inside DSNs/JSON/headers without early-exit timing side channels.
    #[must_use]
    pub fn matches_blob_or_line(&self, haystack: &[u8]) -> bool {
        if self.matches_value(haystack) {
            return true;
        }
        if let Some(guard) = &self.raw_guard {
            return constant_time_contains(haystack, guard.as_bytes());
        }
        false
    }
}

/// Fixed-cost constant-time sliding-window substring match avoiding timing leaks across equal
/// length inputs.
#[must_use]
fn constant_time_contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let mut found = subtle::Choice::from(0_u8);
    for window in haystack.windows(needle.len()) {
        found |= window.ct_eq(needle);
    }
    bool::from(found)
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

/// Identifies where a compromised or stale secret was detected (never containing secret value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MatchLocation {
    /// Live process `/proc/<pid>/environ` variable matching `env_key` name.
    ProcessEnviron {
        /// Variable name (`env_key`), value redacted.
        env_key: Box<str>,
    },
    /// Open file descriptor pointing to a credential/config file on disk or unlinked inode.
    OpenFile {
        /// File path or unlinked hint.
        path: Box<str>,
    },
    /// Systemd `EnvironmentFile=` on disk referenced by an active unit.
    SystemdEnvironmentFile {
        /// Unit file name and path to environment file.
        unit: Box<str>,
        /// Environment file path.
        env_file: Box<str>,
        /// Matched variable key name.
        env_key: Box<str>,
    },
    /// Dormant `cron` or `systemd.timer` job referencing a credential file.
    DormantScheduledJob {
        /// Scheduled unit or cron entry location.
        source: Box<str>,
    },
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn hex_nibble_bounded() {
        let b: u8 = kani::any();
        if let Some(n) = hex_nibble(b) {
            assert!(n < 16);
        }
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn digest_parse_rejects_short_ascii_strings() {
        let arr: [u8; 8] = kani::any();
        for b in &arr {
            kani::assume(*b < 128);
        }
        if let Ok(s) = core::str::from_utf8(&arr) {
            assert!(DigestNeedle::parse_hex(s).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(cond: bool, msg: &'static str) -> DomainResult<()> {
        if cond {
            Ok(())
        } else {
            Err(DomainError::InvalidPolicy {
                reason: Box::from(msg),
            })
        }
    }

    #[test]
    fn debug_never_leaks_secret_value() -> DomainResult<()> {
        let raw = b"nr-test-tok-super-secret-value-1234567890".to_vec();
        let needle = SecretNeedle::<RawInput>::from_cleartext(raw)?;
        let debug_str = alloc::format!("{needle:?}");
        check(
            !debug_str.contains("super-secret"),
            "leaked plaintext secret",
        )?;
        check(
            debug_str.contains("sha256_prefix="),
            "missing sha256_prefix",
        )?;
        Ok(())
    }

    #[test]
    fn digest_and_embedded_matching_work() -> DomainResult<()> {
        let secret = b"tok_prod_alpha_998877".to_vec();
        let sha = sha256_bytes(&secret);
        let hex_lower = hex::encode(sha);
        let hex_upper = hex::encode_upper(sha);

        let digest_needle = SecretNeedle::<RawInput>::from_sha256_hex(&hex_lower)?;
        let digest_upper = SecretNeedle::<RawInput>::from_sha256_hex(&hex_upper)?;
        check(
            digest_needle.redacted_prefix_hex().as_str() == hex_lower.get(..16).unwrap_or(""),
            "redacted prefix mismatch",
        )?;
        check(
            digest_upper.matches_value(b"tok_prod_alpha_998877"),
            "upper hex failed",
        )?;
        check(
            !digest_needle.matches_value(b"tok_prod_alpha_998878"),
            "false positive digest",
        )?;

        let raw_needle = SecretNeedle::<RawInput>::from_cleartext(secret.clone())?;
        check(
            !digest_needle.has_cleartext(),
            "digest needle should not carry cleartext",
        )?;
        check(
            raw_needle.has_cleartext(),
            "raw needle should carry cleartext",
        )?;
        check(
            raw_needle.redacted_prefix_hex().as_str() == hex_lower.get(..16).unwrap_or(""),
            "raw redacted prefix mismatch",
        )?;
        check(
            raw_needle
                .matches_blob_or_line(b"DATABASE_URL=postgres://app:tok_prod_alpha_998877@db/main"),
            "embedded constant-time match failed",
        )?;
        check(
            !raw_needle.matches_blob_or_line(b"short"),
            "short haystack matched",
        )?;
        check(!constant_time_contains(b"abc", b""), "empty needle matched")?;
        check(
            constant_time_contains(b"abc", b"abc"),
            "equal-length exact match failed",
        )?;
        check(
            !constant_time_contains(b"same_len_x", b"same_len_y"),
            "equal-length mismatch matched",
        )?;
        check(
            raw_needle.matches_blob_or_line(&secret),
            "exact length failed",
        )?;
        Ok(())
    }

    #[test]
    fn secret_material_guard_bounds_are_enforced() -> DomainResult<()> {
        check(
            SecretMaterialGuard::from_raw(Vec::new()).is_err(),
            "empty raw should fail",
        )?;
        check(
            SecretMaterialGuard::from_raw(alloc::vec![b'x'; MAX_SECRET_BYTES]).is_ok(),
            "exact MAX_SECRET_BYTES should succeed",
        )?;
        check(
            SecretMaterialGuard::from_raw(alloc::vec![b'x'; MAX_SECRET_BYTES.saturating_add(1)])
                .is_err(),
            "oversized secret should fail",
        )?;
        let hmac_val = hmac_sha256_bytes(b"team-key-1", b"tok_prod_alpha_998877")?;
        check(
            hmac_val != sha256_bytes(b"tok_prod_alpha_998877"),
            "HMAC mismatch",
        )?;
        Ok(())
    }
}
