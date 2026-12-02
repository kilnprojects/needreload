//! Certificate validity policy built for CA/Browser Forum `SC-081v3` (200d -> 100d -> 47d).
//!
//! Uses pure checked integer arithmetic so expiry evaluation never loses precision,
//! never overflows on pathological ASN.1 timestamps, and never touches floating point.

use alloc::boxed::Box;

use serde::{Deserialize, Serialize};

use crate::error::{DomainError, DomainResult};

const SECS_PER_DAY: u64 = 86_400;

/// Threshold policy for evaluating X.509 certificate lifecycle health.
///
/// Combines fixed day thresholds with bounded relative lifetime remaining in permille
/// (`0..=1000`, defaulting to `100` critical / `200` warn so alerts fire *after* standard
/// ACME `1/3`-lifetime renewal windows without paging months or years early on long-lived
/// certificates or Root CAs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiryPolicy {
    /// Emit `High` severity alert when remaining validity falls below this many days.
    pub critical_days: u32,
    /// Emit `Medium` severity alert when remaining validity falls below this many days.
    pub warn_days: u32,
    /// Emit `High` severity alert when remaining lifetime is below this permille (`0..=1000`),
    /// bounded to a maximum `14`-day (or `critical_days`) window.
    pub critical_lifetime_permille: u16,
    /// Emit `Medium` severity alert when remaining lifetime is below this permille (`0..=1000`),
    /// bounded to a maximum `28`-day (or `warn_days`) window.
    pub warn_lifetime_permille: u16,
}

impl Default for ExpiryPolicy {
    fn default() -> Self {
        Self {
            critical_days: 7,
            warn_days: 14,
            critical_lifetime_permille: 100,
            warn_lifetime_permille: 200,
        }
    }
}

impl ExpiryPolicy {
    /// Constructs a validated policy enforcing sane threshold ordering (`critical <= warn`).
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidPolicy`] if permille thresholds exceed 1000 or if
    /// critical thresholds exceed warning thresholds.
    pub fn new(
        critical_days: u32,
        warn_days: u32,
        critical_lifetime_permille: u16,
        warn_lifetime_permille: u16,
    ) -> DomainResult<Self> {
        if critical_lifetime_permille > 1000 || warn_lifetime_permille > 1000 {
            return Err(DomainError::InvalidPolicy {
                reason: Box::from("lifetime permille threshold must be in 0..=1000"),
            });
        }
        if critical_days > warn_days {
            return Err(DomainError::InvalidPolicy {
                reason: Box::from("critical_days must not exceed warn_days"),
            });
        }
        if critical_lifetime_permille > warn_lifetime_permille {
            return Err(DomainError::InvalidPolicy {
                reason: Box::from(
                    "critical_lifetime_permille must not exceed warn_lifetime_permille",
                ),
            });
        }
        Ok(Self {
            critical_days,
            warn_days,
            critical_lifetime_permille,
            warn_lifetime_permille,
        })
    }

    /// Evaluates certificate validity at UNIX timestamp `now_unix` without panicking or losing
    /// precision for any representable `i64` ASN.1 timestamp.
    #[must_use]
    pub fn evaluate(
        self,
        not_before_unix: i64,
        not_after_unix: i64,
        now_unix: i64,
    ) -> CertExpiryStatus {
        if not_after_unix <= not_before_unix {
            let overdue_secs = now_unix.abs_diff(not_after_unix);
            return CertExpiryStatus::Expired { overdue_secs };
        }
        if now_unix < not_before_unix {
            return CertExpiryStatus::NotYetValid {
                starts_in_secs: not_before_unix.abs_diff(now_unix),
            };
        }
        if now_unix >= not_after_unix {
            return CertExpiryStatus::Expired {
                overdue_secs: now_unix.abs_diff(not_after_unix),
            };
        }

        let remaining_secs = not_after_unix.abs_diff(now_unix);
        let total_secs = not_after_unix.abs_diff(not_before_unix);
        let remaining_permille = compute_remaining_permille(remaining_secs, total_secs);

        let critical_secs = u64::from(self.critical_days).saturating_mul(SECS_PER_DAY);
        let warn_secs = u64::from(self.warn_days).saturating_mul(SECS_PER_DAY);
        let crit_permille_cap_secs =
            u64::from(self.critical_days.max(14)).saturating_mul(SECS_PER_DAY);
        let warn_permille_cap_secs = u64::from(self.warn_days.max(28)).saturating_mul(SECS_PER_DAY);

        let crit_by_permille = remaining_permille <= self.critical_lifetime_permille
            && remaining_secs <= crit_permille_cap_secs;
        let warn_by_permille = remaining_permille <= self.warn_lifetime_permille
            && remaining_secs <= warn_permille_cap_secs;

        if remaining_secs <= critical_secs || crit_by_permille {
            return CertExpiryStatus::CriticalExpiry {
                remaining_secs,
                remaining_permille,
            };
        }

        if remaining_secs <= warn_secs || warn_by_permille {
            return CertExpiryStatus::WarnExpiry {
                remaining_secs,
                remaining_permille,
            };
        }

        CertExpiryStatus::Healthy {
            remaining_secs,
            remaining_permille,
        }
    }
}

/// Computes `floor((remaining * 1000) / total)` in `u128` without overflow, returning `0..=1000`.
#[inline]
#[must_use]
fn compute_remaining_permille(remaining_secs: u64, total_secs: u64) -> u16 {
    if total_secs == 0 {
        return 0;
    }
    let scaled = u128::from(remaining_secs).saturating_mul(1000);
    let total = u128::from(total_secs);
    let ratio = scaled.checked_div(total).unwrap_or(0).min(1000);
    u16::try_from(ratio).unwrap_or(1000)
}

/// Evaluated validity classification for an X.509 certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertExpiryStatus {
    /// Certificate `NotBefore` lies in the future relative to current host time.
    NotYetValid {
        /// Seconds until certificate becomes valid.
        starts_in_secs: u64,
    },
    /// Certificate has passed `NotAfter` or has malformed `NotAfter <= NotBefore`.
    Expired {
        /// Seconds elapsed since expiration.
        overdue_secs: u64,
    },
    /// Certificate falls inside critical fixed or proportional renewal window.
    CriticalExpiry {
        /// Seconds remaining until expiration.
        remaining_secs: u64,
        /// Permille (`0..=1000`) of total issued lifetime remaining.
        remaining_permille: u16,
    },
    /// Certificate falls inside warning fixed or proportional renewal window.
    WarnExpiry {
        /// Seconds remaining until expiration.
        remaining_secs: u64,
        /// Permille (`0..=1000`) of total issued lifetime remaining.
        remaining_permille: u16,
    },
    /// Certificate is safely inside its valid window.
    Healthy {
        /// Seconds remaining until expiration.
        remaining_secs: u64,
        /// Permille (`0..=1000`) of total issued lifetime remaining.
        remaining_permille: u16,
    },
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn evaluate_never_panics_for_any_timestamps() {
        let policy = ExpiryPolicy::default();
        let nb: i64 = kani::any();
        let na: i64 = kani::any();
        let now: i64 = kani::any();
        let status = policy.evaluate(nb, na, now);
        match status {
            CertExpiryStatus::CriticalExpiry {
                remaining_permille, ..
            }
            | CertExpiryStatus::WarnExpiry {
                remaining_permille, ..
            }
            | CertExpiryStatus::Healthy {
                remaining_permille, ..
            } => assert!(remaining_permille <= 1000),
            CertExpiryStatus::NotYetValid { .. } | CertExpiryStatus::Expired { .. } => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_lived_cert_triggers_proportional_warning() {
        let policy = ExpiryPolicy::default();
        let nb = 1_700_000_000_i64;
        let na_short = nb + 6 * 86_400;
        let now_short = na_short - 36 * 3600;
        assert!(matches!(
            policy.evaluate(nb, na_short, now_short),
            CertExpiryStatus::CriticalExpiry { .. }
        ));
        assert_eq!(compute_remaining_permille(10, 0), 0);
        assert!(ExpiryPolicy::new(30, 7, 100, 300).is_err());
    }

    #[test]
    fn expiry_policy_boundaries_hold() {
        let policy = ExpiryPolicy::default();
        let nb = 1_700_000_000_i64;
        let na_year = nb + 200 * 86_400;
        assert!(matches!(
            policy.evaluate(nb, na_year, nb),
            CertExpiryStatus::Healthy { .. }
        ));
        assert!(matches!(
            policy.evaluate(nb, na_year, nb - 1),
            CertExpiryStatus::NotYetValid { .. }
        ));
        assert!(matches!(
            policy.evaluate(nb, na_year, na_year),
            CertExpiryStatus::Expired { .. }
        ));
        assert!(matches!(
            policy.evaluate(nb, na_year, na_year - 7 * 86_400),
            CertExpiryStatus::CriticalExpiry { .. }
        ));

        let na_100d = nb + 100 * 86_400;
        assert!(matches!(
            policy.evaluate(nb, na_100d, na_100d - 30 * 86_400),
            CertExpiryStatus::Healthy { .. }
        ));
        assert!(matches!(
            policy.evaluate(nb, na_100d, na_100d - 18 * 86_400),
            CertExpiryStatus::WarnExpiry { .. }
        ));
        let p_strict_permille = ExpiryPolicy {
            critical_days: 1,
            warn_days: 10,
            critical_lifetime_permille: 50,
            warn_lifetime_permille: 100,
        };
        assert!(matches!(
            p_strict_permille.evaluate(nb, na_100d, na_100d - 10 * 86_400),
            CertExpiryStatus::WarnExpiry { .. }
        ));
    }

    #[test]
    fn bounded_permille_avoids_long_cert_and_ca_alert_fatigue() {
        let policy = ExpiryPolicy::default();
        let issued = 1_700_000_000_i64;
        let end_pypi = issued + 397 * 86_400;
        assert!(matches!(
            policy.evaluate(issued, end_pypi, end_pypi - 57 * 86_400),
            CertExpiryStatus::Healthy { .. }
        ));
        let end_root = issued + 7_300 * 86_400;
        assert!(matches!(
            policy.evaluate(issued, end_root, end_root - 1_120 * 86_400),
            CertExpiryStatus::Healthy { .. }
        ));
        let end_acme = issued + 47 * 86_400;
        assert!(matches!(
            policy.evaluate(issued, end_acme, end_acme - 16 * 86_400),
            CertExpiryStatus::Healthy { .. }
        ));
        assert!(matches!(
            policy.evaluate(issued, end_acme, end_acme - 9 * 86_400),
            CertExpiryStatus::WarnExpiry { .. }
        ));
        assert!(matches!(
            policy.evaluate(issued, end_acme, end_acme - 6 * 86_400),
            CertExpiryStatus::CriticalExpiry { .. }
        ));
    }
}
