//! Single-use recovery codes and an in-memory, tenant-scoped enrollment map.
//!
//! Issued codes are returned exactly once. Only a SHA-256 digest is retained,
//! and a digest is marked used before any success is reported, so a code can
//! never be redeemed twice.

use std::collections::BTreeMap;

use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::{MfaError, TotpConfig, TotpSecret, TotpVerifier};

const RECOVERY_CODE_BYTES: usize = 20;
const RECOVERY_CODE_LIMIT: usize = 20;
const RECOVERY_DOMAIN: &[u8] = b"axvora-mfa-recovery-v1:";
const TENANT_MAX_BYTES: usize = 255;
const SUBJECT_MAX_BYTES: usize = 512;

/// One plaintext recovery code, shown once at enrollment.
pub struct RecoveryCode(String);

impl RecoveryCode {
    /// The code as displayed to the user. Treat the result as a secret.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for RecoveryCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RecoveryCode([REDACTED])")
    }
}

impl Drop for RecoveryCode {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

struct StoredRecoveryCode {
    digest: [u8; 32],
    used: bool,
}

/// Digests of issued recovery codes. Persist [`RecoveryCodeSet::entries`] and
/// restore with [`RecoveryCodeSet::from_entries`].
#[derive(Default)]
pub struct RecoveryCodeSet {
    codes: Vec<StoredRecoveryCode>,
}

impl RecoveryCodeSet {
    /// Maximum number of codes in one set.
    pub const MAX_CODES: usize = RECOVERY_CODE_LIMIT;

    /// Generates `count` codes from the OS CSPRNG. The plaintext codes are
    /// returned once and are not recoverable from the set afterwards.
    pub fn generate(count: usize) -> Result<(Self, Vec<RecoveryCode>), MfaError> {
        if !(1..=Self::MAX_CODES).contains(&count) {
            return Err(MfaError::InvalidConfiguration);
        }
        let mut codes = Vec::with_capacity(count);
        let mut stored = Vec::with_capacity(count);
        for _ in 0..count {
            let mut random = [0u8; RECOVERY_CODE_BYTES];
            getrandom::fill(&mut random).map_err(|_| MfaError::RandomnessUnavailable)?;
            let plaintext = Base64UrlUnpadded::encode_string(&random);
            random.zeroize();
            stored.push(StoredRecoveryCode {
                digest: digest_code(&plaintext),
                used: false,
            });
            codes.push(RecoveryCode(plaintext));
        }
        Ok((Self { codes: stored }, codes))
    }

    /// Restores a set from persisted `(digest, used)` pairs.
    pub fn from_entries(
        entries: impl IntoIterator<Item = ([u8; 32], bool)>,
    ) -> Result<Self, MfaError> {
        let codes: Vec<_> = entries
            .into_iter()
            .map(|(digest, used)| StoredRecoveryCode { digest, used })
            .collect();
        if codes.len() > Self::MAX_CODES {
            return Err(MfaError::InvalidConfiguration);
        }
        Ok(Self { codes })
    }

    /// Persistable `(digest, used)` pairs. No plaintext leaves the set.
    pub fn entries(&self) -> impl Iterator<Item = (&[u8; 32], bool)> {
        self.codes.iter().map(|code| (&code.digest, code.used))
    }

    /// Redeems a code at most once. All entries are compared in constant time;
    /// invalid and already-used codes return the same error.
    pub fn redeem(&mut self, code: &str) -> Result<(), MfaError> {
        let digest = digest_code(code);
        let mut matched = None;
        for (index, stored) in self.codes.iter().enumerate() {
            if bool::from(stored.digest.ct_eq(&digest)) {
                matched = Some(index);
            }
        }
        match matched {
            Some(index) if !self.codes[index].used => {
                self.codes[index].used = true;
                Ok(())
            }
            _ => Err(MfaError::InvalidRecoveryCode),
        }
    }

    /// Codes that have not been redeemed yet.
    pub fn remaining(&self) -> usize {
        self.codes.iter().filter(|code| !code.used).count()
    }

    /// Total codes in the set.
    pub fn len(&self) -> usize {
        self.codes.len()
    }

    /// True when no codes were issued.
    pub fn is_empty(&self) -> bool {
        self.codes.is_empty()
    }
}

impl std::fmt::Debug for RecoveryCodeSet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryCodeSet")
            .field("total", &self.codes.len())
            .field("remaining", &self.remaining())
            .finish()
    }
}

/// Domain-separated SHA-256 of a code. Codes carry 160 bits of entropy, so a
/// plain digest is sufficient for storage; the domain tag prevents reuse of
/// the digest in an unrelated protocol.
fn digest_code(code: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(RECOVERY_DOMAIN);
    hasher.update(code.as_bytes());
    hasher.finalize().into()
}

/// One user's MFA factors, scoped to a tenant.
pub struct MfaEnrollment {
    tenant: Option<String>,
    subject: String,
    totp: TotpVerifier,
    recovery: RecoveryCodeSet,
}

impl MfaEnrollment {
    pub fn new(
        tenant: Option<String>,
        subject: String,
        totp: TotpVerifier,
        recovery: RecoveryCodeSet,
    ) -> Result<Self, MfaError> {
        if !valid_tenant(tenant.as_deref()) || !valid_subject(&subject) {
            return Err(MfaError::InvalidEnrollment);
        }
        Ok(Self {
            tenant,
            subject,
            totp,
            recovery,
        })
    }

    pub fn tenant(&self) -> Option<&str> {
        self.tenant.as_deref()
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub fn recovery_remaining(&self) -> usize {
        self.recovery.remaining()
    }
}

impl std::fmt::Debug for MfaEnrollment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MfaEnrollment")
            .field("tenant", &self.tenant.as_ref().map(|_| "[REDACTED]"))
            .field("subject", &"[REDACTED]")
            .field("totp", &self.totp)
            .field("recovery", &self.recovery)
            .finish()
    }
}

/// In-memory enrollments keyed by the exact `(tenant, subject)` pair.
///
/// There is no fallback between tenants: an enrollment stored for
/// `Some("acme")` is invisible to a lookup for `None` or `Some("other")`, even
/// when the subject string is identical. This mirrors the SQL predicate a
/// persistent store must use.
#[derive(Default)]
pub struct MfaRegistry {
    entries: BTreeMap<(Option<String>, String), MfaEnrollment>,
}

impl MfaRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an enrollment and returns the recovery codes once.
    pub fn enroll(
        &mut self,
        tenant: Option<&str>,
        subject: &str,
        secret: TotpSecret,
        config: TotpConfig,
        recovery_count: usize,
    ) -> Result<Vec<RecoveryCode>, MfaError> {
        if !valid_tenant(tenant) || !valid_subject(subject) {
            return Err(MfaError::InvalidEnrollment);
        }
        let entry = key(tenant, subject);
        if self.entries.contains_key(&entry) {
            return Err(MfaError::InvalidEnrollment);
        }
        let (recovery, codes) = RecoveryCodeSet::generate(recovery_count)?;
        let enrollment = MfaEnrollment::new(
            tenant.map(str::to_owned),
            subject.to_owned(),
            TotpVerifier::new(secret, config),
            recovery,
        )?;
        self.entries.insert(entry, enrollment);
        Ok(codes)
    }

    /// Verifies a TOTP code for exactly one tenant-scoped enrollment.
    pub fn verify_totp(
        &mut self,
        tenant: Option<&str>,
        subject: &str,
        code: &str,
        unix_time: u64,
    ) -> Result<(), MfaError> {
        let enrollment = self
            .entries
            .get_mut(&key(tenant, subject))
            .ok_or(MfaError::UnknownEnrollment)?;
        enrollment.totp.verify_at(code, unix_time)?;
        Ok(())
    }

    /// Redeems a recovery code for exactly one tenant-scoped enrollment.
    pub fn redeem_recovery(
        &mut self,
        tenant: Option<&str>,
        subject: &str,
        code: &str,
    ) -> Result<(), MfaError> {
        let enrollment = self
            .entries
            .get_mut(&key(tenant, subject))
            .ok_or(MfaError::UnknownEnrollment)?;
        enrollment.recovery.redeem(code)
    }

    /// Removes an enrollment. Callers must re-authenticate the user before
    /// invoking this; the registry only performs the removal.
    pub fn reset(&mut self, tenant: Option<&str>, subject: &str) -> bool {
        self.entries.remove(&key(tenant, subject)).is_some()
    }

    pub fn contains(&self, tenant: Option<&str>, subject: &str) -> bool {
        self.entries.contains_key(&key(tenant, subject))
    }

    pub fn enrollment(&self, tenant: Option<&str>, subject: &str) -> Option<&MfaEnrollment> {
        self.entries.get(&key(tenant, subject))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl std::fmt::Debug for MfaRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MfaRegistry")
            .field("enrollments", &self.entries.len())
            .finish()
    }
}

fn key(tenant: Option<&str>, subject: &str) -> (Option<String>, String) {
    (tenant.map(str::to_owned), subject.to_owned())
}

fn valid_tenant(tenant: Option<&str>) -> bool {
    tenant.is_none_or(|value| !value.is_empty() && value.len() <= TENANT_MAX_BYTES)
}

fn valid_subject(subject: &str) -> bool {
    !subject.is_empty() && subject.len() <= SUBJECT_MAX_BYTES
}
