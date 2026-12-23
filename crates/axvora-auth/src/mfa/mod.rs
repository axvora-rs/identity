//! Multi-factor authentication: TOTP (RFC 6238) and single-use recovery
//! codes.
//!
//! The module deliberately contains no storage. [`TotpVerifier`] owns one
//! secret and the replay window for that secret, while [`RecoveryCodeSet`]
//! stores only SHA-256 digests of issued codes. [`MfaRegistry`] is a small
//! in-memory example that keeps every enrollment scoped to an explicit
//! `(tenant, subject)` pair; a persistent implementation must keep that same
//! scoping in its rows and queries.
//!
//! Secrets are bounded in length, redacted in `Debug`, and zeroized on drop.
//! Errors never carry a secret, a code, or a tenant value.
//!
//! Time-based codes are validated against a small skew window. A time step
//! that has already been accepted for a secret is rejected forever, so a
//! captured code cannot be replayed even inside its validity window.

use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{hmac, hmac::Algorithm};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroize;

mod recovery;

pub use recovery::{MfaEnrollment, MfaRegistry, RecoveryCode, RecoveryCodeSet};

/// MFA failures. Variants are deliberately coarse so callers can map them to
/// one challenge response without revealing whether a secret, code, or
/// enrollment existed.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum MfaError {
    #[error("the MFA secret length is invalid")]
    InvalidSecretLength,
    #[error("the MFA configuration is invalid")]
    InvalidConfiguration,
    #[error("the MFA enrollment is invalid")]
    InvalidEnrollment,
    #[error("the one-time code is invalid")]
    InvalidCode,
    #[error("the one-time code was already used")]
    ReplayedCode,
    #[error("the recovery code is invalid")]
    InvalidRecoveryCode,
    #[error("the MFA enrollment does not exist")]
    UnknownEnrollment,
    #[error("secure randomness is unavailable")]
    RandomnessUnavailable,
    #[error("the system clock is unavailable")]
    ClockUnavailable,
}

/// Hash algorithm used for the TOTP HMAC. SHA-1 is RFC 6238's default and is
/// still what almost every authenticator app provisions; SHA-256 and SHA-512
/// are supported for newer enrollments.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    fn hmac_algorithm(self) -> Algorithm {
        match self {
            Self::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => hmac::HMAC_SHA256,
            Self::Sha512 => hmac::HMAC_SHA512,
        }
    }

    /// Stable name suitable for persistence.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }
}

/// TOTP parameters. Defaults follow RFC 6238: 6 digits, 30-second steps,
/// SHA-1, and one step of clock skew on either side.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TotpConfig {
    digits: u32,
    step_seconds: u64,
    skew_steps: u8,
    algorithm: TotpAlgorithm,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            digits: 6,
            step_seconds: 30,
            skew_steps: 1,
            algorithm: TotpAlgorithm::Sha1,
        }
    }
}

impl TotpConfig {
    /// Largest accepted skew. Each extra step widens the guessing window, so
    /// the total window is capped.
    pub const MAX_SKEW_STEPS: u8 = 10;

    /// Validates and builds a configuration. Only 6- or 8-digit codes are
    /// accepted, steps must be 15-300 seconds, and skew is capped.
    pub fn new(
        digits: u32,
        step_seconds: u64,
        skew_steps: u8,
        algorithm: TotpAlgorithm,
    ) -> Result<Self, MfaError> {
        if !matches!(digits, 6 | 8)
            || !(15..=300).contains(&step_seconds)
            || skew_steps > Self::MAX_SKEW_STEPS
        {
            return Err(MfaError::InvalidConfiguration);
        }
        Ok(Self {
            digits,
            step_seconds,
            skew_steps,
            algorithm,
        })
    }

    pub const fn digits(self) -> u32 {
        self.digits
    }

    pub const fn step_seconds(self) -> u64 {
        self.step_seconds
    }

    pub const fn skew_steps(self) -> u8 {
        self.skew_steps
    }

    pub const fn algorithm(self) -> TotpAlgorithm {
        self.algorithm
    }
}

/// A shared TOTP secret.
///
/// The length is bounded to a range that is long enough for a real key and
/// small enough to keep HMAC setup cheap. The value is never formatted and is
/// zeroized when dropped.
pub struct TotpSecret(Vec<u8>);

impl TotpSecret {
    /// Minimum recommended key length (128 bits).
    pub const MIN_BYTES: usize = 16;
    /// Maximum accepted key length.
    pub const MAX_BYTES: usize = 64;

    /// Copies and validates a raw secret.
    pub fn new(bytes: impl AsRef<[u8]>) -> Result<Self, MfaError> {
        let bytes = bytes.as_ref();
        if !(Self::MIN_BYTES..=Self::MAX_BYTES).contains(&bytes.len()) {
            return Err(MfaError::InvalidSecretLength);
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always false: an empty secret cannot be constructed.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TotpSecret([REDACTED])")
    }
}

impl Drop for TotpSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Verifies TOTP codes for one secret and remembers accepted time steps.
pub struct TotpVerifier {
    secret: TotpSecret,
    config: TotpConfig,
    last_accepted_step: Option<u64>,
}

impl TotpVerifier {
    pub fn new(secret: TotpSecret, config: TotpConfig) -> Self {
        Self {
            secret,
            config,
            last_accepted_step: None,
        }
    }

    pub fn config(&self) -> TotpConfig {
        self.config
    }

    /// Last accepted time step, for persistence alongside the secret.
    pub fn last_accepted_step(&self) -> Option<u64> {
        self.last_accepted_step
    }

    /// Restores replay state after a restart. Never lowers the stored value.
    pub fn restore_last_accepted_step(&mut self, step: Option<u64>) {
        if let Some(step) = step
            && self.last_accepted_step.is_none_or(|current| step > current)
        {
            self.last_accepted_step = Some(step);
        }
    }

    /// Verifies a code against the current system clock.
    pub fn verify(&mut self, code: &str) -> Result<u64, MfaError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| MfaError::ClockUnavailable)?
            .as_secs();
        self.verify_at(code, now)
    }

    /// Verifies a code at an explicit Unix time. Returns the accepted step.
    ///
    /// Every candidate step in the skew window is evaluated so the loop does
    /// not branch on which step matched. A step at or below the last accepted
    /// step is a replay and is rejected even if the code is otherwise valid.
    pub fn verify_at(&mut self, code: &str, unix_time: u64) -> Result<u64, MfaError> {
        let digits = self.config.digits;
        if code.len() != digits as usize || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(MfaError::InvalidCode);
        }
        let current = unix_time / self.config.step_seconds;
        let skew = u64::from(self.config.skew_steps);
        let first = current.saturating_sub(skew);
        let last = current.saturating_add(skew);
        let mut matched = None;
        for step in first..=last {
            let expected = hotp(self.secret.as_bytes(), step, digits, self.config.algorithm);
            if code_matches(expected, code, digits) {
                matched = Some(step);
            }
        }
        match matched {
            Some(step) if self.last_accepted_step.is_none_or(|used| step > used) => {
                self.last_accepted_step = Some(step);
                Ok(step)
            }
            Some(_) => Err(MfaError::ReplayedCode),
            None => Err(MfaError::InvalidCode),
        }
    }
}

impl fmt::Debug for TotpVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpVerifier")
            .field("secret", &"[REDACTED]")
            .field("config", &self.config)
            .field("last_accepted_step", &self.last_accepted_step)
            .finish()
    }
}

/// RFC 4226 HOTP value: HMAC over the big-endian counter, then dynamic
/// truncation and decimal reduction.
fn hotp(secret: &[u8], counter: u64, digits: u32, algorithm: TotpAlgorithm) -> u32 {
    let key = hmac::Key::new(algorithm.hmac_algorithm(), secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let bytes = tag.as_ref();
    // The low nibble of the last byte selects a 4-byte window; for every
    // supported digest the window is in bounds (minimum tag length is 20).
    let offset = usize::from(bytes[bytes.len() - 1] & 0x0f);
    let window = u32::from_be_bytes([
        bytes[offset] & 0x7f,
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ]);
    window % 10u32.pow(digits)
}

/// Constant-time comparison of a formatted code. Digit count is public.
fn code_matches(expected: u32, provided: &str, digits: u32) -> bool {
    let expected = format!("{expected:0width$}", width = digits as usize);
    bool::from(expected.as_bytes().ct_eq(provided.as_bytes()))
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
