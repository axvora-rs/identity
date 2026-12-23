//! WebAuthn / passkey verification contract.
//!
//! This module verifies the security-critical parts of a passkey ceremony
//! without pulling in a browser-facing HTTP stack:
//!
//! - client-data JSON `type`, `challenge`, `origin`, and `crossOrigin`;
//! - relying-party ID hash, user-presence, and user-verification flags;
//! - credential ID binding;
//! - the assertion signature over `authenticatorData || SHA-256(clientDataJSON)`
//!   using ES256 (ECDSA P-256/SHA-256) or Ed25519;
//! - the signature counter when the authenticator maintains one;
//! - registration attestation for `none`, packed self-attestation, and packed
//!   attestation with an X.509 certificate chain validated against configured
//!   FIDO metadata trust anchors ([`AttestationTrust`]).
//!
//! # Explicit non-goals
//!
//! - No CBOR-tagged or indefinite-length inputs are accepted.
//! - TPM, Android Key, Apple, FIDO-U2F, and Android SafetyNet attestation are
//!   **not** verified. Those formats fail closed with
//!   [`PasskeyError::UnsupportedAttestationFormat`] rather than being trusted.
//! - Authenticator extensions are parsed for well-formedness but never
//!   evaluated.
//! - The browser transport, session, user-handle discovery, and persistence
//!   are the caller's responsibility.
//!
//! Accepting `none` attestation proves possession of the private key at
//! registration only through the later signed assertions. Callers that need
//! authenticator provenance pass [`AttestationTrust`] and use
//! [`verify_registration_with_attestation`].

use std::{collections::BTreeSet, fmt};

use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

mod assertion;
mod attestation;
mod cbor;
mod client_data;
mod credential;
mod registration;

pub use assertion::{Assertion, VerifiedAssertion, verify_assertion};
pub use attestation::{AttestationFormat, AttestationTrust};
pub use credential::PasskeyCredential;
pub use registration::{Registration, verify_registration, verify_registration_with_attestation};

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

/// Authenticator data flag: user present.
pub(crate) const FLAG_UP: u8 = 0x01;
/// Authenticator data flag: user verified.
pub(crate) const FLAG_UV: u8 = 0x04;
/// Authenticator data flag: attested credential data included.
pub(crate) const FLAG_AT: u8 = 0x40;
/// Authenticator data flag: extension data included.
pub(crate) const FLAG_ED: u8 = 0x80;

/// Passkey verification failures. Messages never include a challenge,
/// credential ID, origin, tenant, or user handle.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum PasskeyError {
    #[error("the relying party configuration is invalid")]
    InvalidRelyingParty,
    #[error("the input exceeds the size limit")]
    InputTooLarge,
    #[error("the client data is malformed")]
    MalformedClientData,
    #[error("the client data type is unexpected")]
    UnexpectedClientDataType,
    #[error("the challenge does not match")]
    ChallengeMismatch,
    #[error("the origin is not allowed")]
    OriginMismatch,
    #[error("cross-origin requests are not allowed")]
    CrossOriginNotAllowed,
    #[error("the authenticator data is malformed")]
    MalformedAuthenticatorData,
    #[error("the relying-party id hash does not match")]
    RpIdMismatch,
    #[error("user presence is required")]
    UserPresenceRequired,
    #[error("user verification is required")]
    UserVerificationRequired,
    #[error("the credential does not belong to this tenant")]
    TenantMismatch,
    #[error("the credential is invalid")]
    InvalidCredential,
    #[error("the credential id does not match")]
    CredentialIdMismatch,
    #[error("the signature is invalid")]
    InvalidSignature,
    #[error("the signature counter is not monotonic")]
    CounterRegression,
    #[error("the credential public key is unsupported")]
    UnsupportedAlgorithm,
    #[error("the {0} attestation format is unsupported")]
    UnsupportedAttestationFormat(AttestationFormat),
    #[error("the attestation statement is invalid")]
    InvalidAttestation,
    #[error("the attestation trust anchors are invalid")]
    InvalidAttestationTrust,
}

/// Policy knobs for one ceremony. User presence is always required.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PasskeyPolicy {
    /// Require the user-verification flag (biometric or PIN). Passkeys
    /// normally set it; disable only for a deliberate "presence only" policy.
    pub require_user_verification: bool,
}

impl Default for PasskeyPolicy {
    fn default() -> Self {
        Self {
            require_user_verification: true,
        }
    }
}

/// A relying party: one RP ID and the exact origins allowed to use it.
///
/// The RP ID is a bare domain (no scheme, port, or path). Origins must use
/// HTTPS, except for loopback development origins, and their host must equal
/// the RP ID or be a subdomain of it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelyingParty {
    rp_id: String,
    origins: BTreeSet<String>,
}

impl RelyingParty {
    pub const MAX_RP_ID_BYTES: usize = 253;
    pub const MAX_ORIGINS: usize = 16;

    /// Validates the RP ID and at least one origin.
    pub fn new(
        rp_id: impl Into<String>,
        origins: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, PasskeyError> {
        let rp_id = rp_id.into();
        if rp_id.is_empty()
            || rp_id.len() > Self::MAX_RP_ID_BYTES
            || rp_id != rp_id.to_ascii_lowercase()
            || rp_id.ends_with('.')
            || rp_id.contains(char::is_whitespace)
        {
            return Err(PasskeyError::InvalidRelyingParty);
        }
        let base = Url::parse(&format!("https://{rp_id}/"))
            .map_err(|_| PasskeyError::InvalidRelyingParty)?;
        if base.host_str() != Some(rp_id.as_str())
            || base.port().is_some()
            || base.path() != "/"
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(PasskeyError::InvalidRelyingParty);
        }

        let mut allowed = BTreeSet::new();
        for origin in origins {
            let origin = origin.into();
            let url = Url::parse(&origin).map_err(|_| PasskeyError::InvalidRelyingParty)?;
            if url.path() != "/"
                || url.query().is_some()
                || url.fragment().is_some()
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err(PasskeyError::InvalidRelyingParty);
            }
            let host = url.host_str().ok_or(PasskeyError::InvalidRelyingParty)?;
            if !(host == rp_id || host.ends_with(&format!(".{rp_id}"))) {
                return Err(PasskeyError::InvalidRelyingParty);
            }
            match url.scheme() {
                "https" => {}
                "http" if is_loopback(&url) => {}
                _ => return Err(PasskeyError::InvalidRelyingParty),
            }
            allowed.insert(url.origin().ascii_serialization());
        }
        if allowed.is_empty() || allowed.len() > Self::MAX_ORIGINS {
            return Err(PasskeyError::InvalidRelyingParty);
        }
        Ok(Self {
            rp_id,
            origins: allowed,
        })
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Allowed origins in normalized `scheme://host[:port]` form.
    pub fn origins(&self) -> impl Iterator<Item = &str> {
        self.origins.iter().map(String::as_str)
    }

    /// Checks a client-data origin against the allow-list. The string is
    /// parsed and normalized, so a default port or casing cannot smuggle in a
    /// different origin.
    pub fn check_origin(&self, origin: &str) -> Result<(), PasskeyError> {
        let url = Url::parse(origin).map_err(|_| PasskeyError::OriginMismatch)?;
        if url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(PasskeyError::OriginMismatch);
        }
        let normalized = url.origin().ascii_serialization();
        if self.origins.contains(&normalized) {
            Ok(())
        } else {
            Err(PasskeyError::OriginMismatch)
        }
    }
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain("localhost")) => true,
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        _ => false,
    }
}

/// A credential public key in one of the supported WebAuthn algorithms.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublicKey {
    /// ES256: ECDSA over P-256 with SHA-256, ANSI X9.62 signature.
    Es256 { x: [u8; 32], y: [u8; 32] },
    /// EdDSA over Ed25519.
    Ed25519([u8; 32]),
}

impl PublicKey {
    pub const fn algorithm_name(&self) -> &'static str {
        match self {
            Self::Es256 { .. } => "ES256",
            Self::Ed25519(_) => "Ed25519",
        }
    }

    /// COSE algorithm identifier (RFC 9053).
    pub(crate) const fn cose_algorithm(&self) -> i64 {
        match self {
            Self::Es256 { .. } => -7,
            Self::Ed25519(_) => -8,
        }
    }

    /// Verifies `signature` over `message` with this key.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), PasskeyError> {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey};
        let verified = match self {
            Self::Es256 { x, y } => {
                let mut encoded = [0u8; 65];
                encoded[0] = 0x04;
                encoded[1..33].copy_from_slice(x);
                encoded[33..].copy_from_slice(y);
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, encoded).verify(message, signature)
            }
            Self::Ed25519(key) => UnparsedPublicKey::new(&ED25519, key).verify(message, signature),
        };
        verified.map_err(|_| PasskeyError::InvalidSignature)
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.algorithm_name())
    }
}

/// Parsed header of authenticator data. The trailing section is either
/// attested credential data (registration) or extension data.
pub(crate) struct AuthDataHeader<'a> {
    pub(crate) rp_id_hash: [u8; 32],
    pub(crate) flags: u8,
    pub(crate) sign_count: u32,
    pub(crate) rest: &'a [u8],
}

impl AuthDataHeader<'_> {
    pub(crate) fn user_present(&self) -> bool {
        self.flags & FLAG_UP != 0
    }

    pub(crate) fn user_verified(&self) -> bool {
        self.flags & FLAG_UV != 0
    }
}

pub(crate) const AUTH_DATA_HEADER_LEN: usize = 37;

/// Splits the fixed header from the variable tail with bounds checks.
pub(crate) fn parse_auth_data(raw: &[u8]) -> Result<AuthDataHeader<'_>, PasskeyError> {
    if raw.len() < AUTH_DATA_HEADER_LEN {
        return Err(PasskeyError::MalformedAuthenticatorData);
    }
    let (header, rest) = raw.split_at(AUTH_DATA_HEADER_LEN);
    let rp_id_hash: [u8; 32] = header[..32]
        .try_into()
        .map_err(|_| PasskeyError::MalformedAuthenticatorData)?;
    let sign_count = u32::from_be_bytes(
        header[33..37]
            .try_into()
            .map_err(|_| PasskeyError::MalformedAuthenticatorData)?,
    );
    Ok(AuthDataHeader {
        rp_id_hash,
        flags: header[32],
        sign_count,
        rest,
    })
}

/// Compares the RP ID hash in authenticator data with SHA-256 of the RP ID.
pub(crate) fn verify_rp_id_hash(
    relying_party: &RelyingParty,
    rp_id_hash: &[u8; 32],
) -> Result<(), PasskeyError> {
    use subtle::ConstantTimeEq;
    let expected = Sha256::digest(relying_party.rp_id.as_bytes());
    if bool::from(expected.as_slice().ct_eq(rp_id_hash)) {
        Ok(())
    } else {
        Err(PasskeyError::RpIdMismatch)
    }
}

/// WebAuthn counter rule: if both values are non-zero, the new value must be
/// strictly greater. Authenticators that always report zero are accepted
/// because many passkeys do not maintain a counter.
pub(crate) fn counter_ok(stored: u32, observed: u32) -> Result<(), PasskeyError> {
    if stored != 0 && observed != 0 && observed <= stored {
        Err(PasskeyError::CounterRegression)
    } else {
        Ok(())
    }
}
