use std::{collections::BTreeMap, fmt};

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{AuthError, AuthenticationMethod, Principal, TokenVerifier};

/// Standard JWT claims understood by AXVORA. Unknown claims are preserved.
/// Debug output hides all claims. Serialization still includes their values.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    pub exp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<Audience>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl fmt::Debug for JwtClaims {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JwtClaims([REDACTED])")
    }
}

/// The `aud` claim may be a single string or an array of strings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    One(String),
    Many(Vec<String>),
}

/// A JWT verifier restricted to one algorithm and key family.
/// Requires `exp` and `sub`, checks `nbf` when present, and allows 30 seconds of clock skew.
pub struct JwtVerifier {
    key: DecodingKey,
    validation: Validation,
}

impl JwtVerifier {
    /// Creates an HS256 verifier for a shared secret of at least 32 bytes.
    ///
    /// RFC 7518 section 3.2 requires a key at least as large as the hash
    /// output. Length alone does not establish entropy: generate the key
    /// with a cryptographically secure random source.
    pub fn hs256(secret: &[u8]) -> Result<Self, AuthError> {
        if secret.len() < 32 {
            return Err(AuthError::NotConfigured);
        }
        let key = DecodingKey::from_secret(secret);
        Ok(Self::from_key(key, Algorithm::HS256))
    }

    /// Creates an RS256 verifier from a PEM public key. Requires the `use_pem`
    /// feature enabled by the workspace dependency.
    pub fn rs256_pem(pem: &[u8]) -> Result<Self, AuthError> {
        let key = DecodingKey::from_rsa_pem(pem).map_err(|_| AuthError::NotConfigured)?;
        Ok(Self::from_key(key, Algorithm::RS256))
    }

    pub(super) fn from_key(key: DecodingKey, algorithm: Algorithm) -> Self {
        let mut validation = Validation::new(algorithm);
        validation.leeway = 30;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["exp", "sub"]);
        Self { key, validation }
    }

    /// Requires a present `iss` claim equal to the supplied issuer.
    pub fn require_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.validation.required_spec_claims.insert("iss".into());
        self.validation.set_issuer(&[issuer.into()]);
        self
    }

    /// Requires the audience claim to contain at least one supplied value.
    pub fn require_audience(self, audiences: &[&str]) -> Self {
        self.with_audiences(audiences)
    }

    pub(super) fn with_audiences(mut self, audiences: &[impl ToString]) -> Self {
        self.validation.required_spec_claims.insert("aud".into());
        self.validation.set_audience(audiences);
        self
    }

    /// Returns the effective claim and signature validation policy.
    pub fn validation(&self) -> &Validation {
        &self.validation
    }
}

impl TokenVerifier for JwtVerifier {
    fn verify(&self, token: &str) -> Result<Principal, AuthError> {
        // Keep token parsing, signature and claim failures indistinguishable to callers.
        let data = decode::<JwtClaims>(token, &self.key, &self.validation)
            .map_err(|_| AuthError::InvalidCredentials)?;
        let claims = data.claims;
        if claims.sub.is_empty() {
            return Err(AuthError::InvalidCredentials);
        }
        let mut principal = Principal::authenticated(claims.sub, AuthenticationMethod::BearerJwt);
        principal.roles = claims.roles.into_iter().collect();
        principal.tenant = claims.tenant;
        principal.attributes = claims.extra;
        Ok(principal)
    }
}
