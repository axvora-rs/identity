//! Authentication primitives that do not depend on a specific HTTP framework.
//!
//! Credentials are verified before any authorization decision. The crate
//! provides an authenticated [`Principal`], a bearer-token parser, hashed API
//! keys, and optional JWT verification behind the `jwt` feature.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

#[cfg(feature = "oidc-http")]
pub mod http;
#[cfg(feature = "jwt")]
pub mod keycloak;
#[cfg(feature = "ldap")]
pub mod ldap;
pub mod oauth2;
#[cfg(feature = "jwt")]
pub mod oidc;
#[cfg(feature = "oidc-http")]
pub use http::OidcHttpClient;
#[cfg(feature = "jwt")]
pub use keycloak::{KeycloakClaims, KeycloakEndpoints, KeycloakRealm};
#[cfg(feature = "ldap")]
pub use ldap::{LdapAttributeMap, LdapAuthenticator, LdapConfig};
pub use oauth2::{AuthorizationRequest, OAuth2Client, TokenSet, TokenTransport};
#[cfg(feature = "jwt")]
pub use oidc::{JwkSet, JwksSource, OidcDiscovery, OidcVerifier, StaticJwks};

/// How a principal was authenticated.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticationMethod {
    Anonymous,
    BearerJwt,
    ApiKey,
    MutualTls,
    Custom(String),
}

impl fmt::Debug for AuthenticationMethod {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Anonymous => formatter.write_str("Anonymous"),
            Self::BearerJwt => formatter.write_str("BearerJwt"),
            Self::ApiKey => formatter.write_str("ApiKey"),
            Self::MutualTls => formatter.write_str("MutualTls"),
            Self::Custom(_) => formatter.write_str("Custom([REDACTED])"),
        }
    }
}

/// An authenticated or anonymous caller. Authorization is a separate decision.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Principal {
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub roles: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, Value>,
    pub method: AuthenticationMethod,
}

impl fmt::Debug for Principal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Principal")
            .field("subject", &"[REDACTED]")
            .field("tenant_present", &self.tenant.is_some())
            .field("role_count", &self.roles.len())
            .field("attribute_count", &self.attributes.len())
            .field("method", &self.method)
            .finish()
    }
}

impl Principal {
    pub fn authenticated(subject: impl Into<String>, method: AuthenticationMethod) -> Self {
        Self {
            subject: subject.into(),
            tenant: None,
            roles: BTreeSet::new(),
            attributes: BTreeMap::new(),
            method,
        }
    }

    pub fn anonymous() -> Self {
        Self {
            subject: "anonymous".to_owned(),
            tenant: None,
            roles: BTreeSet::new(),
            attributes: BTreeMap::new(),
            method: AuthenticationMethod::Anonymous,
        }
    }

    pub fn is_authenticated(&self) -> bool {
        !matches!(self.method, AuthenticationMethod::Anonymous)
    }

    pub fn with_tenant(mut self, tenant: impl Into<String>) -> Self {
        self.tenant = Some(tenant.into());
        self
    }

    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.roles.insert(role.into());
        self
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles.contains(role)
    }

    pub fn attribute(&self, name: &str) -> Option<&Value> {
        self.attributes.get(name)
    }
}

impl Default for Principal {
    fn default() -> Self {
        Self::anonymous()
    }
}

/// A parsed `Authorization: Bearer <token>` header value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BearerToken(String);

impl BearerToken {
    /// Extracts the token from an authorization header. The scheme is matched
    /// case-insensitively and the token itself is never trimmed or decoded.
    pub fn parse(header: &str) -> Result<Self, AuthError> {
        let mut parts = header.splitn(2, ' ');
        let scheme = parts.next().unwrap_or_default();
        let token = parts.next().unwrap_or_default();
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Err(AuthError::MalformedCredentials);
        }
        if token.is_empty() || token.contains(char::is_whitespace) {
            return Err(AuthError::MalformedCredentials);
        }
        Ok(Self(token.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Verifies an opaque token and returns its principal.
pub trait TokenVerifier: Send + Sync {
    fn verify(&self, token: &str) -> Result<Principal, AuthError>;
}

/// Authentication failures. Callers must not expose the specific variant to
/// untrusted clients; map every variant to the same challenge response.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum AuthError {
    #[error("no credentials were supplied")]
    MissingCredentials,
    #[error("credentials are malformed")]
    MalformedCredentials,
    #[error("credentials are invalid or expired")]
    InvalidCredentials,
    #[error("the credential is not active")]
    InactiveCredential,
    #[error("authentication is not configured")]
    NotConfigured,
    #[error("provider metadata is invalid: {0}")]
    ProviderMetadata(String),
    #[error("the identity provider is unavailable")]
    ProviderUnavailable,
    #[error("the directory operation timed out")]
    Timeout,
    #[error("LDAP URL `{0}` is invalid or unsupported")]
    InvalidLdapUrl(String),
    #[error("plaintext LDAP to a remote host is refused without an explicit opt-in")]
    InsecureLdap(String),
}

/// A registered API key. Only a SHA-256 digest is retained.
struct ApiKeyRecord {
    digest: [u8; 32],
    principal: Principal,
    active: bool,
}

/// Verifies opaque API keys against hashed records.
#[derive(Default)]
pub struct ApiKeyAuthenticator {
    records: BTreeMap<String, Vec<ApiKeyRecord>>,
}

impl ApiKeyAuthenticator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a raw API key. Keys shorter than 16 bytes are rejected and the
    /// raw value is immediately hashed; it is never retained.
    pub fn insert(
        &mut self,
        raw_key: impl AsRef<[u8]>,
        principal: Principal,
    ) -> Result<(), AuthError> {
        let raw = raw_key.as_ref();
        if raw.len() < 16 {
            return Err(AuthError::MalformedCredentials);
        }
        let digest = digest(raw);
        self.records
            .entry(key_prefix(&digest))
            .or_default()
            .push(ApiKeyRecord {
                digest,
                principal,
                active: true,
            });
        Ok(())
    }

    /// Deactivates every key matching the digest of the supplied raw key.
    pub fn deactivate(&mut self, raw_key: impl AsRef<[u8]>) -> bool {
        let digest = digest(raw_key.as_ref());
        let Some(records) = self.records.get_mut(&key_prefix(&digest)) else {
            return false;
        };
        let mut changed = false;
        for record in records {
            if constant_time_eq(&record.digest, &digest) {
                record.active = false;
                changed = true;
            }
        }
        changed
    }

    /// Authenticates a raw API key without leaking whether it was unknown or
    /// disabled to callers that map errors.
    pub fn authenticate(&self, raw_key: &str) -> Result<Principal, AuthError> {
        let digest = digest(raw_key.as_bytes());
        let records = self
            .records
            .get(&key_prefix(&digest))
            .ok_or(AuthError::InvalidCredentials)?;
        for record in records {
            if constant_time_eq(&record.digest, &digest) {
                if record.active {
                    return Ok(record.principal.clone());
                }
                return Err(AuthError::InactiveCredential);
            }
        }
        Err(AuthError::InvalidCredentials)
    }
}

fn digest(value: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(value);
    hasher.finalize().into()
}

fn key_prefix(digest: &[u8; 32]) -> String {
    digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
}

/// Standard JWT claims understood by AXVORA. Unknown claims are preserved.
#[cfg(feature = "jwt")]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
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

/// The `aud` claim may be a single string or an array of strings.
#[cfg(feature = "jwt")]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    One(String),
    Many(Vec<String>),
}

/// A JWT verifier restricted to one algorithm and key family.
#[cfg(feature = "jwt")]
pub struct JwtVerifier {
    key: jsonwebtoken::DecodingKey,
    validation: jsonwebtoken::Validation,
}

#[cfg(feature = "jwt")]
impl JwtVerifier {
    /// Creates an HS256 verifier for a shared secret.
    pub fn hs256(secret: &[u8]) -> Result<Self, AuthError> {
        let key = jsonwebtoken::DecodingKey::from_secret(secret);
        Ok(Self::from_key(key, jsonwebtoken::Algorithm::HS256))
    }

    /// Creates an RS256 verifier from a PEM public key. Requires the `use_pem`
    /// feature enabled by the workspace dependency.
    pub fn rs256_pem(pem: &[u8]) -> Result<Self, AuthError> {
        let key =
            jsonwebtoken::DecodingKey::from_rsa_pem(pem).map_err(|_| AuthError::NotConfigured)?;
        Ok(Self::from_key(key, jsonwebtoken::Algorithm::RS256))
    }

    fn from_key(key: jsonwebtoken::DecodingKey, algorithm: jsonwebtoken::Algorithm) -> Self {
        let mut validation = jsonwebtoken::Validation::new(algorithm);
        validation.leeway = 30;
        validation.set_required_spec_claims(&["exp", "sub"]);
        Self { key, validation }
    }

    /// Requires an issuer claim to equal one of the supplied values.
    pub fn require_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.validation.set_issuer(&[issuer.into()]);
        self
    }

    /// Requires the audience claim to contain at least one supplied value.
    pub fn require_audience(mut self, audiences: &[&str]) -> Self {
        self.validation.set_audience(audiences);
        self
    }

    pub fn validation(&self) -> &jsonwebtoken::Validation {
        &self.validation
    }
}

#[cfg(feature = "jwt")]
impl TokenVerifier for JwtVerifier {
    fn verify(&self, token: &str) -> Result<Principal, AuthError> {
        let data = jsonwebtoken::decode::<JwtClaims>(token, &self.key, &self.validation)
            .map_err(|_| AuthError::InvalidCredentials)?;
        let claims = data.claims;
        let mut principal = Principal::authenticated(claims.sub, AuthenticationMethod::BearerJwt);
        principal.roles = claims.roles.into_iter().collect();
        principal.tenant = claims.tenant;
        for (name, value) in claims.extra {
            principal.attributes.insert(name, value);
        }
        Ok(principal)
    }
}

impl TokenVerifier for ApiKeyAuthenticator {
    fn verify(&self, token: &str) -> Result<Principal, AuthError> {
        self.authenticate(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_header_is_parsed_strictly() {
        let token =
            BearerToken::parse("Bearer abc.def.ghi").unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(token.as_str(), "abc.def.ghi");
        assert!(BearerToken::parse("Basic abc").is_err());
        assert!(BearerToken::parse("Bearer  two").is_err());
        assert!(BearerToken::parse("Bearer").is_err());
    }

    #[test]
    fn api_keys_are_hashed_and_verified() {
        let mut authenticator = ApiKeyAuthenticator::new();
        let principal =
            Principal::authenticated("service-a", AuthenticationMethod::ApiKey).with_role("reader");
        authenticator
            .insert("correct-horse-battery-staple", principal.clone())
            .unwrap_or_else(|error| panic!("{error}"));

        let verified = authenticator
            .authenticate("correct-horse-battery-staple")
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(verified, principal);
        assert_eq!(
            TokenVerifier::verify(&authenticator, "correct-horse-battery-staple")
                .unwrap_or_else(|error| panic!("{error}")),
            principal
        );
        assert!(
            authenticator
                .authenticate("wrong-key-but-long-enough")
                .is_err()
        );
    }

    #[test]
    fn short_api_keys_are_rejected() {
        let mut authenticator = ApiKeyAuthenticator::new();
        assert!(
            authenticator
                .insert("short", Principal::anonymous())
                .is_err()
        );
    }

    #[test]
    fn deactivated_api_keys_do_not_authenticate() {
        let mut authenticator = ApiKeyAuthenticator::new();
        let key = "a-very-long-api-key-value";
        authenticator
            .insert(
                key,
                Principal::authenticated("svc", AuthenticationMethod::ApiKey),
            )
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(authenticator.deactivate(key));
        assert_eq!(
            authenticator.authenticate(key),
            Err(AuthError::InactiveCredential)
        );
    }

    #[test]
    fn anonymous_principal_is_not_authenticated() {
        let principal = Principal::anonymous();
        assert!(!principal.is_authenticated());
        assert!(Principal::authenticated("user", AuthenticationMethod::ApiKey).is_authenticated());
    }

    #[test]
    fn principal_and_custom_authentication_debug_output_redact_claims() {
        let principal = Principal::authenticated(
            "sensitive-subject",
            AuthenticationMethod::Custom("private-auth-provider".to_owned()),
        )
        .with_tenant("sensitive-tenant")
        .with_role("private-role");
        let mut principal = principal;
        principal.attributes.insert(
            "email".to_owned(),
            Value::String("private@example.test".to_owned()),
        );

        let debug = format!("{principal:?}");
        for sensitive in [
            "sensitive-subject",
            "sensitive-tenant",
            "private-role",
            "private@example.test",
            "private-auth-provider",
        ] {
            assert!(!debug.contains(sensitive));
        }
        assert!(debug.contains("[REDACTED]"));
    }
}

#[cfg(all(test, feature = "jwt"))]
mod jwt_tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};

    fn token(claims: &JwtClaims, secret: &[u8]) -> String {
        let key = EncodingKey::from_secret(secret);
        encode(&Header::default(), claims, &key).unwrap_or_else(|error| panic!("{error}"))
    }

    fn claims(exp: u64) -> JwtClaims {
        JwtClaims {
            sub: "user-1".to_owned(),
            exp,
            iat: None,
            nbf: None,
            iss: Some("https://issuer.test".to_owned()),
            aud: Some(Audience::One("axvora-api".to_owned())),
            roles: vec!["admin".to_owned()],
            tenant: Some("acme".to_owned()),
            extra: BTreeMap::from([("scope".to_owned(), Value::String("read".to_owned()))]),
        }
    }

    #[test]
    fn verifies_valid_jwt_and_copies_roles() {
        let secret = b"test-secret-value";
        let verifier = JwtVerifier::hs256(secret)
            .map(|verifier| verifier.require_issuer("https://issuer.test"))
            .map(|verifier| verifier.require_audience(&["axvora-api"]))
            .unwrap_or_else(|error| panic!("{error}"));
        let token = token(&claims(4_102_444_800), secret);
        let principal = verifier
            .verify(&token)
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(principal.subject, "user-1");
        assert_eq!(principal.tenant.as_deref(), Some("acme"));
        assert!(principal.has_role("admin"));
        assert_eq!(
            principal.attribute("scope"),
            Some(&Value::String("read".to_owned()))
        );
    }

    #[test]
    fn rejects_expired_or_mis_scoped_tokens() {
        let secret = b"test-secret-value";
        let expired = JwtVerifier::hs256(secret).unwrap_or_else(|error| panic!("{error}"));
        let expired_token = token(&claims(1), secret);
        assert_eq!(
            expired.verify(&expired_token),
            Err(AuthError::InvalidCredentials)
        );

        let wrong_audience = JwtVerifier::hs256(secret)
            .map(|verifier| verifier.require_audience(&["other-api"]))
            .unwrap_or_else(|error| panic!("{error}"));
        let valid_token = token(&claims(4_102_444_800), secret);
        assert!(wrong_audience.verify(&valid_token).is_err());
    }

    #[test]
    fn rejects_tokens_with_a_different_key() {
        let verifier =
            JwtVerifier::hs256(b"first-secret-value").unwrap_or_else(|error| panic!("{error}"));
        let token = token(&claims(4_102_444_800), b"second-secret-value");
        assert_eq!(verifier.verify(&token), Err(AuthError::InvalidCredentials));
    }
}
