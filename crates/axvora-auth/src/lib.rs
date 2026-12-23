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
use subtle::ConstantTimeEq;
use thiserror::Error;

mod agent;
#[cfg(feature = "oidc-http")]
pub mod http;
mod identity;
#[cfg(feature = "jwt")]
mod jwt;
#[cfg(feature = "jwt")]
pub mod keycloak;
#[cfg(feature = "ldap")]
pub mod ldap;
#[cfg(feature = "mfa")]
pub mod mfa;
pub mod oauth2;
#[cfg(feature = "jwt")]
pub mod oidc;
pub mod oidc_login;
#[cfg(feature = "passkeys")]
pub mod passkey;
mod plugin;
#[cfg(feature = "spiffe")]
mod workload;
#[cfg(feature = "spiffe-mtls")]
pub mod workload_mtls;
pub use agent::{
    AGENT_SESSION_ATTRIBUTE, AGENT_UNTRUSTED_ATTRIBUTE, AgentContext, AgentId, AgentTokenVerifier,
    BoundAgentIdentity,
};
#[cfg(feature = "oidc-http")]
pub use http::{HttpTokenTransport, OidcHttpClient};
pub use identity::{PrincipalKind, SpiffeId, WorkloadTokenVerifier};
#[cfg(feature = "jwt")]
pub use jwt::{Audience, JwtClaims, JwtVerifier};
#[cfg(feature = "jwt")]
pub use keycloak::{KeycloakClaims, KeycloakEndpoints, KeycloakRealm};
#[cfg(feature = "ldap")]
pub use ldap::{LdapAttributeMap, LdapAuthenticator, LdapConfig};
pub use oauth2::{AuthorizationRequest, OAuth2Client, TokenSet, TokenTransport};
#[cfg(feature = "jwt")]
pub use oidc::{JwkSet, JwksSource, OidcDiscovery, OidcVerifier, StaticJwks};
pub use oidc_login::{LoginCompletion, OidcLogin};
pub use plugin::{
    MANIFEST_DIGEST_ATTRIBUTE, ManifestDigest, PluginId, PluginIdentity, PluginTokenVerifier,
    UNTRUSTED_ATTRIBUTE,
};
#[cfg(feature = "spiffe")]
pub use workload::{WorkloadError, WorkloadIdentity};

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub roles: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, Value>,
    pub method: AuthenticationMethod,
    #[serde(default)]
    pub kind: PrincipalKind,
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
            .field("kind", &self.kind)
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
            kind: PrincipalKind::User,
        }
    }

    pub fn anonymous() -> Self {
        Self {
            subject: "anonymous".to_owned(),
            tenant: None,
            roles: BTreeSet::new(),
            attributes: BTreeMap::new(),
            method: AuthenticationMethod::Anonymous,
            kind: PrincipalKind::User,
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
#[derive(Clone, Eq, PartialEq)]
pub struct BearerToken(String);

impl fmt::Debug for BearerToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("BearerToken")
            .field(&"[REDACTED]")
            .finish()
    }
}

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

impl<T: TokenVerifier + ?Sized> TokenVerifier for std::sync::Arc<T> {
    fn verify(&self, token: &str) -> Result<Principal, AuthError> {
        (**self).verify(token)
    }
}

/// Authentication failures. Callers must not expose the specific variant to
/// untrusted clients; map every variant to the same challenge response.
#[derive(Clone, Debug, Error)]
pub enum AuthError {
    #[error("no credentials were supplied")]
    MissingCredentials,
    #[error("credentials are malformed")]
    MalformedCredentials,
    #[error("credentials are invalid or expired")]
    InvalidCredentials,
    #[error("identity document is invalid")]
    InvalidIdentity,
    #[error("the credential is not active")]
    InactiveCredential,
    #[error("authentication is not configured")]
    NotConfigured,
    #[error("provider metadata is invalid: {0}")]
    ProviderMetadata(String),
    #[error("the identity provider is unavailable")]
    ProviderUnavailable,
    /// Identity-provider transport or IO failure. `operation` is a bounded
    /// label, never a URL, credential, or directory value; the original
    /// error stays reachable via `Error::source` for server-side diagnostics
    /// and must never be exposed to untrusted clients.
    #[error("identity provider operation `{operation}` failed")]
    ProviderFailure {
        /// Stable bounded operation label for diagnostics and metrics.
        operation: &'static str,
        /// Original failure, preserved without rewriting its message.
        #[source]
        source: std::sync::Arc<dyn std::error::Error + Send + Sync>,
    },
    #[error("the directory operation timed out")]
    Timeout,
    #[error("LDAP URL `{0}` is invalid or unsupported")]
    InvalidLdapUrl(String),
    #[error("plaintext LDAP to a remote host is refused without an explicit opt-in")]
    InsecureLdap(String),
}

impl AuthError {
    /// Wraps an identity-provider transport or IO failure, preserving its cause.
    #[cfg(any(feature = "ldap", feature = "oidc-http"))]
    pub(crate) fn provider_failure<E>(source: E, operation: &'static str) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::ProviderFailure {
            operation,
            source: std::sync::Arc::new(source),
        }
    }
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
    records: BTreeMap<[u8; 8], Vec<ApiKeyRecord>>,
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
            if bool::from(record.digest.ct_eq(&digest)) {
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
            if bool::from(record.digest.ct_eq(&digest)) {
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
    Sha256::digest(value).into()
}

fn key_prefix(digest: &[u8; 32]) -> [u8; 8] {
    std::array::from_fn(|i| digest[i])
}

impl TokenVerifier for ApiKeyAuthenticator {
    fn verify(&self, token: &str) -> Result<Principal, AuthError> {
        self.authenticate(token)
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
