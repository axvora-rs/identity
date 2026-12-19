//! OpenID Connect discovery and JWKS verification.
//!
//! This module deliberately contains no HTTP client. An application fetches
//! the discovery document and the JWKS with the transport it already has, then
//! supplies them through [`JwksSource`]. That keeps AXVORA provider-neutral
//! and keeps token validation testable without a network.
//!
//! Security rules enforced here:
//!
//! - Only algorithms explicitly allowed by the verifier are accepted. `none`
//!   and HMAC algorithms are rejected by default, preventing algorithm
//!   confusion when a JWKS contains asymmetric keys.
//! - Issuer, audience, expiry, and subject are validated.
//! - An unknown `kid` triggers at most one JWKS refresh per configured
//!   interval, so hostile tokens cannot force unbounded fetches.
//! - A failed fetch never falls back to an unsigned or weaker path.

use std::time::{Duration, Instant};
use std::{fmt, sync::RwLock};

use jsonwebtoken::{Algorithm, DecodingKey, decode_header};
use serde::Deserialize;

use crate::{AuthError, JwtVerifier, Principal, TokenVerifier};

/// Default maximum time a successfully fetched JWKS may be used without revalidation.
const MAX_JWKS_CACHE_AGE: Duration = Duration::from_secs(5 * 60);

/// OpenID Connect provider metadata (the subset AXVORA needs).
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct OidcDiscovery {
    /// Exact issuer identifier; it must match the `iss` claim.
    pub issuer: String,
    /// Endpoint where the browser authenticates.
    pub authorization_endpoint: String,
    /// Endpoint that exchanges codes for tokens.
    pub token_endpoint: String,
    /// Endpoint serving the JSON Web Key Set.
    pub jwks_uri: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    #[serde(default)]
    pub response_types_supported: Vec<String>,
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
    /// Advertised support for OIDC back-channel logout.
    #[serde(default)]
    pub backchannel_logout_supported: Option<bool>,
    /// Advertised support for `sid` in back-channel logout tokens.
    #[serde(default)]
    pub backchannel_logout_session_supported: Option<bool>,
}

impl fmt::Debug for OidcDiscovery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OidcDiscovery")
            .field("issuer", &"[REDACTED]")
            .field("authorization_endpoint", &"[REDACTED]")
            .field("token_endpoint", &"[REDACTED]")
            .field("jwks_uri", &"[REDACTED]")
            .field(
                "userinfo_endpoint",
                &self.userinfo_endpoint.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "end_session_endpoint",
                &self.end_session_endpoint.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scopes_supported", &self.scopes_supported)
            .field("response_types_supported", &self.response_types_supported)
            .field(
                "code_challenge_methods_supported",
                &self.code_challenge_methods_supported,
            )
            .field(
                "backchannel_logout_supported",
                &self.backchannel_logout_supported,
            )
            .field(
                "backchannel_logout_session_supported",
                &self.backchannel_logout_session_supported,
            )
            .finish()
    }
}

impl OidcDiscovery {
    /// Parses provider metadata, rejecting documents without an issuer or
    /// JWKS location.
    pub fn from_json(json: &str) -> Result<Self, AuthError> {
        let discovery: Self = serde_json::from_str(json)
            .map_err(|error| AuthError::ProviderMetadata(error.to_string()))?;
        if discovery.issuer.trim().is_empty() {
            return Err(AuthError::ProviderMetadata(
                "issuer must not be empty".to_owned(),
            ));
        }
        if discovery.jwks_uri.trim().is_empty() {
            return Err(AuthError::ProviderMetadata(
                "jwks_uri must not be empty".to_owned(),
            ));
        }
        Ok(discovery)
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn jwks_uri(&self) -> &str {
        &self.jwks_uri
    }
}

/// One JSON Web Key. Only signing keys are accepted.
#[derive(Clone, Debug, Deserialize)]
struct RawJwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, rename = "use")]
    intended_use: Option<String>,
    #[serde(default)]
    key_ops: Option<Vec<String>>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

/// A parsed JSON Web Key Set.
#[derive(Clone, Debug, Default)]
pub struct JwkSet {
    keys: Vec<RawJwk>,
}

impl JwkSet {
    /// Parses a JWKS document.
    pub fn from_json(json: &str) -> Result<Self, AuthError> {
        #[derive(Deserialize)]
        struct Document {
            #[serde(default)]
            keys: Vec<RawJwk>,
        }
        let document: Document = serde_json::from_str(json)
            .map_err(|error| AuthError::ProviderMetadata(error.to_string()))?;
        Ok(Self {
            keys: document.keys,
        })
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Finds a usable verification key for the requested algorithm.
    ///
    /// A key is usable when it is a signing key, its declared algorithm (if
    /// any) matches, its type matches the algorithm family, and its `kid`
    /// matches when the token names one.
    pub fn decoding_key(&self, kid: Option<&str>, algorithm: Algorithm) -> Option<DecodingKey> {
        let mut candidates = self.keys.iter().filter(|key| {
            key.intended_use
                .as_deref()
                .is_none_or(|intended| intended == "sig")
                && key.key_ops.as_ref().is_none_or(|operations| {
                    operations.iter().any(|operation| operation == "verify")
                })
                && key
                    .alg
                    .as_deref()
                    .is_none_or(|declared| matches_algorithm(declared, algorithm))
                && key_matches_algorithm(key, algorithm)
        });
        match kid {
            Some(kid) => {
                let first = candidates.find(|key| key.kid.as_deref() == Some(kid))?;
                if candidates.any(|key| key.kid.as_deref() == Some(kid)) {
                    return None;
                }
                build_key(first, algorithm)
            }
            None => {
                let first = candidates.next()?;
                // Without a kid, ambiguity is unsafe: only a single usable key
                // may be selected.
                if candidates.next().is_some() {
                    return None;
                }
                build_key(first, algorithm)
            }
        }
    }
}

fn matches_algorithm(declared: &str, algorithm: Algorithm) -> bool {
    match declared.to_ascii_uppercase().as_str() {
        "RS256" => algorithm == Algorithm::RS256,
        "RS384" => algorithm == Algorithm::RS384,
        "RS512" => algorithm == Algorithm::RS512,
        "PS256" => algorithm == Algorithm::PS256,
        "PS384" => algorithm == Algorithm::PS384,
        "PS512" => algorithm == Algorithm::PS512,
        "ES256" => algorithm == Algorithm::ES256,
        "ES384" => algorithm == Algorithm::ES384,
        _ => false,
    }
}

fn key_matches_algorithm(key: &RawJwk, algorithm: Algorithm) -> bool {
    match algorithm {
        Algorithm::RS256
        | Algorithm::RS384
        | Algorithm::RS512
        | Algorithm::PS256
        | Algorithm::PS384
        | Algorithm::PS512 => key.kty == "RSA" && key.n.is_some() && key.e.is_some(),
        Algorithm::ES256 | Algorithm::ES384 => {
            let expected_curve = if algorithm == Algorithm::ES256 {
                "P-256"
            } else {
                "P-384"
            };
            key.kty == "EC"
                && key.crv.as_deref() == Some(expected_curve)
                && key.x.is_some()
                && key.y.is_some()
        }
        _ => false,
    }
}

fn build_key(key: &RawJwk, algorithm: Algorithm) -> Option<DecodingKey> {
    match algorithm {
        Algorithm::RS256
        | Algorithm::RS384
        | Algorithm::RS512
        | Algorithm::PS256
        | Algorithm::PS384
        | Algorithm::PS512 => {
            DecodingKey::from_rsa_components(key.n.as_deref()?, key.e.as_deref()?).ok()
        }
        Algorithm::ES256 | Algorithm::ES384 => {
            DecodingKey::from_ec_components(key.x.as_deref()?, key.y.as_deref()?).ok()
        }
        _ => None,
    }
}

/// Supplies the current JWKS. Implementations use whatever HTTP transport the
/// application already depends on; they must surface failures instead of
/// returning an empty set.
pub trait JwksSource: Send + Sync {
    fn fetch(&self) -> Result<JwkSet, AuthError>;
}

/// Fixed key set, useful for tests and static deployments.
#[derive(Clone, Debug)]
pub struct StaticJwks(pub JwkSet);

impl JwksSource for StaticJwks {
    fn fetch(&self) -> Result<JwkSet, AuthError> {
        Ok(self.0.clone())
    }
}

struct Cache {
    keys: Option<JwkSet>,
    last_refresh: Option<Instant>,
    last_successful_refresh: Option<Instant>,
    fetches: u64,
}

/// Verifies JWTs against a rotating JWKS.
/// Requires issuer and audience and enforces the JWT verifier's time window.
pub struct OidcVerifier<S: JwksSource> {
    issuer: String,
    audience: Vec<String>,
    algorithms: Vec<Algorithm>,
    source: S,
    cache: RwLock<Cache>,
    minimum_refresh_interval: Duration,
}

impl<S: JwksSource> OidcVerifier<S> {
    /// Creates a verifier for an issuer and its expected audiences.
    ///
    /// The default algorithm allow-list is RS256, RS384, RS512, PS256, PS384,
    /// PS512, ES256, and ES384. HMAC and `none` are never allowed.
    pub fn new(
        issuer: impl Into<String>,
        audiences: &[&str],
        source: S,
    ) -> Result<Self, AuthError> {
        let issuer = issuer.into();
        if issuer.trim().is_empty()
            || audiences.is_empty()
            || audiences.iter().any(|audience| audience.trim().is_empty())
        {
            return Err(AuthError::NotConfigured);
        }
        Ok(Self {
            issuer,
            audience: audiences.iter().map(|value| (*value).to_owned()).collect(),
            algorithms: vec![
                Algorithm::RS256,
                Algorithm::RS384,
                Algorithm::RS512,
                Algorithm::PS256,
                Algorithm::PS384,
                Algorithm::PS512,
                Algorithm::ES256,
                Algorithm::ES384,
            ],
            source,
            cache: RwLock::new(Cache {
                keys: None,
                last_refresh: None,
                last_successful_refresh: None,
                fetches: 0,
            }),
            minimum_refresh_interval: Duration::from_secs(30),
        })
    }

    /// Replaces the algorithm allow-list with a subset of asymmetric
    /// algorithms. HMAC algorithms are dropped.
    pub fn with_algorithms(mut self, algorithms: &[Algorithm]) -> Self {
        self.algorithms = algorithms
            .iter()
            .copied()
            .filter(|algorithm| is_asymmetric(*algorithm))
            .collect();
        self
    }

    /// Sets the minimum interval between JWKS refreshes.
    pub fn with_minimum_refresh_interval(mut self, interval: Duration) -> Self {
        self.minimum_refresh_interval = interval;
        self
    }

    /// Number of JWKS fetch attempts performed so far (observability and tests).
    pub fn fetch_count(&self) -> u64 {
        read_cache(&self.cache).fetches
    }

    /// Forces a JWKS refresh, respecting the configured interval unless
    /// `force` is set.
    pub fn refresh(&self, force: bool) -> Result<(), AuthError> {
        let mut cache = write_cache(&self.cache);
        if !force
            && cache
                .last_refresh
                .is_some_and(|last| last.elapsed() < self.minimum_refresh_interval)
        {
            return Ok(());
        }
        // Start the cooldown before fetching so a failing provider cannot be
        // hammered by repeated unknown-key tokens. Keep any existing key set
        // until a replacement has been fetched successfully.
        cache.last_refresh = Some(Instant::now());
        cache.fetches += 1;
        let keys = self.source.fetch()?;
        cache.keys = Some(keys);
        cache.last_successful_refresh = Some(Instant::now());
        Ok(())
    }

    fn key_for(&self, kid: Option<&str>, algorithm: Algorithm) -> Result<DecodingKey, AuthError> {
        self.ensure_fresh_keys()?;
        if let Some(key) = self.cached_key(kid, algorithm) {
            return Ok(key);
        }
        self.refresh(false)?;
        self.cached_key(kid, algorithm)
            .ok_or(AuthError::InvalidCredentials)
    }

    fn ensure_fresh_keys(&self) -> Result<(), AuthError> {
        // A caller may deliberately throttle refreshes longer than the
        // default cache age. Keep the cache usable until that configured
        // refresh interval elapses, then require a successful refresh.
        let maximum_age = MAX_JWKS_CACHE_AGE.max(self.minimum_refresh_interval);
        let fresh = read_cache(&self.cache)
            .last_successful_refresh
            .is_some_and(|last| last.elapsed() < maximum_age);
        if fresh {
            return Ok(());
        }

        self.refresh(false)?;
        let fresh = read_cache(&self.cache)
            .last_successful_refresh
            .is_some_and(|last| last.elapsed() < maximum_age);
        if fresh {
            Ok(())
        } else {
            // A recent failed refresh must not make an expired key set usable
            // just because refresh attempts are rate-limited.
            Err(AuthError::ProviderMetadata(
                "JWKS cache is stale and could not be refreshed".to_owned(),
            ))
        }
    }

    fn cached_key(&self, kid: Option<&str>, algorithm: Algorithm) -> Option<DecodingKey> {
        read_cache(&self.cache)
            .keys
            .as_ref()
            .and_then(|keys| keys.decoding_key(kid, algorithm))
    }
}

impl<S: JwksSource> TokenVerifier for OidcVerifier<S> {
    fn verify(&self, token: &str) -> Result<Principal, AuthError> {
        let header = decode_header(token).map_err(|_| AuthError::InvalidCredentials)?;
        if !self.algorithms.contains(&header.alg) {
            return Err(AuthError::InvalidCredentials);
        }
        let key = self.key_for(header.kid.as_deref(), header.alg)?;
        JwtVerifier::from_key(key, header.alg)
            .require_issuer(self.issuer.as_str())
            .with_audiences(&self.audience)
            .verify(token)
    }
}

fn is_asymmetric(algorithm: Algorithm) -> bool {
    !matches!(
        algorithm,
        Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512
    )
}

fn read_cache(cache: &RwLock<Cache>) -> std::sync::RwLockReadGuard<'_, Cache> {
    cache
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write_cache(cache: &RwLock<Cache>) -> std::sync::RwLockWriteGuard<'_, Cache> {
    cache
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
#[path = "oidc_tests.rs"]
mod tests;
