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

use std::sync::RwLock;
use std::time::{Duration, Instant};

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;

use crate::{AuthError, AuthenticationMethod, JwtClaims, Principal, TokenVerifier};

/// OpenID Connect provider metadata (the subset AXVORA needs).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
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
                && key
                    .alg
                    .as_deref()
                    .is_none_or(|declared| matches_algorithm(declared, algorithm))
                && key_matches_algorithm(key, algorithm)
        });
        match kid {
            Some(kid) => candidates
                .find(|key| key.kid.as_deref() == Some(kid))
                .and_then(|key| build_key(key, algorithm)),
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
    fetches: u64,
}

/// Verifies JWTs against a rotating JWKS.
pub struct OidcVerifier<S: JwksSource> {
    issuer: String,
    audience: Vec<String>,
    algorithms: Vec<Algorithm>,
    source: S,
    cache: RwLock<Cache>,
    minimum_refresh_interval: Duration,
    leeway: u64,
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
        if audiences.is_empty() {
            return Err(AuthError::NotConfigured);
        }
        Ok(Self {
            issuer: issuer.into(),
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
                fetches: 0,
            }),
            minimum_refresh_interval: Duration::from_secs(30),
            leeway: 30,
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
        Ok(())
    }

    fn key_for(&self, kid: Option<&str>, algorithm: Algorithm) -> Result<DecodingKey, AuthError> {
        if let Some(key) = self.cached_key(kid, algorithm) {
            return Ok(key);
        }
        self.refresh(false)?;
        self.cached_key(kid, algorithm)
            .ok_or(AuthError::InvalidCredentials)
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
        let mut validation = Validation::new(header.alg);
        validation.leeway = self.leeway;
        validation.set_required_spec_claims(&["exp", "sub", "iss", "aud"]);
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.set_audience(&self.audience.iter().map(String::as_str).collect::<Vec<_>>());
        let data = decode::<JwtClaims>(token, &key, &validation)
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
mod tests {
    use super::*;
    use crate::{Audience, JwtClaims};
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize, PublicKeyComponents};
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use jsonwebtoken::{EncodingKey, Header, encode};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::LazyLock;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestKeys {
        ec_encoding_key: EncodingKey,
        rsa_encoding_key: EncodingKey,
        jwks: String,
    }

    static TEST_KEYS: LazyLock<TestKeys> = LazyLock::new(|| {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .unwrap_or_else(|error| panic!("cannot generate ephemeral OIDC test key: {error:?}"));
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
            .unwrap_or_else(|error| panic!("cannot load ephemeral OIDC test key: {error:?}"));
        let public_key = key_pair.public_key().as_ref();
        assert_eq!(public_key.first(), Some(&0x04));
        let x = URL_SAFE_NO_PAD.encode(&public_key[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&public_key[33..65]);
        let rsa_key_pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap_or_else(|error| {
            panic!("cannot generate ephemeral RSA OIDC test key: {error:?}")
        });
        let rsa_pkcs8 = rsa_key_pair
            .as_der()
            .unwrap_or_else(|error| panic!("cannot encode ephemeral RSA OIDC test key: {error:?}"));
        let pem_header = ["-----BEGIN ", "PRIVATE KEY", "-----\n"].concat();
        let pem_footer = ["\n-----END ", "PRIVATE KEY", "-----"].concat();
        let rsa_pem = format!(
            "{pem_header}{}{pem_footer}",
            STANDARD.encode(rsa_pkcs8.as_ref())
        );
        let rsa_components: PublicKeyComponents<Vec<u8>> = rsa_key_pair.public_key().into();
        let modulus = URL_SAFE_NO_PAD.encode(&rsa_components.n);
        let exponent = URL_SAFE_NO_PAD.encode(&rsa_components.e);
        let jwks = format!(
            r#"{{"keys":[{{"kty":"EC","kid":"test-key","use":"sig","alg":"ES256","crv":"P-256","x":"{x}","y":"{y}"}},{{"kty":"RSA","kid":"rsa-key","use":"sig","alg":"RS256","n":"{modulus}","e":"{exponent}"}}]}}"#
        );
        TestKeys {
            ec_encoding_key: EncodingKey::from_ec_der(pkcs8.as_ref()),
            rsa_encoding_key: EncodingKey::from_rsa_pem(rsa_pem.as_bytes())
                .unwrap_or_else(|error| panic!("cannot load ephemeral RSA OIDC test key: {error}")),
            jwks,
        }
    });

    fn key() -> EncodingKey {
        TEST_KEYS.ec_encoding_key.clone()
    }

    fn rsa_key() -> EncodingKey {
        TEST_KEYS.rsa_encoding_key.clone()
    }

    fn jwks() -> &'static str {
        &TEST_KEYS.jwks
    }

    const ISSUER: &str = "https://issuer.test";
    const AUDIENCE: &str = "axvora-api";

    fn claims(exp_offset: i64) -> JwtClaims {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        JwtClaims {
            sub: "user-1".to_owned(),
            exp: (i64::try_from(now).unwrap_or_default() + exp_offset).max(0) as u64,
            iat: Some(now),
            nbf: None,
            iss: Some(ISSUER.to_owned()),
            aud: Some(Audience::One(AUDIENCE.to_owned())),
            roles: vec!["admin".to_owned(), "reader".to_owned()],
            tenant: Some("acme".to_owned()),
            extra: BTreeMap::from([("email".to_owned(), serde_json::json!("ada@example.test"))]),
        }
    }

    fn sign(
        kid: Option<&str>,
        claims: &JwtClaims,
        algorithm: Algorithm,
        key: &EncodingKey,
    ) -> String {
        let mut header = Header::new(algorithm);
        header.kid = kid.map(str::to_owned);
        encode(&header, claims, key).unwrap_or_else(|error| panic!("{error}"))
    }

    fn verifier() -> OidcVerifier<StaticJwks> {
        OidcVerifier::new(
            ISSUER,
            &[AUDIENCE],
            StaticJwks(JwkSet::from_json(jwks()).unwrap_or_else(|error| panic!("{error}"))),
        )
        .unwrap_or_else(|error| panic!("{error}"))
    }

    #[test]
    fn discovery_rejects_incomplete_documents() {
        assert!(OidcDiscovery::from_json("{}").is_err());
        assert!(
            OidcDiscovery::from_json(
                r#"{"issuer":"https://issuer.test","authorization_endpoint":"a","token_endpoint":"b","jwks_uri":""}"#
            )
            .is_err()
        );
        let discovery = OidcDiscovery::from_json(
            r#"{"issuer":"https://issuer.test","authorization_endpoint":"https://issuer.test/auth","token_endpoint":"https://issuer.test/token","jwks_uri":"https://issuer.test/jwks"}"#,
        )
        .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(discovery.issuer(), ISSUER);
    }

    #[test]
    fn jwks_selects_only_matching_signing_keys() {
        let keys = JwkSet::from_json(jwks()).unwrap_or_else(|error| panic!("{error}"));
        assert!(
            keys.decoding_key(Some("test-key"), Algorithm::ES256)
                .is_some()
        );
        assert!(keys.decoding_key(Some("other"), Algorithm::ES256).is_none());
        assert!(
            keys.decoding_key(Some("test-key"), Algorithm::HS256)
                .is_none()
        );
        assert!(keys.decoding_key(None, Algorithm::ES256).is_some());
        assert!(
            keys.decoding_key(Some("rsa-key"), Algorithm::RS256)
                .is_some()
        );
        assert!(
            keys.decoding_key(Some("rsa-key"), Algorithm::ES256)
                .is_none()
        );
        assert!(keys.decoding_key(None, Algorithm::RS256).is_some());
        assert_eq!(JwkSet::default().len(), 0);
        assert!(
            JwkSet::default()
                .decoding_key(None, Algorithm::ES256)
                .is_none()
        );
    }

    #[test]
    fn verifies_valid_token_and_copies_claims() {
        let verifier = verifier();
        let token = sign(Some("test-key"), &claims(300), Algorithm::ES256, &key());
        let principal = verifier
            .verify(&token)
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(principal.subject, "user-1");
        assert_eq!(principal.tenant.as_deref(), Some("acme"));
        assert!(principal.roles.contains("admin"));
        assert_eq!(
            principal.attributes.get("email"),
            Some(&serde_json::json!("ada@example.test"))
        );
        assert_eq!(principal.method, AuthenticationMethod::BearerJwt);
    }

    #[test]
    fn verifies_rsa_token_with_matching_jwks_key() {
        let verifier = verifier();
        let token = sign(Some("rsa-key"), &claims(300), Algorithm::RS256, &rsa_key());

        assert_eq!(
            verifier
                .verify(&token)
                .unwrap_or_else(|error| panic!("{error}"))
                .subject,
            "user-1"
        );
    }

    #[test]
    fn rejects_expired_wrong_issuer_and_wrong_audience() {
        let verifier = verifier();
        let expired = sign(Some("test-key"), &claims(-3600), Algorithm::ES256, &key());
        assert_eq!(
            verifier.verify(&expired),
            Err(AuthError::InvalidCredentials)
        );

        let mut wrong_issuer = claims(300);
        wrong_issuer.iss = Some("https://attacker.test".to_owned());
        let token = sign(Some("test-key"), &wrong_issuer, Algorithm::ES256, &key());
        assert_eq!(verifier.verify(&token), Err(AuthError::InvalidCredentials));

        let mut wrong_audience = claims(300);
        wrong_audience.aud = Some(Audience::One("other-api".to_owned()));
        let token = sign(Some("test-key"), &wrong_audience, Algorithm::ES256, &key());
        assert_eq!(verifier.verify(&token), Err(AuthError::InvalidCredentials));
    }

    #[test]
    fn rejects_hmac_algorithm_confusion() {
        let verifier = verifier();
        let token = sign(
            Some("test-key"),
            &claims(300),
            Algorithm::HS256,
            &EncodingKey::from_secret(b"public-key-bytes"),
        );
        assert_eq!(verifier.verify(&token), Err(AuthError::InvalidCredentials));
        assert_eq!(verifier.fetch_count(), 0, "rejected before any JWKS fetch");
    }

    #[test]
    fn unknown_kid_refreshes_at_most_once_per_interval() {
        struct CountingSource {
            fetches: Arc<AtomicUsize>,
        }

        impl JwksSource for CountingSource {
            fn fetch(&self) -> Result<JwkSet, AuthError> {
                self.fetches.fetch_add(1, Ordering::SeqCst);
                JwkSet::from_json(jwks())
            }
        }

        let fetches = Arc::new(AtomicUsize::new(0));
        let verifier = OidcVerifier::new(
            ISSUER,
            &[AUDIENCE],
            CountingSource {
                fetches: Arc::clone(&fetches),
            },
        )
        .unwrap_or_else(|error| panic!("{error}"));
        let token = sign(Some("unknown"), &claims(300), Algorithm::ES256, &key());
        assert_eq!(verifier.verify(&token), Err(AuthError::InvalidCredentials));
        assert_eq!(verifier.verify(&token), Err(AuthError::InvalidCredentials));
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        verifier
            .refresh(true)
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn unknown_kid_refresh_loads_the_rotated_key_set() {
        struct RotatingSource {
            fetches: AtomicUsize,
        }

        impl JwksSource for RotatingSource {
            fn fetch(&self) -> Result<JwkSet, AuthError> {
                let fetch = self.fetches.fetch_add(1, Ordering::SeqCst);
                let jwks = if fetch == 0 {
                    jwks().to_owned()
                } else {
                    jwks().replace("test-key", "rotated-key")
                };
                JwkSet::from_json(&jwks)
            }
        }

        let verifier = OidcVerifier::new(
            ISSUER,
            &[AUDIENCE],
            RotatingSource {
                fetches: AtomicUsize::new(0),
            },
        )
        .unwrap_or_else(|error| panic!("{error}"))
        .with_minimum_refresh_interval(Duration::ZERO);
        let token = sign(Some("rotated-key"), &claims(300), Algorithm::ES256, &key());

        assert_eq!(verifier.verify(&token), Err(AuthError::InvalidCredentials));
        assert_eq!(
            verifier
                .verify(&token)
                .unwrap_or_else(|error| panic!("{error}"))
                .subject,
            "user-1"
        );
        assert_eq!(verifier.fetch_count(), 2);
    }

    #[test]
    fn failed_jwks_fetches_are_rate_limited_and_counted() {
        struct FailingSource {
            fetches: Arc<AtomicUsize>,
        }

        impl JwksSource for FailingSource {
            fn fetch(&self) -> Result<JwkSet, AuthError> {
                self.fetches.fetch_add(1, Ordering::SeqCst);
                Err(AuthError::ProviderUnavailable)
            }
        }

        let fetches = Arc::new(AtomicUsize::new(0));
        let verifier = OidcVerifier::new(
            ISSUER,
            &[AUDIENCE],
            FailingSource {
                fetches: Arc::clone(&fetches),
            },
        )
        .unwrap_or_else(|error| panic!("{error}"))
        .with_minimum_refresh_interval(Duration::from_secs(60));

        assert_eq!(verifier.refresh(false), Err(AuthError::ProviderUnavailable));
        assert_eq!(verifier.refresh(false), Ok(()));
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        assert_eq!(verifier.fetch_count(), 1);

        assert_eq!(verifier.refresh(true), Err(AuthError::ProviderUnavailable));
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        assert_eq!(verifier.fetch_count(), 2);
    }
}
