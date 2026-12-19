use super::*;
use crate::{Audience, AuthenticationMethod, JwtClaims};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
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
    let x = Base64UrlUnpadded::encode_string(&public_key[1..33]);
    let y = Base64UrlUnpadded::encode_string(&public_key[33..65]);
    let rsa_key_pair = RsaKeyPair::generate(KeySize::Rsa2048)
        .unwrap_or_else(|error| panic!("cannot generate ephemeral RSA OIDC test key: {error:?}"));
    let rsa_pkcs8 = rsa_key_pair
        .as_der()
        .unwrap_or_else(|error| panic!("cannot encode ephemeral RSA OIDC test key: {error:?}"));
    let pem_header = ["-----BEGIN ", "PRIVATE KEY", "-----\n"].concat();
    let pem_footer = ["\n-----END ", "PRIVATE KEY", "-----"].concat();
    let rsa_pem = format!(
        "{pem_header}{}{pem_footer}",
        Base64::encode_string(rsa_pkcs8.as_ref())
    );
    let rsa_components: PublicKeyComponents<Vec<u8>> = rsa_key_pair.public_key().into();
    let modulus = Base64UrlUnpadded::encode_string(&rsa_components.n);
    let exponent = Base64UrlUnpadded::encode_string(&rsa_components.e);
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

fn sign(kid: Option<&str>, claims: &JwtClaims, algorithm: Algorithm, key: &EncodingKey) -> String {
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
fn rejects_tokens_before_their_validity_window() {
    let mut claims = claims(3600);
    claims.nbf = Some(claims.exp - 60);
    let token = sign(Some("test-key"), &claims, Algorithm::ES256, &key());
    assert!(matches!(
        verifier().verify(&token),
        Err(AuthError::InvalidCredentials)
    ));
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
    assert!(matches!(
        verifier.verify(&expired),
        Err(AuthError::InvalidCredentials)
    ));

    let mut wrong_issuer = claims(300);
    wrong_issuer.iss = Some("https://attacker.test".to_owned());
    let token = sign(Some("test-key"), &wrong_issuer, Algorithm::ES256, &key());
    assert!(matches!(
        verifier.verify(&token),
        Err(AuthError::InvalidCredentials)
    ));

    let mut wrong_audience = claims(300);
    wrong_audience.aud = Some(Audience::One("other-api".to_owned()));
    let token = sign(Some("test-key"), &wrong_audience, Algorithm::ES256, &key());
    assert!(matches!(
        verifier.verify(&token),
        Err(AuthError::InvalidCredentials)
    ));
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
    assert!(matches!(
        verifier.verify(&token),
        Err(AuthError::InvalidCredentials)
    ));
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
    assert!(matches!(
        verifier.verify(&token),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        verifier.verify(&token),
        Err(AuthError::InvalidCredentials)
    ));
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

    assert!(matches!(
        verifier.refresh(false),
        Err(AuthError::ProviderUnavailable)
    ));
    verifier
        .refresh(false)
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(fetches.load(Ordering::SeqCst), 1);
    assert_eq!(verifier.fetch_count(), 1);

    assert!(matches!(
        verifier.refresh(true),
        Err(AuthError::ProviderUnavailable)
    ));
    assert_eq!(fetches.load(Ordering::SeqCst), 2);
    assert_eq!(verifier.fetch_count(), 2);
}
