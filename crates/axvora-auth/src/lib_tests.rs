use super::*;

#[test]
fn bearer_header_is_parsed_strictly() {
    let token = BearerToken::parse("Bearer abc.def.ghi").unwrap_or_else(|error| panic!("{error}"));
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
fn matching_index_prefix_never_substitutes_for_the_full_digest() {
    let key = "test-key-with-shared-prefix";
    let mut other = digest(key.as_bytes());
    other[31] ^= 1;
    let mut authenticator = ApiKeyAuthenticator::new();
    authenticator.records.insert(
        key_prefix(&other),
        vec![ApiKeyRecord {
            digest: other,
            principal: Principal::authenticated("other", AuthenticationMethod::ApiKey),
            active: true,
        }],
    );
    assert!(matches!(
        authenticator.authenticate(key),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(!authenticator.deactivate(key));
    assert!(authenticator.records[&key_prefix(&other)][0].active);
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
    assert!(matches!(
        authenticator.authenticate(key),
        Err(AuthError::InactiveCredential)
    ));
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

#[cfg(all(test, feature = "jwt"))]
mod jwt_tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};

    const TEST_SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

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
    fn hs256_requires_a_key_at_least_as_long_as_the_hash_output() {
        for key in [&b""[..], &TEST_SECRET[..31]] {
            assert!(matches!(
                JwtVerifier::hs256(key),
                Err(AuthError::NotConfigured)
            ));
        }
        assert!(JwtVerifier::hs256(TEST_SECRET).is_ok());
        assert!(JwtVerifier::hs256(b"0123456789abcdef0123456789abcdef-extra").is_ok());
    }

    #[test]
    fn configured_issuer_is_mandatory() -> Result<(), AuthError> {
        let secret = TEST_SECRET;
        let verifier = JwtVerifier::hs256(secret)?
            .require_issuer("https://issuer.test")
            .require_audience(&["axvora-api"]);
        let mut missing = claims(4_102_444_800);
        missing.iss = None;
        assert!(matches!(
            verifier.verify(&token(&missing, secret)),
            Err(AuthError::InvalidCredentials)
        ));
        Ok(())
    }

    #[test]
    fn configured_audience_is_mandatory() -> Result<(), AuthError> {
        let secret = TEST_SECRET;
        let verifier = JwtVerifier::hs256(secret)?
            .require_audience(&["axvora-api"])
            .require_issuer("https://issuer.test");
        let mut missing = claims(4_102_444_800);
        missing.aud = None;
        assert!(matches!(
            verifier.verify(&token(&missing, secret)),
            Err(AuthError::InvalidCredentials)
        ));
        Ok(())
    }

    #[test]
    fn optional_claims_can_be_absent_but_not_before_is_enforced() -> Result<(), AuthError> {
        let secret = TEST_SECRET;
        let verifier = JwtVerifier::hs256(secret)?;
        let mut claims = claims(4_102_444_800);
        claims.iss = None;
        claims.aud = None;
        verifier.verify(&token(&claims, secret))?;
        claims.nbf = Some(claims.exp - 60);
        assert!(matches!(
            verifier.verify(&token(&claims, secret)),
            Err(AuthError::InvalidCredentials)
        ));
        Ok(())
    }

    #[test]
    fn jwt_debug_redacts_registered_and_custom_claims() {
        let claims = claims(4_102_444_800);
        for output in [format!("{claims:?}"), format!("{claims:#?}")] {
            assert!(output.contains("[REDACTED]"));
            for value in [
                "user-1",
                "issuer.test",
                "axvora-api",
                "admin",
                "acme",
                "scope",
                "read",
            ] {
                assert!(!output.contains(value));
            }
        }
    }

    #[test]
    fn verifies_valid_jwt_and_copies_roles() {
        let secret = TEST_SECRET;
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
        let secret = TEST_SECRET;
        let expired = JwtVerifier::hs256(secret).unwrap_or_else(|error| panic!("{error}"));
        let expired_token = token(&claims(1), secret);
        assert!(matches!(
            expired.verify(&expired_token),
            Err(AuthError::InvalidCredentials)
        ));

        let wrong_audience = JwtVerifier::hs256(secret)
            .map(|verifier| verifier.require_audience(&["other-api"]))
            .unwrap_or_else(|error| panic!("{error}"));
        let valid_token = token(&claims(4_102_444_800), secret);
        assert!(wrong_audience.verify(&valid_token).is_err());
    }

    #[test]
    fn rejects_tokens_with_a_different_key() {
        let verifier = JwtVerifier::hs256(TEST_SECRET).unwrap_or_else(|error| panic!("{error}"));
        let token = token(&claims(4_102_444_800), b"abcdef0123456789abcdef0123456789");
        assert!(matches!(
            verifier.verify(&token),
            Err(AuthError::InvalidCredentials)
        ));
    }
}

#[test]
#[ignore = "informational timing: run explicitly with --ignored --nocapture"]
fn api_key_authentication_latency() {
    const KEY: &str = "0123456789abcdef0123456789abcdef";
    let mut authenticator = ApiKeyAuthenticator::new();
    let principal = Principal::authenticated("service", AuthenticationMethod::ApiKey);
    if authenticator.insert(KEY, principal).is_err() {
        panic!("register benchmark key");
    }
    let iterations = 100_000u32;
    let start = std::time::Instant::now();
    for _ in 0..iterations {
        if authenticator.authenticate(KEY).is_err() {
            panic!("benchmark authentication failed");
        }
    }
    let elapsed = start.elapsed();
    println!(
        "api-key authentication: {elapsed:?} for {iterations} ({:?}/op)",
        elapsed / iterations
    );
}
