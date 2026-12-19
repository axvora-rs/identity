#![cfg(feature = "jwt")]

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use axvora_auth::{AuthError, JwkSet, JwksSource, OidcVerifier, TokenVerifier};

struct UnavailableJwks {
    attempts: Arc<AtomicUsize>,
}

impl JwksSource for UnavailableJwks {
    fn fetch(&self) -> Result<JwkSet, AuthError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        Err(AuthError::ProviderUnavailable)
    }
}

#[test]
fn failed_unknown_key_refresh_is_throttled_through_the_public_api() {
    const TOKEN: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6Im1pc3NpbmciLCJ0eXAiOiJKV1QifQ.e30.c2ln";

    let attempts = Arc::new(AtomicUsize::new(0));
    let verifier = OidcVerifier::new(
        "https://issuer.example.test",
        &["axvora-api"],
        UnavailableJwks {
            attempts: Arc::clone(&attempts),
        },
    )
    .unwrap_or_else(|error| panic!("verifier config must be valid: {error}"))
    .with_minimum_refresh_interval(Duration::from_secs(60));

    assert!(matches!(
        verifier.verify(TOKEN),
        Err(AuthError::ProviderUnavailable)
    ));
    assert!(matches!(
        verifier.verify(TOKEN),
        Err(AuthError::ProviderMetadata(_))
    ));
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(verifier.fetch_count(), 1);
}
