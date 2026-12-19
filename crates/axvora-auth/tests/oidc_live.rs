#![cfg(feature = "oidc-http")]

use axvora_auth::{OidcHttpClient, OidcVerifier, StaticJwks, TokenVerifier};
use std::net::IpAddr;

fn required_env(name: &str) -> Result<String, &'static str> {
    std::env::var(name).map_err(|_| "required OIDC test environment value is missing or invalid")
}

/// Requires a disposable OIDC provider issuing a token for the configured audience.
#[tokio::test]
#[ignore = "requires a disposable OIDC provider and synthetic access token"]
async fn verifies_discovery_and_provider_signed_token() -> Result<(), Box<dyn std::error::Error>> {
    let issuer = required_env("AXVORA_TEST_OIDC_ISSUER")?;
    let parsed = url::Url::parse(&issuer)?;
    let loopback = parsed
        .host_str()
        .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    if !loopback
        || !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("OIDC test issuer must be a loopback URL without credentials or query".into());
    }
    let audience = required_env("AXVORA_TEST_OIDC_AUDIENCE")?;
    let token = required_env("AXVORA_TEST_OIDC_TOKEN")?;
    let client = OidcHttpClient::new()?
        .with_insecure_loopback()
        .with_expected_issuer(&issuer)?;
    let discovery = client
        .discover(&format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        ))
        .await?;
    assert_eq!(discovery.issuer(), issuer);
    let keys = client.fetch_jwks(discovery.jwks_uri()).await?;
    assert!(!keys.is_empty());

    let verifier = OidcVerifier::new(&issuer, &[&audience], StaticJwks(keys.clone()))?;
    let principal = verifier.verify(&token)?;
    assert!(!principal.subject.is_empty());

    let wrong_audience = OidcVerifier::new(&issuer, &["wrong-audience"], StaticJwks(keys.clone()))?;
    assert!(wrong_audience.verify(&token).is_err());
    let wrong_issuer = OidcVerifier::new("https://wrong.example", &[&audience], StaticJwks(keys))?;
    assert!(wrong_issuer.verify(&token).is_err());

    let (claims, signature) = token.rsplit_once('.').ok_or("invalid token format")?;
    let replacement = if signature.starts_with('A') { "B" } else { "A" };
    let damaged_signature = format!(
        "{replacement}{}",
        signature.get(1..).ok_or("empty signature")?
    );
    assert!(
        verifier
            .verify(&format!("{claims}.{damaged_signature}"))
            .is_err()
    );
    Ok(())
}
