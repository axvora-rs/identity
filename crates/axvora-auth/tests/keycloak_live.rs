//! Live Keycloak conformance for discovery, JWKS, and ID-token verification.
//!
//! Requires a disposable Keycloak realm and:
//! `AXVORA_TEST_KEYCLOAK_ISSUER`, `AXVORA_TEST_KEYCLOAK_CLIENT_ID`,
//! `AXVORA_TEST_KEYCLOAK_CLIENT_SECRET`, `AXVORA_TEST_KEYCLOAK_USERNAME`,
//! `AXVORA_TEST_KEYCLOAK_PASSWORD`.

#![cfg(feature = "oidc-http")]

use axvora_auth::{OidcHttpClient, OidcVerifier, StaticJwks, TokenVerifier};

fn setting(name: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(std::env::var(name)?)
}

async fn id_token() -> Result<(String, String), Box<dyn std::error::Error>> {
    let issuer = setting("AXVORA_TEST_KEYCLOAK_ISSUER")?;
    let client_id = setting("AXVORA_TEST_KEYCLOAK_CLIENT_ID")?;
    let client_secret = setting("AXVORA_TEST_KEYCLOAK_CLIENT_SECRET")?;
    let username = setting("AXVORA_TEST_KEYCLOAK_USERNAME")?;
    let password = setting("AXVORA_TEST_KEYCLOAK_PASSWORD")?;

    let http = OidcHttpClient::new()?
        .with_insecure_loopback()
        .with_expected_issuer(&issuer)?;
    let discovery = http
        .discover(&format!("{issuer}/.well-known/openid-configuration"))
        .await?;

    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "password")
        .append_pair("client_id", &client_id)
        .append_pair("client_secret", &client_secret)
        .append_pair("username", &username)
        .append_pair("password", &password)
        .append_pair("scope", "openid")
        .finish();
    let response: serde_json::Value = reqwest::Client::new()
        .post(&discovery.token_endpoint)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let id_token = response["id_token"]
        .as_str()
        .ok_or("token response did not include an id_token")?
        .to_owned();
    Ok((discovery.issuer().to_owned(), id_token))
}

#[tokio::test]
#[ignore = "requires a disposable Keycloak realm and synthetic user"]
async fn keycloak_id_token_is_verified_with_issuer_and_audience()
-> Result<(), Box<dyn std::error::Error>> {
    let client_id = setting("AXVORA_TEST_KEYCLOAK_CLIENT_ID")?;
    let (issuer, id_token) = id_token().await?;
    let http = OidcHttpClient::new()?
        .with_insecure_loopback()
        .with_expected_issuer(&issuer)?;
    let discovery = http
        .discover(&format!("{issuer}/.well-known/openid-configuration"))
        .await?;
    let jwks = http.fetch_jwks(discovery.jwks_uri()).await?;
    let verifier = OidcVerifier::new(discovery.issuer(), &[client_id.as_str()], StaticJwks(jwks))?;
    let principal = verifier.verify(&id_token)?;
    assert!(!principal.subject.is_empty());
    assert_eq!(
        principal
            .attributes
            .get("preferred_username")
            .and_then(|value| value.as_str()),
        Some("alice")
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires a disposable Keycloak realm and synthetic user"]
async fn keycloak_rejects_issuer_and_audience_substitution()
-> Result<(), Box<dyn std::error::Error>> {
    let (issuer, id_token) = id_token().await?;
    let http = OidcHttpClient::new()?
        .with_insecure_loopback()
        .with_expected_issuer(&issuer)?;
    let discovery = http
        .discover(&format!("{issuer}/.well-known/openid-configuration"))
        .await?;
    let jwks = http.fetch_jwks(discovery.jwks_uri()).await?;

    let wrong_issuer = OidcVerifier::new(
        "https://attacker.example",
        &["axvora-test"],
        StaticJwks(jwks.clone()),
    )?;
    assert!(wrong_issuer.verify(&id_token).is_err());

    let wrong_audience =
        OidcVerifier::new(discovery.issuer(), &["another-client"], StaticJwks(jwks))?;
    assert!(wrong_audience.verify(&id_token).is_err());
    Ok(())
}
