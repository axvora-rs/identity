//! Provider-neutral OIDC Authorization Code Flow orchestration.
//!
//! The caller persists the [`AuthorizationRequest`] correlation values between
//! the redirect and the callback (for example in a short-lived server-side
//! session), then passes them back to [`OidcLogin::complete`]. State and nonce
//! comparisons are constant-time and happen before any token is trusted.

use crate::{
    AuthError, OAuth2Client, Principal, TokenSet, TokenTransport, TokenVerifier,
    oauth2::{AuthorizationRequest, validate_nonce, validate_state},
};

/// A verified login result. The token set is retained for the caller's
/// session/token policy and its debug output is redacted.
#[derive(Clone, Debug)]
pub struct LoginCompletion {
    pub principal: Principal,
    pub tokens: TokenSet,
}

/// Authorization Code Flow with PKCE for one relying party.
pub struct OidcLogin<V> {
    client: OAuth2Client,
    verifier: V,
}

impl<V: TokenVerifier> OidcLogin<V> {
    pub fn new(client: OAuth2Client, verifier: V) -> Self {
        Self { client, verifier }
    }

    /// Generates state, nonce, PKCE verifier/challenge, and the browser URL.
    pub fn start(&self) -> Result<AuthorizationRequest, AuthError> {
        self.client.authorization_request()
    }

    /// Validates the callback correlation values, exchanges the code, and
    /// verifies the ID token (signature, issuer, audience, expiry, nonce).
    pub async fn complete<T: TokenTransport>(
        &self,
        transport: &T,
        code: &str,
        returned_state: Option<&str>,
        expected_state: &str,
        expected_nonce: &str,
        code_verifier: &str,
    ) -> Result<LoginCompletion, AuthError> {
        validate_state(expected_state, returned_state)?;
        let tokens = self.client.exchange(transport, code, code_verifier).await?;
        let id_token = tokens
            .id_token
            .as_deref()
            .ok_or(AuthError::InvalidCredentials)?;
        let principal = self.verifier.verify(id_token)?;
        if !principal.is_authenticated() {
            return Err(AuthError::InvalidCredentials);
        }
        validate_nonce(&principal, expected_nonce)?;
        Ok(LoginCompletion { principal, tokens })
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;

    use super::*;
    use crate::{AuthenticationMethod, oauth2::pkce_verifier};

    struct FixedTransport(&'static str);

    #[async_trait]
    impl TokenTransport for FixedTransport {
        async fn post_form(
            &self,
            _url: &str,
            _body: &str,
            _max_response_bytes: usize,
        ) -> Result<(u16, String), AuthError> {
            Ok((200, self.0.to_owned()))
        }
    }

    struct FixedVerifier(Principal);

    impl TokenVerifier for FixedVerifier {
        fn verify(&self, _token: &str) -> Result<Principal, AuthError> {
            Ok(self.0.clone())
        }
    }

    fn client() -> Result<OAuth2Client, AuthError> {
        OAuth2Client::new(
            "axvora",
            "https://app.example/callback",
            "https://issuer.example/authorize",
            "https://issuer.example/token",
        )
    }

    fn principal(nonce: Option<&str>) -> Principal {
        let mut principal =
            Principal::authenticated("alice", AuthenticationMethod::BearerJwt).with_tenant("acme");
        if let Some(nonce) = nonce {
            principal
                .attributes
                .insert("nonce".to_owned(), serde_json::json!(nonce));
        }
        principal
    }

    const TOKENS: &str = r#"{"access_token":"access","token_type":"Bearer","id_token":"id-token"}"#;

    #[tokio::test]
    async fn completes_a_matching_login() -> Result<(), AuthError> {
        let verifier = FixedVerifier(principal(Some("n-1")));
        let login = OidcLogin::new(client()?, verifier);
        let completion = login
            .complete(
                &FixedTransport(TOKENS),
                "code",
                Some("s-1"),
                "s-1",
                "n-1",
                &pkce_verifier()?,
            )
            .await?;
        assert_eq!(completion.principal.subject, "alice");
        assert_eq!(completion.tokens.id_token.as_deref(), Some("id-token"));
        Ok(())
    }

    #[tokio::test]
    async fn rejects_state_substitution_before_exchange() {
        let verifier = FixedVerifier(principal(Some("n-1")));
        let Ok(client) = client() else {
            panic!("client")
        };
        let login = OidcLogin::new(client, verifier);
        let Ok(verifier_value) = pkce_verifier() else {
            panic!("verifier")
        };
        assert!(matches!(
            login
                .complete(
                    &FixedTransport(TOKENS),
                    "code",
                    Some("attacker-state"),
                    "s-1",
                    "n-1",
                    &verifier_value
                )
                .await,
            Err(AuthError::InvalidCredentials)
        ));
    }

    #[tokio::test]
    async fn rejects_nonce_substitution() {
        let verifier = FixedVerifier(principal(Some("replayed-nonce")));
        let Ok(client) = client() else {
            panic!("client")
        };
        let login = OidcLogin::new(client, verifier);
        let Ok(verifier_value) = pkce_verifier() else {
            panic!("verifier")
        };
        assert!(matches!(
            login
                .complete(
                    &FixedTransport(TOKENS),
                    "code",
                    Some("s-1"),
                    "s-1",
                    "expected-nonce",
                    &verifier_value
                )
                .await,
            Err(AuthError::InvalidCredentials)
        ));
    }

    #[tokio::test]
    async fn rejects_a_missing_id_token() {
        let verifier = FixedVerifier(principal(Some("n-1")));
        let Ok(client) = client() else {
            panic!("client")
        };
        let login = OidcLogin::new(client, verifier);
        let Ok(verifier_value) = pkce_verifier() else {
            panic!("verifier")
        };
        assert!(matches!(
            login
                .complete(
                    &FixedTransport(r#"{"access_token":"access","token_type":"Bearer"}"#),
                    "code",
                    Some("s-1"),
                    "s-1",
                    "n-1",
                    &verifier_value,
                )
                .await,
            Err(AuthError::InvalidCredentials)
        ));
    }

    #[test]
    fn start_generates_distinct_correlation_values() -> Result<(), AuthError> {
        let login = OidcLogin::new(client()?, FixedVerifier(principal(Some("n-1"))));
        let first = login.start()?;
        let second = login.start()?;
        assert_ne!(first.state, second.state);
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.code_verifier, second.code_verifier);
        Ok(())
    }
}
