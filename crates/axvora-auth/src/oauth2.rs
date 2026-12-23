//! OAuth2 / OpenID Connect authorization-code flow with PKCE (RFC 7636).
//!
//! The flow has three steps:
//!
//! 1. [`OAuth2Client::authorization_request`] generates a state, nonce, and
//!    PKCE verifier, and builds the browser authorization URL.
//! 2. After the provider redirects back, the state is checked with
//!    [`validate_state`] before the code is used.
//! 3. [`OAuth2Client::exchange`] posts the code and verifier to the token
//!    endpoint and parses the token set. The ID token must then be verified by
//!    `OidcVerifier` and its `nonce` claim checked with
//!    [`validate_nonce`].
//!
//! Like the rest of this crate, no HTTP client is included: the caller
//! supplies a [`TokenTransport`]. Endpoints must be HTTPS; plain HTTP is only
//! accepted for loopback hosts when explicitly allowed, which keeps local
//! tests possible without weakening production defaults.
//!
//! Security properties:
//!
//! - PKCE `S256` is mandatory; the `plain` method is never offered.
//! - The code verifier is 43 unreserved characters derived from 32 bytes of
//!   OS CSPRNG output, and is validated again before the exchange.
//! - The client secret never appears in the authorization URL or in `Debug`
//!   output.
//! - Token responses without a bearer `access_token` are rejected.

use async_trait::async_trait;
use serde::Deserialize;

use crate::AuthError;

const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;

/// Transport used to post the token request.
///
/// Implementations return the HTTP status and the response body. They must
/// enforce `max_response_bytes` while reading the body, and must not follow
/// redirects blindly or retry non-idempotent code exchanges.
#[async_trait]
pub trait TokenTransport: Send + Sync {
    async fn post_form(
        &self,
        url: &str,
        body: &str,
        max_response_bytes: usize,
    ) -> Result<(u16, String), AuthError>;
}

/// Parameters generated for one authorization attempt.
#[derive(Clone)]
pub struct AuthorizationRequest {
    /// Browser URL to redirect the user to.
    pub url: String,
    /// Opaque anti-CSRF value to compare on the callback.
    pub state: String,
    /// Binds the ID token to this attempt.
    pub nonce: String,
    /// Secret kept by the client and sent with the code exchange.
    pub code_verifier: String,
    /// `S256` challenge sent in the authorization URL.
    pub code_challenge: String,
}

impl std::fmt::Debug for AuthorizationRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthorizationRequest")
            // The URL contains state, nonce, and the PKCE challenge. Keep all
            // authorization-attempt correlation values out of logs.
            .field("url", &"[REDACTED]")
            .field("state", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .field("code_verifier", &"[REDACTED]")
            .field("code_challenge", &"[REDACTED]")
            .finish()
    }
}

/// Tokens returned by the token endpoint.
#[derive(Clone, Default, PartialEq)]
pub struct TokenSet {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: Option<u64>,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub scope: Option<Vec<String>>,
}

impl std::fmt::Debug for TokenSet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TokenSet")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field("scope", &self.scope)
            .finish()
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: Option<String>,
    token_type: Option<String>,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
    id_token: Option<String>,
    scope: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// OAuth2 client settings for one relying party.
#[derive(Clone)]
pub struct OAuth2Client {
    client_id: String,
    client_secret: Option<String>,
    redirect_uri: String,
    authorization_endpoint: String,
    token_endpoint: String,
    scopes: Vec<String>,
    allow_insecure_loopback: bool,
}

impl std::fmt::Debug for OAuth2Client {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OAuth2Client")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("redirect_uri", &"[REDACTED]")
            .field("authorization_endpoint", &"[REDACTED]")
            .field("token_endpoint", &"[REDACTED]")
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl OAuth2Client {
    /// Creates a client. Both endpoints and the redirect URI must be HTTPS.
    pub fn new(
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
        authorization_endpoint: impl Into<String>,
        token_endpoint: impl Into<String>,
    ) -> Result<Self, AuthError> {
        let client_id = client_id.into();
        if client_id.is_empty() {
            return Err(AuthError::NotConfigured);
        }
        Ok(Self {
            client_id,
            client_secret: None,
            redirect_uri: redirect_uri.into(),
            authorization_endpoint: authorization_endpoint.into(),
            token_endpoint: token_endpoint.into(),
            scopes: Vec::new(),
            allow_insecure_loopback: false,
        })
    }

    /// Sets the secret for a confidential client (sent in the token request).
    pub fn with_client_secret(mut self, secret: impl Into<String>) -> Self {
        self.client_secret = Some(secret.into());
        self
    }

    /// Adds a requested scope.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scopes.push(scope.into());
        self
    }

    /// Allows plain HTTP for loopback endpoints. Only intended for tests.
    pub fn with_insecure_loopback(mut self) -> Self {
        self.allow_insecure_loopback = true;
        self
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    fn validate_endpoint(&self, value: &str) -> Result<(), AuthError> {
        validate_endpoint(value, self.allow_insecure_loopback)
    }

    /// Generates fresh state, nonce, and PKCE values and builds the
    /// authorization URL.
    pub fn authorization_request(&self) -> Result<AuthorizationRequest, AuthError> {
        self.validate_endpoint(&self.authorization_endpoint)?;
        self.validate_endpoint(&self.redirect_uri)?;
        let state = random_token()?;
        let nonce = random_token()?;
        let code_verifier = pkce_verifier()?;
        let code_challenge = pkce_challenge(&code_verifier);
        let mut parameters = vec![
            ("response_type", "code".to_owned()),
            ("client_id", self.client_id.clone()),
            ("redirect_uri", self.redirect_uri.clone()),
            ("state", state.clone()),
            ("nonce", nonce.clone()),
            ("code_challenge", code_challenge.clone()),
            ("code_challenge_method", "S256".to_owned()),
        ];
        if !self.scopes.is_empty() {
            parameters.push(("scope", self.scopes.join(" ")));
        }
        let separator = if self.authorization_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        let url = format!(
            "{}{separator}{}",
            self.authorization_endpoint,
            encode_pairs(&parameters)
        );
        Ok(AuthorizationRequest {
            url,
            state,
            nonce,
            code_verifier,
            code_challenge,
        })
    }

    /// Exchanges an authorization code for tokens.
    ///
    /// The verifier must be the one generated with the matching authorization
    /// request; it is re-validated here so a corrupted value never leaves the
    /// process.
    pub async fn exchange<T: TokenTransport>(
        &self,
        transport: &T,
        code: &str,
        code_verifier: &str,
    ) -> Result<TokenSet, AuthError> {
        self.validate_endpoint(&self.token_endpoint)?;
        self.validate_endpoint(&self.redirect_uri)?;
        if code.is_empty() {
            return Err(AuthError::MissingCredentials);
        }
        validate_verifier(code_verifier)?;
        let mut parameters = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.to_owned()),
            ("redirect_uri", self.redirect_uri.clone()),
            ("client_id", self.client_id.clone()),
            ("code_verifier", code_verifier.to_owned()),
        ];
        if let Some(secret) = &self.client_secret {
            parameters.push(("client_secret", secret.clone()));
        }
        let body = encode_pairs(&parameters);
        let (status, response) = transport
            .post_form(&self.token_endpoint, &body, MAX_TOKEN_RESPONSE_BYTES)
            .await?;
        if response.len() > MAX_TOKEN_RESPONSE_BYTES {
            return Err(AuthError::ProviderMetadata(
                "token endpoint response exceeded the size limit".to_owned(),
            ));
        }
        let parsed: TokenResponse = serde_json::from_str(&response).map_err(|_| {
            AuthError::ProviderMetadata("token endpoint returned invalid JSON".to_owned())
        })?;
        if let Some(error) = parsed.error {
            return Err(AuthError::ProviderMetadata(
                parsed.error_description.unwrap_or(error),
            ));
        }
        if !(200..300).contains(&status) {
            return Err(AuthError::ProviderMetadata(format!(
                "token endpoint returned HTTP {status}"
            )));
        }
        let access_token = parsed
            .access_token
            .filter(|token| !token.is_empty())
            .ok_or(AuthError::InvalidCredentials)?;
        let token_type = parsed.token_type.unwrap_or_default();
        if !token_type.eq_ignore_ascii_case("bearer") {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(TokenSet {
            access_token,
            token_type,
            expires_in: parsed.expires_in,
            refresh_token: parsed.refresh_token,
            id_token: parsed.id_token,
            scope: parsed
                .scope
                .map(|scope| scope.split_whitespace().map(str::to_owned).collect()),
        })
    }
}

#[async_trait]
impl<T: TokenTransport + ?Sized> TokenTransport for std::sync::Arc<T> {
    async fn post_form(
        &self,
        url: &str,
        body: &str,
        max_response_bytes: usize,
    ) -> Result<(u16, String), AuthError> {
        (**self).post_form(url, body, max_response_bytes).await
    }
}

mod encoding;

/// Validates an OAuth2/OIDC endpoint URL.
///
/// HTTPS is required except for loopback HTTP when explicitly allowed.
pub(crate) fn validate_endpoint(
    value: &str,
    allow_insecure_loopback: bool,
) -> Result<(), AuthError> {
    if value.is_empty()
        || value.contains('#')
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AuthError::NotConfigured);
    }
    let (scheme, rest) = value.split_once("://").ok_or(AuthError::NotConfigured)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // Endpoints never carry embedded credentials, and an empty authority is
    // not a valid URL.
    if authority.is_empty() || authority.contains('@') {
        return Err(AuthError::NotConfigured);
    }
    let host = endpoint_host(authority).ok_or(AuthError::NotConfigured)?;
    let loopback = matches!(host, "127.0.0.1" | "::1" | "localhost");
    match scheme {
        "https" => Ok(()),
        "http" if loopback && allow_insecure_loopback => Ok(()),
        _ => Err(AuthError::NotConfigured),
    }
}

#[cfg(test)]
pub(crate) use encoding::decode_form;
pub use encoding::{
    base64url, encode_component, pkce_challenge, pkce_verifier, validate_nonce, validate_state,
};
#[allow(unused_imports)]
use encoding::{encode_pairs, endpoint_host, random_token, validate_verifier};

#[cfg(test)]
#[path = "oauth2_tests.rs"]
mod tests;
