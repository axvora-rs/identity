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

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::AuthError;

/// Transport used to post the token request.
///
/// Implementations return the HTTP status and the response body. They must not
/// follow redirects blindly or retry non-idempotent code exchanges.
#[async_trait]
pub trait TokenTransport: Send + Sync {
    async fn post_form(&self, url: &str, body: &str) -> Result<(u16, String), AuthError>;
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
            .field("url", &self.url)
            .field("state", &self.state)
            .field("nonce", &self.nonce)
            .field("code_verifier", &"[REDACTED]")
            .field("code_challenge", &self.code_challenge)
            .finish()
    }
}

/// Tokens returned by the token endpoint.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TokenSet {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: Option<u64>,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub scope: Option<Vec<String>>,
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
            .field("redirect_uri", &self.redirect_uri)
            .field("authorization_endpoint", &self.authorization_endpoint)
            .field("token_endpoint", &self.token_endpoint)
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
        let (scheme, rest) = value.split_once("://").ok_or(AuthError::NotConfigured)?;
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let host = host.split('@').next_back().unwrap_or(host);
        let hostname = host.split(':').next().unwrap_or(host);
        let loopback = matches!(hostname, "127.0.0.1" | "::1" | "[::1]" | "localhost");
        match scheme {
            "https" => Ok(()),
            "http" if loopback && self.allow_insecure_loopback => Ok(()),
            _ => Err(AuthError::NotConfigured),
        }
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
        let (status, response) = transport.post_form(&self.token_endpoint, &body).await?;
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

/// Validates the `state` returned on the callback.
pub fn validate_state(expected: &str, returned: Option<&str>) -> Result<(), AuthError> {
    match returned {
        Some(returned) if !expected.is_empty() && constant_time_eq(expected, returned) => Ok(()),
        _ => Err(AuthError::InvalidCredentials),
    }
}

/// Validates the `nonce` claim of a verified ID token.
///
/// The OIDC verifier stores unrecognized claims as principal attributes, so
/// the `nonce` claim is read from there. A missing nonce is rejected.
pub fn validate_nonce(principal: &crate::Principal, expected: &str) -> Result<(), AuthError> {
    let actual = principal
        .attributes
        .get("nonce")
        .and_then(|value| value.as_str())
        .ok_or(AuthError::InvalidCredentials)?;
    if expected.is_empty() || !constant_time_eq(expected, actual) {
        return Err(AuthError::InvalidCredentials);
    }
    Ok(())
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |accumulator, (a, b)| accumulator | (a ^ b))
        == 0
}

/// 32 bytes from the OS CSPRNG as unpadded base64url.
fn random_token() -> Result<String, AuthError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| AuthError::NotConfigured)?;
    Ok(base64url(&bytes))
}

/// Generates a valid PKCE code verifier.
pub fn pkce_verifier() -> Result<String, AuthError> {
    random_token()
}

/// Computes the `S256` challenge: base64url(SHA-256(verifier)) without padding.
pub fn pkce_challenge(verifier: &str) -> String {
    base64url(&Sha256::digest(verifier.as_bytes()))
}

fn validate_verifier(verifier: &str) -> Result<(), AuthError> {
    if !(43..=128).contains(&verifier.len())
        || !verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(AuthError::MalformedCredentials);
    }
    Ok(())
}

/// Unpadded base64url per RFC 4648 §5.
pub fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        encoded.push(char::from(ALPHABET[((triple >> 18) & 0x3f) as usize]));
        encoded.push(char::from(ALPHABET[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            encoded.push(char::from(ALPHABET[((triple >> 6) & 0x3f) as usize]));
        }
        if chunk.len() > 2 {
            encoded.push(char::from(ALPHABET[(triple & 0x3f) as usize]));
        }
    }
    encoded
}

/// RFC 3986 percent-encoding for query components.
pub fn encode_component(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(char::from(byte));
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

fn encode_pairs(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .map(|(name, value)| format!("{}={}", encode_component(name), encode_component(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Parses a form-encoded token request body (used by transports and tests).
pub fn decode_form(body: &str) -> BTreeMap<String, String> {
    let mut decoded = BTreeMap::new();
    for pair in body.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        decoded.insert(percent_decode(name), percent_decode(value));
    }
    decoded
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("00");
                decoded.push(u8::from_str_radix(hex, 16).unwrap_or(0));
                index += 3;
            }
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    /// RFC 7636 Appendix B official vector.
    #[test]
    fn pkce_challenge_matches_the_rfc_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            pkce_challenge(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn base64url_matches_rfc_4648_vectors() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(b"foob"), "Zm9vYg");
        assert_eq!(base64url(b"fooba"), "Zm9vYmE");
        assert_eq!(base64url(b"foobar"), "Zm9vYmFy");
    }

    fn client() -> OAuth2Client {
        OAuth2Client::new(
            "axvora-web",
            "https://app.example.test/callback",
            "https://issuer.example.test/authorize",
            "https://issuer.example.test/token",
        )
        .unwrap_or_else(|error| panic!("{error}"))
        .with_scope("openid")
        .with_scope("profile")
    }

    #[test]
    fn authorization_url_contains_pkce_state_and_nonce() {
        let request = client()
            .authorization_request()
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(
            request
                .url
                .starts_with("https://issuer.example.test/authorize?")
        );
        assert!(request.url.contains("response_type=code"));
        assert!(request.url.contains("client_id=axvora-web"));
        assert!(
            request
                .url
                .contains("redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback")
        );
        assert!(request.url.contains("code_challenge_method=S256"));
        assert!(request.url.contains(&format!("state={}", request.state)));
        assert!(request.url.contains(&format!("nonce={}", request.nonce)));
        assert!(request.url.contains("scope=openid%20profile"));
        assert_eq!(request.code_verifier.len(), 43);
        assert_eq!(
            request.code_challenge,
            pkce_challenge(&request.code_verifier)
        );

        let second = client()
            .authorization_request()
            .unwrap_or_else(|error| panic!("{error}"));
        assert_ne!(request.state, second.state);
        assert_ne!(request.nonce, second.nonce);
        assert_ne!(request.code_verifier, second.code_verifier);
        assert!(!format!("{request:?}").contains(&request.code_verifier));
    }

    #[test]
    fn rejects_insecure_or_malformed_endpoints() {
        let insecure = |authorize: &str, token: &str, redirect: &str| {
            OAuth2Client::new("client", redirect, authorize, token)
                .and_then(|client| client.authorization_request())
        };
        assert!(
            insecure(
                "http://issuer.example.test/authorize",
                "https://issuer.example.test/token",
                "https://app.example.test/callback",
            )
            .is_err()
        );
        assert!(
            insecure(
                "https://issuer.example.test/authorize",
                "https://issuer.example.test/token",
                "not-a-url",
            )
            .is_err()
        );
        assert!(
            insecure(
                "http://127.0.0.1:8080/authorize",
                "http://127.0.0.1:8080/token",
                "http://127.0.0.1:8080/callback",
            )
            .is_err()
        );
        assert!(
            OAuth2Client::new(
                "",
                "https://app.example.test/callback",
                "https://issuer.example.test/authorize",
                "https://issuer.example.test/token",
            )
            .is_err()
        );
        // An explicit loopback opt-in accepts plain HTTP.
        assert!(
            OAuth2Client::new(
                "client",
                "http://127.0.0.1:8080/callback",
                "http://127.0.0.1:8080/authorize",
                "http://127.0.0.1:8080/token",
            )
            .and_then(|client| client.with_insecure_loopback().authorization_request())
            .is_ok()
        );
    }

    /// Writes a minimal HTTP/1.1 response.
    async fn respond(
        stream: &mut tokio::net::tcp::OwnedWriteHalf,
        status: &str,
        body: &str,
    ) -> std::io::Result<()> {
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await
    }

    #[tokio::test]
    async fn exchanges_code_against_a_mock_token_endpoint() {
        let pkce = pkce_verifier().unwrap_or_else(|error| panic!("{error}"));
        let expected_verifier = pkce.clone();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|error| panic!("{error}"))
            .port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .unwrap_or_else(|error| panic!("{error}"));
            let (read_half, mut stream) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let mut request_line = String::new();
            reader
                .read_line(&mut request_line)
                .await
                .unwrap_or_else(|error| panic!("{error}"));
            assert_eq!(request_line.trim(), "POST /token HTTP/1.1");
            let mut content_length = 0usize;
            let mut content_type = String::new();
            loop {
                let mut header = String::new();
                reader
                    .read_line(&mut header)
                    .await
                    .unwrap_or_else(|error| panic!("{error}"));
                let header = header.trim_end();
                if header.is_empty() {
                    break;
                }
                if let Some((name, value)) = header.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = value.trim().parse().unwrap_or(0);
                    }
                    if name.eq_ignore_ascii_case("content-type") {
                        content_type = value.trim().to_owned();
                    }
                }
            }
            assert_eq!(content_type, "application/x-www-form-urlencoded");
            let mut body = vec![0u8; content_length];
            reader
                .read_exact(&mut body)
                .await
                .unwrap_or_else(|error| panic!("{error}"));
            let form = decode_form(std::str::from_utf8(&body).unwrap_or_default());
            assert_eq!(
                form.get("grant_type").map(String::as_str),
                Some("authorization_code")
            );
            assert_eq!(form.get("code").map(String::as_str), Some("auth-code-123"));
            assert_eq!(
                form.get("client_id").map(String::as_str),
                Some("axvora-web")
            );
            assert_eq!(form.get("client_secret").map(String::as_str), Some("shhh"));
            assert_eq!(
                form.get("code_verifier").map(String::as_str),
                Some(pkce.as_str())
            );
            assert_eq!(
                form.get("redirect_uri").map(String::as_str),
                Some("http://127.0.0.1/callback")
            );
            respond(
                &mut stream,
                "200 OK",
                r#"{"access_token":"access-1","token_type":"Bearer","expires_in":300,"refresh_token":"refresh-1","id_token":"id-1","scope":"openid profile"}"#,
            )
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        });
        let client = OAuth2Client::new(
            "axvora-web",
            "http://127.0.0.1/callback",
            format!("http://127.0.0.1:{port}/authorize"),
            format!("http://127.0.0.1:{port}/token"),
        )
        .unwrap_or_else(|error| panic!("{error}"))
        .with_client_secret("shhh")
        .with_insecure_loopback();

        struct LoopbackTransport {
            port: u16,
        }

        #[async_trait]
        impl TokenTransport for LoopbackTransport {
            async fn post_form(&self, _url: &str, body: &str) -> Result<(u16, String), AuthError> {
                use tokio::io::AsyncWriteExt as _;
                let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", self.port))
                    .await
                    .map_err(|_| AuthError::NotConfigured)?;
                let request = format!(
                    "POST /token HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream
                    .write_all(request.as_bytes())
                    .await
                    .map_err(|_| AuthError::NotConfigured)?;
                let mut response = String::new();
                use tokio::io::AsyncReadExt as _;
                stream
                    .read_to_string(&mut response)
                    .await
                    .map_err(|_| AuthError::NotConfigured)?;
                let (head, body) = response
                    .split_once("\r\n\r\n")
                    .ok_or(AuthError::NotConfigured)?;
                let status = head
                    .split_whitespace()
                    .nth(1)
                    .and_then(|code| code.parse().ok())
                    .ok_or(AuthError::NotConfigured)?;
                Ok((status, body.to_owned()))
            }
        }

        let tokens = client
            .exchange(
                &LoopbackTransport { port },
                "auth-code-123",
                &expected_verifier,
            )
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        server.await.unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(tokens.access_token, "access-1");
        assert_eq!(tokens.token_type, "Bearer");
        assert_eq!(tokens.expires_in, Some(300));
        assert_eq!(tokens.refresh_token.as_deref(), Some("refresh-1"));
        assert_eq!(tokens.id_token.as_deref(), Some("id-1"));
        assert_eq!(
            tokens.scope,
            Some(vec!["openid".to_owned(), "profile".to_owned()])
        );
    }

    #[tokio::test]
    async fn rejects_error_responses_and_invalid_tokens() {
        struct FixedTransport {
            status: u16,
            body: &'static str,
        }

        #[async_trait]
        impl TokenTransport for FixedTransport {
            async fn post_form(&self, _url: &str, _body: &str) -> Result<(u16, String), AuthError> {
                Ok((self.status, self.body.to_owned()))
            }
        }

        let verifier = pkce_verifier().unwrap_or_else(|error| panic!("{error}"));
        let error = client()
            .exchange(
                &FixedTransport {
                    status: 400,
                    body: r#"{"error":"invalid_grant","error_description":"code expired"}"#,
                },
                "code",
                &verifier,
            )
            .await;
        assert_eq!(
            error,
            Err(AuthError::ProviderMetadata("code expired".to_owned()))
        );

        let error = client()
            .exchange(
                &FixedTransport {
                    status: 200,
                    body: r#"{"access_token":"a","token_type":"MAC"}"#,
                },
                "code",
                &verifier,
            )
            .await;
        assert_eq!(error, Err(AuthError::InvalidCredentials));

        let error = client()
            .exchange(
                &FixedTransport {
                    status: 200,
                    body: r#"{"token_type":"Bearer"}"#,
                },
                "code",
                &verifier,
            )
            .await;
        assert_eq!(error, Err(AuthError::InvalidCredentials));

        let error = client()
            .exchange(
                &FixedTransport {
                    status: 200,
                    body: "not-json",
                },
                "code",
                &verifier,
            )
            .await;
        assert!(matches!(error, Err(AuthError::ProviderMetadata(_))));

        let error = client()
            .exchange(
                &FixedTransport {
                    status: 200,
                    body: r#"{"access_token":"a","token_type":"Bearer"}"#,
                },
                "code",
                "too-short",
            )
            .await;
        assert_eq!(error, Err(AuthError::MalformedCredentials));
    }

    #[test]
    fn state_and_nonce_are_compared_exactly() {
        assert!(validate_state("abc", Some("abc")).is_ok());
        assert_eq!(
            validate_state("abc", Some("abd")),
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            validate_state("abc", None),
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            validate_state("", Some("")),
            Err(AuthError::InvalidCredentials)
        );

        let mut principal = crate::Principal::anonymous();
        principal
            .attributes
            .insert("nonce".to_owned(), serde_json::json!("n-1"));
        assert!(validate_nonce(&principal, "n-1").is_ok());
        assert_eq!(
            validate_nonce(&principal, "n-2"),
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            validate_nonce(&crate::Principal::anonymous(), "n-1"),
            Err(AuthError::InvalidCredentials)
        );
    }
}
