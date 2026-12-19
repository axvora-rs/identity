use super::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[test]
fn token_set_debug_redacts_access_refresh_and_id_tokens() {
    let tokens = TokenSet {
        access_token: "access-secret".to_owned(),
        token_type: "Bearer".to_owned(),
        expires_in: Some(300),
        refresh_token: Some("refresh-secret".to_owned()),
        id_token: Some("id-secret".to_owned()),
        scope: Some(vec!["openid".to_owned()]),
    };

    let debug = format!("{tokens:?}");
    assert!(debug.contains("[REDACTED]"));
    for secret in ["access-secret", "refresh-secret", "id-secret"] {
        assert!(!debug.contains(secret));
    }
    assert!(debug.contains("Bearer"));
    assert!(debug.contains("openid"));
}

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
    assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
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

#[test]
fn endpoint_validation_rejects_missing_host_userinfo_and_whitespace() {
    let client = client();
    for bad in [
        "https://",
        "https:///path",
        "https://user:pass@issuer.example.test/token",
        "https://issuer example.test/token",
        "https://issuer.example.test/to ken",
        "https://issuer.example.test/\tpath",
        "",
    ] {
        assert!(
            client.validate_endpoint(bad).is_err(),
            "endpoint should be rejected: {bad:?}"
        );
    }
    assert!(
        client
            .validate_endpoint("https://issuer.example.test/token")
            .is_ok()
    );
}

#[test]
fn endpoint_validation_accepts_bracketed_ipv6_loopback() {
    let client = OAuth2Client::new(
        "client",
        "http://[::1]/callback",
        "http://[::1]/authorize",
        "http://[::1]/token",
    )
    .and_then(|client| client.with_insecure_loopback().authorization_request());
    assert!(client.is_ok());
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
        let form = decode_form(std::str::from_utf8(&body).unwrap_or_default())
            .unwrap_or_else(|| panic!("token request form should be valid"));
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
        async fn post_form(
            &self,
            _url: &str,
            body: &str,
            max_response_bytes: usize,
        ) -> Result<(u16, String), AuthError> {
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
                .take(max_response_bytes as u64 + 1)
                .read_to_string(&mut response)
                .await
                .map_err(|_| AuthError::NotConfigured)?;
            if response.len() > max_response_bytes {
                return Err(AuthError::ProviderMetadata(
                    "token endpoint response exceeded the size limit".to_owned(),
                ));
            }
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
        async fn post_form(
            &self,
            _url: &str,
            _body: &str,
            max_response_bytes: usize,
        ) -> Result<(u16, String), AuthError> {
            if self.body.len() > max_response_bytes {
                return Err(AuthError::ProviderMetadata(
                    "token endpoint response exceeded the size limit".to_owned(),
                ));
            }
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
    assert!(
        matches!(&error, Err(AuthError::ProviderMetadata(message)) if message == "code expired")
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
    assert!(matches!(error, Err(AuthError::InvalidCredentials)));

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
    assert!(matches!(error, Err(AuthError::InvalidCredentials)));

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
    assert!(matches!(error, Err(AuthError::MalformedCredentials)));
}

#[test]
fn state_and_nonce_are_compared_exactly() {
    assert!(validate_state("abc", Some("abc")).is_ok());
    for bad in ["xbc", "ab", "abcd", "aé"] {
        assert!(matches!(
            validate_state("abc", Some(bad)),
            Err(AuthError::InvalidCredentials)
        ));
    }
    assert!(matches!(
        validate_state("abc", Some("abd")),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        validate_state("abc", None),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        validate_state("", Some("")),
        Err(AuthError::InvalidCredentials)
    ));

    let mut principal = crate::Principal::anonymous();
    principal
        .attributes
        .insert("nonce".to_owned(), serde_json::json!("n-1"));
    assert!(validate_nonce(&principal, "n-1").is_ok());
    assert!(matches!(
        validate_nonce(&principal, "n-2"),
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        validate_nonce(&crate::Principal::anonymous(), "n-1"),
        Err(AuthError::InvalidCredentials)
    ));
}
