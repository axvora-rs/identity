#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

#[test]
fn timeout_is_configurable_and_clamped() {
    let client = OidcHttpClient::new().expect("client");
    assert_eq!(client.timeout(), DEFAULT_HTTP_TIMEOUT);

    let clamped_low = client
        .clone()
        .with_timeout(Duration::from_millis(1))
        .expect("client");
    assert_eq!(clamped_low.timeout(), MIN_HTTP_TIMEOUT);

    let clamped_high = client
        .clone()
        .with_timeout(Duration::from_secs(3600))
        .expect("client");
    assert_eq!(clamped_high.timeout(), MAX_HTTP_TIMEOUT);

    let exact = client
        .with_timeout(Duration::from_secs(30))
        .expect("client");
    assert_eq!(exact.timeout(), Duration::from_secs(30));
}

#[test]
fn rejects_non_https_remote_endpoints() {
    let client = OidcHttpClient::new().expect("client");
    assert!(
        client
            .validate_endpoint("http://example.com/.well-known/openid-configuration")
            .is_err()
    );
    assert!(client.validate_endpoint("ftp://example.com").is_err());
}

#[test]
fn allows_loopback_http_only_when_opted_in() {
    let client = OidcHttpClient::new().expect("client");
    assert!(
        client
            .validate_endpoint("http://127.0.0.1:8080/.well-known/openid-configuration")
            .is_err()
    );
    let client = client
        .with_insecure_loopback()
        .with_expected_issuer("http://127.0.0.1:8080/")
        .expect("issuer");
    assert!(
        client
            .validate_endpoint("http://127.0.0.1:8080/.well-known/openid-configuration")
            .is_ok()
    );
    assert!(
        client
            .validate_endpoint("http://localhost:8080/.well-known/openid-configuration")
            .is_err()
    );
    assert!(
        client
            .validate_endpoint("http://example.com/.well-known/openid-configuration")
            .is_err()
    );
}

#[test]
fn rejects_fetching_from_non_https_remote() {
    let client = OidcHttpClient::new().expect("client");
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let err = rt
        .block_on(client.fetch_jwks("http://example.com/jwks"))
        .unwrap_err();
    assert!(matches!(err, AuthError::ProviderMetadata(_)));
}

#[test]
fn accepts_https_endpoints() {
    let client = OidcHttpClient::new()
        .expect("client")
        .with_expected_issuer("https://issuer.example/")
        .expect("issuer");
    assert!(
        client
            .validate_endpoint("https://issuer.example/.well-known/openid-configuration")
            .is_ok()
    );
    assert!(
        client
            .validate_endpoint("https://issuer.example/jwks")
            .is_ok()
    );
}

#[test]
fn rejects_endpoints_with_embedded_credentials() {
    let client = OidcHttpClient::new().expect("client");
    assert!(
        client
            .validate_endpoint("https://user:secret@issuer.example/jwks")
            .is_err()
    );
}

#[test]
fn allows_cross_origin_only_after_explicit_opt_in() {
    let client = OidcHttpClient::new()
        .expect("client")
        .with_expected_issuer("https://issuer.example/")
        .expect("issuer");
    assert!(
        client
            .validate_endpoint("https://keys.example/jwks")
            .is_err()
    );
    let client = client
        .with_allowed_origin("https://keys.example")
        .expect("allowed origin");
    assert!(
        client
            .validate_endpoint("https://keys.example/jwks")
            .is_ok()
    );
    assert!(
        client
            .validate_endpoint("https://keys.example:8443/jwks")
            .is_err()
    );
    assert!(
        client
            .with_allowed_origin("https://keys.example/path")
            .is_err()
    );
}

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

async fn read_http_request(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
    let mut req = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.unwrap_or_default();
        if n == 0 {
            break;
        }
        req.push_str(&line);
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    req
}

async fn write_response(writer: &mut tokio::net::tcp::OwnedWriteHalf, status: u16, body: &str) {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    writer
        .write_all(resp.as_bytes())
        .await
        .expect("write response");
    writer.flush().await.expect("flush response");
}

#[tokio::test]
async fn discover_and_fetch_jwks_from_loopback_mock() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let disc_url = format!("http://127.0.0.1:{port}/.well-known/openid-configuration");
    let jwks_url = format!("http://127.0.0.1:{port}/jwks");

    let disc_body = format!(
        r#"{{"issuer":"http://127.0.0.1:{port}/","authorization_endpoint":"http://127.0.0.1:{port}/auth","token_endpoint":"http://127.0.0.1:{port}/token","jwks_uri":"{jwks_url}"}}"#
    );
    let jwks_body =
        r#"{"keys":[{"kty":"RSA","kid":"k1","use":"sig","alg":"RS256","n":"AQAB","e":"AQAB"}]}"#
            .to_string();

    let server = tokio::spawn(async move {
        let (stream, _) = listener
            .accept()
            .await
            .expect("accept discovery connection");
        let (read_half, mut writer) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let _req = read_http_request(&mut reader).await;
        write_response(&mut writer, 200, &disc_body).await;
        drop(writer);
        drop(reader);

        let (stream, _) = listener.accept().await.expect("accept jwks connection");
        let (read_half, mut writer) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let _req = read_http_request(&mut reader).await;
        write_response(&mut writer, 200, &jwks_body).await;
    });

    let client = OidcHttpClient::new()
        .expect("client")
        .with_insecure_loopback()
        .with_expected_issuer(&format!("http://127.0.0.1:{port}/"))
        .expect("issuer");
    let disc = client.discover(&disc_url).await.expect("discover");
    assert_eq!(disc.issuer(), format!("http://127.0.0.1:{port}/"));
    assert_eq!(disc.jwks_uri(), jwks_url);

    let jwks = client
        .fetch_jwks(disc.jwks_uri())
        .await
        .expect("fetch jwks");
    assert_eq!(jwks.len(), 1);
    server.await.expect("server task");
}

#[tokio::test]
async fn fetch_jwks_rejects_non_success_status() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let jwks_url = format!("http://127.0.0.1:{port}/jwks");

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept connection");
        let (read_half, mut writer) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let _req = read_http_request(&mut reader).await;
        write_response(&mut writer, 404, "not found").await;
    });

    let client = OidcHttpClient::new()
        .expect("client")
        .with_insecure_loopback()
        .with_expected_issuer(&format!("http://127.0.0.1:{port}/"))
        .expect("issuer");
    let err = client
        .fetch_jwks(&jwks_url)
        .await
        .expect_err("expected error");
    match err {
        AuthError::ProviderMetadata(msg) => assert!(msg.contains("404")),
        other => panic!("expected ProviderMetadata, got {other:?}"),
    }
    server.await.expect("server task");
}

#[tokio::test]
async fn discover_rejects_invalid_json() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let disc_url = format!("http://127.0.0.1:{port}/.well-known/openid-configuration");

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept connection");
        let (read_half, mut writer) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let _req = read_http_request(&mut reader).await;
        write_response(&mut writer, 200, "not-json").await;
    });

    let client = OidcHttpClient::new()
        .expect("client")
        .with_insecure_loopback()
        .with_expected_issuer(&format!("http://127.0.0.1:{port}/"))
        .expect("issuer");
    let err = client
        .discover(&disc_url)
        .await
        .expect_err("expected error");
    assert!(matches!(err, AuthError::ProviderMetadata(_)));
    server.await.expect("server task");
}

#[tokio::test]
async fn discover_rejects_issuer_mismatch() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let disc_url = format!("http://127.0.0.1:{port}/.well-known/openid-configuration");
    let body = format!(
        r#"{{"issuer":"http://attacker.example/","authorization_endpoint":"http://127.0.0.1:{port}/auth","token_endpoint":"http://127.0.0.1:{port}/token","jwks_uri":"http://127.0.0.1:{port}/jwks"}}"#
    );

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept connection");
        let (read_half, mut writer) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let _req = read_http_request(&mut reader).await;
        write_response(&mut writer, 200, &body).await;
    });

    let client = OidcHttpClient::new()
        .expect("client")
        .with_insecure_loopback()
        .with_expected_issuer(&format!("http://127.0.0.1:{port}/"))
        .expect("issuer");
    let error = client
        .discover(&disc_url)
        .await
        .expect_err("mismatched issuer must be rejected");
    assert!(
        matches!(error, AuthError::ProviderMetadata(message) if message.contains("does not match"))
    );
    server.await.expect("server task");
}

#[tokio::test]
async fn discover_requires_expected_issuer_before_fetching() {
    let client = OidcHttpClient::new().expect("client");
    let error = client
        .discover("https://issuer.example/.well-known/openid-configuration")
        .await
        .expect_err("expected issuer must be configured");
    assert!(
        matches!(error, AuthError::ProviderMetadata(message) if message.contains("expected issuer"))
    );
}

#[tokio::test]
async fn fetch_jwks_rejects_invalid_json() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let jwks_url = format!("http://127.0.0.1:{port}/jwks");

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept connection");
        let (read_half, mut writer) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let _req = read_http_request(&mut reader).await;
        write_response(&mut writer, 200, "not-json").await;
    });

    let client = OidcHttpClient::new()
        .expect("client")
        .with_insecure_loopback()
        .with_expected_issuer(&format!("http://127.0.0.1:{port}/"))
        .expect("issuer");
    let err = client
        .fetch_jwks(&jwks_url)
        .await
        .expect_err("expected error");
    assert!(matches!(err, AuthError::ProviderMetadata(_)));
    server.await.expect("server task");
}

#[tokio::test]
async fn fetch_jwks_rejects_oversized_declared_body() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let jwks_url = format!("http://127.0.0.1:{port}/jwks");

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept connection");
        let (read_half, mut writer) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let _req = read_http_request(&mut reader).await;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_JWKS_BYTES + 1
        );
        writer
            .write_all(response.as_bytes())
            .await
            .expect("write oversized content length");
        writer.flush().await.expect("flush response headers");
    });

    let client = OidcHttpClient::new()
        .expect("client")
        .with_insecure_loopback()
        .with_expected_issuer(&format!("http://127.0.0.1:{port}/"))
        .expect("issuer");
    let err = client
        .fetch_jwks(&jwks_url)
        .await
        .expect_err("expected error");
    match err {
        AuthError::ProviderMetadata(msg) => assert!(msg.contains("too large")),
        other => panic!("expected ProviderMetadata too large, got {other:?}"),
    }
    server.await.expect("server task");
}

#[tokio::test]
async fn fetch_jwks_does_not_follow_redirects() {
    let target_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind redirect target");
    let target_port = target_listener.local_addr().expect("target addr").port();
    let target_seen = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_millis(250), target_listener.accept())
            .await
            .is_ok_and(|result| result.is_ok())
    });

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let jwks_url = format!("http://127.0.0.1:{port}/jwks");
    let redirected_url = format!("http://127.0.0.1:{target_port}/jwks");

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept connection");
        let (read_half, mut writer) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let _req = read_http_request(&mut reader).await;
        let response = format!(
            "HTTP/1.1 302 Found\r\nLocation: {redirected_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        writer
            .write_all(response.as_bytes())
            .await
            .expect("write redirect");
    });

    let client = OidcHttpClient::new()
        .expect("client")
        .with_insecure_loopback()
        .with_expected_issuer(&format!("http://127.0.0.1:{port}/"))
        .expect("issuer");
    let err = client
        .fetch_jwks(&jwks_url)
        .await
        .expect_err("redirects must not be followed");
    assert!(matches!(err, AuthError::ProviderMetadata(message) if message.contains("302")));
    assert!(!target_seen.await.expect("target monitor"));
    server.await.expect("redirect server");
}

#[tokio::test]
async fn fetch_jwks_rejects_oversized_chunked_body_before_completion() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let jwks_url = format!("http://127.0.0.1:{port}/jwks");
    let oversized = "x".repeat(MAX_JWKS_BYTES + 1);

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept connection");
        let (read_half, mut writer) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let _req = read_http_request(&mut reader).await;
        writer
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write response headers");
        let chunk_header = format!("{:X}\r\n", oversized.len());
        writer
            .write_all(chunk_header.as_bytes())
            .await
            .expect("write chunk header");
        writer
            .write_all(oversized.as_bytes())
            .await
            .expect("write oversized chunk");
        writer
            .write_all(b"\r\n")
            .await
            .expect("end oversized chunk");
        writer.flush().await.expect("flush chunk");

        let mut probe = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(2), reader.read(&mut probe))
            .await
            .is_ok_and(|result| result.is_ok_and(|read| read == 0))
    });

    let client = OidcHttpClient::new()
        .expect("client")
        .with_insecure_loopback()
        .with_expected_issuer(&format!("http://127.0.0.1:{port}/"))
        .expect("issuer");
    let err = tokio::time::timeout(Duration::from_secs(2), client.fetch_jwks(&jwks_url))
        .await
        .expect("oversized response should be rejected before completion")
        .expect_err("oversized response");
    assert!(matches!(err, AuthError::ProviderMetadata(message) if message.contains("too large")));
    assert!(server.await.expect("server task"));
}

#[tokio::test]
async fn token_transport_posts_a_form_to_loopback() {
    use crate::oauth2::TokenTransport;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let token_url = format!("http://127.0.0.1:{port}/token");
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept token connection");
        let (read_half, mut writer) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let request = read_http_request(&mut reader).await;
        assert!(request.starts_with("POST /token"));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("content-type: application/x-www-form-urlencoded")
        );
        write_response(
            &mut writer,
            200,
            r#"{"access_token":"access","token_type":"Bearer","id_token":"id"}"#,
        )
        .await;
    });

    let transport = HttpTokenTransport::new()
        .expect("transport")
        .with_insecure_loopback();
    let (status, body) = transport
        .post_form(&token_url, "grant_type=authorization_code&code=abc", 4096)
        .await
        .expect("token exchange");
    assert_eq!(status, 200);
    assert!(body.contains("access_token"));
    server.await.expect("server task");
}

#[tokio::test]
async fn token_transport_rejects_an_oversized_response() {
    use crate::oauth2::TokenTransport;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let token_url = format!("http://127.0.0.1:{port}/token");
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept token connection");
        let (read_half, mut writer) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let _request = read_http_request(&mut reader).await;
        write_response(&mut writer, 200, &"x".repeat(512)).await;
    });

    let transport = HttpTokenTransport::new()
        .expect("transport")
        .with_insecure_loopback();
    let error = transport
        .post_form(&token_url, "grant_type=authorization_code&code=abc", 64)
        .await
        .expect_err("oversized response must fail");
    assert!(matches!(error, AuthError::ProviderMetadata(_)));
    server.await.expect("server task");
}
