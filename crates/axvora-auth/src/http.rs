use std::collections::BTreeSet;
use std::{net::IpAddr, time::Duration};

use crate::AuthError;
use reqwest::{Client, Response, redirect::Policy};
use url::{Host, Url};

use super::{JwkSet, OidcDiscovery};

const MAX_DISCOVERY_BYTES: usize = 256 * 1024;
const MAX_JWKS_BYTES: usize = 512 * 1024;

/// HTTP client for OIDC discovery documents and JWKS, with endpoint safety checks.
#[derive(Clone, Debug)]
pub struct OidcHttpClient {
    client: Client,
    allow_insecure_loopback: bool,
    expected_issuer: Option<String>,
    allowed_origins: BTreeSet<String>,
}

impl OidcHttpClient {
    /// Creates a client. Plain HTTP is rejected unless loopback is explicitly allowed.
    pub fn new() -> Result<Self, AuthError> {
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(Policy::none())
            .build()
            .map_err(|_| AuthError::ProviderUnavailable)?;
        Ok(Self {
            client,
            allow_insecure_loopback: false,
            expected_issuer: None,
            allowed_origins: BTreeSet::new(),
        })
    }

    /// Allows plain HTTP for loopback endpoints only (for local tests/dev).
    pub fn with_insecure_loopback(mut self) -> Self {
        self.allow_insecure_loopback = true;
        self
    }

    /// Sets the exact issuer expected in discovery and trusts its origin by default.
    pub fn with_expected_issuer(mut self, issuer: &str) -> Result<Self, AuthError> {
        let url = Url::parse(issuer).map_err(|_| {
            AuthError::ProviderMetadata("OIDC issuer is not a valid URL".to_owned())
        })?;
        self.validate_scheme(&url)?;
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(AuthError::ProviderMetadata(
                "OIDC issuer must not contain credentials, query, or fragment".to_owned(),
            ));
        }
        self.allowed_origins.insert(origin_key(&url)?);
        self.expected_issuer = Some(issuer.to_owned());
        Ok(self)
    }

    /// Explicitly trusts one additional origin for discovery or provider endpoints.
    /// The URL must contain only an origin (scheme, host, and optional port).
    pub fn with_allowed_origin(mut self, origin: &str) -> Result<Self, AuthError> {
        let url = Url::parse(origin).map_err(|_| {
            AuthError::ProviderMetadata("OIDC allowed origin is not a valid URL".to_owned())
        })?;
        self.validate_scheme(&url)?;
        if !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(AuthError::ProviderMetadata(
                "OIDC allowed origin must contain only scheme, host, and port".to_owned(),
            ));
        }
        self.allowed_origins.insert(origin_key(&url)?);
        Ok(self)
    }

    fn validate_scheme(&self, url: &Url) -> Result<(), AuthError> {
        let host = url.host_str().ok_or_else(|| {
            AuthError::ProviderMetadata("OIDC endpoint must include a host".to_owned())
        })?;
        let ip_host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let loopback = host.eq_ignore_ascii_case("localhost")
            || ip_host
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_loopback());
        match url.scheme() {
            "https" => Ok(()),
            "http" if loopback && self.allow_insecure_loopback => Ok(()),
            "http" => Err(AuthError::ProviderMetadata(
                "OIDC endpoint must use HTTPS unless loopback is explicitly allowed".to_owned(),
            )),
            _ => Err(AuthError::ProviderMetadata(
                "OIDC endpoint must use HTTP(S)".to_owned(),
            )),
        }
    }

    fn validate_endpoint(&self, value: &str) -> Result<(), AuthError> {
        let url = Url::parse(value).map_err(|_| {
            AuthError::ProviderMetadata("OIDC endpoint is not a valid URL".to_owned())
        })?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(AuthError::ProviderMetadata(
                "OIDC endpoint must not contain credentials".to_owned(),
            ));
        }
        self.validate_scheme(&url)?;
        if !self.allowed_origins.contains(&origin_key(&url)?) {
            return Err(AuthError::ProviderMetadata(
                "OIDC endpoint origin is not explicitly trusted".to_owned(),
            ));
        }
        Ok(())
    }

    /// Fetches and parses an OIDC discovery document.
    pub async fn discover(&self, discovery_url: &str) -> Result<OidcDiscovery, AuthError> {
        if self.expected_issuer.is_none() {
            return Err(AuthError::ProviderMetadata(
                "OIDC expected issuer must be configured before discovery".to_owned(),
            ));
        }
        self.validate_endpoint(discovery_url)?;
        let response = self
            .client
            .get(discovery_url)
            .send()
            .await
            .map_err(|_| AuthError::ProviderUnavailable)?;
        if !response.status().is_success() {
            return Err(AuthError::ProviderMetadata(format!(
                "OIDC discovery returned HTTP {}",
                response.status()
            )));
        }
        let bytes = read_bounded_body(
            response,
            MAX_DISCOVERY_BYTES,
            "OIDC discovery document too large",
        )
        .await?;
        let discovery: OidcDiscovery = serde_json::from_slice(&bytes)
            .map_err(|error| AuthError::ProviderMetadata(error.to_string()))?;
        let Some(expected_issuer) = self.expected_issuer.as_deref() else {
            return Err(AuthError::ProviderMetadata(
                "OIDC expected issuer must be configured before discovery".to_owned(),
            ));
        };
        if discovery.issuer() != expected_issuer {
            return Err(AuthError::ProviderMetadata(
                "OIDC discovery issuer does not match the configured issuer".to_owned(),
            ));
        }
        // Validate the endpoints in the document too (defense in depth).
        self.validate_endpoint(&discovery.authorization_endpoint)?;
        self.validate_endpoint(&discovery.token_endpoint)?;
        self.validate_endpoint(&discovery.jwks_uri)?;
        Ok(discovery)
    }

    /// Fetches and parses a JWKS document.
    pub async fn fetch_jwks(&self, jwks_uri: &str) -> Result<JwkSet, AuthError> {
        self.validate_endpoint(jwks_uri)?;
        let response = self
            .client
            .get(jwks_uri)
            .send()
            .await
            .map_err(|_| AuthError::ProviderUnavailable)?;
        if !response.status().is_success() {
            return Err(AuthError::ProviderMetadata(format!(
                "JWKS fetch returned HTTP {}",
                response.status()
            )));
        }
        let bytes = read_bounded_body(response, MAX_JWKS_BYTES, "JWKS document too large").await?;
        let json = std::str::from_utf8(&bytes)
            .map_err(|error| AuthError::ProviderMetadata(error.to_string()))?;
        let jwks = JwkSet::from_json(json)?;
        if jwks.is_empty() {
            return Err(AuthError::ProviderMetadata(
                "JWKS contains no keys".to_owned(),
            ));
        }
        Ok(jwks)
    }
}

fn origin_key(url: &Url) -> Result<String, AuthError> {
    let host = url.host().ok_or_else(|| {
        AuthError::ProviderMetadata("OIDC endpoint must include a host".to_owned())
    })?;
    let host = match host {
        Host::Ipv6(address) => format!("[{address}]"),
        _ => host.to_string(),
    };
    let port = url
        .port()
        .map_or_else(String::new, |port| format!(":{port}"));
    Ok(format!("{}://{host}{port}", url.scheme()))
}

async fn read_bounded_body(
    mut response: Response,
    maximum_bytes: usize,
    oversized_message: &'static str,
) -> Result<Vec<u8>, AuthError> {
    let declared_length = response
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared_length.is_some_and(|length| length > maximum_bytes as u64) {
        return Err(AuthError::ProviderMetadata(oversized_message.to_owned()));
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| AuthError::ProviderUnavailable)?
    {
        if chunk.len() > maximum_bytes.saturating_sub(body.len()) {
            return Err(AuthError::ProviderMetadata(oversized_message.to_owned()));
        }
        body.try_reserve(chunk.len())
            .map_err(|_| AuthError::ProviderUnavailable)?;
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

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
}

#[cfg(test)]
mod async_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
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
        let jwks_body = r#"{"keys":[{"kty":"RSA","kid":"k1","use":"sig","alg":"RS256","n":"AQAB","e":"AQAB"}]}"#.to_string();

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
        assert!(
            matches!(err, AuthError::ProviderMetadata(message) if message.contains("too large"))
        );
        assert!(server.await.expect("server task"));
    }
}
