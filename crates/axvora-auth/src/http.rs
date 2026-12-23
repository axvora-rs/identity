use std::collections::BTreeSet;
use std::{net::IpAddr, time::Duration};

use crate::AuthError;
use reqwest::{Client, Response, redirect::Policy};
use url::{Host, Url};

use super::{JwkSet, OidcDiscovery};

const MAX_DISCOVERY_BYTES: usize = 256 * 1024;
const MAX_JWKS_BYTES: usize = 512 * 1024;

/// Default per-request timeout for OIDC discovery and JWKS fetches.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Lowest timeout accepted by [`OidcHttpClient::with_timeout`]. Shorter
/// deadlines cannot complete a TLS handshake reliably.
pub const MIN_HTTP_TIMEOUT: Duration = Duration::from_millis(100);

/// Highest timeout accepted by [`OidcHttpClient::with_timeout`]. Bounds how
/// long a stalled provider can hold an authentication task.
pub const MAX_HTTP_TIMEOUT: Duration = Duration::from_secs(120);

/// HTTP client for OIDC discovery documents and JWKS, with endpoint safety checks.
#[derive(Clone, Debug)]
pub struct OidcHttpClient {
    client: Client,
    timeout: Duration,
    allow_insecure_loopback: bool,
    expected_issuer: Option<String>,
    allowed_origins: BTreeSet<String>,
}

fn build_client(timeout: Duration) -> Result<Client, AuthError> {
    Client::builder()
        .timeout(timeout)
        .redirect(Policy::none())
        .build()
        .map_err(|source| AuthError::provider_failure(source, "build HTTP client"))
}

impl OidcHttpClient {
    /// Creates a client. Plain HTTP is rejected unless loopback is explicitly allowed.
    pub fn new() -> Result<Self, AuthError> {
        Ok(Self {
            client: build_client(DEFAULT_HTTP_TIMEOUT)?,
            timeout: DEFAULT_HTTP_TIMEOUT,
            allow_insecure_loopback: false,
            expected_issuer: None,
            allowed_origins: BTreeSet::new(),
        })
    }

    /// Overrides the per-request timeout, clamped to
    /// [`MIN_HTTP_TIMEOUT`]..=[`MAX_HTTP_TIMEOUT`].
    ///
    /// Clamping keeps a misconfigured deadline from either making every fetch
    /// fail or letting a stalled provider hold an authentication task
    /// indefinitely.
    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self, AuthError> {
        let timeout = timeout.clamp(MIN_HTTP_TIMEOUT, MAX_HTTP_TIMEOUT);
        self.client = build_client(timeout)?;
        self.timeout = timeout;
        Ok(self)
    }

    /// Active per-request timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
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
            .map_err(|source| {
                AuthError::provider_failure(source, "fetch OIDC discovery document")
            })?;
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
            .map_err(|source| AuthError::provider_failure(source, "fetch JWKS document"))?;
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
        .map_err(|source| AuthError::provider_failure(source, "read provider response body"))?
    {
        if chunk.len() > maximum_bytes.saturating_sub(body.len()) {
            return Err(AuthError::ProviderMetadata(oversized_message.to_owned()));
        }
        body.try_reserve(chunk.len()).map_err(|source| {
            AuthError::provider_failure(source, "allocate provider response buffer")
        })?;
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Production HTTP transport for OAuth2 token-endpoint form posts.
///
/// Responses are bounded before allocation and plain HTTP is refused outside
/// explicit loopback test opt-in.
#[derive(Clone, Debug)]
pub struct HttpTokenTransport {
    client: Client,
    allow_insecure_loopback: bool,
}

impl HttpTokenTransport {
    pub fn new() -> Result<Self, AuthError> {
        Ok(Self {
            client: build_client(DEFAULT_HTTP_TIMEOUT)?,
            allow_insecure_loopback: false,
        })
    }

    /// Allows plain HTTP for loopback endpoints. Only intended for tests.
    pub fn with_insecure_loopback(mut self) -> Self {
        self.allow_insecure_loopback = true;
        self
    }
}

#[async_trait::async_trait]
impl crate::oauth2::TokenTransport for HttpTokenTransport {
    async fn post_form(
        &self,
        url: &str,
        body: &str,
        max_response_bytes: usize,
    ) -> Result<(u16, String), AuthError> {
        crate::oauth2::validate_endpoint(url, self.allow_insecure_loopback)?;
        let response = self
            .client
            .post(url)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body.to_owned())
            .send()
            .await
            .map_err(|source| AuthError::provider_failure(source, "token request"))?;
        let status = response.status().as_u16();
        let body = read_bounded_body(
            response,
            max_response_bytes,
            "token endpoint response exceeded the size limit",
        )
        .await?;
        let body = String::from_utf8(body).map_err(|_| {
            AuthError::ProviderMetadata("token endpoint returned non-UTF-8".to_owned())
        })?;
        Ok((status, body))
    }
}

#[cfg(test)]
#[path = "http_tests.rs"]
mod tests;
