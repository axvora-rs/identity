//! LDAP/Active Directory authentication over a plain LDAP connection.
//!
//! The flow is the standard directory pattern:
//!
//! 1. bind as the configured service account (optional, but required when the
//!    directory does not allow anonymous search);
//! 2. search the configured base DN with an escaped user filter;
//! 3. require exactly one entry and rebind as that entry's DN with the
//!    supplied password, which is the actual credential check;
//! 4. map directory attributes onto an authenticated [`Principal`].
//!
//! Security rules:
//!
//! - An empty password is rejected before any connection is opened: LDAP
//!   treats an empty password as an anonymous bind, which many servers accept.
//! - Filter values are escaped per RFC 4515, so characters like `*`, `(`, and
//!   `)` cannot inject filter syntax.
//! - Plain LDAP sends credentials in clear text, so non-loopback hosts are
//!   refused unless explicitly allowed, and `ldaps://` is rejected because TLS
//!   is not implemented in this crate.
//! - More than one matching entry is rejected as ambiguous.
//! - The bind password is redacted from `Debug` output.

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::net::TcpStream;
mod codec;
mod filter;
use codec::*;
pub use filter::{Filter, escape_filter_value};
use url::{Host, Url};

use crate::{AuthError, AuthenticationMethod, Principal};

/// Default maximum LDAP response size (1 MiB).
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Maps directory attributes onto principal fields.
///
/// Attribute names are case-insensitive, as in LDAP itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LdapAttributeMap {
    pub subject: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub roles: Option<String>,
    pub tenant: Option<String>,
}

impl Default for LdapAttributeMap {
    fn default() -> Self {
        Self {
            subject: "uid".to_owned(),
            email: Some("mail".to_owned()),
            display_name: Some("displayName".to_owned()),
            roles: Some("memberOf".to_owned()),
            tenant: None,
        }
    }
}

impl LdapAttributeMap {
    fn requested(&self) -> Vec<&str> {
        [
            Some(self.subject.as_str()),
            self.email.as_deref(),
            self.display_name.as_deref(),
            self.roles.as_deref(),
            self.tenant.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    fn first<'a>(attributes: &'a BTreeMap<String, Vec<String>>, name: &str) -> Option<&'a str> {
        attributes
            .get(&name.to_ascii_lowercase())
            .and_then(|values| values.first())
            .map(String::as_str)
    }

    /// Builds an authenticated principal. The subject falls back to the entry
    /// DN when the subject attribute is absent.
    pub fn principal(
        &self,
        dn: &str,
        attributes: &BTreeMap<String, Vec<String>>,
    ) -> Result<Principal, AuthError> {
        let subject = Self::first(attributes, &self.subject)
            .map(str::to_owned)
            .unwrap_or_else(|| dn.to_owned());
        if subject.is_empty() {
            return Err(AuthError::InvalidCredentials);
        }
        let mut principal =
            Principal::authenticated(subject, AuthenticationMethod::Custom("ldap".to_owned()));
        if let Some(email) = self
            .email
            .as_deref()
            .and_then(|name| Self::first(attributes, name))
        {
            principal
                .attributes
                .insert("email".to_owned(), serde_json::json!(email));
        }
        if let Some(name) = self
            .display_name
            .as_deref()
            .and_then(|name| Self::first(attributes, name))
        {
            principal
                .attributes
                .insert("name".to_owned(), serde_json::json!(name));
        }
        if let Some(roles) = self
            .roles
            .as_deref()
            .and_then(|name| attributes.get(&name.to_ascii_lowercase()))
        {
            principal.roles.extend(roles.iter().cloned());
        }
        if let Some(tenant) = self
            .tenant
            .as_deref()
            .and_then(|name| Self::first(attributes, name))
        {
            principal.tenant = Some(tenant.to_owned());
        }
        principal
            .attributes
            .insert("dn".to_owned(), serde_json::json!(dn));
        Ok(principal)
    }
}

/// LDAP client settings.
#[derive(Clone)]
pub struct LdapConfig {
    /// `ldap://host[:port]`. `ldaps://` is rejected until TLS is implemented.
    pub url: String,
    pub base_dn: String,
    pub bind_dn: Option<String>,
    bind_password: Option<String>,
    /// Filter containing `{user}`, e.g. `(&(objectClass=person)(uid={user}))`.
    pub user_filter: String,
    pub attribute_map: LdapAttributeMap,
    pub timeout: Duration,
    /// Allows plaintext LDAP to a non-loopback host.
    pub allow_insecure_plaintext: bool,
}

impl std::fmt::Debug for LdapConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LdapConfig")
            .field("url", &"[REDACTED]")
            .field("base_dn", &"[REDACTED]")
            .field("bind_dn", &self.bind_dn.as_ref().map(|_| "[REDACTED]"))
            .field(
                "bind_password",
                &self.bind_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("user_filter", &"[REDACTED]")
            .field("attribute_map", &self.attribute_map)
            .field("timeout", &self.timeout)
            .field("allow_insecure_plaintext", &self.allow_insecure_plaintext)
            .finish()
    }
}

impl LdapConfig {
    pub fn new(url: impl Into<String>, base_dn: impl Into<String>) -> Result<Self, AuthError> {
        let config = Self {
            url: url.into(),
            base_dn: base_dn.into(),
            bind_dn: None,
            bind_password: None,
            user_filter: "(uid={user})".to_owned(),
            attribute_map: LdapAttributeMap::default(),
            timeout: Duration::from_secs(10),
            allow_insecure_plaintext: false,
        };
        config.validate_structure()?;
        Ok(config)
    }

    /// Sets the service account used to search the directory.
    pub fn with_service_account(
        mut self,
        bind_dn: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.bind_dn = Some(bind_dn.into());
        self.bind_password = Some(password.into());
        self
    }

    /// Sets the user filter; it must contain `{user}`.
    pub fn with_user_filter(mut self, filter: impl Into<String>) -> Self {
        self.user_filter = filter.into();
        self
    }

    pub fn with_attribute_map(mut self, map: LdapAttributeMap) -> Self {
        self.attribute_map = map;
        self
    }

    /// Allows plaintext LDAP to a non-loopback host.
    pub fn with_insecure_plaintext(mut self) -> Self {
        self.allow_insecure_plaintext = true;
        self
    }

    /// Validates the URL scheme, filter placeholder, and plaintext policy.
    pub fn validate(&self) -> Result<(), AuthError> {
        self.validate_structure()?;
        let (host, _port) = self.address()?;
        let loopback = matches!(host.as_str(), "127.0.0.1" | "::1" | "localhost");
        if !loopback && !self.allow_insecure_plaintext {
            return Err(AuthError::InsecureLdap("[REDACTED]".to_owned()));
        }
        Ok(())
    }

    /// Validates everything except the plaintext policy, so builder options
    /// can still be applied after construction.
    fn validate_structure(&self) -> Result<(), AuthError> {
        let _address = self.address()?;
        match (&self.bind_dn, &self.bind_password) {
            (Some(bind_dn), Some(password)) if bind_dn.trim().is_empty() || password.is_empty() => {
                return Err(AuthError::NotConfigured);
            }
            (Some(_), None) | (None, Some(_)) => return Err(AuthError::NotConfigured),
            _ => {}
        }
        if self.base_dn.trim().is_empty() {
            return Err(AuthError::InvalidLdapUrl(
                "base DN must not be empty".to_owned(),
            ));
        }
        if !self.user_filter.contains("{user}") {
            return Err(AuthError::InvalidLdapUrl(
                "user filter must contain {user}".to_owned(),
            ));
        }
        Filter::parse(&self.user_filter.replace("{user}", "probe"))
            .map_err(|_| AuthError::InvalidLdapUrl("user filter is not valid LDAP".to_owned()))?;
        Ok(())
    }

    /// Parses `ldap://host[:port]` into a host and port.
    pub fn address(&self) -> Result<(String, u16), AuthError> {
        let url = Url::parse(&self.url)
            .map_err(|_| AuthError::InvalidLdapUrl("expected ldap://host[:port]".to_owned()))?;
        if url.scheme() != "ldap" {
            return Err(AuthError::InvalidLdapUrl(
                "only ldap:// is supported until TLS is implemented".to_owned(),
            ));
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || (url.path() != "/" && !url.path().is_empty())
        {
            return Err(AuthError::InvalidLdapUrl(
                "credentials, paths, queries, and fragments are not allowed".to_owned(),
            ));
        }
        let host = match url.host() {
            Some(Host::Domain(host)) => host.to_owned(),
            Some(Host::Ipv4(host)) => host.to_string(),
            Some(Host::Ipv6(host)) => host.to_string(),
            None => {
                return Err(AuthError::InvalidLdapUrl(
                    "an LDAP host is required".to_owned(),
                ));
            }
        };
        let port = url.port().unwrap_or(389);
        if port == 0 {
            return Err(AuthError::InvalidLdapUrl(
                "LDAP port must be nonzero".to_owned(),
            ));
        }
        Ok((host, port))
    }

    fn service_password(&self) -> &str {
        self.bind_password.as_deref().unwrap_or_default()
    }
}

/// LDAP directory authenticator.
#[derive(Clone, Debug)]
pub struct LdapAuthenticator {
    config: LdapConfig,
}

async fn read_response(
    stream: &mut TcpStream,
    expected_message_id: i64,
) -> Result<(u8, Vec<u8>), AuthError> {
    let (message_id, tag, content) = read_message(stream).await?;
    if message_id != expected_message_id {
        return Err(protocol("LDAP response message id does not match request"));
    }
    Ok((tag, content))
}

impl LdapAuthenticator {
    pub fn new(config: LdapConfig) -> Result<Self, AuthError> {
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &LdapConfig {
        &self.config
    }

    /// Authenticates a user against the directory.
    pub async fn authenticate(&self, user: &str, password: &str) -> Result<Principal, AuthError> {
        if user.trim().is_empty() || password.is_empty() {
            // Never connect: an empty password would be an anonymous bind.
            return Err(AuthError::MissingCredentials);
        }
        let exchange = self.exchange(user, password);
        tokio::time::timeout(self.config.timeout, exchange)
            .await
            .map_err(|_| AuthError::Timeout)?
    }

    async fn exchange(&self, user: &str, password: &str) -> Result<Principal, AuthError> {
        let (host, port) = self.config.address()?;
        let mut stream = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|source| AuthError::provider_failure(source, "connect to LDAP directory"))?;
        let mut message_id = 0i64;

        if let Some(bind_dn) = &self.config.bind_dn {
            message_id += 1;
            write(
                &mut stream,
                &bind_request(message_id, bind_dn, self.config.service_password()),
            )
            .await?;
            let (tag, content) = read_response(&mut stream, message_id).await?;
            if tag != BIND_RESPONSE {
                return Err(protocol("expected a bind response"));
            }
            if result_code(&content)? != 0 {
                return Err(AuthError::InvalidCredentials);
            }
        }

        message_id += 1;
        let filter = self.user_filter(user)?;
        let attributes = self.config.attribute_map.requested();
        write(
            &mut stream,
            &search_request(message_id, &self.config.base_dn, &filter, &attributes),
        )
        .await?;
        let mut entries = Vec::new();
        loop {
            let (tag, content) = read_response(&mut stream, message_id).await?;
            match tag {
                SEARCH_ENTRY => {
                    if !entries.is_empty() {
                        return Err(AuthError::InvalidCredentials);
                    }
                    entries.push(parse_search_entry(&content)?);
                }
                SEARCH_DONE => {
                    let code = result_code(&content)?;
                    // noSuchObject simply means no match.
                    if code != 0 && code != 32 {
                        return Err(protocol("search failed"));
                    }
                    break;
                }
                _ => return Err(protocol("unexpected search response")),
            }
        }
        if entries.len() != 1 {
            return Err(AuthError::InvalidCredentials);
        }
        let (dn, attributes) = entries.remove(0);

        message_id += 1;
        write(&mut stream, &bind_request(message_id, &dn, password)).await?;
        let (tag, content) = read_response(&mut stream, message_id).await?;
        if tag != BIND_RESPONSE {
            return Err(protocol("expected a bind response"));
        }
        match result_code(&content)? {
            0 => {}
            49 => return Err(AuthError::InvalidCredentials),
            _ => return Err(AuthError::InvalidCredentials),
        }
        let _ = write(&mut stream, &unbind_request(message_id + 1)).await;
        self.config.attribute_map.principal(&dn, &attributes)
    }

    fn user_filter(&self, user: &str) -> Result<Filter, AuthError> {
        Filter::parse(
            &self
                .config
                .user_filter
                .replace("{user}", &escape_filter_value(user)),
        )
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
