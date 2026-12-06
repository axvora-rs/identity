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

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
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
            .map_err(|_| AuthError::ProviderUnavailable)?;
        let mut message_id = 0i64;

        if let Some(bind_dn) = &self.config.bind_dn {
            message_id += 1;
            write(
                &mut stream,
                &bind_request(message_id, bind_dn, self.config.service_password()),
            )
            .await?;
            let (_, tag, content) = read_message(&mut stream).await?;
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
            let (_, tag, content) = read_message(&mut stream).await?;
            match tag {
                SEARCH_ENTRY => entries.push(parse_search_entry(&content)?),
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
        let (_, tag, content) = read_message(&mut stream).await?;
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

const BIND_REQUEST: u8 = 0x60;
const BIND_RESPONSE: u8 = 0x61;
const UNBIND_REQUEST: u8 = 0x42;
const SEARCH_REQUEST: u8 = 0x63;
const SEARCH_ENTRY: u8 = 0x64;
const SEARCH_DONE: u8 = 0x65;

fn protocol(message: &'static str) -> AuthError {
    AuthError::ProviderMetadata(message.to_owned())
}

async fn write(stream: &mut TcpStream, pdu: &[u8]) -> Result<(), AuthError> {
    stream
        .write_all(pdu)
        .await
        .map_err(|_| AuthError::ProviderUnavailable)
}

/// Reads one complete LDAPMessage.
pub(crate) async fn read_message(stream: &mut TcpStream) -> Result<(i64, u8, Vec<u8>), AuthError> {
    let mut header = [0u8; 2];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|_| AuthError::ProviderUnavailable)?;
    if header[0] != 0x30 {
        return Err(protocol("LDAP message is not a sequence"));
    }
    let mut length = usize::from(header[1]);
    if length & 0x80 != 0 {
        let count = length & 0x7f;
        if count == 0 || count > 4 {
            return Err(protocol("LDAP length is unsupported"));
        }
        let mut bytes = vec![0u8; count];
        stream
            .read_exact(&mut bytes)
            .await
            .map_err(|_| AuthError::ProviderUnavailable)?;
        length = 0;
        for byte in bytes {
            length = (length << 8) | usize::from(byte);
        }
    }
    if length > MAX_RESPONSE_BYTES {
        return Err(protocol("LDAP response exceeds the size limit"));
    }
    let mut content = vec![0u8; length];
    stream
        .read_exact(&mut content)
        .await
        .map_err(|_| AuthError::ProviderUnavailable)?;
    let mut reader = BerReader::new(&content);
    let id = reader
        .read_integer()
        .ok_or_else(|| protocol("LDAP message id is missing"))?;
    let (tag, operation) = reader
        .read_tlv()
        .ok_or_else(|| protocol("LDAP operation is missing"))?;
    Ok((id, tag, operation.to_vec()))
}

fn result_code(content: &[u8]) -> Result<u8, AuthError> {
    let mut reader = BerReader::new(content);
    let (tag, value) = reader
        .read_tlv()
        .ok_or_else(|| protocol("LDAP result code is missing"))?;
    if tag != 0x0a || value.len() != 1 {
        return Err(protocol("LDAP result code is malformed"));
    }
    Ok(value[0])
}

/// Parses a SearchResultEntry into its DN and lowercased attributes.
pub(crate) fn parse_search_entry(
    content: &[u8],
) -> Result<(String, BTreeMap<String, Vec<String>>), AuthError> {
    let mut reader = BerReader::new(content);
    let (tag, dn) = reader
        .read_tlv()
        .ok_or_else(|| protocol("LDAP entry DN is missing"))?;
    if tag != 0x04 {
        return Err(protocol("LDAP entry DN is malformed"));
    }
    let dn = String::from_utf8(dn.to_vec()).map_err(|_| protocol("LDAP entry DN is not UTF-8"))?;
    let (tag, attributes) = reader
        .read_tlv()
        .ok_or_else(|| protocol("LDAP entry attributes are missing"))?;
    if tag != 0x30 {
        return Err(protocol("LDAP entry attributes are malformed"));
    }
    let mut parsed = BTreeMap::new();
    let mut attributes = BerReader::new(attributes);
    while let Some((tag, attribute)) = attributes.read_tlv() {
        if tag != 0x30 {
            return Err(protocol("LDAP attribute is malformed"));
        }
        let mut attribute = BerReader::new(attribute);
        let (tag, name) = attribute
            .read_tlv()
            .ok_or_else(|| protocol("LDAP attribute name is missing"))?;
        if tag != 0x04 {
            return Err(protocol("LDAP attribute name is malformed"));
        }
        let name = String::from_utf8(name.to_vec())
            .map_err(|_| protocol("LDAP attribute name is not UTF-8"))?
            .to_ascii_lowercase();
        let (tag, values) = attribute
            .read_tlv()
            .ok_or_else(|| protocol("LDAP attribute values are missing"))?;
        if tag != 0x31 {
            return Err(protocol("LDAP attribute values are malformed"));
        }
        let mut values = BerReader::new(values);
        let mut collected = Vec::new();
        while let Some((tag, value)) = values.read_tlv() {
            if tag != 0x04 {
                return Err(protocol("LDAP attribute value is malformed"));
            }
            collected.push(
                String::from_utf8(value.to_vec())
                    .map_err(|_| protocol("LDAP attribute value is not UTF-8"))?,
            );
        }
        parsed.insert(name, collected);
    }
    Ok((dn, parsed))
}

/// Minimal BER reader for LDAP messages.
pub(crate) struct BerReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> BerReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    pub(crate) fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.bytes.get(self.position)?;
        let first = *self.bytes.get(self.position + 1)?;
        let mut position = self.position + 2;
        let length = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return None;
            }
            let mut length = 0usize;
            for index in 0..count {
                length = (length << 8) | usize::from(*self.bytes.get(position + index)?);
            }
            position += count;
            length
        };
        let end = position.checked_add(length)?;
        let content = self.bytes.get(position..end)?;
        self.position = end;
        Some((tag, content))
    }

    pub(crate) fn read_integer(&mut self) -> Option<i64> {
        let (tag, value) = self.read_tlv()?;
        if tag != 0x02 || value.is_empty() || value.len() > 8 {
            return None;
        }
        let mut number = i64::from(value[0] as i8);
        for byte in &value[1..] {
            number = (number << 8) | i64::from(*byte);
        }
        Some(number)
    }
}

/// Encodes a BER length.
pub fn encode_length(length: usize) -> Vec<u8> {
    if length < 0x80 {
        return vec![length as u8];
    }
    let mut bytes = Vec::new();
    let mut value = length;
    while value > 0 {
        bytes.insert(0, (value & 0xff) as u8);
        value >>= 8;
    }
    let mut encoded = vec![0x80 | bytes.len() as u8];
    encoded.extend(bytes);
    encoded
}

/// Encodes one BER TLV.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut encoded = vec![tag];
    encoded.extend(encode_length(content.len()));
    encoded.extend_from_slice(content);
    encoded
}

/// Minimal two's-complement BER INTEGER.
pub fn integer(value: i64) -> Vec<u8> {
    let mut bytes = value.to_be_bytes().to_vec();
    while bytes.len() > 1
        && ((bytes[0] == 0 && bytes[1] & 0x80 == 0) || (bytes[0] == 0xff && bytes[1] & 0x80 != 0))
    {
        bytes.remove(0);
    }
    tlv(0x02, &bytes)
}

pub fn enumerated(value: u8) -> Vec<u8> {
    tlv(0x0a, &[value])
}

pub fn boolean(value: bool) -> Vec<u8> {
    tlv(0x01, &[if value { 0xff } else { 0x00 }])
}

pub fn octet_string(value: &[u8]) -> Vec<u8> {
    tlv(0x04, value)
}

pub fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

/// Encodes a simple bind request.
pub fn bind_request(message_id: i64, dn: &str, password: &str) -> Vec<u8> {
    let operation = tlv(
        BIND_REQUEST,
        &[
            integer(3),
            octet_string(dn.as_bytes()),
            tlv(0x80, password.as_bytes()),
        ]
        .concat(),
    );
    sequence(&[integer(message_id), operation])
}

/// Encodes an unbind request.
pub fn unbind_request(message_id: i64) -> Vec<u8> {
    sequence(&[integer(message_id), tlv(UNBIND_REQUEST, &[])])
}

/// Encodes a subtree search request for `attributes`.
pub fn search_request(
    message_id: i64,
    base_dn: &str,
    filter: &Filter,
    attributes: &[&str],
) -> Vec<u8> {
    let operation = tlv(
        SEARCH_REQUEST,
        &[
            octet_string(base_dn.as_bytes()),
            enumerated(2), // wholeSubtree
            enumerated(0), // neverDerefAliases
            integer(0),    // sizeLimit: the client rejects ambiguity
            integer(10),   // timeLimit seconds
            boolean(false),
            filter.encode(),
            sequence(
                &attributes
                    .iter()
                    .map(|attribute| octet_string(attribute.as_bytes()))
                    .collect::<Vec<_>>(),
            ),
        ]
        .concat(),
    );
    sequence(&[integer(message_id), operation])
}

/// Escapes a value for use inside an LDAP filter (RFC 4515).
///
/// `*`, `(`, `)`, `\`, and NUL are escaped; every other character is valid
/// UTF-8 and may appear literally.
pub fn escape_filter_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '*' => escaped.push_str("\\2a"),
            '(' => escaped.push_str("\\28"),
            ')' => escaped.push_str("\\29"),
            '\\' => escaped.push_str("\\5c"),
            '\0' => escaped.push_str("\\00"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// A supported LDAP search filter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Filter {
    Equality { attribute: String, value: String },
    Presence(String),
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
}

impl Filter {
    /// Parses `(attr=value)`, `(attr=*)`, and `&`/`|`/`!` compositions.
    pub fn parse(input: &str) -> Result<Self, AuthError> {
        let (filter, rest) = parse_filter(input)?;
        if !rest.is_empty() {
            return Err(protocol("trailing LDAP filter input"));
        }
        Ok(filter)
    }

    /// Encodes the filter using the LDAP filter tags.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Equality { attribute, value } => tlv(
                0xa3,
                &[
                    octet_string(attribute.as_bytes()),
                    octet_string(value.as_bytes()),
                ]
                .concat(),
            ),
            Self::Presence(attribute) => tlv(0x87, attribute.as_bytes()),
            Self::And(filters) => tlv(
                0xa0,
                &filters
                    .iter()
                    .map(Self::encode)
                    .collect::<Vec<_>>()
                    .concat(),
            ),
            Self::Or(filters) => tlv(
                0xa1,
                &filters
                    .iter()
                    .map(Self::encode)
                    .collect::<Vec<_>>()
                    .concat(),
            ),
            Self::Not(filter) => tlv(0xa2, &filter.encode()),
        }
    }

    /// Evaluates the filter against lowercased attributes (used by tests and
    /// local directory mocks).
    pub fn matches(&self, attributes: &BTreeMap<String, Vec<String>>) -> bool {
        match self {
            Self::Equality { attribute, value } => attributes
                .get(&attribute.to_ascii_lowercase())
                .is_some_and(|values| values.iter().any(|candidate| candidate == value)),
            Self::Presence(attribute) => attributes.contains_key(&attribute.to_ascii_lowercase()),
            Self::And(filters) => filters.iter().all(|filter| filter.matches(attributes)),
            Self::Or(filters) => filters.iter().any(|filter| filter.matches(attributes)),
            Self::Not(filter) => !filter.matches(attributes),
        }
    }
}

fn parse_filter(input: &str) -> Result<(Filter, &str), AuthError> {
    let rest = input
        .strip_prefix('(')
        .ok_or_else(|| protocol("LDAP filter must start with `(`"))?;
    if let Some(rest) = rest.strip_prefix('&') {
        let (filters, rest) = parse_filter_list(rest)?;
        return Ok((Filter::And(filters), rest));
    }
    if let Some(rest) = rest.strip_prefix('|') {
        let (filters, rest) = parse_filter_list(rest)?;
        return Ok((Filter::Or(filters), rest));
    }
    if let Some(rest) = rest.strip_prefix('!') {
        let (filter, rest) = parse_filter(rest)?;
        let rest = rest
            .strip_prefix(')')
            .ok_or_else(|| protocol("LDAP filter is not closed"))?;
        return Ok((Filter::Not(Box::new(filter)), rest));
    }
    let end = rest
        .find(')')
        .ok_or_else(|| protocol("LDAP filter is not closed"))?;
    let item = &rest[..end];
    let rest = &rest[end + 1..];
    let (attribute, value) = item
        .split_once('=')
        .ok_or_else(|| protocol("LDAP filter item has no `=`"))?;
    if attribute.is_empty() {
        return Err(protocol("LDAP filter attribute is empty"));
    }
    let filter = if value == "*" {
        Filter::Presence(attribute.to_owned())
    } else {
        Filter::Equality {
            attribute: attribute.to_owned(),
            value: unescape_filter_value(value)?,
        }
    };
    Ok((filter, rest))
}

fn parse_filter_list(mut input: &str) -> Result<(Vec<Filter>, &str), AuthError> {
    let mut filters = Vec::new();
    while input.starts_with('(') {
        let (filter, rest) = parse_filter(input)?;
        filters.push(filter);
        input = rest;
    }
    let rest = input
        .strip_prefix(')')
        .ok_or_else(|| protocol("LDAP filter is not closed"))?;
    if filters.is_empty() {
        return Err(protocol("LDAP filter list is empty"));
    }
    Ok((filters, rest))
}

fn unescape_filter_value(value: &str) -> Result<String, AuthError> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            let hex = bytes
                .get(index + 1..index + 3)
                .and_then(|hex| std::str::from_utf8(hex).ok())
                .ok_or_else(|| protocol("LDAP filter escape is truncated"))?;
            decoded.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| protocol("LDAP filter escape is invalid"))?,
            );
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| protocol("LDAP filter value is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn filter_values_are_escaped_per_rfc_4515() {
        assert_eq!(escape_filter_value("*"), "\\2a");
        assert_eq!(escape_filter_value("("), "\\28");
        assert_eq!(escape_filter_value(")"), "\\29");
        assert_eq!(escape_filter_value("\\"), "\\5c");
        assert_eq!(escape_filter_value("\0"), "\\00");
        assert_eq!(escape_filter_value("a*b(c)d\\e"), "a\\2ab\\28c\\29d\\5ce");
        assert_eq!(escape_filter_value("plain-value"), "plain-value");
        assert_eq!(escape_filter_value("ümlaut"), "ümlaut");
    }

    #[test]
    fn bind_request_encoding_matches_the_ldap_layout() {
        assert_eq!(
            hex(&bind_request(1, "", "")),
            "300c020101600702010304008000"
        );
        let admin = bind_request(2, "cn=admin", "secret");
        assert!(hex(&admin).starts_with("301a0201026015"));
        assert!(hex(&admin).ends_with("8006736563726574"));
    }

    #[test]
    fn filters_parse_and_encode() {
        let filter = Filter::parse("(uid=alice)").unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            filter,
            Filter::Equality {
                attribute: "uid".to_owned(),
                value: "alice".to_owned()
            }
        );
        assert_eq!(hex(&filter.encode()), "a30c04037569640405616c696365");

        let presence = Filter::parse("(mail=*)").unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(presence, Filter::Presence("mail".to_owned()));
        assert_eq!(hex(&presence.encode()), "87046d61696c");

        let compound = Filter::parse("(&(objectClass=person)(|(uid=a)(uid=b))(!(disabled=TRUE)))")
            .unwrap_or_else(|error| panic!("{error}"));
        let encoded = hex(&compound.encode());
        assert!(encoded.starts_with("a0"));
        assert!(encoded.contains("a1"));
        assert!(encoded.contains("a2"));

        assert!(Filter::parse("uid=alice").is_err());
        assert!(Filter::parse("(uid=alice").is_err());
        assert!(Filter::parse("(uid=\\zz)").is_err());
        assert!(Filter::parse("(&)").is_err());
    }

    #[test]
    fn escaped_values_round_trip() {
        let injected = escape_filter_value("alice)(uid=*");
        assert!(!injected.contains('(') && !injected.contains(')') && !injected.contains('*'));
        let filter =
            Filter::parse(&format!("(uid={injected})")).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            filter,
            Filter::Equality {
                attribute: "uid".to_owned(),
                value: "alice)(uid=*".to_owned()
            }
        );
        assert!(hex(&filter.encode()).starts_with("a3130403756964"));
    }

    #[test]
    fn attribute_map_builds_a_principal() {
        let attributes = BTreeMap::from([
            ("uid".to_owned(), vec!["alice".to_owned()]),
            ("mail".to_owned(), vec!["alice@example.test".to_owned()]),
            ("displayname".to_owned(), vec!["Alice".to_owned()]),
            (
                "memberof".to_owned(),
                vec!["cn=admins,ou=groups,dc=example,dc=test".to_owned()],
            ),
        ]);
        let principal = LdapAttributeMap::default()
            .principal("uid=alice,ou=people,dc=example,dc=test", &attributes)
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(principal.subject, "alice");
        assert_eq!(
            principal.attributes.get("email"),
            Some(&serde_json::json!("alice@example.test"))
        );
        assert_eq!(
            principal.attributes.get("name"),
            Some(&serde_json::json!("Alice"))
        );
        assert!(
            principal
                .roles
                .contains("cn=admins,ou=groups,dc=example,dc=test")
        );
        assert_eq!(
            principal.attributes.get("dn"),
            Some(&serde_json::json!("uid=alice,ou=people,dc=example,dc=test"))
        );

        // The subject falls back to the DN and a tenant attribute is honored.
        let map = LdapAttributeMap {
            tenant: Some("division".to_owned()),
            ..LdapAttributeMap::default()
        };
        let attributes = BTreeMap::from([("division".to_owned(), vec!["acme".to_owned()])]);
        let principal = map
            .principal("cn=service,dc=example", &attributes)
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(principal.subject, "cn=service,dc=example");
        assert_eq!(principal.tenant.as_deref(), Some("acme"));
    }

    #[test]
    fn configuration_is_validated_and_redacted() {
        let config = LdapConfig::new("ldap://127.0.0.1:389", "dc=example")
            .unwrap_or_else(|error| panic!("{error}"))
            .with_service_account("cn=admin,dc=example", "admin-secret");
        assert!(!format!("{config:?}").contains("admin-secret"));
        assert!(format!("{config:?}").contains("[REDACTED]"));

        let mut credential_url = LdapConfig::new("ldap://directory.example", "dc=example")
            .unwrap_or_else(|error| panic!("{error}"));
        credential_url.url = "ldap://service:directory-secret@directory.example".to_owned();
        credential_url.bind_dn = Some("cn=service,directory-secret".to_owned());
        credential_url.base_dn = "dc=directory-secret".to_owned();
        credential_url.user_filter = "(uid=directory-secret{user})".to_owned();
        let debug = format!("{credential_url:?}");
        let error = credential_url
            .address()
            .err()
            .map(|error| format!("{error:?} {error}"))
            .unwrap_or_default();
        assert!(!debug.contains("directory-secret"));
        assert!(!error.contains("directory-secret"));
        assert!(debug.contains("[REDACTED]"));

        assert!(LdapConfig::new("ldaps://directory.example", "dc=example").is_err());
        assert!(
            LdapConfig::new(
                "ldap://service:directory-secret@directory.example",
                "dc=example"
            )
            .err()
            .is_some_and(|error| !format!("{error:?} {error}").contains("directory-secret"))
        );
        assert!(LdapConfig::new("http://directory.example", "dc=example").is_err());
        assert!(LdapConfig::new("ldap://directory.example", "").is_err());
        assert!(
            LdapConfig::new("ldap://directory.example", "dc=example")
                .map(|config| config.validate())
                .unwrap_or(Ok(()))
                .is_err()
        );
        let remote = LdapConfig::new("ldap://directory.example", "dc=example")
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(LdapAuthenticator::new(remote.clone()).is_err());
        assert!(LdapAuthenticator::new(remote.with_insecure_plaintext()).is_ok());
        assert!(
            LdapConfig::new("ldap://127.0.0.1", "dc=example")
                .and_then(|config| config.with_user_filter("(uid=alice)").validate())
                .is_err(),
            "the user filter needs a {{user}} placeholder"
        );
    }

    #[tokio::test]
    async fn empty_passwords_never_connect() {
        // Port 1 has no listener: reaching the network would produce a
        // different error than MissingCredentials.
        let config = LdapConfig::new("ldap://127.0.0.1:1", "dc=example")
            .unwrap_or_else(|error| panic!("{error}"));
        let authenticator =
            LdapAuthenticator::new(config).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            authenticator.authenticate("alice", "").await,
            Err(AuthError::MissingCredentials)
        );
        assert_eq!(
            authenticator.authenticate("", "secret").await,
            Err(AuthError::MissingCredentials)
        );
    }

    type Directory = Arc<BTreeMap<String, BTreeMap<String, Vec<String>>>>;

    fn attribute_values(attributes: &BTreeMap<String, Vec<String>>, name: &str) -> String {
        attributes
            .get(name)
            .and_then(|values| values.first())
            .cloned()
            .unwrap_or_default()
    }

    fn bind_response(id: i64, code: u8) -> Vec<u8> {
        sequence(&[
            integer(id),
            tlv(
                0x61,
                &[enumerated(code), octet_string(b""), octet_string(b"")].concat(),
            ),
        ])
    }

    fn search_entry(id: i64, dn: &str, attributes: &BTreeMap<String, Vec<String>>) -> Vec<u8> {
        let mut list = Vec::new();
        for (name, values) in attributes {
            if name == "userpassword" {
                continue;
            }
            let values = tlv(
                0x31,
                &values
                    .iter()
                    .map(|value| octet_string(value.as_bytes()))
                    .collect::<Vec<_>>()
                    .concat(),
            );
            list.push(sequence(&[octet_string(name.as_bytes()), values]));
        }
        sequence(&[
            integer(id),
            tlv(
                0x64,
                &[octet_string(dn.as_bytes()), sequence(&list)].concat(),
            ),
        ])
    }

    fn search_done(id: i64, code: u8) -> Vec<u8> {
        sequence(&[
            integer(id),
            tlv(
                0x65,
                &[enumerated(code), octet_string(b""), octet_string(b"")].concat(),
            ),
        ])
    }

    fn decode_filter(tag: u8, content: &[u8]) -> Filter {
        let mut reader = BerReader::new(content);
        match tag {
            0xa3 => {
                let (_, attribute) = reader.read_tlv().unwrap_or((0, b""));
                let (_, value) = reader.read_tlv().unwrap_or((0, b""));
                Filter::Equality {
                    attribute: String::from_utf8_lossy(attribute).into_owned(),
                    value: String::from_utf8_lossy(value).into_owned(),
                }
            }
            0x87 => Filter::Presence(String::from_utf8_lossy(content).into_owned()),
            0xa0 | 0xa1 => {
                let mut filters = Vec::new();
                while let Some((tag, content)) = reader.read_tlv() {
                    filters.push(decode_filter(tag, content));
                }
                if tag == 0xa0 {
                    Filter::And(filters)
                } else {
                    Filter::Or(filters)
                }
            }
            _ => {
                let (tag, content) = reader.read_tlv().unwrap_or((0, b""));
                Filter::Not(Box::new(decode_filter(tag, content)))
            }
        }
    }

    async fn handle_connection(
        stream: &mut TcpStream,
        directory: &BTreeMap<String, BTreeMap<String, Vec<String>>>,
        service: &(String, String),
    ) -> Result<(), AuthError> {
        loop {
            let (id, tag, content) = read_message(stream).await?;
            let mut reader = BerReader::new(&content);
            match tag {
                0x60 => {
                    let _version = reader.read_integer();
                    let (_, dn) = reader.read_tlv().unwrap_or((0, b""));
                    let (_, password) = reader.read_tlv().unwrap_or((0, b""));
                    let dn = String::from_utf8_lossy(dn).into_owned();
                    let password = String::from_utf8_lossy(password).into_owned();
                    let service_ok = dn == service.0 && password == service.1;
                    let user_ok = directory.get(&dn).is_some_and(|attributes| {
                        attribute_values(attributes, "userpassword") == password
                    });
                    let code = if service_ok || user_ok { 0 } else { 49 };
                    stream
                        .write_all(&bind_response(id, code))
                        .await
                        .map_err(|_| AuthError::ProviderUnavailable)?;
                }
                0x63 => {
                    let (_, base) = reader.read_tlv().unwrap_or((0, b""));
                    let base = String::from_utf8_lossy(base).into_owned();
                    reader.read_tlv(); // scope
                    reader.read_tlv(); // derefAliases
                    reader.read_tlv(); // sizeLimit
                    reader.read_tlv(); // timeLimit
                    reader.read_tlv(); // typesOnly
                    let (tag, filter) = reader.read_tlv().unwrap_or((0, b""));
                    let filter = decode_filter(tag, filter);
                    for (dn, attributes) in directory {
                        if dn.ends_with(&base) && filter.matches(attributes) {
                            stream
                                .write_all(&search_entry(id, dn, attributes))
                                .await
                                .map_err(|_| AuthError::ProviderUnavailable)?;
                        }
                    }
                    stream
                        .write_all(&search_done(id, 0))
                        .await
                        .map_err(|_| AuthError::ProviderUnavailable)?;
                }
                _ => return Ok(()),
            }
        }
    }

    async fn serve(listener: TcpListener, directory: Directory, service: (String, String)) {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let directory = Arc::clone(&directory);
            let service = service.clone();
            tokio::spawn(async move {
                let _ = handle_connection(&mut stream, &directory, &service).await;
            });
        }
    }

    #[tokio::test]
    async fn authenticates_against_a_mock_ldap_directory() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|error| panic!("{error}"))
            .port();
        let directory: Directory = Arc::new(BTreeMap::from([
            (
                "uid=alice,ou=people,dc=example,dc=test".to_owned(),
                BTreeMap::from([
                    ("objectclass".to_owned(), vec!["person".to_owned()]),
                    ("uid".to_owned(), vec!["alice".to_owned()]),
                    ("mail".to_owned(), vec!["alice@example.test".to_owned()]),
                    (
                        "memberof".to_owned(),
                        vec!["cn=admins,ou=groups,dc=example,dc=test".to_owned()],
                    ),
                    ("userpassword".to_owned(), vec!["alice-pass".to_owned()]),
                ]),
            ),
            (
                "uid=bob,ou=people,dc=example,dc=test".to_owned(),
                BTreeMap::from([
                    ("objectclass".to_owned(), vec!["person".to_owned()]),
                    ("uid".to_owned(), vec!["bob".to_owned()]),
                    ("userpassword".to_owned(), vec!["bob-pass".to_owned()]),
                ]),
            ),
        ]));
        tokio::spawn(serve(
            listener,
            Arc::clone(&directory),
            (
                "cn=admin,dc=example,dc=test".to_owned(),
                "admin-pass".to_owned(),
            ),
        ));

        let config = LdapConfig::new(
            format!("ldap://127.0.0.1:{port}"),
            "ou=people,dc=example,dc=test",
        )
        .unwrap_or_else(|error| panic!("{error}"))
        .with_service_account("cn=admin,dc=example,dc=test", "admin-pass")
        .with_user_filter("(&(objectClass=person)(uid={user}))");
        let authenticator =
            LdapAuthenticator::new(config).unwrap_or_else(|error| panic!("{error}"));

        let principal = authenticator
            .authenticate("alice", "alice-pass")
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(principal.subject, "alice");
        assert!(
            principal
                .roles
                .contains("cn=admins,ou=groups,dc=example,dc=test")
        );
        assert_eq!(
            principal.attributes.get("email"),
            Some(&serde_json::json!("alice@example.test"))
        );

        assert_eq!(
            authenticator.authenticate("alice", "wrong").await,
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            authenticator.authenticate("mallory", "x").await,
            Err(AuthError::InvalidCredentials)
        );
        // Escaped filter input cannot widen the search.
        assert_eq!(
            authenticator.authenticate("alice)(uid=*", "x").await,
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            authenticator
                .authenticate("bob", "bob-pass")
                .await
                .map(|p| p.subject),
            Ok("bob".to_owned())
        );
    }
}
