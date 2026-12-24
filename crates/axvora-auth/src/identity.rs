//! Typed identity kinds and workload identifiers.
//!
//! A [`Principal`](crate::Principal) carries a [`PrincipalKind`] so trust
//! boundaries are explicit: end users, trusted services, workloads, and
//! untrusted plugins or agents are not interchangeable. Workload identities use
//! SPIFFE IDs and are verified through the existing token-verifier contract.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{AuthError, AuthenticationMethod, Principal, TokenVerifier};

/// The kind of identity behind an authenticated principal.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// A human end user.
    #[default]
    User,
    /// A trusted first-party service.
    Service,
    /// A workload identity, typically a SPIFFE ID backed by a short-lived SVID.
    Workload,
    /// A plugin. Treat its output as untrusted.
    Plugin,
    /// An AI agent. Treat its output as untrusted.
    Agent,
}

impl PrincipalKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Service => "service",
            Self::Workload => "workload",
            Self::Plugin => "plugin",
            Self::Agent => "agent",
        }
    }

    /// Plugins and agents cross an untrusted boundary and need sandboxing,
    /// least privilege, and output validation.
    pub const fn is_untrusted(self) -> bool {
        matches!(self, Self::Plugin | Self::Agent)
    }
}

/// A parsed `spiffe://trust-domain/path` workload identifier.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SpiffeId {
    trust_domain: String,
    path: String,
}

impl SpiffeId {
    pub const SCHEME: &'static str = "spiffe://";
    const MAX_BYTES: usize = 2048;
    const MAX_TRUST_DOMAIN_BYTES: usize = 255;

    /// Parses and validates a SPIFFE ID.
    ///
    /// The trust domain is a DNS-like name without userinfo or a port. Path
    /// segments reject empty segments, `.`, `..`, query markers, fragments,
    /// and non-ASCII or control characters.
    pub fn parse(value: &str) -> Result<Self, AuthError> {
        if value.len() > Self::MAX_BYTES {
            return Err(AuthError::InvalidIdentity);
        }
        let rest = value
            .strip_prefix(Self::SCHEME)
            .ok_or(AuthError::InvalidIdentity)?;
        let (trust_domain, path, had_separator) = match rest.split_once('/') {
            Some((domain, path)) => (domain, path, true),
            None => (rest, "", false),
        };
        validate_trust_domain(trust_domain)?;
        validate_spiffe_path(path, had_separator)?;
        Ok(Self {
            trust_domain: trust_domain.to_owned(),
            path: path.to_owned(),
        })
    }

    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    pub fn path(&self) -> &str {
        &self.path
    }
}

fn validate_trust_domain(trust_domain: &str) -> Result<(), AuthError> {
    if trust_domain.is_empty() || trust_domain.len() > SpiffeId::MAX_TRUST_DOMAIN_BYTES {
        return Err(AuthError::InvalidIdentity);
    }
    if !trust_domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
            })
    }) {
        return Err(AuthError::InvalidIdentity);
    }
    Ok(())
}

fn validate_spiffe_path(path: &str, had_separator: bool) -> Result<(), AuthError> {
    if path.contains(['?', '#']) || path.chars().any(char::is_control) {
        return Err(AuthError::InvalidIdentity);
    }
    if path.is_empty() {
        if had_separator {
            return Err(AuthError::InvalidIdentity);
        }
        return Ok(());
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(AuthError::InvalidIdentity);
        }
        if !segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
        {
            return Err(AuthError::InvalidIdentity);
        }
    }
    Ok(())
}

impl fmt::Display for SpiffeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            write!(formatter, "{}{}", Self::SCHEME, self.trust_domain)
        } else {
            write!(
                formatter,
                "{}{}/{}",
                Self::SCHEME,
                self.trust_domain,
                self.path
            )
        }
    }
}

impl fmt::Debug for SpiffeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SpiffeId")
            .field("trust_domain", &self.trust_domain)
            .field("path_present", &!self.path.is_empty())
            .finish()
    }
}

/// Wraps a token verifier and requires the subject to be a SPIFFE ID.
pub struct WorkloadTokenVerifier<V> {
    inner: V,
}

impl<V> WorkloadTokenVerifier<V> {
    pub fn new(inner: V) -> Self {
        Self { inner }
    }
}

impl<V: TokenVerifier> TokenVerifier for WorkloadTokenVerifier<V> {
    fn verify(&self, token: &str) -> Result<Principal, AuthError> {
        let principal = self.inner.verify(token)?;
        let spiffe = SpiffeId::parse(&principal.subject)?;
        Ok(principal
            .with_kind(PrincipalKind::Workload)
            .with_subject(spiffe.to_string()))
    }
}

impl Principal {
    /// Creates a principal with an explicit identity kind.
    pub fn for_kind(
        kind: PrincipalKind,
        subject: impl Into<String>,
        method: AuthenticationMethod,
    ) -> Self {
        Self {
            kind,
            ..Self::authenticated(subject, method)
        }
    }

    pub fn with_kind(mut self, kind: PrincipalKind) -> Self {
        self.kind = kind;
        self
    }

    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = subject.into();
        self
    }

    pub fn kind(&self) -> PrincipalKind {
        self.kind
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(Principal);

    impl TokenVerifier for Fixed {
        fn verify(&self, _token: &str) -> Result<Principal, AuthError> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn spiffe_ids_are_parsed_and_rendered_canonically() -> Result<(), AuthError> {
        let id = SpiffeId::parse("spiffe://example.org/ns/payments/sa/api")?;
        assert_eq!(id.trust_domain(), "example.org");
        assert_eq!(id.path(), "ns/payments/sa/api");
        assert_eq!(id.to_string(), "spiffe://example.org/ns/payments/sa/api");
        assert_eq!(
            SpiffeId::parse("spiffe://example.org")?.to_string(),
            "spiffe://example.org"
        );
        Ok(())
    }

    #[test]
    fn malformed_spiffe_ids_are_rejected() {
        for value in [
            "https://example.org/workload",
            "spiffe://",
            "spiffe://example.org/",
            "spiffe://example.org/a//b",
            "spiffe://example.org/a/../b",
            "spiffe://example.org/a?query",
            "spiffe://example.org/a#fragment",
            "spiffe://user@example.org/a",
            "spiffe://Example.org/a",
            "spiffe://example.org/a b",
        ] {
            assert!(
                matches!(SpiffeId::parse(value), Err(AuthError::InvalidIdentity)),
                "{value}"
            );
        }
    }

    #[test]
    fn workload_verifier_requires_a_spiffe_subject() -> Result<(), AuthError> {
        let verifier = WorkloadTokenVerifier::new(Fixed(Principal::authenticated(
            "spiffe://example.org/ns/payments",
            AuthenticationMethod::BearerJwt,
        )));
        let principal = verifier.verify("token")?;
        assert_eq!(principal.kind, PrincipalKind::Workload);
        assert_eq!(principal.subject, "spiffe://example.org/ns/payments");
        Ok(())
    }

    #[test]
    fn workload_verifier_rejects_a_non_spiffe_subject() {
        let verifier = WorkloadTokenVerifier::new(Fixed(Principal::authenticated(
            "alice",
            AuthenticationMethod::BearerJwt,
        )));
        assert!(matches!(
            verifier.verify("token"),
            Err(AuthError::InvalidIdentity)
        ));
    }

    #[test]
    fn plugins_and_agents_are_untrusted() {
        assert!(PrincipalKind::Plugin.is_untrusted());
        assert!(PrincipalKind::Agent.is_untrusted());
        assert!(!PrincipalKind::User.is_untrusted());
        assert!(!PrincipalKind::Service.is_untrusted());
        assert!(!PrincipalKind::Workload.is_untrusted());
    }
}
