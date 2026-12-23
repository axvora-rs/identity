//! Typed plugin identity bound to a reviewed manifest digest.
//!
//! Plugins cross an untrusted boundary. A plugin principal therefore carries
//! an explicit [`PrincipalKind::Plugin`], the validated plugin identifier, and
//! the SHA-256 digest of the manifest that was reviewed. The token verifier
//! rejects any credential whose subject or digest does not match the expected
//! identity, so a renamed or replaced plugin cannot inherit another plugin's
//! authority.

use std::fmt;

use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{AuthError, AuthenticationMethod, Principal, PrincipalKind, TokenVerifier};

/// Attribute carrying the reviewed manifest digest.
pub const MANIFEST_DIGEST_ATTRIBUTE: &str = "plugin.manifest_sha256";
/// Attribute marking plugin output as untrusted.
pub const UNTRUSTED_ATTRIBUTE: &str = "plugin.untrusted";

/// A validated plugin identifier such as `vendor.plugin`.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct PluginId(String);

impl PluginId {
    const MAX_BYTES: usize = 96;

    /// Accepts lowercase ASCII letters, digits, `.`, `-`, and `_`, starting
    /// with a letter or digit and containing no empty dot-separated segment.
    pub fn new(value: impl Into<String>) -> Result<Self, AuthError> {
        let value = value.into();
        let valid_characters = value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_')
        });
        if value.is_empty()
            || value.len() > Self::MAX_BYTES
            || !valid_characters
            || !value
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            || value.split('.').any(str::is_empty)
        {
            return Err(AuthError::InvalidIdentity);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PluginId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Debug for PluginId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("PluginId").field(&self.0).finish()
    }
}

/// SHA-256 of the reviewed plugin manifest.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ManifestDigest([u8; 32]);

impl ManifestDigest {
    pub fn of(manifest: &[u8]) -> Self {
        Self(Sha256::digest(manifest).into())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

impl fmt::Debug for ManifestDigest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ManifestDigest(")?;
        formatter.write_str(&self.to_hex())?;
        formatter.write_str(")")
    }
}

/// Reviewed plugin identity: identifier plus manifest digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PluginIdentity {
    id: PluginId,
    digest: ManifestDigest,
}

impl PluginIdentity {
    pub fn new(id: PluginId, manifest: &[u8]) -> Self {
        Self {
            id,
            digest: ManifestDigest::of(manifest),
        }
    }

    pub fn id(&self) -> &PluginId {
        &self.id
    }

    pub fn digest(&self) -> ManifestDigest {
        self.digest
    }

    /// Builds the untrusted plugin principal used at the authentication
    /// boundary. The tenant is copied only when the application already
    /// authorized it.
    pub fn principal(&self, tenant: Option<&str>) -> Principal {
        let mut principal = Principal::for_kind(
            PrincipalKind::Plugin,
            self.id.as_str(),
            AuthenticationMethod::Custom("plugin".to_owned()),
        );
        principal.tenant = tenant.map(str::to_owned);
        principal.attributes.insert(
            MANIFEST_DIGEST_ATTRIBUTE.to_owned(),
            Value::String(self.digest.to_hex()),
        );
        principal
            .attributes
            .insert(UNTRUSTED_ATTRIBUTE.to_owned(), Value::Bool(true));
        principal
    }
}

/// Verifies a plugin credential against one expected identity.
pub struct PluginTokenVerifier<V> {
    inner: V,
    expected: PluginIdentity,
}

impl<V> PluginTokenVerifier<V> {
    pub fn new(inner: V, expected: PluginIdentity) -> Self {
        Self { inner, expected }
    }
}

impl<V: TokenVerifier> TokenVerifier for PluginTokenVerifier<V> {
    fn verify(&self, token: &str) -> Result<Principal, AuthError> {
        let principal = self.inner.verify(token)?;
        if principal.kind() != PrincipalKind::Plugin
            || principal.subject != self.expected.id.as_str()
        {
            return Err(AuthError::InvalidIdentity);
        }
        let digest = principal
            .attributes
            .get(MANIFEST_DIGEST_ATTRIBUTE)
            .and_then(Value::as_str)
            .ok_or(AuthError::InvalidIdentity)?;
        let expected = self.expected.digest.to_hex();
        if !bool::from(digest.as_bytes().ct_eq(expected.as_bytes())) {
            return Err(AuthError::InvalidCredentials);
        }
        Ok(principal)
    }
}

impl<V: fmt::Debug> fmt::Debug for PluginTokenVerifier<V> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PluginTokenVerifier")
            .field("inner", &self.inner)
            .field("expected", &self.expected)
            .finish()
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

    fn identity() -> Result<PluginIdentity, AuthError> {
        Ok(PluginIdentity::new(
            PluginId::new("vendor.audit")?,
            b"name = \"audit\"\n",
        ))
    }

    #[test]
    fn plugin_principals_are_untrusted_and_digest_bound() -> Result<(), AuthError> {
        let identity = identity()?;
        let principal = identity.principal(Some("tenant-a"));
        assert_eq!(principal.kind(), PrincipalKind::Plugin);
        assert!(PrincipalKind::Plugin.is_untrusted());
        assert_eq!(principal.tenant.as_deref(), Some("tenant-a"));
        assert_eq!(
            principal.attributes[MANIFEST_DIGEST_ATTRIBUTE].as_str(),
            Some(identity.digest().to_hex().as_str())
        );
        assert_eq!(
            principal.attributes[UNTRUSTED_ATTRIBUTE].as_bool(),
            Some(true)
        );
        assert!(!format!("{principal:?}").contains(&identity.digest().to_hex()));
        Ok(())
    }

    #[test]
    fn verifier_accepts_the_exact_identity() -> Result<(), AuthError> {
        let identity = identity()?;
        let verifier = PluginTokenVerifier::new(Fixed(identity.principal(None)), identity.clone());
        let principal = verifier.verify("token")?;
        assert_eq!(principal.subject, identity.id().as_str());
        Ok(())
    }

    #[test]
    fn verifier_rejects_replaced_manifest_and_wrong_kind() -> Result<(), AuthError> {
        let identity = identity()?;
        let mut replaced = identity.principal(None);
        replaced.attributes.insert(
            MANIFEST_DIGEST_ATTRIBUTE.to_owned(),
            Value::String(ManifestDigest::of(b"tampered").to_hex()),
        );
        let verifier = PluginTokenVerifier::new(Fixed(replaced), identity.clone());
        assert!(matches!(
            verifier.verify("token"),
            Err(AuthError::InvalidCredentials)
        ));

        let service = Principal::for_kind(
            PrincipalKind::Service,
            identity.id().as_str(),
            AuthenticationMethod::ApiKey,
        );
        let verifier = PluginTokenVerifier::new(Fixed(service), identity);
        assert!(matches!(
            verifier.verify("token"),
            Err(AuthError::InvalidIdentity)
        ));
        Ok(())
    }

    #[test]
    fn plugin_ids_are_validated() {
        for invalid in [
            "",
            "Vendor",
            "vendor..plugin",
            ".plugin",
            "vendor/plugin",
            "a b",
        ] {
            assert!(PluginId::new(invalid).is_err(), "{invalid:?}");
        }
        assert!(PluginId::new("vendor.plugin-1").is_ok());
    }
}
