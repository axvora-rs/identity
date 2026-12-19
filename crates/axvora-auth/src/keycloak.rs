//! Keycloak-specific OpenID Connect helpers.
//!
//! Keycloak follows OIDC but has conventions worth encoding once:
//!
//! - discovery lives at `{base}/realms/{realm}/.well-known/openid-configuration`
//!   and the issuer is `{base}/realms/{realm}`;
//! - roles are nested in `realm_access.roles` and
//!   `resource_access.<client>.roles` instead of a flat `roles` claim;
//! - group membership is a `groups` array;
//! - logout uses `end_session_endpoint` with `id_token_hint` and an optional
//!   `post_logout_redirect_uri`;
//! - back-channel logout support is advertised in the discovery document.
//!
//! This module validates that a discovery document actually belongs to the
//! configured realm, so a misdirected or spoofed document cannot silently
//! switch issuers.

use std::fmt;

use serde_json::Value;
use url::Url;

use crate::{AuthError, JwtClaims, OidcDiscovery, Principal, oauth2::encode_component};

/// A Keycloak realm identified by its server URL.
#[derive(Clone, Eq, PartialEq)]
pub struct KeycloakRealm {
    base_url: String,
    realm: String,
}

impl fmt::Debug for KeycloakRealm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeycloakRealm")
            .field("base_url", &"[REDACTED]")
            .field("realm", &self.realm)
            .finish()
    }
}

impl KeycloakRealm {
    /// Creates a realm reference. The server URL must use HTTPS and the realm
    /// name is restricted to characters that are safe in a URL path.
    pub fn new(base_url: impl Into<String>, realm: impl Into<String>) -> Result<Self, AuthError> {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        let realm = realm.into();
        let Some(authority_and_path) = base_url.strip_prefix("https://") else {
            return Err(AuthError::NotConfigured);
        };
        let authority = authority_and_path
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        if authority.is_empty()
            || authority.contains('@')
            || base_url.contains(['?', '#'])
            || base_url
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
        {
            return Err(AuthError::NotConfigured);
        }
        if realm.is_empty()
            || realm.len() > 255
            || !realm
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(AuthError::NotConfigured);
        }
        Ok(Self { base_url, realm })
    }

    /// `{base}/realms/{realm}`.
    pub fn realm_url(&self) -> String {
        format!("{}/realms/{}", self.base_url, self.realm)
    }

    /// OIDC discovery document URL for the realm.
    pub fn discovery_url(&self) -> String {
        format!("{}/.well-known/openid-configuration", self.realm_url())
    }

    /// Parses and validates a discovery document fetched for this realm.
    pub fn parse_discovery(&self, json: &str) -> Result<KeycloakEndpoints, AuthError> {
        let discovery = OidcDiscovery::from_json(json)?;
        if discovery.issuer.trim_end_matches('/') != self.realm_url() {
            return Err(AuthError::ProviderMetadata(
                "discovery issuer does not match the configured realm".to_owned(),
            ));
        }
        let expected_origin = Url::parse(&self.base_url)
            .map_err(|_| AuthError::NotConfigured)?
            .origin();
        for endpoint in [
            Some(discovery.authorization_endpoint.as_str()),
            Some(discovery.token_endpoint.as_str()),
            Some(discovery.jwks_uri.as_str()),
            discovery.userinfo_endpoint.as_deref(),
            discovery.end_session_endpoint.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let url = Url::parse(endpoint).map_err(|_| {
                AuthError::ProviderMetadata(
                    "discovery contains an invalid Keycloak endpoint".to_owned(),
                )
            })?;
            if url.scheme() != "https"
                || !url.username().is_empty()
                || url.password().is_some()
                || url.origin() != expected_origin
            {
                return Err(AuthError::ProviderMetadata(
                    "discovery endpoint is outside the configured Keycloak origin".to_owned(),
                ));
            }
        }
        Ok(KeycloakEndpoints {
            backchannel_logout_supported: discovery.backchannel_logout_supported.unwrap_or(false),
            backchannel_logout_session_supported: discovery
                .backchannel_logout_session_supported
                .unwrap_or(false),
            discovery,
        })
    }
}

/// Validated discovery data for one realm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeycloakEndpoints {
    pub discovery: OidcDiscovery,
    pub backchannel_logout_supported: bool,
    pub backchannel_logout_session_supported: bool,
}

impl KeycloakEndpoints {
    pub fn issuer(&self) -> &str {
        &self.discovery.issuer
    }

    pub fn authorization_endpoint(&self) -> &str {
        &self.discovery.authorization_endpoint
    }

    pub fn token_endpoint(&self) -> &str {
        &self.discovery.token_endpoint
    }

    pub fn jwks_uri(&self) -> &str {
        &self.discovery.jwks_uri
    }

    pub fn end_session_endpoint(&self) -> Option<&str> {
        self.discovery.end_session_endpoint.as_deref()
    }

    /// Builds the RP-initiated logout URL. `id_token_hint` should be the ID
    /// token of the session being ended; `post_logout_redirect_uri` must be
    /// registered with the client.
    pub fn logout_url(
        &self,
        id_token_hint: Option<&str>,
        post_logout_redirect_uri: Option<&str>,
        state: Option<&str>,
    ) -> Result<String, AuthError> {
        let endpoint = self
            .end_session_endpoint()
            .ok_or(AuthError::NotConfigured)?;
        let mut parameters = Vec::new();
        if let Some(hint) = id_token_hint {
            parameters.push(format!("id_token_hint={}", encode_component(hint)));
        }
        if let Some(redirect) = post_logout_redirect_uri {
            parameters.push(format!(
                "post_logout_redirect_uri={}",
                encode_component(redirect)
            ));
        }
        if let Some(state) = state {
            parameters.push(format!("state={}", encode_component(state)));
        }
        if parameters.is_empty() {
            return Ok(endpoint.to_owned());
        }
        let separator = if endpoint.contains('?') { '&' } else { '?' };
        Ok(format!("{endpoint}{separator}{}", parameters.join("&")))
    }
}

/// Keycloak role, group, and tenant claims extracted from a verified token.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KeycloakClaims {
    pub realm_roles: Vec<String>,
    pub client_roles: Vec<String>,
    pub groups: Vec<String>,
    pub tenant: Option<String>,
}

impl KeycloakClaims {
    /// Extracts roles for `client_id` (when given), groups, and the tenant
    /// from a dotted claim path such as `tenant` or `acme.tenant`.
    ///
    /// Malformed claims are ignored rather than failing authentication: a
    /// token with an unexpected shape simply grants fewer roles.
    pub fn from_claims(
        claims: &JwtClaims,
        client_id: Option<&str>,
        tenant_claim: Option<&str>,
    ) -> Self {
        let strings = |value: Option<&Value>| -> Vec<String> {
            value
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        let realm_roles = strings(
            claims
                .extra
                .get("realm_access")
                .and_then(|value| value.get("roles")),
        );
        let client_roles = client_id
            .and_then(|client| {
                claims
                    .extra
                    .get("resource_access")
                    .and_then(|value| value.get(client))
            })
            .map(|value| strings(value.get("roles")))
            .unwrap_or_default();
        let groups = strings(claims.extra.get("groups"));
        let tenant = tenant_claim
            .and_then(|path| claim_path(&claims.extra, path))
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        Self {
            realm_roles,
            client_roles,
            groups,
            tenant,
        }
    }

    /// Applies realm/client roles, groups, and tenant to an authenticated principal.
    ///
    /// Group membership is stored in the `keycloak.groups` attribute and never
    /// promoted to an authorization role. Realm role names remain unchanged;
    /// client roles use a `keycloak-client:` prefix so a client role cannot
    /// satisfy a realm role policy with the same name. Realm roles in either
    /// reserved namespace are escaped with `keycloak-realm:`.
    pub fn apply_to(&self, principal: &mut Principal) {
        principal
            .roles
            .extend(self.realm_roles.iter().map(|role| realm_role_name(role)));
        principal.roles.extend(
            self.client_roles
                .iter()
                .map(|role| format!("keycloak-client:{role}")),
        );
        principal.attributes.insert(
            "keycloak.groups".to_owned(),
            Value::Array(self.groups.iter().cloned().map(Value::String).collect()),
        );
        if self.tenant.is_some() {
            principal.tenant.clone_from(&self.tenant);
        }
    }

    /// Realm roles and client-qualified roles in a stable order.
    pub fn all_roles(&self) -> Vec<String> {
        let mut roles: Vec<String> = self
            .realm_roles
            .iter()
            .map(|role| realm_role_name(role))
            .collect();
        roles.extend(
            self.client_roles
                .iter()
                .map(|role| format!("keycloak-client:{role}")),
        );
        roles.sort();
        roles.dedup();
        roles
    }
}

fn realm_role_name(role: &str) -> String {
    if role.starts_with("keycloak-client:") || role.starts_with("keycloak-realm:") {
        format!("keycloak-realm:{role}")
    } else {
        role.to_owned()
    }
}

fn claim_path<'a>(
    root: &'a std::collections::BTreeMap<String, Value>,
    path: &str,
) -> Option<&'a Value> {
    let mut segments = path.split('.');
    let mut current = root.get(segments.next()?)?;
    for segment in segments {
        current = current.get(segment)?;
    }
    Some(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REALM_URL: &str = "https://keycloak.example.test/realms/axvora";

    fn discovery_json(issuer: &str) -> String {
        format!(
            r#"{{
                "issuer": "{issuer}",
                "authorization_endpoint": "https://keycloak.example.test/realms/axvora/protocol/openid-connect/auth",
                "token_endpoint": "https://keycloak.example.test/realms/axvora/protocol/openid-connect/token",
                "jwks_uri": "https://keycloak.example.test/realms/axvora/protocol/openid-connect/certs",
                "end_session_endpoint": "https://keycloak.example.test/realms/axvora/protocol/openid-connect/logout",
                "backchannel_logout_supported": true,
                "backchannel_logout_session_supported": true
            }}"#
        )
    }

    fn claims(extra: Value) -> JwtClaims {
        let extra = serde_json::from_value(extra).unwrap_or_default();
        JwtClaims {
            sub: "user-1".to_owned(),
            exp: u64::MAX,
            iat: None,
            nbf: None,
            iss: Some(REALM_URL.to_owned()),
            aud: None,
            roles: Vec::new(),
            tenant: None,
            extra,
        }
    }

    #[test]
    fn realm_urls_are_built_and_validated() {
        let realm = KeycloakRealm::new("https://keycloak.example.test/", "axvora")
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(realm.realm_url(), REALM_URL);
        assert_eq!(
            realm.discovery_url(),
            "https://keycloak.example.test/realms/axvora/.well-known/openid-configuration"
        );
        assert!(KeycloakRealm::new("http://keycloak.example.test", "axvora").is_err());
        assert!(KeycloakRealm::new("https://keycloak.example.test", "").is_err());
        assert!(KeycloakRealm::new("https://keycloak.example.test", "bad/realm").is_err());
        assert!(KeycloakRealm::new("https://keycloak.example.test", "a b").is_err());
    }

    #[test]
    fn discovery_is_bound_to_the_configured_realm() {
        let realm = KeycloakRealm::new("https://keycloak.example.test", "axvora")
            .unwrap_or_else(|error| panic!("{error}"));
        let endpoints = realm
            .parse_discovery(&discovery_json(REALM_URL))
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(endpoints.backchannel_logout_supported);
        assert!(endpoints.backchannel_logout_session_supported);
        assert_eq!(endpoints.issuer(), REALM_URL);
        assert!(endpoints.end_session_endpoint().is_some());

        let other = realm.parse_discovery(&discovery_json(
            "https://keycloak.example.test/realms/other",
        ));
        assert!(matches!(other, Err(AuthError::ProviderMetadata(_))));
    }

    #[test]
    fn logout_url_encodes_parameters() {
        let realm = KeycloakRealm::new("https://keycloak.example.test", "axvora")
            .unwrap_or_else(|error| panic!("{error}"));
        let endpoints = realm
            .parse_discovery(&discovery_json(REALM_URL))
            .unwrap_or_else(|error| panic!("{error}"));
        let url = endpoints
            .logout_url(
                Some("header.payload.signature"),
                Some("https://app.example.test/bye?a=1"),
                Some("state-1"),
            )
            .unwrap_or_else(|error| panic!("{error}"));
        assert!(url.starts_with(
            "https://keycloak.example.test/realms/axvora/protocol/openid-connect/logout?"
        ));
        assert!(url.contains("id_token_hint=header.payload.signature"));
        assert!(
            url.contains("post_logout_redirect_uri=https%3A%2F%2Fapp.example.test%2Fbye%3Fa%3D1")
        );
        assert!(url.contains("state=state-1"));
        assert_eq!(
            endpoints.logout_url(None, None, None).unwrap_or_default(),
            "https://keycloak.example.test/realms/axvora/protocol/openid-connect/logout"
        );

        let without_logout = KeycloakEndpoints {
            discovery: OidcDiscovery {
                end_session_endpoint: None,
                ..endpoints.discovery
            },
            ..endpoints
        };
        assert!(matches!(
            without_logout.logout_url(None, None, None),
            Err(AuthError::NotConfigured)
        ));
    }

    #[test]
    fn claims_map_roles_groups_and_tenant() {
        let claims = claims(serde_json::json!({
            "realm_access": {"roles": ["admin", "reader"]},
            "resource_access": {"axvora-web": {"roles": ["editor"]}, "other": {"roles": ["ignored"]}},
            "groups": ["/team-a", "/team-b"],
            "tenant": "acme",
        }));
        let mapped = KeycloakClaims::from_claims(&claims, Some("axvora-web"), Some("tenant"));
        assert_eq!(mapped.realm_roles, vec!["admin", "reader"]);
        assert_eq!(mapped.client_roles, vec!["editor"]);
        assert_eq!(mapped.groups, vec!["/team-a", "/team-b"]);
        assert_eq!(mapped.tenant.as_deref(), Some("acme"));
        assert_eq!(
            mapped.all_roles(),
            vec!["admin", "keycloak-client:editor", "reader"]
        );

        let mut principal = Principal::anonymous();
        mapped.apply_to(&mut principal);
        assert!(principal.roles.contains("admin"));
        assert!(principal.roles.contains("keycloak-client:editor"));
        assert!(!principal.roles.contains("editor"));
        assert!(!principal.roles.contains("/team-b"));
        assert_eq!(
            principal.attributes.get("keycloak.groups"),
            Some(&serde_json::json!(["/team-a", "/team-b"]))
        );
        assert_eq!(principal.tenant.as_deref(), Some("acme"));
    }

    #[test]
    fn nested_tenant_claims_and_malformed_values_are_handled() {
        let claims = claims(serde_json::json!({
            "acme": {"tenant": "nested-tenant"},
            "realm_access": {"roles": "not-an-array"},
            "groups": [1, true, "valid"],
        }));
        let mapped = KeycloakClaims::from_claims(&claims, None, Some("acme.tenant"));
        assert_eq!(mapped.tenant.as_deref(), Some("nested-tenant"));
        assert!(mapped.realm_roles.is_empty());
        assert!(mapped.client_roles.is_empty());
        assert_eq!(mapped.groups, vec!["valid"]);

        let mapped = KeycloakClaims::from_claims(&claims, None, Some("missing.path"));
        assert_eq!(mapped.tenant, None);

        let mapped = KeycloakClaims::from_claims(&claims, None, None);
        assert_eq!(mapped.tenant, None);
        let mut principal = Principal::anonymous();
        mapped.apply_to(&mut principal);
        assert_eq!(principal.tenant, None);
    }
}
