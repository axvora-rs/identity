use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::AuthorizationError;

/// The caller requesting access.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Subject {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub roles: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, Value>,
    #[serde(default)]
    pub anonymous: bool,
}

impl fmt::Debug for Subject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Subject")
            .field("id", &"[REDACTED]")
            .field("tenant_present", &self.tenant.is_some())
            .field("role_count", &self.roles.len())
            .field("attribute_count", &self.attributes.len())
            .field("anonymous", &self.anonymous)
            .finish()
    }
}

impl Subject {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            ..Self::default()
        }
    }

    pub fn anonymous() -> Self {
        Self {
            id: "anonymous".to_owned(),
            anonymous: true,
            ..Self::default()
        }
    }

    pub fn with_tenant(mut self, tenant: impl Into<String>) -> Self {
        self.tenant = Some(tenant.into()).filter(|tenant| !tenant.trim().is_empty());
        self
    }

    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.roles.insert(role.into());
        self
    }

    pub fn with_attribute(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.attributes.insert(name.into(), value.into());
        self
    }
}

/// The resource being accessed.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Resource {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, Value>,
}

impl fmt::Debug for Resource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Resource")
            .field("kind", &"[REDACTED]")
            .field("id_present", &self.id.is_some())
            .field("tenant_present", &self.tenant.is_some())
            .field("attribute_count", &self.attributes.len())
            .finish()
    }
}

impl Resource {
    pub fn new(kind: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            ..Self::default()
        }
    }

    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    pub fn with_tenant(mut self, tenant: impl Into<String>) -> Self {
        self.tenant = Some(tenant.into()).filter(|tenant| !tenant.trim().is_empty());
        self
    }

    pub fn with_attribute(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.attributes.insert(name.into(), value.into());
        self
    }
}

/// A validated `resource:action` permission such as `orders:read`.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Permission(String);

impl Permission {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthorizationError> {
        let value = value.into();
        let (resource, action) = value
            .split_once(':')
            .ok_or_else(|| AuthorizationError::InvalidPermission(value.clone()))?;
        if !valid_segment(resource) || !valid_segment(action) {
            return Err(AuthorizationError::InvalidPermission(value));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn matches(&self, action: &str, resource_kind: &str) -> bool {
        let Some((granted_resource, granted_action)) = self.0.split_once(':') else {
            return false;
        };
        let resource_matches = granted_resource == "*" || granted_resource == resource_kind;
        let action_matches = granted_action == "*" || granted_action == action;
        resource_matches && action_matches
    }
}

impl TryFrom<String> for Permission {
    type Error = AuthorizationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Permission> for String {
    fn from(value: Permission) -> Self {
        value.0
    }
}

fn valid_segment(segment: &str) -> bool {
    segment == "*"
        || (!segment.is_empty()
            && segment.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-".contains(&byte)
            }))
}

/// The result of an authorization check.
///
/// `Abstain` means the policy has no opinion on this request. It is never
/// an approval: standalone [`crate::Authorizer::authorize`] implementations
/// map it to `Deny`, while [`crate::PolicyChain`] treats it as "no veto,
/// no grant" so independent policies compose as union-with-veto instead of
/// mutual veto-by-default.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny,
    Abstain,
}

impl Decision {
    pub fn is_allowed(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// A decision plus an audit-friendly reason.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Outcome {
    pub decision: Decision,
    pub reason: String,
}

impl Outcome {
    pub fn allow(reason: impl Into<String>) -> Self {
        Self {
            decision: Decision::Allow,
            reason: reason.into(),
        }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            decision: Decision::Deny,
            reason: reason.into(),
        }
    }

    pub fn abstain(reason: impl Into<String>) -> Self {
        Self {
            decision: Decision::Abstain,
            reason: reason.into(),
        }
    }

    /// Maps an abstention to a denial (standalone-policy surface) while
    /// leaving allow and explicit deny untouched.
    pub fn deny_if_abstain(self) -> Self {
        match self.decision {
            Decision::Abstain => Outcome::deny(self.reason),
            _ => self,
        }
    }
}

/// One authorization request.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    pub subject: Subject,
    pub action: String,
    pub resource: Resource,
}

impl fmt::Debug for AuthorizationRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizationRequest")
            .field("subject", &self.subject)
            .field("action", &"[REDACTED]")
            .field("resource", &self.resource)
            .finish()
    }
}

impl AuthorizationRequest {
    pub fn new(subject: Subject, action: impl Into<String>, resource: Resource) -> Self {
        Self {
            subject,
            action: action.into(),
            resource,
        }
    }
}
