//! Deny-by-default authorization for AXVORA capabilities.
//!
//! Authorization is enforced in use cases, never by exposing database entities
//! directly. The crate models a subject, an action, and a resource; policies
//! return an explicit [`Decision`]. Cross-tenant access is denied unless the
//! configured policy opts into multi-tenant administration.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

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
        self.tenant = Some(tenant.into());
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
        self.tenant = Some(tenant.into());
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

    fn matches(&self, action: &str, resource_kind: &str) -> bool {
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
    !segment.is_empty()
        && segment.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-*".contains(&byte)
        })
}

/// The result of an authorization check.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny,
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

/// A policy that can be composed with others.
pub trait Authorizer: Send + Sync {
    fn authorize(&self, request: &AuthorizationRequest) -> Outcome;
}

/// A role containing granted permissions.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Role {
    pub name: String,
    #[serde(default)]
    pub permissions: BTreeSet<Permission>,
    /// When set, the role only applies within the matching tenant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

impl Role {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            permissions: BTreeSet::new(),
            tenant: None,
        }
    }

    pub fn scoped_to(mut self, tenant: impl Into<String>) -> Self {
        self.tenant = Some(tenant.into());
        self
    }

    pub fn grant(mut self, permission: Permission) -> Self {
        self.permissions.insert(permission);
        self
    }
}

/// Role-based access control with optional tenant-scoped roles.
#[derive(Clone, Debug, Default)]
pub struct RbacPolicy {
    roles: BTreeMap<String, Role>,
    administrator_role: Option<String>,
    allow_cross_tenant_administrators: bool,
}

impl RbacPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_role(&mut self, role: Role) {
        self.roles.insert(role.name.clone(), role);
    }

    /// Grants a role access to every resource. Use sparingly and audit it.
    pub fn set_administrator_role(&mut self, role: impl Into<String>) {
        self.administrator_role = Some(role.into());
    }

    /// Allows the administrator role to cross tenant boundaries. This is off
    /// by default; enabling it must be an explicit operational decision.
    pub fn allow_cross_tenant_administrators(&mut self, allow: bool) {
        self.allow_cross_tenant_administrators = allow;
    }
}

impl Authorizer for RbacPolicy {
    fn authorize(&self, request: &AuthorizationRequest) -> Outcome {
        if request.subject.anonymous {
            return Outcome::deny("anonymous subjects are never authorized");
        }
        if request.subject.id.is_empty() {
            return Outcome::deny("subject identifier is required");
        }
        if let Some(administrator) = &self.administrator_role
            && request.subject.roles.contains(administrator)
            && (self.allow_cross_tenant_administrators
                || tenants_compatible(&request.subject, &request.resource))
        {
            return Outcome::allow(format!("administrator role `{administrator}`"));
        }
        if !tenants_compatible(&request.subject, &request.resource) {
            return Outcome::deny("cross-tenant access is not permitted");
        }
        for role_name in &request.subject.roles {
            let Some(role) = self.roles.get(role_name) else {
                continue;
            };
            if let Some(role_tenant) = &role.tenant
                && request.subject.tenant.as_deref() != Some(role_tenant.as_str())
            {
                continue;
            }
            if role
                .permissions
                .iter()
                .any(|permission| permission.matches(&request.action, &request.resource.kind))
            {
                return Outcome::allow(format!("role `{role_name}` grants the permission"));
            }
        }
        Outcome::deny("no role grants the requested permission")
    }
}

/// A single attribute-equality rule for ABAC.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AttributeRule {
    pub name: String,
    pub value: Value,
}

impl AttributeRule {
    pub fn new(name: impl Into<String>, value: impl Into<Value>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// An attribute-based rule. All conditions must match. A [`Decision::Deny`]
/// rule overrides an allow from another rule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AbacRule {
    pub name: String,
    pub effect: Decision,
    /// Exact action name or `*`.
    pub action: String,
    /// Exact resource kind or `*`.
    pub resource_kind: String,
    #[serde(default)]
    pub subject_attributes: Vec<AttributeRule>,
    #[serde(default)]
    pub resource_attributes: Vec<AttributeRule>,
}

impl AbacRule {
    pub fn new(
        name: impl Into<String>,
        effect: Decision,
        action: impl Into<String>,
        resource_kind: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            effect,
            action: action.into(),
            resource_kind: resource_kind.into(),
            subject_attributes: Vec::new(),
            resource_attributes: Vec::new(),
        }
    }

    pub fn require_subject(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.subject_attributes
            .push(AttributeRule::new(name, value));
        self
    }

    pub fn require_resource(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.resource_attributes
            .push(AttributeRule::new(name, value));
        self
    }

    fn matches(&self, request: &AuthorizationRequest) -> bool {
        let action_matches = self.action == "*" || self.action == request.action;
        let resource_matches =
            self.resource_kind == "*" || self.resource_kind == request.resource.kind;
        action_matches
            && resource_matches
            && self
                .subject_attributes
                .iter()
                .all(|rule| request.subject.attributes.get(&rule.name) == Some(&rule.value))
            && self
                .resource_attributes
                .iter()
                .all(|rule| request.resource.attributes.get(&rule.name) == Some(&rule.value))
    }
}

/// Attribute-based access control evaluated independently of roles.
#[derive(Clone, Debug)]
pub struct AbacPolicy {
    rules: Vec<AbacRule>,
    enforce_tenant_isolation: bool,
}

impl AbacPolicy {
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
            enforce_tenant_isolation: true,
        }
    }

    pub fn add_rule(&mut self, rule: AbacRule) {
        self.rules.push(rule);
    }

    /// Disables the tenant boundary guard. Only for explicitly reviewed
    /// administrative policies.
    pub fn enforce_tenant_isolation(&mut self, enforce: bool) {
        self.enforce_tenant_isolation = enforce;
    }
}

impl Default for AbacPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl Authorizer for AbacPolicy {
    fn authorize(&self, request: &AuthorizationRequest) -> Outcome {
        if request.subject.anonymous {
            return Outcome::deny("anonymous subjects are never authorized");
        }
        if self.enforce_tenant_isolation && !tenants_compatible(&request.subject, &request.resource)
        {
            return Outcome::deny("cross-tenant access is not permitted");
        }
        let mut allowed_by = None;
        for rule in self.rules.iter().filter(|rule| rule.matches(request)) {
            match rule.effect {
                Decision::Deny => return Outcome::deny(format!("rule `{}` denies", rule.name)),
                Decision::Allow => allowed_by = Some(rule.name.clone()),
            }
        }
        match allowed_by {
            Some(rule) => Outcome::allow(format!("rule `{rule}` allows")),
            None => Outcome::deny("no attribute rule matches"),
        }
    }
}

/// Combines policies with deny-by-default semantics: a request is allowed only
/// when at least one member allows it and no member denies it.
pub struct PolicyChain {
    policies: Vec<Box<dyn Authorizer>>,
}

impl PolicyChain {
    pub fn new() -> Self {
        Self {
            policies: Vec::new(),
        }
    }

    pub fn with(mut self, policy: impl Authorizer + 'static) -> Self {
        self.policies.push(Box::new(policy));
        self
    }
}

impl Default for PolicyChain {
    fn default() -> Self {
        Self::new()
    }
}

impl Authorizer for PolicyChain {
    fn authorize(&self, request: &AuthorizationRequest) -> Outcome {
        if self.policies.is_empty() {
            return Outcome::deny("no authorization policy is configured");
        }
        let mut allowed = None;
        for policy in &self.policies {
            let outcome = policy.authorize(request);
            if outcome.decision == Decision::Deny {
                return outcome;
            }
            allowed = Some(outcome);
        }
        allowed.unwrap_or_else(|| Outcome::deny("no policy allowed the request"))
    }
}

fn tenants_compatible(subject: &Subject, resource: &Resource) -> bool {
    subject.tenant == resource.tenant
}

/// Ensures two records belong to the same tenant before any data is returned.
pub fn ensure_same_tenant(
    left: Option<&str>,
    right: Option<&str>,
) -> Result<(), AuthorizationError> {
    if left == right {
        return Ok(());
    }

    Err(AuthorizationError::CrossTenant {
        left: left.unwrap_or("<missing>").to_owned(),
        right: right.unwrap_or("<missing>").to_owned(),
    })
}

/// Errors raised while constructing permissions or enforcing boundaries.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum AuthorizationError {
    #[error("permission `{0}` must use a `resource:action` form with safe lowercase segments")]
    InvalidPermission(String),
    #[error("cross-tenant access between `{left}` and `{right}` is not permitted")]
    CrossTenant { left: String, right: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn permission(value: &str) -> Permission {
        Permission::new(value).unwrap_or_else(|error| panic!("{error}"))
    }

    fn request() -> AuthorizationRequest {
        AuthorizationRequest::new(
            Subject::new("user-1")
                .with_tenant("acme")
                .with_role("editor")
                .with_attribute("department", "finance"),
            "read",
            Resource::new("invoices")
                .with_id("inv-1")
                .with_tenant("acme")
                .with_attribute("owner", "user-1"),
        )
    }

    #[test]
    fn empty_policies_deny_by_default() {
        assert_eq!(
            RbacPolicy::new().authorize(&request()).decision,
            Decision::Deny
        );
        assert_eq!(
            PolicyChain::new().authorize(&request()).decision,
            Decision::Deny
        );
    }

    #[test]
    fn granted_roles_allow_matching_permissions() {
        let mut policy = RbacPolicy::new();
        policy.add_role(Role::new("editor").grant(permission("invoices:read")));
        assert!(policy.authorize(&request()).decision.is_allowed());
    }

    #[test]
    fn wildcard_permissions_work_but_do_not_bypass_tenant_isolation() {
        let mut policy = RbacPolicy::new();
        policy.add_role(Role::new("editor").grant(permission("invoices:*")));
        assert!(policy.authorize(&request()).decision.is_allowed());

        let cross_tenant = AuthorizationRequest::new(
            Subject::new("user-2")
                .with_tenant("other")
                .with_role("editor"),
            "read",
            Resource::new("invoices").with_tenant("acme"),
        );
        assert_eq!(policy.authorize(&cross_tenant).decision, Decision::Deny);

        let missing_subject_tenant = AuthorizationRequest::new(
            Subject::new("user-2").with_role("editor"),
            "read",
            Resource::new("invoices").with_tenant("acme"),
        );
        assert_eq!(
            policy.authorize(&missing_subject_tenant).decision,
            Decision::Deny
        );
    }

    #[test]
    fn tenant_scoped_roles_only_apply_in_their_tenant() {
        let mut policy = RbacPolicy::new();
        policy.add_role(
            Role::new("editor")
                .scoped_to("acme")
                .grant(permission("invoices:read")),
        );
        assert!(policy.authorize(&request()).decision.is_allowed());

        let mut elsewhere = request();
        elsewhere.subject.tenant = Some("other".to_owned());
        elsewhere.resource.tenant = Some("other".to_owned());
        assert_eq!(policy.authorize(&elsewhere).decision, Decision::Deny);
    }

    #[test]
    fn anonymous_subjects_are_always_denied() {
        let mut policy = RbacPolicy::new();
        policy.add_role(Role::new("editor").grant(permission("*:*")));
        let request =
            AuthorizationRequest::new(Subject::anonymous(), "read", Resource::new("invoices"));
        assert_eq!(policy.authorize(&request).decision, Decision::Deny);
    }

    #[test]
    fn abac_rules_require_every_condition() {
        let mut policy = AbacPolicy::new();
        policy.add_rule(
            AbacRule::new("finance-reads", Decision::Allow, "read", "invoices")
                .require_subject("department", "finance")
                .require_resource("owner", "user-1"),
        );
        assert!(policy.authorize(&request()).decision.is_allowed());

        let mut wrong = request();
        wrong
            .subject
            .attributes
            .insert("department".to_owned(), json!("sales"));
        assert_eq!(policy.authorize(&wrong).decision, Decision::Deny);
    }

    #[test]
    fn default_abac_policy_enforces_tenant_isolation() {
        let mut policy = AbacPolicy::default();
        policy.add_rule(AbacRule::new(
            "allow-invoice-reads",
            Decision::Allow,
            "read",
            "invoices",
        ));

        let mismatched = AuthorizationRequest::new(
            Subject::new("user-1").with_tenant("acme"),
            "read",
            Resource::new("invoices"),
        );
        assert_eq!(policy.authorize(&mismatched).decision, Decision::Deny);
    }

    #[test]
    fn abac_deny_rules_override_allows() {
        let mut policy = AbacPolicy::new();
        policy.add_rule(
            AbacRule::new("allow-read", Decision::Allow, "read", "invoices")
                .require_subject("department", "finance"),
        );
        policy.add_rule(
            AbacRule::new("deny-locked", Decision::Deny, "read", "invoices")
                .require_resource("owner", "user-1"),
        );
        assert_eq!(policy.authorize(&request()).decision, Decision::Deny);
    }

    #[test]
    fn policy_chain_requires_all_members_to_agree() {
        let mut rbac = RbacPolicy::new();
        rbac.add_role(Role::new("editor").grant(permission("invoices:read")));
        let mut abac = AbacPolicy::new();
        abac.add_rule(AbacRule::new(
            "allow-all-reads",
            Decision::Allow,
            "read",
            "invoices",
        ));
        let chain = PolicyChain::new().with(rbac).with(abac);
        assert!(chain.authorize(&request()).decision.is_allowed());

        let mut denying = AbacPolicy::new();
        denying.add_rule(AbacRule::new("deny-all", Decision::Deny, "*", "*"));
        let chain = PolicyChain::new().with(denying);
        assert_eq!(chain.authorize(&request()).decision, Decision::Deny);
    }

    #[test]
    fn same_tenant_guard_rejects_mismatches() {
        assert!(ensure_same_tenant(Some("a"), Some("a")).is_ok());
        assert!(ensure_same_tenant(Some("a"), Some("b")).is_err());
        assert!(ensure_same_tenant(Some("a"), None).is_err());
        assert!(ensure_same_tenant(None, Some("a")).is_err());
        assert!(ensure_same_tenant(None, None).is_ok());
    }

    #[test]
    fn invalid_permissions_are_rejected() {
        assert!(Permission::new("read").is_err());
        assert!(Permission::new("invoices:read;drop").is_err());
    }

    #[test]
    fn authorization_debug_output_redacts_subject_and_resource_attributes() {
        let request = AuthorizationRequest::new(
            Subject::new("private-subject")
                .with_tenant("private-tenant")
                .with_role("private-role")
                .with_attribute("email", "private@example.test"),
            "private-action",
            Resource::new("private-resource")
                .with_id("private-resource-id")
                .with_tenant("private-resource-tenant")
                .with_attribute("owner", "private-owner"),
        );

        let debug = format!("{request:?}");
        for sensitive in [
            "private-subject",
            "private-tenant",
            "private-role",
            "private@example.test",
            "private-action",
            "private-resource",
            "private-resource-id",
            "private-resource-tenant",
            "private-owner",
        ] {
            assert!(!debug.contains(sensitive));
        }
        assert!(debug.contains("[REDACTED]"));
    }
}
