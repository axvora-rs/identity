use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::AuthorizationError;
use crate::model::{AuthorizationRequest, Decision, Outcome, Permission, Resource, Subject};

/// A policy that can be composed with others.
pub trait Authorizer: Send + Sync {
    /// Standalone decision. Implementations must fail closed: an abstention
    /// from composition must surface here as `Deny`.
    fn authorize(&self, request: &AuthorizationRequest) -> Outcome;

    /// Composition decision used by [`PolicyChain`]. The default delegates
    /// to `authorize`, so custom policies that only implement `authorize`
    /// keep vetoing the chain. Policies with independent allow/deny rules
    /// should override this to return `Abstain` when no rule applies,
    /// reserving `Deny` for explicit denials and hard guard failures
    /// (anonymous subjects, tenant-boundary violations).
    fn evaluate(&self, request: &AuthorizationRequest) -> Outcome {
        self.authorize(request)
    }
}

/// A role containing granted permissions.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Role {
    pub name: String,
    #[serde(default)]
    pub permissions: BTreeSet<Permission>,
    /// Explicitly denied permissions. A matching deny wins over every
    /// grant (including the administrator shortcut) for subjects holding
    /// this role in the role's tenant scope.
    #[serde(default)]
    pub denied_permissions: BTreeSet<Permission>,
    /// When set, the role only applies within the matching tenant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

impl Role {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            permissions: BTreeSet::new(),
            denied_permissions: BTreeSet::new(),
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

    pub fn deny(mut self, permission: Permission) -> Self {
        self.denied_permissions.insert(permission);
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
        self.evaluate(request).deny_if_abstain()
    }

    fn evaluate(&self, request: &AuthorizationRequest) -> Outcome {
        if request.subject.anonymous {
            return Outcome::deny("anonymous subjects are never authorized");
        }
        if request.subject.id.is_empty() {
            return Outcome::deny("subject identifier is required");
        }
        // Explicit denies are evaluated before every grant, including the
        // administrator shortcut: a deny entry is a deliberate restriction
        // on this role, not a missing grant.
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
                .denied_permissions
                .iter()
                .any(|permission| permission.matches(&request.action, &request.resource.kind))
            {
                return Outcome::deny(format!("role `{role_name}` denies the permission"));
            }
        }
        if let Some(administrator) = &self.administrator_role
            && request.subject.roles.contains(administrator)
            && self.roles.get(administrator).is_some_and(|role| {
                role.tenant.as_deref().is_none_or(|role_tenant| {
                    request.subject.tenant.as_deref() == Some(role_tenant)
                })
            })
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
        Outcome::abstain("no role grants the requested permission")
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
        self.evaluate(request).deny_if_abstain()
    }

    fn evaluate(&self, request: &AuthorizationRequest) -> Outcome {
        if request.subject.anonymous {
            return Outcome::deny("anonymous subjects are never authorized");
        }
        if request.subject.id.is_empty() {
            return Outcome::deny("subject identifier is required");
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
                Decision::Abstain => {}
            }
        }
        match allowed_by {
            Some(rule) => Outcome::allow(format!("rule `{rule}` allows")),
            None => Outcome::abstain("no attribute rule matches"),
        }
    }
}

/// Combines policies with union-with-veto semantics over `evaluate`: a
/// request is allowed when at least one member allows it and no member
/// explicitly denies it. Members that abstain neither grant nor veto.
/// (Previously every member's no-match denial vetoed the chain, making
/// composition an intersection despite this contract.)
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
        let mut first_abstain_reason = None;
        for policy in &self.policies {
            let outcome = policy.evaluate(request);
            match outcome.decision {
                Decision::Deny => return outcome,
                Decision::Allow => {
                    if allowed.is_none() {
                        allowed = Some(outcome);
                    }
                }
                Decision::Abstain => {
                    if first_abstain_reason.is_none() {
                        first_abstain_reason = Some(outcome.reason);
                    }
                }
            }
        }
        allowed.unwrap_or_else(|| {
            Outcome::deny(
                first_abstain_reason.unwrap_or_else(|| "no policy allowed the request".to_owned()),
            )
        })
    }

    fn evaluate(&self, request: &AuthorizationRequest) -> Outcome {
        // A chain never abstains outward: its combined verdict is final.
        self.authorize(request)
    }
}

/// Treats blank/whitespace tenants as missing so `""` is never a real scope.
fn normalize_tenant(tenant: Option<&str>) -> Option<&str> {
    tenant.map(str::trim).filter(|value| !value.is_empty())
}

fn tenants_compatible(subject: &Subject, resource: &Resource) -> bool {
    normalize_tenant(subject.tenant.as_deref()) == normalize_tenant(resource.tenant.as_deref())
}

/// Ensures two records belong to the same tenant before any data is returned.
///
/// Blank or whitespace-only tenants are treated as missing (`None`).
pub fn ensure_same_tenant(
    left: Option<&str>,
    right: Option<&str>,
) -> Result<(), AuthorizationError> {
    let left = normalize_tenant(left);
    let right = normalize_tenant(right);
    if left == right {
        return Ok(());
    }

    Err(AuthorizationError::CrossTenant {
        left: left.unwrap_or("<missing>").to_owned(),
        right: right.unwrap_or("<missing>").to_owned(),
    })
}
