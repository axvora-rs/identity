//! Agent identity bound to an explicit execution context.
//!
//! An AI agent is untrusted output-producing code. Its principal is accepted
//! only together with the tenant and session the application authorized, and
//! the binding is stamped onto the principal so downstream tool authorization
//! can see the exact context instead of inferring it from a name.

use std::fmt;

use serde_json::Value;

use crate::{AuthError, Principal, PrincipalKind, TokenVerifier};

/// Attribute carrying the authorized agent session.
pub const AGENT_SESSION_ATTRIBUTE: &str = "agent.session";
/// Attribute marking agent output as untrusted.
pub const AGENT_UNTRUSTED_ATTRIBUTE: &str = "agent.untrusted";

/// A validated agent identifier.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct AgentId(String);

impl AgentId {
    const MAX_BYTES: usize = 96;

    pub fn new(value: impl Into<String>) -> Result<Self, AuthError> {
        let value = value.into();
        let valid = !value.is_empty()
            && value.len() <= Self::MAX_BYTES
            && value.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'-' | b'_')
            })
            && value
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric);
        if !valid {
            return Err(AuthError::InvalidIdentity);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AgentId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Debug for AgentId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("AgentId").field(&self.0).finish()
    }
}

/// Tenant and session selected by the application for one agent run.
#[derive(Clone, Eq, PartialEq)]
pub struct AgentContext {
    tenant: Option<String>,
    session: String,
}

impl fmt::Debug for AgentContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AgentContext")
            .field("tenant_present", &self.tenant.is_some())
            .field("session_present", &!self.session.is_empty())
            .finish()
    }
}

impl AgentContext {
    pub fn new(tenant: Option<String>, session: impl Into<String>) -> Result<Self, AuthError> {
        let session = session.into();
        if session.is_empty()
            || session.len() > 128
            || !session.is_ascii()
            || session.chars().any(char::is_control)
        {
            return Err(AuthError::InvalidIdentity);
        }
        if let Some(tenant) = &tenant
            && (tenant.trim().is_empty()
                || tenant.len() > 256
                || !tenant.is_ascii()
                || tenant.chars().any(char::is_control))
        {
            return Err(AuthError::InvalidIdentity);
        }
        Ok(Self { tenant, session })
    }

    pub fn tenant(&self) -> Option<&str> {
        self.tenant.as_deref()
    }

    pub fn session(&self) -> &str {
        &self.session
    }
}

/// An agent principal proven to belong to one authorized context.
#[derive(Clone)]
pub struct BoundAgentIdentity {
    agent: AgentId,
    context: AgentContext,
    principal: Principal,
}

impl BoundAgentIdentity {
    /// Binds a verified agent principal to the supplied context.
    ///
    /// The subject, tenant, and any pre-existing session attribute must match
    /// exactly; a token for another tenant or session is rejected instead of
    /// being relabelled.
    pub fn bind(
        mut principal: Principal,
        agent: AgentId,
        context: AgentContext,
    ) -> Result<Self, AuthError> {
        if principal.kind() != PrincipalKind::Agent || principal.subject != agent.as_str() {
            return Err(AuthError::InvalidIdentity);
        }
        if principal.tenant.as_deref() != context.tenant.as_deref() {
            return Err(AuthError::InvalidCredentials);
        }
        if let Some(existing) = principal
            .attributes
            .get(AGENT_SESSION_ATTRIBUTE)
            .and_then(Value::as_str)
            && existing != context.session.as_str()
        {
            return Err(AuthError::InvalidCredentials);
        }
        principal.attributes.insert(
            AGENT_SESSION_ATTRIBUTE.to_owned(),
            Value::String(context.session.clone()),
        );
        principal
            .attributes
            .insert(AGENT_UNTRUSTED_ATTRIBUTE.to_owned(), Value::Bool(true));
        Ok(Self {
            agent,
            context,
            principal,
        })
    }

    pub fn agent(&self) -> &AgentId {
        &self.agent
    }

    pub fn context(&self) -> &AgentContext {
        &self.context
    }

    pub fn principal(&self) -> &Principal {
        &self.principal
    }
}

impl fmt::Debug for BoundAgentIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundAgentIdentity")
            .field("agent", &self.agent)
            .field("context", &self.context)
            .field("principal", &"[REDACTED]")
            .finish()
    }
}

/// Verifies a token and binds the resulting agent principal to one context.
pub struct AgentTokenVerifier<V> {
    inner: V,
    agent: AgentId,
    context: AgentContext,
}

impl<V> AgentTokenVerifier<V> {
    pub fn new(inner: V, agent: AgentId, context: AgentContext) -> Self {
        Self {
            inner,
            agent,
            context,
        }
    }
}

impl<V: TokenVerifier> TokenVerifier for AgentTokenVerifier<V> {
    fn verify(&self, token: &str) -> Result<Principal, AuthError> {
        let principal = self.inner.verify(token)?;
        BoundAgentIdentity::bind(principal, self.agent.clone(), self.context.clone())
            .map(|bound| bound.principal)
    }
}

impl<V: fmt::Debug> fmt::Debug for AgentTokenVerifier<V> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AgentTokenVerifier")
            .field("inner", &self.inner)
            .field("agent", &self.agent)
            .field("context", &self.context)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AuthenticationMethod;

    struct Fixed(Principal);

    impl TokenVerifier for Fixed {
        fn verify(&self, _token: &str) -> Result<Principal, AuthError> {
            Ok(self.0.clone())
        }
    }

    fn agent() -> Result<AgentId, AuthError> {
        AgentId::new("planner.primary")
    }

    fn context(tenant: Option<&str>, session: &str) -> Result<AgentContext, AuthError> {
        AgentContext::new(tenant.map(str::to_owned), session)
    }

    fn principal(tenant: Option<&str>) -> Result<Principal, AuthError> {
        let mut principal = Principal::for_kind(
            PrincipalKind::Agent,
            agent()?.as_str(),
            AuthenticationMethod::BearerJwt,
        );
        principal.tenant = tenant.map(str::to_owned);
        Ok(principal)
    }

    #[test]
    fn binds_agent_to_tenant_and_session() -> Result<(), AuthError> {
        let bound = BoundAgentIdentity::bind(
            principal(Some("tenant-a"))?,
            agent()?,
            context(Some("tenant-a"), "run-1")?,
        )?;
        assert_eq!(bound.context().session(), "run-1");
        assert_eq!(
            bound.principal().attributes[AGENT_SESSION_ATTRIBUTE].as_str(),
            Some("run-1")
        );
        assert_eq!(
            bound.principal().attributes[AGENT_UNTRUSTED_ATTRIBUTE].as_bool(),
            Some(true)
        );
        assert!(!format!("{bound:?}").contains("run-1"));
        Ok(())
    }

    #[test]
    fn rejects_a_tenant_mismatch_instead_of_relabelling() -> Result<(), AuthError> {
        assert!(matches!(
            BoundAgentIdentity::bind(
                principal(Some("tenant-b"))?,
                agent()?,
                context(Some("tenant-a"), "run-1")?
            ),
            Err(AuthError::InvalidCredentials)
        ));
        Ok(())
    }

    #[test]
    fn rejects_rebinding_an_existing_session() -> Result<(), AuthError> {
        let mut token = principal(None)?;
        token.attributes.insert(
            AGENT_SESSION_ATTRIBUTE.to_owned(),
            Value::String("run-original".to_owned()),
        );
        assert!(matches!(
            BoundAgentIdentity::bind(token, agent()?, context(None, "run-other")?),
            Err(AuthError::InvalidCredentials)
        ));
        Ok(())
    }

    #[test]
    fn verifier_returns_the_bound_principal() -> Result<(), AuthError> {
        let verifier = AgentTokenVerifier::new(
            Fixed(principal(Some("tenant-a"))?),
            agent()?,
            context(Some("tenant-a"), "run-1")?,
        );
        let principal = verifier.verify("token")?;
        assert_eq!(principal.kind(), PrincipalKind::Agent);
        assert_eq!(principal.tenant.as_deref(), Some("tenant-a"));
        Ok(())
    }

    #[test]
    fn rejects_non_agent_principals_and_invalid_context() -> Result<(), AuthError> {
        let user = Principal::authenticated("planner.primary", AuthenticationMethod::ApiKey);
        assert!(matches!(
            BoundAgentIdentity::bind(user, agent()?, context(None, "run-1")?),
            Err(AuthError::InvalidIdentity)
        ));
        assert!(AgentContext::new(None, "").is_err());
        assert!(AgentContext::new(Some(" ".to_owned()), "run-1").is_err());
        Ok(())
    }
}
