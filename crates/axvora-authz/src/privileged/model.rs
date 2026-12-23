use std::fmt;

use serde::{Deserialize, Serialize};

use crate::model::{Decision, Resource, Subject};

/// Maximum accepted justification length, in Unicode scalar values.
pub const MAX_JUSTIFICATION_CHARS: usize = 1024;

/// An independent approver's endorsement of a privileged action.
#[derive(Clone, PartialEq)]
pub struct Approval {
    pub approver: Subject,
    pub justification: String,
}

impl Approval {
    pub fn new(approver: Subject, justification: impl Into<String>) -> Self {
        Self {
            approver,
            justification: justification.into(),
        }
    }
}

impl fmt::Debug for Approval {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Approval")
            .field("approver", &self.approver)
            .field("justification", &"[REDACTED]")
            .finish()
    }
}

/// A privileged action awaiting a decision.
///
/// `tenant` is the authorized tenant for the action, not caller metadata: the
/// actor, the resource (when it declares one), and the approver must all agree
/// with it.
#[derive(Clone, PartialEq)]
pub struct PrivilegedActionRequest {
    pub actor: Subject,
    pub action: String,
    pub resource: Resource,
    pub tenant: Option<String>,
    pub justification: String,
    pub approval: Option<Approval>,
}

impl PrivilegedActionRequest {
    pub fn new(
        actor: Subject,
        action: impl Into<String>,
        resource: Resource,
        tenant: impl Into<String>,
        justification: impl Into<String>,
    ) -> Self {
        Self {
            actor,
            action: action.into(),
            resource,
            tenant: Some(tenant.into()),
            justification: justification.into(),
            approval: None,
        }
    }

    pub fn with_approval(mut self, approval: Approval) -> Self {
        self.approval = Some(approval);
        self
    }
}

impl fmt::Debug for PrivilegedActionRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrivilegedActionRequest")
            .field("actor", &self.actor)
            .field("action", &"[REDACTED]")
            .field("resource", &self.resource)
            .field("tenant_present", &self.tenant.is_some())
            .field("justification", &"[REDACTED]")
            .field("approval", &self.approval)
            .finish()
    }
}

/// The recorded result of a privileged action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivilegedActionOutcome {
    pub decision: Decision,
    pub reason: String,
    /// Position of the appended audit record in its chain.
    pub audit_sequence: u64,
}

/// The workflow-supplied part of an audit record, before the chain seals it.
///
/// It deliberately carries no secrets: the actor and approver are identifiers,
/// and the justification is the operator-provided reason for the action.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PrivilegedAuditEntry {
    pub actor: String,
    pub action: String,
    pub resource: String,
    pub tenant: Option<String>,
    pub justification: String,
    pub approver: Option<String>,
    pub decision: Decision,
    pub reason: String,
}
