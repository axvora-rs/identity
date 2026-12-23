use crate::model::{AuthorizationRequest, Decision, Resource};
use crate::policy::Authorizer;

use super::audit::{PrivilegedAudit, PrivilegedAuditError};
use super::duties::SeparationOfDuties;
use super::model::{
    MAX_JUSTIFICATION_CHARS, PrivilegedActionOutcome, PrivilegedActionRequest, PrivilegedAuditEntry,
};

/// Action the authorization policy must grant an approver on the target
/// resource, for example `roles:approve` for a `roles` resource.
pub const APPROVAL_ACTION: &str = "approve";

/// Evaluates privileged-action requests, enforces separation of duties, and
/// records every decision in a tamper-evident audit sink.
#[derive(Clone, Debug)]
pub struct PrivilegedActionWorkflow<A> {
    duties: SeparationOfDuties,
    audit: A,
}

impl<A: PrivilegedAudit> PrivilegedActionWorkflow<A> {
    pub fn new(duties: SeparationOfDuties, audit: A) -> Self {
        Self { duties, audit }
    }

    pub fn audit(&self) -> &A {
        &self.audit
    }

    pub fn audit_mut(&mut self) -> &mut A {
        &mut self.audit
    }

    /// Submits a request after an authorization policy has approved the actor
    /// for the action and the approver for [`APPROVAL_ACTION`] on the same
    /// resource. Denials from either policy check are audited like any other.
    ///
    /// There is deliberately no policy-free entry point: a privileged action
    /// must never be approved without an authorization decision.
    pub fn submit_with_policy(
        &mut self,
        request: PrivilegedActionRequest,
        policy: &dyn Authorizer,
    ) -> Result<PrivilegedActionOutcome, PrivilegedAuditError> {
        let (decision, reason) = self.evaluate(&request, policy);
        let entry = PrivilegedAuditEntry {
            actor: request.actor.id.clone(),
            action: request.action.clone(),
            resource: resource_label(&request.resource),
            tenant: request.tenant.clone(),
            justification: request.justification.clone(),
            approver: request
                .approval
                .as_ref()
                .map(|approval| approval.approver.id.clone()),
            decision,
            reason: reason.clone(),
        };
        let audit_sequence = self.audit.append(entry)?;
        Ok(PrivilegedActionOutcome {
            decision,
            reason,
            audit_sequence,
        })
    }

    fn evaluate(
        &self,
        request: &PrivilegedActionRequest,
        policy: &dyn Authorizer,
    ) -> (Decision, String) {
        if request.actor.anonymous || request.actor.id.is_empty() {
            return deny("actor is required");
        }
        let Some(tenant) = request.tenant.as_deref() else {
            return deny("tenant is required");
        };
        if request.actor.tenant.as_deref() != Some(tenant) {
            return deny("actor tenant does not match the action tenant");
        }
        if request
            .resource
            .tenant
            .as_deref()
            .is_some_and(|resource_tenant| resource_tenant != tenant)
        {
            return deny("resource tenant does not match the action tenant");
        }
        let justification = request.justification.trim();
        if justification.is_empty() {
            return deny("justification is required");
        }
        if justification.chars().count() > MAX_JUSTIFICATION_CHARS {
            return deny("justification exceeds the maximum length");
        }
        let authorization = AuthorizationRequest::new(
            request.actor.clone(),
            request.action.clone(),
            request.resource.clone(),
        );
        let outcome = policy.authorize(&authorization);
        if !outcome.decision.is_allowed() {
            return deny(format!("authorization denied: {}", outcome.reason));
        }
        let Some(approval) = &request.approval else {
            return deny("approval is required");
        };
        if approval.approver.anonymous || approval.approver.id.is_empty() {
            return deny("approver is required");
        }
        if approval.approver.tenant.as_deref() != Some(tenant) {
            return deny("approver tenant does not match the action tenant");
        }
        if approval.approver.id == request.actor.id {
            return deny("self-approval is not permitted");
        }
        if approval.justification.trim().is_empty() {
            return deny("approval justification is required");
        }
        let approval_authorization = AuthorizationRequest::new(
            approval.approver.clone(),
            APPROVAL_ACTION,
            request.resource.clone(),
        );
        let approval_outcome = policy.authorize(&approval_authorization);
        if !approval_outcome.decision.is_allowed() {
            return deny(format!(
                "approver is not authorized: {}",
                approval_outcome.reason
            ));
        }
        if let Err(reason) = self.duties.evaluate(&request.actor, &approval.approver) {
            return deny(reason);
        }
        (Decision::Allow, "privileged action approved".to_owned())
    }
}

fn deny(reason: impl Into<String>) -> (Decision, String) {
    (Decision::Deny, reason.into())
}

fn resource_label(resource: &Resource) -> String {
    match &resource.id {
        Some(id) => format!("{}/{}", resource.kind, id),
        None => resource.kind.clone(),
    }
}
