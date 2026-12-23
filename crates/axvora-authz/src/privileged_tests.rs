use crate::{
    Approval, Decision, Permission, PrivilegedActionOutcome, PrivilegedActionRequest,
    PrivilegedActionWorkflow, PrivilegedAuditError, PrivilegedAuditLog, RbacPolicy, Resource, Role,
    SeparationOfDuties, Subject,
};

fn permission(value: &str) -> Permission {
    Permission::new(value).unwrap_or_else(|error| panic!("{error}"))
}

fn actor() -> Subject {
    Subject::new("alice")
        .with_tenant("acme")
        .with_role("requester")
}

fn approver() -> Subject {
    Subject::new("bob")
        .with_tenant("acme")
        .with_role("approver")
}

fn request() -> PrivilegedActionRequest {
    PrivilegedActionRequest::new(
        actor(),
        "grant",
        Resource::new("roles").with_id("admin").with_tenant("acme"),
        "acme",
        "grant the break-glass role for incident 42",
    )
    .with_approval(Approval::new(approver(), "reviewed change ticket 42"))
}

fn workflow() -> PrivilegedActionWorkflow<PrivilegedAuditLog> {
    PrivilegedActionWorkflow::new(SeparationOfDuties::new(), PrivilegedAuditLog::new())
}

/// The requester may grant and the approver may approve.
fn policy() -> RbacPolicy {
    let mut policy = RbacPolicy::new();
    policy.add_role(Role::new("requester").grant(permission("roles:grant")));
    policy.add_role(Role::new("approver").grant(permission("roles:approve")));
    policy
}

fn submit(
    workflow: &mut PrivilegedActionWorkflow<PrivilegedAuditLog>,
    request: PrivilegedActionRequest,
) -> PrivilegedActionOutcome {
    workflow
        .submit_with_policy(request, &policy())
        .unwrap_or_else(|error| panic!("audit append failed: {error}"))
}

#[test]
fn privileged_action_is_audited() {
    let mut workflow = workflow();
    let outcome = submit(&mut workflow, request());
    assert_eq!(outcome.decision, Decision::Allow);
    assert_eq!(outcome.audit_sequence, 0);

    let log = workflow.audit();
    assert_eq!(log.len(), 1);
    let record = &log.records()[0];
    assert_eq!(record.sequence, 0);
    assert_eq!(record.entry.actor, "alice");
    assert_eq!(record.entry.action, "grant");
    assert_eq!(record.entry.resource, "roles/admin");
    assert_eq!(record.entry.tenant.as_deref(), Some("acme"));
    assert_eq!(record.entry.approver.as_deref(), Some("bob"));
    assert_eq!(record.entry.decision, Decision::Allow);
    log.verify()
        .unwrap_or_else(|error| panic!("chain must verify: {error}"));
}

#[test]
fn self_approval_is_rejected_and_audited() {
    let mut workflow = workflow();
    let self_approval = Approval::new(
        Subject::new("alice").with_tenant("acme"),
        "approving my own request",
    );
    let outcome = submit(&mut workflow, request().with_approval(self_approval));

    assert_eq!(outcome.decision, Decision::Deny);
    assert!(outcome.reason.contains("self-approval"));
    let record = &workflow.audit().records()[0];
    assert_eq!(record.entry.decision, Decision::Deny);
    assert_eq!(record.entry.approver.as_deref(), Some("alice"));
}

#[test]
fn duty_conflict_is_rejected() {
    let duties = SeparationOfDuties::new().conflict("requester", "approver");
    let mut workflow = PrivilegedActionWorkflow::new(duties, PrivilegedAuditLog::new());
    let outcome = submit(&mut workflow, request());

    assert_eq!(outcome.decision, Decision::Deny);
    assert!(outcome.reason.contains("separation of duties"));
    assert_eq!(workflow.audit().records()[0].entry.decision, Decision::Deny);
}

#[test]
fn principal_holding_both_duties_is_rejected() {
    let duties = SeparationOfDuties::new().conflict("requester", "approver");
    let mut workflow = PrivilegedActionWorkflow::new(duties, PrivilegedAuditLog::new());
    let dual = Subject::new("carol")
        .with_tenant("acme")
        .with_role("requester")
        .with_role("approver");
    let request = PrivilegedActionRequest::new(
        dual,
        "grant",
        Resource::new("roles").with_tenant("acme"),
        "acme",
        "dual-role request",
    )
    .with_approval(Approval::new(
        Subject::new("bob")
            .with_tenant("acme")
            .with_role("approver"),
        "independent approval",
    ));
    let outcome = submit(&mut workflow, request);

    assert_eq!(outcome.decision, Decision::Deny);
    assert!(outcome.reason.contains("conflicting duties"));
}

#[test]
fn cross_tenant_privileged_action_is_rejected() {
    let mut workflow = workflow();
    let mut cross_tenant = request();
    cross_tenant.tenant = Some("globex".to_owned());
    let outcome = submit(&mut workflow, cross_tenant);

    assert_eq!(outcome.decision, Decision::Deny);
    assert!(outcome.reason.contains("actor tenant"));
    assert_eq!(workflow.audit().len(), 1);

    let mut cross_tenant_resource = request();
    cross_tenant_resource.resource.tenant = Some("globex".to_owned());
    let outcome = submit(&mut workflow, cross_tenant_resource);
    assert_eq!(outcome.decision, Decision::Deny);
    assert!(outcome.reason.contains("resource tenant"));
}

#[test]
fn cross_tenant_approver_is_rejected() {
    let mut workflow = workflow();
    let request = request().with_approval(Approval::new(
        Subject::new("bob").with_tenant("globex"),
        "approval from another tenant",
    ));
    let outcome = submit(&mut workflow, request);

    assert_eq!(outcome.decision, Decision::Deny);
    assert!(outcome.reason.contains("approver tenant"));
}

#[test]
fn denied_actions_are_recorded() {
    let mut workflow = workflow();
    let mut request = request();
    request.approval = None;
    let outcome = submit(&mut workflow, request);

    assert_eq!(outcome.decision, Decision::Deny);
    assert!(outcome.reason.contains("approval is required"));
    let log = workflow.audit();
    assert_eq!(log.len(), 1);
    assert_eq!(log.records()[0].entry.decision, Decision::Deny);
    assert_eq!(log.records()[0].entry.reason, outcome.reason);
    log.verify()
        .unwrap_or_else(|error| panic!("chain must verify: {error}"));
}

#[test]
fn audit_chain_tamper_is_detected() {
    let mut workflow = workflow();
    submit(&mut workflow, request());
    submit(&mut workflow, request());

    let mut records = workflow.audit().records().to_vec();
    records[1].entry.decision = Decision::Deny;
    let tampered = PrivilegedAuditLog::from_records(records);
    assert_eq!(
        tampered.verify(),
        Err(PrivilegedAuditError::BrokenChain { sequence: 1 })
    );
}

#[test]
fn audit_chain_truncation_is_detected() {
    let mut workflow = workflow();
    submit(&mut workflow, request());
    submit(&mut workflow, request());
    submit(&mut workflow, request());

    let mut records = workflow.audit().records().to_vec();
    records.remove(1);
    let tampered = PrivilegedAuditLog::from_records(records);
    assert_eq!(
        tampered.verify(),
        Err(PrivilegedAuditError::BrokenChain { sequence: 1 })
    );
}

#[test]
fn authorization_policy_decision_is_audited() {
    let mut workflow = workflow();
    let outcome = workflow
        .submit_with_policy(request(), &policy())
        .unwrap_or_else(|error| panic!("audit append failed: {error}"));
    assert_eq!(outcome.decision, Decision::Allow);

    let denying = RbacPolicy::new();
    let outcome = workflow
        .submit_with_policy(request(), &denying)
        .unwrap_or_else(|error| panic!("audit append failed: {error}"));
    assert_eq!(outcome.decision, Decision::Deny);
    assert!(outcome.reason.contains("authorization denied"));
    assert_eq!(workflow.audit().len(), 2);
}

#[test]
fn unverified_approver_cannot_approve() {
    let mut policy = RbacPolicy::new();
    policy.add_role(Role::new("requester").grant(permission("roles:grant")));
    let mut workflow = workflow();
    let outcome = workflow
        .submit_with_policy(request(), &policy)
        .unwrap_or_else(|error| panic!("audit append failed: {error}"));

    assert_eq!(outcome.decision, Decision::Deny);
    assert!(outcome.reason.contains("approver is not authorized"));
    let record = &workflow.audit().records()[0];
    assert_eq!(record.entry.decision, Decision::Deny);
    assert_eq!(record.entry.approver.as_deref(), Some("bob"));
}

#[test]
fn approver_from_another_tenant_cannot_approve_even_with_permission() {
    let mut policy = RbacPolicy::new();
    policy.add_role(Role::new("requester").grant(permission("roles:grant")));
    policy.add_role(Role::new("approver").grant(permission("roles:approve")));
    let mut workflow = workflow();
    let request = request().with_approval(Approval::new(
        Subject::new("bob")
            .with_tenant("globex")
            .with_role("approver"),
        "approval from another tenant",
    ));
    let outcome = workflow
        .submit_with_policy(request, &policy)
        .unwrap_or_else(|error| panic!("audit append failed: {error}"));

    assert_eq!(outcome.decision, Decision::Deny);
    assert!(outcome.reason.contains("approver tenant"));
}

#[test]
fn self_approval_is_denied_even_when_the_policy_would_allow_it() {
    let mut policy = RbacPolicy::new();
    policy.add_role(
        Role::new("requester")
            .grant(permission("roles:grant"))
            .grant(permission("roles:approve")),
    );
    let mut workflow = workflow();
    let request = request().with_approval(Approval::new(
        Subject::new("alice").with_tenant("acme"),
        "approving my own request",
    ));
    let outcome = workflow
        .submit_with_policy(request, &policy)
        .unwrap_or_else(|error| panic!("audit append failed: {error}"));

    assert_eq!(outcome.decision, Decision::Deny);
    assert!(outcome.reason.contains("self-approval"));
}

#[test]
fn empty_justification_is_rejected() {
    let mut workflow = workflow();
    let mut request = request();
    request.justification = "   ".to_owned();
    let outcome = submit(&mut workflow, request);
    assert_eq!(outcome.decision, Decision::Deny);
    assert!(outcome.reason.contains("justification"));
}
