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
    // Blank tenants are missing scopes, not a matching "" sentinel.
    assert!(ensure_same_tenant(Some(""), Some("")).is_ok());
    assert!(ensure_same_tenant(Some("   "), None).is_ok());
    assert!(ensure_same_tenant(Some(""), Some("acme")).is_err());
    assert!(Subject::new("alice").with_tenant("").tenant.is_none());
    assert!(Resource::new("orders").with_tenant("  ").tenant.is_none());
}

#[test]
fn missing_subject_tenant_cannot_bypass_resource_tenant_even_as_admin() {
    let mut policy = RbacPolicy::new();
    policy.set_administrator_role("administrator");
    policy.add_role(Role::new("administrator").grant(permission("*:*")));

    let request = AuthorizationRequest::new(
        Subject::new("admin-1").with_role("administrator"),
        "delete",
        Resource::new("invoices").with_tenant("acme"),
    );

    assert_eq!(policy.authorize(&request).decision, Decision::Deny);
}

#[test]
fn invalid_permissions_are_rejected() {
    assert!(Permission::new("read").is_err());
    assert!(Permission::new("invoices:read;drop").is_err());
}

#[test]
fn authorization_errors_redact_identifiers_from_diagnostics() {
    let errors = [
        AuthorizationError::InvalidPermission("secret-marker".to_owned()),
        AuthorizationError::CrossTenant {
            left: "secret-marker".to_owned(),
            right: "other-marker".to_owned(),
        },
    ];
    for error in &errors {
        let output = format!("{error} {error:?} {error:#?}");
        assert!(!output.contains("secret-marker"));
        assert!(!output.contains("other-marker"));
    }
    assert!(
        matches!(&errors[0], AuthorizationError::InvalidPermission(id) if id == "secret-marker")
    );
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

#[test]
fn policy_chain_unions_independent_allows_and_denies_veto() {
    // RBAC abstains (no grant), ABAC allows: the chain must allow. Before
    // the abstain redesign the RBAC no-match denial vetoed the whole chain.
    let mut abac = AbacPolicy::new();
    abac.add_rule(AbacRule::new(
        "finance-may-read",
        Decision::Allow,
        "read",
        "invoices",
    ));
    let chain = PolicyChain::new().with(RbacPolicy::new()).with(abac);
    assert!(chain.authorize(&request()).decision.is_allowed());

    // An explicit ABAC deny vetoes an RBAC grant.
    let mut rbac = RbacPolicy::new();
    rbac.add_role(Role::new("editor").grant(permission("invoices:read")));
    let mut denying = AbacPolicy::new();
    denying.add_rule(AbacRule::new("freeze", Decision::Deny, "read", "invoices"));
    let chain = PolicyChain::new().with(rbac).with(denying);
    let outcome = chain.authorize(&request());
    assert_eq!(outcome.decision, Decision::Deny);
    assert!(outcome.reason.contains("freeze"));
}

#[test]
fn rbac_explicit_deny_wins_over_grants_and_administrator() {
    let mut policy = RbacPolicy::new();
    policy.add_role(
        Role::new("editor")
            .grant(permission("invoices:read"))
            .deny(permission("invoices:read")),
    );
    let outcome = policy.authorize(&request());
    assert_eq!(outcome.decision, Decision::Deny);
    assert!(outcome.reason.contains("denies"));

    // Deny also wins over the administrator shortcut for the same subject.
    let mut policy = RbacPolicy::new();
    policy.set_administrator_role("editor");
    policy.add_role(Role::new("editor").deny(permission("invoices:*")));
    assert_eq!(policy.authorize(&request()).decision, Decision::Deny);
}

#[test]
fn rbac_denies_are_tenant_scoped_and_standalone_abstain_maps_to_deny() {
    let mut policy = RbacPolicy::new();
    policy.add_role(
        Role::new("editor")
            .scoped_to("globex")
            .grant(permission("invoices:read"))
            .deny(permission("invoices:read")),
    );
    // The globex-scoped role does not apply to the acme subject: standalone
    // authorize still fails closed with the original no-grant reason.
    let outcome = policy.authorize(&request());
    assert_eq!(outcome.decision, Decision::Deny);
    assert_eq!(outcome.reason, "no role grants the requested permission");
    // Composition sees the abstention, not a veto.
    assert_eq!(policy.evaluate(&request()).decision, Decision::Abstain);
}

#[test]
#[ignore = "informational timing: run explicitly with --ignored --nocapture"]
fn rbac_authorization_latency() {
    let mut policy = RbacPolicy::new();
    policy.add_role(Role::new("reader").grant(permission("orders:read")));
    let subject = Subject::new("alice")
        .with_role("reader")
        .with_tenant("acme");
    let request =
        AuthorizationRequest::new(subject, "read", Resource::new("orders").with_tenant("acme"));
    let iterations = 100_000u32;
    let start = std::time::Instant::now();
    for _ in 0..iterations {
        if !policy.authorize(&request).decision.is_allowed() {
            panic!("benchmark authorization failed");
        }
    }
    let elapsed = start.elapsed();
    println!(
        "rbac authorization: {elapsed:?} for {iterations} ({:?}/op)",
        elapsed / iterations
    );
}
