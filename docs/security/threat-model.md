# Identity threat model

**Component:** `identity` (`axvora-auth`, `axvora-authz`, `axvora-tenancy`)
**Parent model:** [../../../THREAT_MODEL.md](../../../THREAT_MODEL.md)

## Assets

- Credentials, bearer tokens, sessions and OIDC/JWKS material.
- Resolved principals and their tenant claim.
- Authorization decisions and the privileged-action audit chain.
- Tenant records and tenant-scoped caches.

## Trust boundaries

- Remote identity providers and JWKS endpoints are untrusted network peers.
- A token is untrusted until signature, algorithm, claims and issuer are checked.
- A principal is untrusted for authorization until its tenant is matched to the
  resource tenant.
- Tenant metadata from headers must be reconciled with the authenticated claim.

## Threats and controls

| STRIDE | Threat | Implemented control | Evidence |
|---|---|---|---|
| Spoofing | Token forgery / algorithm confusion | HS256/RS256 pinned; `exp`+`sub` required; 30s leeway; optional issuer/audience pinning; HS256 needs >=32-byte secret; constant-time compare | `axvora-auth/src/jwt.rs:53-95`, `lib.rs:15` |
| Spoofing | Malicious JWKS/OIDC endpoint | HTTPS enforced, embedded credentials rejected, issuer mismatch rejected | `rejects_non_https_remote_endpoints`, `rejects_endpoints_with_embedded_credentials`, `discover_rejects_issuer_mismatch` |
| Spoofing | Tenant relabelling via agent token | Tenant mismatch rejected instead of relabelled; session rebinding rejected | `rejects_a_tenant_mismatch_instead_of_relabelling`, `rejects_rebinding_an_existing_session` |
| Elevation of privilege | Authorization bypass | Deny-by-default, anonymous always denied, wildcard cannot bypass tenant isolation, admin cannot bypass missing subject tenant, explicit deny wins | `empty_policies_deny_by_default`, `anonymous_subjects_are_always_denied`, `wildcard_permissions_work_but_do_not_bypass_tenant_isolation`, `missing_subject_tenant_cannot_bypass_resource_tenant_even_as_admin`, `rbac_explicit_deny_wins_over_grants_and_administrator` |
| Information disclosure | Cross-tenant access | Tenant-scoped roles only apply in their tenant; same-tenant guard rejects mismatches; cache keys isolated per tenant | `tenant_scoped_roles_only_apply_in_their_tenant`, `same_tenant_guard_rejects_mismatches`, `cross_tenant_records_are_rejected`, `identical_keys_are_isolated_between_tenants` |
| Information disclosure | Identifier leakage in diagnostics | Authz errors/debug redact subject and resource attributes | `authorization_errors_redact_identifiers_from_diagnostics`, `authorization_debug_output_redacts_subject_and_resource_attributes` |
| Repudiation | Privileged action without accountability | Privileged actions audited, self-approval and duty conflicts rejected, cross-tenant approver rejected, chain tamper/truncation detected | `privileged_action_is_audited`, `self_approval_is_rejected_and_audited`, `cross_tenant_privileged_action_is_rejected`, `audit_chain_tamper_is_detected`, `audit_chain_truncation_is_detected` |

## Residual risks / gaps

- Issuer and audience pinning are optional; a deployment that omits them keeps
  the weaker default (documented in the root model, S1).
- OIDC discovery and JWKS fetch happen over the network; provider trust is
  assumed once HTTPS and issuer checks pass.
- Live IdP behaviour is not exercised in unit tests.

**Reviewed:** 2026-12-22
