# Identity implementation status

**Scope:** the `identity` repository (`axvora-auth`, `axvora-authz`,
`axvora-tenancy`).
**Snapshot date:** 2026-12-23.
**Authority:** this table is a snapshot, not a contract. Source code, tests,
and manifests are authoritative for behavior; the [README](../README.md) and
[SECURITY.md](../SECURITY.md) are authoritative within their scopes. Roadmap
work does not belong here.

Status values follow the documentation architecture: implementation is
`planned`, `partial`, `implemented`, `deprecated`, or `removed`; verification is
`unverified`, `partially verified`, or `verified`. `verified` is used only for a
test actually executed. No Cargo command was run for this snapshot, so every
row with an existing test is `partially verified`, with the test named as
evidence. Ignored live tests require disposable external services and were not
run.

| Capability | Implementation | Verification | Evidence | Source |
|---|---|---|---|---|
| Principal model, bearer-token parsing, hashed API-key authentication | implemented | partially verified | `bearer_header_is_parsed_strictly`, `api_keys_are_hashed_and_verified`, `deactivated_api_keys_do_not_authenticate` | `crates/axvora-auth/src/lib.rs`, `src/lib_tests.rs` |
| JWT verification (feature `jwt`) | implemented | partially verified | `verifies_valid_jwt_and_copies_roles`, `rejects_expired_or_mis_scoped_tokens`, `hs256_requires_a_key_at_least_as_long_as_the_hash_output` | `crates/axvora-auth/src/jwt.rs`, `src/lib_tests.rs` |
| OIDC discovery and JWKS handling (features `jwt`, `oidc-http`) | implemented | partially verified | `discovery_rejects_incomplete_documents`, `unknown_kid_refresh_loads_the_rotated_key_set`, `failed_unknown_key_refresh_is_throttled_through_the_public_api` | `crates/axvora-auth/src/oidc.rs`, `src/oidc_tests.rs`, `tests/oidc_jwks.rs` |
| OIDC login correlation (state, nonce, PKCE, ID-token check) | implemented | partially verified | `completes_a_matching_login`, `rejects_state_substitution_before_exchange`, `rejects_nonce_substitution` | `crates/axvora-auth/src/oidc_login.rs` |
| OAuth2 client and PKCE | implemented | partially verified | `pkce_challenge_matches_the_rfc_vector`, `exchanges_code_against_a_mock_token_endpoint`, `state_and_nonce_are_compared_exactly` | `crates/axvora-auth/src/oauth2.rs`, `src/oauth2_tests.rs` |
| OIDC HTTP transport hardening (feature `oidc-http`) | implemented | partially verified | `rejects_non_https_remote_endpoints`, `discover_rejects_issuer_mismatch`, `fetch_jwks_does_not_follow_redirects` | `crates/axvora-auth/src/http.rs`, `src/http_tests.rs` |
| Keycloak realm, endpoint, and claim helpers | implemented | partially verified | `realm_urls_are_built_and_validated`, `claims_map_roles_groups_and_tenant`; live `tests/keycloak_live.rs` is `#[ignore]` | `crates/axvora-auth/src/keycloak.rs` |
| LDAP authentication and filter codec (feature `ldap`) | implemented | partially verified | `authenticates_against_a_mock_ldap_directory`, `filter_values_are_escaped_per_rfc_4515`; live `tests/ldap_live.rs` is `#[ignore]` | `crates/axvora-auth/src/ldap/`, `tests/ldap_live.rs` |
| MFA TOTP and recovery codes (feature `mfa`) | implemented | partially verified | `rfc6238_sha1_vectors_match`, `a_code_cannot_be_replayed`, `recovery_codes_are_single_use` | `crates/axvora-auth/src/mfa/`, `src/mfa/tests.rs` |
| Passkeys/WebAuthn verification and attestation trust (feature `passkeys`) | implemented | partially verified | `packed_self_attestation_is_verified`, `tampered_signature_is_rejected`, `packed_attestation_with_trusted_chain_is_accepted` | `crates/axvora-auth/src/passkey/`, `src/passkey/tests/` |
| SPIFFE workload identity (feature `spiffe`) | implemented | partially verified | `spire_issues_x509_and_jwt_svids_and_trust_bundles` (`#[ignore]`, live SPIRE) | `crates/axvora-auth/src/workload.rs`, `tests/spire_live.rs` |
| SPIFFE mutual TLS (feature `spiffe-mtls`) | implemented | partially verified | `mtls_authorizes_the_explicit_spiffe_identity`, `mtls_rejects_an_unlisted_server_identity` (`#[ignore]`, live SPIRE) | `crates/axvora-auth/src/workload_mtls.rs`, `tests/spire_mtls_live.rs` |
| Agent identity binding to tenant and session | implemented | partially verified | `binds_agent_to_tenant_and_session`, `rejects_a_tenant_mismatch_instead_of_relabelling` | `crates/axvora-auth/src/agent.rs` |
| Plugin identity and manifest-digest binding | implemented | partially verified | `plugin_principals_are_untrusted_and_digest_bound`, `verifier_rejects_replaced_manifest_and_wrong_kind` | `crates/axvora-auth/src/plugin.rs` |
| Deny-by-default RBAC/ABAC authorization | implemented | partially verified | `empty_policies_deny_by_default`, `abac_deny_rules_override_allows`, `wildcard_permissions_work_but_do_not_bypass_tenant_isolation` | `crates/axvora-authz/src/policy.rs`, `src/lib_tests.rs` |
| Privileged-action workflow and tamper-evident audit chain | implemented | partially verified | `privileged_action_is_audited`, `cross_tenant_approver_is_rejected`, `audit_chain_tamper_is_detected` | `crates/axvora-authz/src/privileged/`, `src/privileged_tests.rs` |
| Tenant identifiers, resolution, and isolation guards | implemented | partially verified | `tenant_ids_are_restricted`, `header_resolution_requires_the_configured_header`, `cross_tenant_records_are_rejected` | `crates/axvora-tenancy/src/lib.rs`, `src/lib_tests.rs` |
| Tenant-scoped cache isolation | implemented | partially verified | `identical_keys_are_isolated_between_tenants`, `capacity_is_hard_and_evicts_the_least_recently_used_entry`, `zero_capacity_is_rejected` | `crates/axvora-tenancy/src/cache.rs` |

## Notes

- The provider modules (JWT, OIDC, LDAP, MFA, passkeys, SPIFFE) are opt-in
  features; the default build enables none of them
  (`crates/axvora-auth/Cargo.toml`).
- Live conformance tests are `#[ignore]`d and need disposable Keycloak, LDAP,
  OIDC, SPIRE, or SMTP services. Their existence is not evidence of a passing
  run.
- The threat model records residual risks for issuer/audience pinning, provider
  trust, and live identity-provider behavior.
