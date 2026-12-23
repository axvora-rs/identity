# Identity documentation

This is the documentation entry point for the `identity` repository. It routes
to the repository's security, reference, and status documents; the
[README](../README.md) remains the repository entry point.

## Scope

`identity` owns AXVORA's authentication, deny-by-default authorization, and
tenant-isolation contracts. It contains three crates:

- `axvora-auth` - principals, bearer tokens, hashed API keys, and opt-in JWT,
  OIDC, LDAP, MFA, passkey, Keycloak, agent, plugin, and SPIFFE support.
- `axvora-authz` - RBAC/ABAC decisions, tenant guards, and the privileged-action
  workflow with its audit chain.
- `axvora-tenancy` - tenant identifiers, resolution, isolation guards, and a
  tenant-scoped cache.

The crate set is declared in [Cargo.toml](../Cargo.toml) and summarized in the
[README](../README.md).

## Profile

**Advanced.** Assigned by the coordinator migration plan (section 4.8) and
justified by demonstrated capabilities, not by repository size:

| Trigger | Evidence |
|---|---|
| Public API | Three published crates with `docs.rs` documentation (`crates/*/Cargo.toml`) |
| Security boundary | Credentials, authorization decisions, and tenant isolation (`AGENTS.md`, `SECURITY.md`) |
| Configuration | Opt-in Cargo features and provider settings (`crates/axvora-auth/Cargo.toml`) |
| Network communication | OIDC discovery/JWKS, LDAP, Keycloak, and SPIFFE Workload API paths (`crates/axvora-auth/src`) |
| External integrations | Identity providers and workload identity (OIDC, LDAP, Keycloak, SPIFFE) |

`implementation-status.md` is required at this profile.

## Authority

| Claim | Authoritative source |
|---|---|
| Runtime behavior | Crate source and tests under `crates/` |
| Declared contracts and features | `Cargo.toml` manifests |
| Security reporting and dependency exceptions | [SECURITY.md](../SECURITY.md) |
| Threats, trust boundaries, and residual risk | [security/threat-model.md](security/threat-model.md) |
| Current implementation and verification state | [implementation-status.md](implementation-status.md) |
| Development rules for this repository | [AGENTS.md](../AGENTS.md) |

Ecosystem governance (documentation architecture, architecture standards,
quality gates) is owned by the coordinator checkout and is referenced here by
name rather than duplicated.

## Routes

Start here:

- [README](../README.md) - what the repository is and how to verify it.
- [implementation-status.md](implementation-status.md) - capability-by-capability state.

Security:

- [security/index.md](security/index.md) - routes to the threat model and
  security-adjacent documents.

Reference and validation:

- [reference/index.md](reference/index.md) - groups the long-form reference and
  validation documents and links the crate API references.

Legacy-named documents (preserved at the `docs/` root, not moved):

- [JWT_KEY_LIFECYCLE.md](JWT_KEY_LIFECYCLE.md)
- [MFA_AND_PASSKEYS.md](MFA_AND_PASSKEYS.md)
- [SPIFFE_WORKLOAD_IDENTITY.md](SPIFFE_WORKLOAD_IDENTITY.md)
- [V-COMP-04_PROVIDER_EXCHANGEABILITY.md](V-COMP-04_PROVIDER_EXCHANGEABILITY.md)

## Related repositories

Unreleased; links point at the current default branch.

- [axvora](https://github.com/axvora-rs/axvora) - framework contracts and
  ecosystem documentation.
- [integration](https://github.com/axvora-rs/integration) - cross-capability
  examples.
- [enterprise](https://github.com/axvora-rs/enterprise) - secondary owner of the
  notification transport exercised by V-COMP-04.

## Implementation sources

- `crates/axvora-auth/src/` - authentication primitives and provider modules.
- `crates/axvora-authz/src/` - authorization policy and privileged workflow.
- `crates/axvora-tenancy/src/` - tenant model, guards, and cache.
- `crates/*/Cargo.toml` - crate features, dependencies, and MSRV.

## Verification sources

- The verification commands in the [README](../README.md).
- Unit tests beside each module (for example `src/lib_tests.rs`,
  `src/mfa/tests.rs`, `src/passkey/tests/`, `src/privileged_tests.rs`).
- `#[ignore]`d live tests under `crates/axvora-auth/tests/` (Keycloak, LDAP,
  OIDC, SPIRE); they require disposable external services.
- The ecosystem documentation validator, `tools/docs-check/check_docs.py`, run
  from the coordinator checkout. It checks index presence, empty files,
  relative links, Markdown heading anchors, and index reachability; HTML
  `id`/`name` anchors are not validated.

## Known gaps

- Several implemented capabilities have no dedicated prose document; source and
  tests are their only authority.
- Live identity-provider behavior is exercised only by ignored integration
  tests, not by unit tests (also recorded in the threat model).
- Legacy UPPERCASE document names are preserved pending a justified rename.
- No release tag is assumed; the [README](../README.md) states the current
  version record.

## Release

- [Version policy](version-policy.md) - authoritative release line (`0.2.1`, maintainer decision 2026-12-23) and pinning guidance.
